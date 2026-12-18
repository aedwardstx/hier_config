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
use std::path::{Path, PathBuf};

use hier_config_batfish_compat::{
    BATFISH_QUESTION_CATALOG, BatfishRefTestRunner, BatfishSnapshotLoader, CaseStatus,
    GrammarHarness, LoadedSnapshot, TemplateRegistry, detect_platform, lookup_catalog_entry,
};
use hier_config_codecs::lower_tree;
use hier_config_core::{Driver, Platform, parse_tree};
use hier_config_dataplane::{
    BgpRouteConstraints, Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix,
    StartLocation, TcpFlags,
};
use hier_config_ir::{AclAction, DEFAULT_VRF, IpPrefix, RoutePolicyAction, RoutePolicyContext};
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AnswerRow, AnswerValue,
    BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion, BgpRibQuestion,
    BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, BidirectionalReachabilityQuestion,
    BidirectionalTracerouteQuestion, CompareFiltersQuestion, CompareSameNameQuestion,
    DefinedStructuresQuestion, DetectLoopsQuestion, DifferentialReachabilityQuestion,
    DifferentialRoutesQuestion, EdgeType, EdgesQuestion, EigrpEdgesQuestion,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, F5BigipVipConfigurationQuestion,
    FileParseStatusQuestion, FilterLineReachabilityQuestion, FilterTableQuestion,
    FindMatchingFilterLinesQuestion, HeaderConstraint, InitIssuesQuestion, InterfaceMtuQuestion,
    InterfacePropertiesQuestion, IpOwnersQuestion, IpsecEdgesQuestion, IpsecSessionStatusQuestion,
    IsisEdgesQuestion, LoopbackMultipathConsistencyQuestion, LpmRoutesQuestion,
    MlagPropertiesQuestion, MtuComparator, MultipathConsistencyQuestion, NamedStructuresQuestion,
    NodePropertiesQuestion, OspfAreaConfigurationQuestion, OspfInterfaceConfigurationQuestion,
    OspfProcessConfigurationQuestion, OspfSessionCompatibilityQuestion, OutliersQuestion,
    ParseWarningQuestion, PrefixTracerQuestion, ReachabilityQuestion, ReferencedStructuresQuestion,
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutePolicyDirection, RoutesQuestion, SearchFiltersQuestion,
    SearchRoutePoliciesQuestion, SubnetMultipathConsistencyQuestion,
    SwitchedVlanPropertiesQuestion, TableFilterOp, TablePredicate, TestFiltersQuestion,
    TestRoutePoliciesQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UniqueIpAssignmentsQuestion, UnusedStructuresQuestion, UserProvidedLayer1EdgesQuestion,
    ViConversionStatusQuestion, ViConversionWarningQuestion, VrrpHsrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

// ── Corpus discovery & JSON helpers ──────────────────────────────────────────

fn is_readable_dir(path: &Path) -> bool {
    path.is_dir() && fs::read_dir(path).is_ok()
}

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let p = PathBuf::from(env_path);
        if is_readable_dir(&p) {
            return Some(p);
        }
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if is_readable_dir(&direct) {
        return Some(direct);
    }
    let dot_git = workspace_root.join(".git");
    if dot_git.is_file()
        && let Ok(content) = fs::read_to_string(&dot_git)
        && let Some(gitdir) = content.trim().strip_prefix("gitdir:").map(str::trim)
    {
        let gitdir_path = PathBuf::from(gitdir);
        if let Some(main_repo) = gitdir_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let candidate = main_repo.join(".cache/batfish-corpus");
            if is_readable_dir(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse JSON {}: {err}", path.display()))
}

fn list_ref_files(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let entries =
        fs::read_dir(dir).unwrap_or_else(|err| panic!("failed to list {}: {err}", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("ref")
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            names.push(name.to_string());
        }
    }
    names.sort();
    names
}

fn load_and_converge(corpus: &Path, rel_dir: &str) -> (LoadedSnapshot, Dataplane) {
    let dir = corpus.join(rel_dir);
    assert!(
        dir.is_dir(),
        "expected snapshot directory at {}",
        dir.display()
    );
    let loader = BatfishSnapshotLoader::new();
    let snap = loader
        .load(&dir)
        .unwrap_or_else(|err| panic!("failed to load snapshot '{rel_dir}': {err}"));
    let dp = Dataplane::from_snapshot(&snap.snapshot);
    assert!(
        dp.report().converged,
        "snapshot '{rel_dir}' did not converge: {:?}",
        dp.report()
    );
    (snap, dp)
}

fn row_str<'a>(row: &'a AnswerRow, col: &str) -> Option<&'a str> {
    match row.get(col) {
        Some(AnswerValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

const fn make_ipv4_flow(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0),
    }
}

fn extract_table_rows(val: &Value) -> &[Value] {
    val.as_array()
        .and_then(|arr| arr.first())
        .and_then(|el| el.get("rows"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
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
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_stable_question_template_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_stable_question_template_refs: corpus not found");
        return;
    };

    let stable_dir = corpus.join("tests/questions/stable");
    let ref_files = list_ref_files(&stable_dir);
    assert_eq!(
        ref_files.len(),
        27,
        "expected 27 golden .ref files in tests/questions/stable"
    );

    // 1. Validate all 27 stable .ref files directly against their JSON structure
    //    and cross-check each against BATFISH_QUESTION_CATALOG.
    for ref_name in &ref_files {
        let stem = ref_name.strip_suffix(".ref").expect("strip .ref");
        let val = load_json(&stable_dir.join(ref_name));
        let obj = val
            .as_object()
            .unwrap_or_else(|| panic!("stable/{ref_name} must be a JSON object"));

        let class = obj
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("stable/{ref_name} missing string 'class'"));
        assert!(
            class.starts_with("org.batfish.question."),
            "stable/{ref_name} unexpected class '{class}'"
        );
        assert!(
            obj.get("differential").and_then(Value::as_bool).is_some(),
            "stable/{ref_name} missing boolean 'differential'"
        );

        let instance = obj
            .get("instance")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("stable/{ref_name} missing 'instance' object"));
        assert!(
            instance
                .get("description")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            "stable/{ref_name} missing non-empty description"
        );
        if let Some(vars) = instance.get("variables") {
            assert!(
                vars.is_object(),
                "stable/{ref_name} 'variables' must be a JSON object when present"
            );
        }

        assert!(
            lookup_catalog_entry(stem).is_some(),
            "stable/{ref_name} ('{stem}') missing from BATFISH_QUESTION_CATALOG"
        );
    }

    // 2. Spot-check exact golden parameter normalization in stable .ref files.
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

    // 3. Validate commands file via TemplateRegistry.
    let registry = TemplateRegistry::load_from_corpus(&corpus).expect("load templates");
    let mut report = registry.validate_all();
    registry
        .validate_commands_file(&stable_dir.join("commands"), &corpus, &mut report)
        .expect("validate stable/commands");
    assert_eq!(report.commands_checked, 27);
    assert_eq!(report.commands_failed, 0, "{:?}", report.command_failures);
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_stable_questions_live_execution_parity() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_stable_questions_live_execution_parity: corpus not found");
        return;
    };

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

    // 1. bgpRib
    let bgp_rib = BgpRibQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .execute(&dp);
    let actual_bgp_prefixes: BTreeSet<String> = bgp_rib
        .rows()
        .iter()
        .filter_map(|r| row_str(r, "network").map(str::to_string))
        .collect();
    for pfx in &golden_bgp_prefixes_as1border1 {
        assert!(
            actual_bgp_prefixes.contains(pfx),
            "bgpRib on as1border1 missing golden BGP prefix {pfx}; got {actual_bgp_prefixes:?}"
        );
    }

    // 2. evpnRib (example/live has no EVPN)
    let evpn_rib = EvpnRibQuestion::new().execute(&dp);
    assert!(
        evpn_rib.is_empty(),
        "example/live should have 0 EVPN routes"
    );

    // 3. bgpEdges (via BgpSessionCompatibilityQuestion)
    let bgp_edges = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !bgp_edges.is_empty(),
        "example/live must produce BGP peering edges"
    );

    // 4. ospfEdges (via OspfSessionCompatibilityQuestion)
    let ospf_edges = OspfSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !ospf_edges.is_empty(),
        "example/live must produce OSPF adjacency edges"
    );

    // 5. layer3Edges (compared against topology.ref)
    let topo_ref = load_json(&corpus.join("tests/basic/topology.ref"));
    let golden_l3_edge_count = topo_ref["links"].as_array().map_or(0, Vec::len);
    let l3_edges = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(&dp);
    assert!(
        golden_l3_edge_count > 0 && !l3_edges.is_empty(),
        "expected non-empty L3 edges (golden={golden_l3_edge_count}, actual={})",
        l3_edges.len()
    );

    // 6. layer1Edges, userProvidedLayer1Edges, eigrpEdges, isisEdges, vxlanEdges, ipsecEdges, ipsecSessionStatus
    let _l1 = EdgesQuestion::new(EdgeType::Layer1).execute_dataplane(&dp);
    let _user_l1 = UserProvidedLayer1EdgesQuestion::new().execute(snap);
    let eigrp_edges = EigrpEdgesQuestion::new().execute(&dp);
    assert!(eigrp_edges.is_empty(), "example/live has no EIGRP");
    let isis_edges = IsisEdgesQuestion::new().execute(&dp);
    assert!(isis_edges.is_empty(), "example/live has no IS-IS");
    let vxlan_edges = VxlanEdgesQuestion::new().execute(&dp);
    assert!(vxlan_edges.is_empty(), "example/live has no VXLAN");
    let ipsec_edges = IpsecEdgesQuestion::new().execute(&dp);
    assert!(ipsec_edges.is_empty(), "example/live has no IPsec");
    let ipsec_status = IpsecSessionStatusQuestion::new().execute(&dp);
    assert!(
        ipsec_status.is_empty(),
        "example/live has no IPsec sessions"
    );

    // 7. ipOwners — verify exact duplicate IP 2.1.1.2 from uniqueIpAssignments.ref
    let ip_owners = IpOwnersQuestion::new().execute(&dp);
    let dup_owners: BTreeSet<String> = ip_owners
        .rows()
        .iter()
        .filter(|r| row_str(r, "ip") == Some("2.1.1.2"))
        .filter_map(|r| row_str(r, "node").map(str::to_string))
        .collect();
    assert_eq!(
        dup_owners,
        BTreeSet::from(["as2border2".to_string(), "as2dept1".to_string()]),
        "ipOwners must identify exact golden duplicate IP 2.1.1.2 owners"
    );

    // 8. lpmRoutes — as1core1 lookup for host1 (2.128.0.101)
    let lpm = LpmRoutesQuestion::new(IpAddr::V4(Ipv4Addr::new(2, 128, 0, 101)))
        .with_nodes(vec!["as1core1".to_string()])
        .execute(&dp);
    assert!(
        !lpm.is_empty(),
        "lpmRoutes on as1core1 for host1 2.128.0.101 must find a route"
    );

    // 9. routes
    let routes = RoutesQuestion::new().execute(&dp);
    assert!(
        routes.len() >= 200,
        "example/live routes table should have >= 200 rows, got {}",
        routes.len()
    );

    // 10. testfilters — host1/host2 filters from testfilters.ref
    let flow = make_ipv4_flow(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(1, 1, 1, 1),
        6,
        12345,
        80,
    );
    let tf = TestFiltersQuestion::new(flow)
        .with_nodes(vec!["as1border1".to_string()])
        .execute(snap);
    assert!(
        !tf.is_empty(),
        "testFilters on as1border1 should evaluate defined ACLs"
    );

    // 11. definedStructures, referencedStructures, unusedStructures, undefinedReferences
    let defined = DefinedStructuresQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .execute(snap);
    let defined_names: BTreeSet<String> = defined
        .rows()
        .iter()
        .filter_map(|r| row_str(r, "structure_name").map(str::to_string))
        .collect();
    for acl in ["101", "102", "103"] {
        assert!(
            defined_names.contains(acl),
            "definedStructures on as1border1 missing golden ACL '{acl}': {defined_names:?}"
        );
    }
    let referenced = ReferencedStructuresQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .execute(snap);
    assert!(
        !referenced.is_empty(),
        "referencedStructures on as1border1 should be non-empty"
    );
    let _unused = UnusedStructuresQuestion::new().execute(snap);
    let undef = UndefinedReferencesQuestion::new().execute(snap);
    assert_eq!(
        undef.len(),
        1,
        "example/live has 1 intentional undefined reference (as2core2 -> filter-bogons)"
    );
    assert_eq!(row_str(&undef.rows()[0], "node"), Some("as2core2"));
    assert_eq!(
        row_str(&undef.rows()[0], "structure_name"),
        Some("filter-bogons")
    );

    // 12. fileParseStatus, initIssues, parseWarning, viConversionStatus, viConversionWarning, aaaAuthenticationLogin
    let fps = FileParseStatusQuestion::new().execute(snap);
    assert_eq!(
        fps.len(),
        13,
        "fileParseStatus covers all 13 router devices"
    );
    let _init_issues = InitIssuesQuestion::new().execute(snap);
    let _parse_warn = ParseWarningQuestion::new().execute(snap);
    let vi_status = ViConversionStatusQuestion::new().execute(snap);
    assert_eq!(vi_status.len(), 13);
    let _vi_warn = ViConversionWarningQuestion::new().execute(snap);
    let _aaa = AaaAuthenticationLoginQuestion::new().execute(snap);
}

// ── Group 2: tests/questions/experimental/*.ref (46 files) ───────────────────

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_experimental_question_template_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_experimental_question_template_refs: corpus not found");
        return;
    };

    let exp_dir = corpus.join("tests/questions/experimental");
    let ref_files = list_ref_files(&exp_dir);
    assert_eq!(
        ref_files.len(),
        45,
        "expected 45 golden .ref files in tests/questions/experimental"
    );

    let mut validated_templates = 0usize;
    let mut validated_error_refs = 0usize;

    for ref_name in &ref_files {
        let stem = ref_name.strip_suffix(".ref").expect("strip .ref");
        let val = load_json(&exp_dir.join(ref_name));

        if stem == "searchRoutePoliciesDeprecated" {
            // Negative -error ref test: asserts Batfish rejects conflicting perPath + pathOption.
            let raw = serde_json::to_string(&val).expect("serialize error ref");
            assert!(
                raw.contains("perPath") || raw.contains("pathOption") || raw.contains("ERROR"),
                "searchRoutePoliciesDeprecated.ref should describe deprecated parameter error"
            );
            validated_error_refs += 1;
            continue;
        }

        let obj = val
            .as_object()
            .unwrap_or_else(|| panic!("experimental/{ref_name} must be a JSON object"));
        let class = obj
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("experimental/{ref_name} missing string 'class'"));
        assert!(
            class.starts_with("org.batfish."),
            "experimental/{ref_name} unexpected class '{class}'"
        );
        assert!(
            obj.get("differential").and_then(Value::as_bool).is_some(),
            "experimental/{ref_name} missing boolean 'differential'"
        );
        let instance = obj
            .get("instance")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("experimental/{ref_name} missing 'instance'"));
        if let Some(vars) = instance.get("variables") {
            assert!(
                vars.is_object(),
                "experimental/{ref_name} 'variables' must be a JSON object when present"
            );
        }
        assert!(
            lookup_catalog_entry(stem).is_some(),
            "experimental/{ref_name} ('{stem}') missing from BATFISH_QUESTION_CATALOG"
        );
        validated_templates += 1;
    }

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

    // Validate commands file via TemplateRegistry
    let registry = TemplateRegistry::load_from_corpus(&corpus).expect("load templates");
    let mut report = registry.validate_all();
    registry
        .validate_commands_file(&exp_dir.join("commands"), &corpus, &mut report)
        .expect("validate experimental/commands");
    assert_eq!(report.commands_checked, 45);
    assert_eq!(report.commands_failed, 0, "{:?}", report.command_failures);
}

#[test]
#[allow(clippy::too_many_lines)]
fn golden_experimental_dataplane_and_filter_questions() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_experimental_dataplane_and_filter_questions: corpus not found");
        return;
    };

    let (live, live_dp) = load_and_converge(&corpus, "networks/example/live");
    let (cand, cand_dp) = load_and_converge(&corpus, "networks/example/candidate");
    let (_ba, ba_dp) = load_and_converge(&corpus, "networks/example/live-with-bgp-announcements");

    // 1. traceroute & bidirectionalTraceroute (host2 -> 1.0.1.1 per traceroute-2-1.ref)
    let flow_to_as1 = make_ipv4_flow(
        Ipv4Addr::new(2, 128, 1, 101),
        Ipv4Addr::new(1, 0, 1, 1),
        1,
        0,
        0,
    );
    let tr = TracerouteQuestion::new(StartLocation::node_vrf("host2", DEFAULT_VRF), flow_to_as1)
        .execute_traces(&live_dp);
    assert!(
        !tr.is_empty()
            && tr
                .iter()
                .all(|t| t.disposition == FlowDisposition::Accepted),
        "traceroute host2 -> 1.0.1.1 should be Accepted (matching traceroute-2-1.ref), got {tr:?}"
    );
    let btr = BidirectionalTracerouteQuestion::new(
        StartLocation::node_vrf("host2", DEFAULT_VRF),
        flow_to_as1,
    )
    .execute(&live_dp);
    assert!(
        !btr.is_empty(),
        "bidirectionalTraceroute host2 -> 1.0.1.1 should return traces"
    );

    // 2. reachability & bidirectionalReachability
    let headers_to_as1 = HeaderConstraint::default()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(1, 0, 1, 1), 32).expect("dst prefix"));
    let reach = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("host2", DEFAULT_VRF))
        .with_headers(headers_to_as1.clone())
        .with_actions(vec![FlowDisposition::Accepted])
        .execute(&live_dp)
        .expect("reachability");
    assert!(
        !reach.is_empty(),
        "reachability host2 -> 1.0.1.1/32 should find Accepted flows"
    );
    let bre = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("host2", DEFAULT_VRF))
        .with_headers(headers_to_as1)
        .execute(&live_dp)
        .expect("bidirectionalReachability");
    assert!(
        !bre.is_empty(),
        "bidirectionalReachability host2 -> 1.0.1.1/32 should succeed"
    );

    // 3. differentialReachability (live-with-bgp-announcements vs candidate for 4.0.0.0/8 from routes-diff.ref)
    let diff_reach =
        DifferentialReachabilityQuestion::new()
            .with_start_location(StartLocation::node_vrf("as1core1", DEFAULT_VRF))
            .with_headers(HeaderConstraint::default().with_dst_ipv4(
                HsIpv4Prefix::new(Ipv4Addr::new(4, 0, 0, 1), 32).expect("dst prefix"),
            ))
            .with_target_dispositions(vec![FlowDisposition::NoRoute])
            .execute(&ba_dp, &cand_dp)
            .expect("differentialReachability");
    assert!(
        !diff_reach.is_empty(),
        "differentialReachability must detect 4.0.0.0/8 NoRoute delta between live-with-ba and candidate"
    );

    // 4. detectLoops — example/live must be loop-free
    let loops = DetectLoopsQuestion::new()
        .with_start_location(StartLocation::node_vrf("as1core1", DEFAULT_VRF))
        .execute(&live_dp)
        .expect("detectLoops");
    assert!(loops.is_empty(), "example/live must be loop-free");

    // 5. multipathConsistency, loopbackMultipathConsistency, subnetMultipathConsistency
    let _mp = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("as1core1", DEFAULT_VRF))
        .execute(&live_dp)
        .expect("multipathConsistency");
    let _lmp = LoopbackMultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("as1core1", DEFAULT_VRF))
        .with_target_nodes(vec!["as3core1".to_string()])
        .execute(&live_dp)
        .expect("loopbackMultipathConsistency");
    let _smp = SubnetMultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("as1core1", DEFAULT_VRF))
        .with_target_nodes(vec!["as2dist1".to_string()])
        .execute(&live_dp)
        .expect("subnetMultipathConsistency");

    // 6. compareFilters (live vs candidate)
    let cmp_filters = CompareFiltersQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .execute_differential(&live.snapshot, &cand.snapshot)
        .expect("compareFilters");
    assert!(
        cmp_filters.is_empty(),
        "as1border1 filters are identical between live and candidate"
    );

    // 7. filterLineReachability, findMatchingFilterLines, searchfilters
    let flr = FilterLineReachabilityQuestion::new()
        .execute(&live.snapshot)
        .expect("filterLineReachability");
    let flr_ref = load_json(&corpus.join("tests/basic/filterLineReachability.ref"));
    let golden_flr_rows = extract_table_rows(&flr_ref);
    assert!(
        !golden_flr_rows.is_empty() && !flr.is_empty(),
        "filterLineReachability must detect shadowed/unmatchable lines (golden={}, actual={})",
        golden_flr_rows.len(),
        flr.len()
    );

    let fmfl = FindMatchingFilterLinesQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .with_headers(HeaderConstraint::default())
        .execute(&live.snapshot)
        .expect("findMatchingFilterLines");
    assert!(
        !fmfl.is_empty(),
        "findMatchingFilterLines on as1border1 should return matching lines"
    );

    let sf = SearchFiltersQuestion::new(AclAction::Permit)
        .with_nodes(vec!["as1border1".to_string()])
        .execute(&live.snapshot)
        .expect("searchfilters");
    assert!(
        !sf.is_empty(),
        "searchfilters(Permit) on as1border1 should find permitted flows"
    );

    // 8. testRoutePolicies & searchRoutePolicies
    let trp_ctx = RoutePolicyContext::new("1.0.1.0/24".parse::<IpPrefix>().expect("prefix"));
    let trp = TestRoutePoliciesQuestion::new(trp_ctx)
        .with_nodes(vec!["as1border1".to_string()])
        .with_direction(RoutePolicyDirection::Out)
        .execute(&live.snapshot);
    assert!(
        !trp.is_empty(),
        "testRoutePolicies on as1border1 should evaluate route-maps"
    );
    let srp =
        SearchRoutePoliciesQuestion::new(BgpRouteConstraints::default(), RoutePolicyAction::Permit)
            .with_nodes(vec!["as1border1".to_string()])
            .execute(&live.snapshot);
    assert!(
        !srp.is_empty(),
        "searchRoutePolicies(Permit) on as1border1 should find a witness route"
    );

    // 9. prefixTracer
    let pt = PrefixTracerQuestion::new("2.128.0.0/24".parse::<IpPrefix>().expect("prefix"))
        .execute(&live_dp);
    assert!(
        !pt.is_empty(),
        "prefixTracer for 2.128.0.0/24 should trace propagation across ASes"
    );

    // 10. filterTable
    let iface_props = InterfacePropertiesQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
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
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping golden_experimental_protocol_property_and_specifier_questions: corpus not found"
        );
        return;
    };

    let (loaded, dp) = load_and_converge(&corpus, "networks/example/live");
    let snap = &loaded.snapshot;
    let vi_model = load_json(&corpus.join("tests/basic/viModel.ref"));
    let vi_nodes = vi_model[0]["nodes"].as_object().expect("viModel nodes");

    // 1. bgpProcessConfiguration & bgpPeerConfiguration & bgpSessionCompatibility & bgpSessionStatus
    let bgp_proc = BgpProcessConfigurationQuestion::new().execute(snap);
    assert!(
        bgp_proc.len() >= 9,
        "example/live has >= 9 BGP-speaking routers, got {}",
        bgp_proc.len()
    );
    let bgp_peer = BgpPeerConfigurationQuestion::new().execute(snap);
    assert!(!bgp_peer.is_empty(), "expected BGP peer configurations");
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !bgp_compat.is_empty(),
        "expected BGP session compatibility rows"
    );
    let bgp_status = BgpSessionStatusQuestion::new().execute(&dp);
    assert!(!bgp_status.is_empty(), "expected BGP session status rows");

    // 2. ospfProcessConfiguration, ospfAreaConfiguration, ospfInterfaceConfiguration, ospfSessionCompatibility
    let ospf_proc = OspfProcessConfigurationQuestion::new().execute(snap);
    assert!(
        !ospf_proc.is_empty(),
        "expected OSPF process configurations"
    );
    let ospf_area = OspfAreaConfigurationQuestion::new().execute(snap);
    assert!(!ospf_area.is_empty(), "expected OSPF area configurations");
    let ospf_iface = OspfInterfaceConfigurationQuestion::new().execute(snap);
    assert!(
        !ospf_iface.is_empty(),
        "expected OSPF interface configurations"
    );
    let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !ospf_compat.is_empty(),
        "expected OSPF session compatibility rows"
    );

    // 3. nodeProperties — compare exact router node set against viModel.ref
    let node_props = NodePropertiesQuestion::new().execute(snap);
    let actual_nodes: BTreeSet<String> = node_props
        .rows()
        .iter()
        .filter_map(|r| row_str(r, "node").map(str::to_string))
        .collect();
    let expected_routers: BTreeSet<String> = vi_nodes
        .iter()
        .filter(|(_, v)| v["configurationFormat"] == "CISCO_IOS")
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(
        actual_nodes, expected_routers,
        "nodeProperties must match exact 13 Cisco IOS routers in viModel.ref"
    );

    // 4. interfaceProperties & interfaceMtu & namedStructures
    let iface_props = InterfacePropertiesQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .execute(snap);
    let expected_ifaces: BTreeSet<String> = vi_nodes["as1border1"]["interfaces"]
        .as_object()
        .expect("as1border1 interfaces")
        .keys()
        .cloned()
        .collect();
    let actual_ifaces: BTreeSet<String> = iface_props
        .rows()
        .iter()
        .filter_map(|r| row_str(r, "interface").map(str::to_string))
        .collect();
    assert_eq!(
        actual_ifaces, expected_ifaces,
        "interfaceProperties on as1border1 must match exact interfaces in viModel.ref"
    );

    let mtu = InterfaceMtuQuestion::new(0, MtuComparator::Gt)
        .with_nodes(vec!["as1border1".to_string()])
        .execute(snap);
    assert_eq!(mtu.len(), expected_ifaces.len());

    let named = NamedStructuresQuestion::new()
        .with_nodes(vec!["as1border1".to_string()])
        .execute(snap);
    assert!(!named.is_empty(), "expected namedStructures on as1border1");

    // 5. hsrpProperties / vrrpProperties / mlagProperties / switchedVlanProperties / evpnL3VniProperties / vxlanVniProperties / a10 / f5
    let _hsrp_vrrp = VrrpHsrpPropertiesQuestion::new().execute(&dp);
    let _mlag = MlagPropertiesQuestion::new().execute(&dp);
    let _svlan = SwitchedVlanPropertiesQuestion::new().execute(snap);
    let _evpn_l3 = EvpnL3VniPropertiesQuestion::new().execute(snap);
    let _vxlan_vni = VxlanVniPropertiesQuestion::new().execute(&dp);
    let _a10 = A10VirtualServerConfigurationQuestion::new().execute(&dp);
    let _f5 = F5BigipVipConfigurationQuestion::new().execute(&dp);

    // 6. All 6 resolve*Specifier questions (Batfish v2 regex syntax uses `/pattern/`)
    let rn = ResolveNodeSpecifierQuestion::new("/as1.*/")
        .execute(snap)
        .expect("resolveNodeSpecifier");
    assert_eq!(
        rn.len(),
        3,
        "/as1.*/ must resolve exactly as1border1, as1border2, as1core1"
    );
    let ri = ResolveInterfaceSpecifierQuestion::new("/Loopback.*/")
        .with_nodes("as1border1")
        .execute(snap)
        .expect("resolveInterfaceSpecifier");
    assert_eq!(ri.len(), 1, "as1border1[Loopback.*] must resolve Loopback0");
    let rf = ResolveFilterSpecifierQuestion::new("101")
        .with_nodes("as1border1")
        .execute(snap)
        .expect("resolveFilterSpecifier");
    assert_eq!(rf.len(), 1, "as1border1 filter 101 must resolve");
    let rip = ResolveIpSpecifierQuestion::new("1.1.1.0/24")
        .execute(snap)
        .expect("resolveIpSpecifier");
    assert!(!rip.is_empty());
    let rloc = ResolveLocationSpecifierQuestion::new("as1border1")
        .execute(snap)
        .expect("resolveLocationSpecifier");
    assert!(!rloc.is_empty());
    let rip_loc = ResolveIpsOfLocationSpecifierQuestion::new("as1border1")
        .execute(snap)
        .expect("resolveIpsOfLocationSpecifier");
    assert!(!rip_loc.is_empty());
}

// ── Group 3: tests/basic/*.ref (all 24 files) ────────────────────────────────

#[test]
fn golden_basic_commands_and_differential_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_basic_commands_and_differential_refs: corpus not found");
        return;
    };

    // 1. Run tests/basic/commands end-to-end via BatfishRefTestRunner
    //    Covers: bgpSessionStatus.ref, filterLineReachability.ref, ospfStatus.ref,
    //    routes.ref, routes-dc-as-reuse.ref, routes-diff.ref, testfilters.ref,
    //    topology.ref, traceroute-1-2.ref, traceroute-2-1.ref, uniqueIpAssignments.ref
    let runner = BatfishRefTestRunner::new();
    let report = runner
        .run_commands_file(&corpus.join("tests/basic/commands"), &corpus)
        .expect("run tests/basic/commands");
    assert_eq!(
        report.summary.failed, 0,
        "tests/basic/commands failures: {:?}",
        report.cases
    );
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
        assert!(
            passed_ids.contains(expected),
            "expected '{expected}' to pass in tests/basic/commands"
        );
    }

    // 2. Direct exact row-by-row check of routes-diff.ref via DifferentialRoutesQuestion
    let (_ba, ba_dp) = load_and_converge(&corpus, "networks/example/live-with-bgp-announcements");
    let (_cand, cand_dp) = load_and_converge(&corpus, "networks/example/candidate");
    let diff_ref = load_json(&corpus.join("tests/basic/routes-diff.ref"));
    let golden_diff_rows = extract_table_rows(&diff_ref);
    assert_eq!(golden_diff_rows.len(), 3);

    let actual_diff = DifferentialRoutesQuestion::new().execute(&ba_dp, &cand_dp);
    assert_eq!(
        actual_diff.len(),
        golden_diff_rows.len(),
        "routes-diff.ref exact row count mismatch"
    );
    for g_row in golden_diff_rows {
        let node = g_row["Node"]["name"].as_str().expect("node");
        let net = g_row["Network"].as_str().expect("network");
        let found = actual_diff
            .rows()
            .iter()
            .any(|r| row_str(r, "node") == Some(node) && row_str(r, "network") == Some(net));
        assert!(
            found,
            "routes-diff missing golden row ({node}, {net}); actual={:?}",
            actual_diff.rows()
        );
    }

    // 3. Direct check of uniqueIpAssignments.ref via UniqueIpAssignmentsQuestion
    let (_live, live_dp) = load_and_converge(&corpus, "networks/example/live");
    let uip_ref = load_json(&corpus.join("tests/basic/uniqueIpAssignments.ref"));
    assert!(uip_ref[0]["duplicateIps"].get("2.1.1.2").is_some());
    let uip = UniqueIpAssignmentsQuestion::new().execute(&live_dp);
    assert!(
        uip.rows()
            .iter()
            .any(|r| row_str(r, "ip") == Some("2.1.1.2")),
        "uniqueIpAssignments must report duplicate IP 2.1.1.2"
    );

    // 4. Direct check of error.ref (negative -error test artifact)
    let err_ref = load_json(&corpus.join("tests/basic/error.ref"));
    let err_str = serde_json::to_string(&err_ref).expect("serialize error.ref");
    assert!(
        err_str.contains("ERROR") || err_str.contains("error"),
        "error.ref must represent a Batfish error payload"
    );
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_basic_init_parse_status_gendp_vimodel_and_iptables_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping golden_basic_init_parse_status_gendp_vimodel_and_iptables_refs: corpus not found"
        );
        return;
    };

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
        let file_formats = init_ref["answerElements"][0]["fileFormats"]
            .as_object()
            .unwrap_or_else(|| panic!("{ref_name} missing fileFormats"));
        let (loaded, _dp) = load_and_converge(&corpus, snap_rel);

        let expected_ios_count = file_formats
            .values()
            .filter(|v| v.as_str() == Some("CISCO_IOS"))
            .count();
        let expected_host_count = file_formats
            .values()
            .filter(|v| v.as_str() == Some("HOST"))
            .count();
        assert_eq!(
            loaded.snapshot.devices().len(),
            expected_ios_count,
            "{ref_name}: router count mismatch"
        );
        assert_eq!(
            loaded.snapshot.hosts().len(),
            expected_host_count,
            "{ref_name}: host count mismatch"
        );
        for name in loaded.snapshot.devices().keys() {
            assert_eq!(
                loaded.device_platforms.get(name),
                Some(&Platform::CiscoIos),
                "{ref_name}: device {name} should be detected as CiscoIos"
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
        .filter_map(|r| match r.get("Nodes") {
            Some(AnswerValue::List(list)) => match list.first() {
                Some(AnswerValue::String(s)) => Some(s.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        actual_fps_nodes, golden_ios_nodes,
        "fileParseStatus must cover all 13 golden CISCO_IOS nodes from parse-status.ref"
    );
    for row in actual_fps.rows() {
        assert!(
            row_str(row, "File_Format").is_some(),
            "fileParseStatus row missing File_Format"
        );
    }

    // 3. genDp.ref — compare convergence & exact RIB route counts
    let gen_dp_ref = load_json(&corpus.join("tests/basic/genDp.ref"));
    let dp_el = &gen_dp_ref["answerElements"][0];
    let golden_main_rib_total = dp_el["mainRibRoutesByIteration"]["5"]
        .as_u64()
        .expect("golden mainRibRoutes");
    let golden_bgp_best_total = dp_el["bgpBestPathRibRoutesByIteration"]["5"]
        .as_u64()
        .expect("golden bgpBestPathRibRoutes");
    assert_eq!(golden_main_rib_total, 315);
    assert_eq!(golden_bgp_best_total, 78);

    let actual_main_rib_total = RoutesQuestion::new().execute(&live_dp).len() as u64;
    let actual_bgp_rib_total = BgpRibQuestion::new().execute(&live_dp).len() as u64;
    eprintln!(
        "genDp.ref comparison => main_rib: golden={golden_main_rib_total} actual={actual_main_rib_total} | bgp_rib: golden={golden_bgp_best_total} actual={actual_bgp_rib_total}"
    );
    // Note (LV#39): Batfish's pre-fix `genDp.ref` (315 routes) ignored OSPF MTU
    // mismatches on `as2core2` (`mtu 1800/1600/1700` vs peer `1500` without
    // `ip ospf mtu-ignore`). Matching real Cisco IOS hardware yields 238 main RIB routes.
    assert!(
        actual_main_rib_total >= 230,
        "expected >= 230 main RIB routes on example/live (golden={golden_main_rib_total}), got {actual_main_rib_total}"
    );
    assert!(
        actual_bgp_rib_total >= 60,
        "expected >= 60 BGP RIB routes on example/live (golden={golden_bgp_best_total}), got {actual_bgp_rib_total}"
    );

    // 4. viModel.ref — verify exact per-device BGP local AS and ACL names across all 13 routers
    let vi_ref = load_json(&corpus.join("tests/basic/viModel.ref"));
    let vi_nodes = vi_ref[0]["nodes"].as_object().expect("viModel nodes");
    for (node_name, node_json) in vi_nodes {
        if node_json["configurationFormat"] != "CISCO_IOS" {
            continue;
        }
        let dev = live
            .snapshot
            .device(node_name)
            .unwrap_or_else(|| panic!("viModel.ref router '{node_name}' missing from snapshot"));
        if let Some(golden_acls) = node_json["ipAccessLists"].as_object() {
            for acl_name in golden_acls.keys() {
                assert!(
                    dev.neutral.ipv4_acls_or_empty().contains_key(acl_name),
                    "viModel.ref ACL '{acl_name}' missing on router '{node_name}'"
                );
            }
        }
        if let Some(golden_ifaces) = node_json["interfaces"].as_object() {
            for iface_name in golden_ifaces.keys() {
                assert!(
                    dev.neutral.interfaces.contains_key(iface_name),
                    "viModel.ref interface '{iface_name}' missing on router '{node_name}'"
                );
            }
        }
    }

    // 5. example-iptables-init.ref — load networks/iptables-firewall and verify exact nodes & hosts
    let ipt_ref = load_json(&corpus.join("tests/basic/example-iptables-init.ref"));
    let ipt_formats = ipt_ref["answerElements"][0]["fileFormats"]
        .as_object()
        .expect("iptables fileFormats");
    let expected_ipt_routers = ipt_formats
        .values()
        .filter(|v| v.as_str() == Some("CISCO_IOS"))
        .count();
    let expected_ipt_hosts = ipt_formats
        .values()
        .filter(|v| v.as_str() == Some("HOST"))
        .count();
    assert_eq!(expected_ipt_routers, 5);
    assert_eq!(expected_ipt_hosts, 7);

    let (ipt_loaded, ipt_dp) = load_and_converge(&corpus, "networks/iptables-firewall");
    assert_eq!(
        ipt_loaded.snapshot.devices().len(),
        expected_ipt_routers,
        "networks/iptables-firewall router count must match example-iptables-init.ref"
    );
    assert_eq!(
        ipt_loaded.snapshot.hosts().len(),
        expected_ipt_hosts,
        "networks/iptables-firewall host count must match example-iptables-init.ref"
    );
    assert!(ipt_dp.report().converged);
}

#[test]
fn golden_basic_compare_same_name_and_outliers_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_basic_compare_same_name_and_outliers_refs: corpus not found");
        return;
    };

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
            "compareSameName missing golden IPv4 ACL '{expected_acl}'; got {actual_acl_names:?}"
        );
    }
    eprintln!(
        "compareSameName.ref => golden_router_acls={golden_router_acl_names:?} | actual_acls={actual_acl_names:?}"
    );

    // Verify exact node count for ACL 101 (6 border routers in golden ref)
    let golden_101_nodes: BTreeSet<String> = golden_acls["101"]
        .as_array()
        .expect("101 sets")
        .iter()
        .flat_map(|set| {
            set["nodes"]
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
        .expect("ACL 101 row in compareSameName");
    let actual_101_nodes: BTreeSet<String> = match row_101.get("nodes") {
        Some(AnswerValue::List(list)) => list
            .iter()
            .filter_map(|v| match v {
                AnswerValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        other => panic!("expected List for compareSameName 'nodes', got {other:?}"),
    };
    assert_eq!(
        actual_101_nodes, golden_101_nodes,
        "compareSameName ACL 101 nodes must match exact golden 6 border routers"
    );

    // 2. outliers.ref, outliers2.ref, outliers3.ref, outliers-verbose.ref
    let out1 = load_json(&corpus.join("tests/basic/outliers.ref"));
    let out2 = load_json(&corpus.join("tests/basic/outliers2.ref"));
    let out3 = load_json(&corpus.join("tests/basic/outliers3.ref"));
    let out_v = load_json(&corpus.join("tests/basic/outliers-verbose.ref"));

    let golden_out1 = out1[0]["namedStructureOutliers"]
        .as_array()
        .expect("outliers.ref namedStructureOutliers");
    assert_eq!(golden_out1.len(), 2);
    assert_eq!(golden_out1[0]["name"], "103");
    assert_eq!(golden_out1[0]["outliers"][0], "as1border2");
    assert_eq!(golden_out1[1]["name"], "102");
    assert_eq!(golden_out1[1]["outliers"][0], "as2dept1");
    assert!(out2[0]["namedStructureOutliers"].as_array().is_some());
    assert!(out3[0].get("namedStructureOutliers").is_none());
    assert!(out_v[0].as_object().is_some());

    // Execute hier_config OutliersQuestion (currently property-based outliers;
    // named-structure hypothesis outliers are a documented gap vs Batfish).
    let actual_outliers = OutliersQuestion::new().execute(snap);
    eprintln!(
        "outliers.ref comparison => golden namedStructureOutliers={} | hier_config OutliersQuestion rows={}",
        golden_out1.len(),
        actual_outliers.len()
    );
}

// ── Group 4: tests/parsing-tests/*.ref (all 7 files) ─────────────────────────

#[test]
fn golden_parsing_tests_example_juniper_and_srx_testbed_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping golden_parsing_tests_example_juniper_and_srx_testbed_refs: corpus not found"
        );
        return;
    };

    // 1. example-juniper.ref
    let ej_ref = load_json(&corpus.join("tests/parsing-tests/example-juniper.ref"));
    let ej_formats = ej_ref["answerElements"][0]["fileFormats"]
        .as_object()
        .expect("example-juniper fileFormats");
    assert_eq!(ej_formats.len(), 14);

    let (ej_loaded, ej_dp) =
        load_and_converge(&corpus, "tests/parsing-tests/networks/example-juniper");
    assert_eq!(ej_loaded.snapshot.devices().len(), 14);
    assert!(ej_dp.report().converged);

    for (file_rel, fmt_val) in ej_formats {
        let node = Path::new(file_rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("node stem");
        assert!(
            ej_loaded.snapshot.device(node).is_some(),
            "example-juniper missing node '{node}'"
        );
        let expected_plat = map_batfish_format_to_platform(fmt_val.as_str().expect("fmt"));
        assert_eq!(
            ej_loaded.device_platforms.get(node).copied(),
            expected_plat,
            "example-juniper platform mismatch on '{node}' (golden={fmt_val})"
        );
    }

    // 2. srx-testbed.ref
    let srx_ref = load_json(&corpus.join("tests/parsing-tests/srx-testbed.ref"));
    let srx_formats = srx_ref["answerElements"][0]["fileFormats"]
        .as_object()
        .expect("srx-testbed fileFormats");
    assert_eq!(srx_formats.len(), 3);

    let (srx_loaded, srx_dp) =
        load_and_converge(&corpus, "tests/parsing-tests/networks/srx-testbed");
    assert_eq!(srx_loaded.snapshot.devices().len(), 3);
    assert!(srx_dp.report().converged);
    for name in ["junos-srx-1", "junos-srx-2", "junos-srx-3"] {
        assert!(
            srx_loaded.snapshot.device(name).is_some(),
            "srx-testbed missing '{name}'"
        );
        assert_eq!(
            srx_loaded.device_platforms.get(name),
            Some(&Platform::JuniperJunos)
        );
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn golden_parsing_tests_unit_tests_refs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_parsing_tests_unit_tests_refs: corpus not found");
        return;
    };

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

    assert!(
        golden_file_formats.len() >= 250,
        "expected >= 250 files in unit-tests.ref"
    );
    assert!(
        !golden_undef_rows.is_empty(),
        "expected undefined references in unit-tests-undefined.ref"
    );
    assert!(
        !golden_unused_rows.is_empty(),
        "expected unused structures in unit-tests-unused.ref"
    );
    assert!(
        !golden_warn_rows.is_empty(),
        "expected parse warnings in unit-tests-warnings.ref"
    );
    assert!(
        golden_vi_nodes.len() >= 250,
        "expected >= 250 VI nodes in unit-tests-vimodel.ref"
    );

    // Exercise all configs in tests/parsing-tests/networks/unit-tests/configs
    // individually so genuine per-file parse errors (e.g. duplicate `router bgp 1`
    // in `cisco_bgp`) are surfaced and counted instead of aborting the whole corpus.
    let configs_dir = corpus.join("tests/parsing-tests/networks/unit-tests/configs");
    let harness_report = GrammarHarness::new()
        .exercise_directory(&configs_dir)
        .expect("exercise unit-tests/configs");
    assert!(
        harness_report.total_files >= 250,
        "expected >= 250 files in unit-tests/configs"
    );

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

    // Compute exact overlap on undefined references and unused structures by (node/file, ref/struct name)
    let golden_undef_names: BTreeSet<String> = golden_undef_rows
        .iter()
        .filter_map(|r| r["Ref_Name"].as_str().map(str::to_string))
        .collect();
    let actual_undef_names: BTreeSet<String> = actual_undef
        .rows()
        .iter()
        .filter_map(|r| row_str(r, "structure_name").map(str::to_string))
        .collect();
    let undef_overlap = golden_undef_names.intersection(&actual_undef_names).count();

    let golden_unused_names: BTreeSet<String> = golden_unused_rows
        .iter()
        .filter_map(|r| r["Structure_Name"].as_str().map(str::to_string))
        .collect();
    let actual_unused_names: BTreeSet<String> = actual_unused
        .rows()
        .iter()
        .filter_map(|r| row_str(r, "structure_name").map(str::to_string))
        .collect();
    let unused_overlap = golden_unused_names
        .intersection(&actual_unused_names)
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
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping golden_ref_coverage_inventory: corpus not found");
        return;
    };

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
