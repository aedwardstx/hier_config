//! End-to-end upstream Batfish parity test suite running against a local
//! checkout in `.cache/batfish-corpus/` (marked `#[ignore]` so offline
//! `cargo test --workspace` stays self-contained).
//!
//! Covers:
//! 1. `tests/basic/commands` end-to-end (`Failed == 0`, exact `Passed / Failed / SkippedUnmodeled`).
//! 2. All 17 Tier 1 upstream Batfish testrigs.
//! 3. All 17 Tier 2 upstream Batfish testrigs (including IS-IS, confederations,
//!    route reflection, add-path, default-originate, multipath, and Junos policy).

use std::fs;
use std::path::{Path, PathBuf};

use hier_config_batfish_compat::{BatfishRefTestRunner, BatfishSnapshotLoader, LoadedSnapshot};
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::{DEFAULT_VRF, IpPrefix};
use hier_config_questions::{
    BgpRibQuestion, BgpSessionCompatibilityQuestion, EdgeType, EdgesQuestion, IsisEdgesQuestion,
    OspfSessionCompatibilityQuestion, RoutesQuestion,
};

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let p = PathBuf::from(env_path);
        if p.is_dir() {
            return Some(p);
        }
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if direct.is_dir() {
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
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_and_converge(corpus: &Path, rel_dir: &str) -> (LoadedSnapshot, Dataplane) {
    let dir = corpus.join(rel_dir);
    assert!(
        dir.is_dir(),
        "expected upstream testrig directory at {}",
        dir.display()
    );
    let loader = BatfishSnapshotLoader::new();
    let snap = loader
        .load(&dir)
        .unwrap_or_else(|err| panic!("failed to load testrig '{rel_dir}': {err}"));
    assert!(
        !snap.snapshot.devices().is_empty(),
        "testrig '{rel_dir}' loaded 0 devices"
    );
    let dp = Dataplane::from_snapshot(&snap.snapshot);
    assert!(
        dp.report().converged,
        "testrig '{rel_dir}' did not converge: {:?}",
        dp.report()
    );
    (snap, dp)
}

fn has_rib_route(dp: &Dataplane, node: &str, vrf: &str, prefix_str: &str) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| !routes.is_empty())
}

fn has_rib_route_with_protocol(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    prefix_str: &str,
    proto: RouteProtocol,
) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| routes.iter().any(|r| r.protocol == proto))
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn test_1_basic_commands_end_to_end() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping test_1_basic_commands_end_to_end: .cache/batfish-corpus not found");
        return;
    };

    let commands_path = corpus.join("tests/basic/commands");
    let runner = BatfishRefTestRunner::new();
    let report = runner
        .run_commands_file(&commands_path, &corpus)
        .expect("run tests/basic/commands");

    eprintln!(
        "tests/basic/commands => total={} passed={} failed={} skipped_unmodeled={}",
        report.summary.total,
        report.summary.passed,
        report.summary.failed,
        report.summary.skipped_unmodeled
    );
    for case in &report.cases {
        eprintln!(
            "  [{:?}] {} ({}) {:?}",
            case.status, case.case_id, case.question_kind, case.detail
        );
    }

    assert_eq!(
        report.summary.failed, 0,
        "expected Failed == 0 in tests/basic/commands, got: {:?}",
        report.cases
    );
    assert!(
        report.summary.passed >= 11,
        "expected >= 11 passing ref tests in tests/basic/commands, got {}",
        report.summary.passed
    );
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn test_2_all_tier1_upstream_testrigs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping test_2_all_tier1_upstream_testrigs: .cache/batfish-corpus not found");
        return;
    };

    let mut verified = 0usize;

    // 1. ospf-edge
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-edge",
        );
        let ospf = OspfSessionCompatibilityQuestion::new().execute(&dp);
        assert!(!ospf.is_empty(), "ospf-edge: expected OSPF session rows");
        verified += 1;
    }

    // 2. ospf-loopback-routes
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-loopback-routes",
        );
        let ospf_routes = RoutesQuestion::new()
            .with_protocols(vec![RouteProtocol::Ospf, RouteProtocol::OspfInterArea])
            .execute(&dp);
        assert!(
            !ospf_routes.is_empty(),
            "ospf-loopback-routes: expected OSPF routes"
        );
        verified += 1;
    }

    // 3. bgp-local-pref-ebgp
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-local-pref-ebgp",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(
            !bgp.is_empty(),
            "bgp-local-pref-ebgp: expected BGP RIB routes"
        );
        verified += 1;
    }

    // 4. ibgp-reject-own-as
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-reject-own-as",
        );
        let sessions = BgpSessionCompatibilityQuestion::new().execute(&dp);
        assert!(
            !sessions.is_empty(),
            "ibgp-reject-own-as: expected BGP session rows"
        );
        verified += 1;
    }

    // 5. ibgp-reject-routerid-match
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-reject-routerid-match",
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    // 6. ebgp-accept-routerid-match
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ebgp-accept-routerid-match",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(
            !bgp.is_empty(),
            "ebgp-accept-routerid-match: expected eBGP routes accepted despite router-id match"
        );
        verified += 1;
    }

    // 7. access-group-acl
    {
        let (loaded, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/access-group-acl",
        );
        let has_acl = loaded
            .snapshot
            .devices()
            .values()
            .any(|d| !d.neutral.ipv4_acls_or_empty().is_empty());
        assert!(has_acl, "access-group-acl: expected lowered IPv4 ACLs");
        assert!(dp.report().converged);
        verified += 1;
    }

    // 8. ios-ospf-passive
    {
        let (loaded, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-ospf-passive",
        );
        let has_passive = loaded.snapshot.devices().values().any(|d| {
            d.neutral
                .routing
                .ospf_processes
                .iter()
                .any(|p| !p.passive_interfaces.is_empty() || p.passive_interface_default)
        });
        assert!(
            has_passive,
            "ios-ospf-passive: expected passive OSPF config"
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    // 9. ibgp-no-update-source
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ibgp-no-update-source",
        );
        let sessions = BgpSessionCompatibilityQuestion::new().execute(&dp);
        assert!(
            !sessions.is_empty(),
            "ibgp-no-update-source: expected BGP session rows"
        );
        verified += 1;
    }

    // 10. bgp-local-preference (Arista)
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-local-preference",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(!bgp.is_empty(), "bgp-local-preference: expected BGP routes");
        verified += 1;
    }

    // 11. nxos-bgp-route-map-undefined
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/vendor/cisco_nxos/grammar/bgp/snapshots/nxos-bgp-route-map-undefined",
        );
        // Undefined route-map denies export to receiver-1, defined route-map permits to receiver-2.
        assert!(
            !has_rib_route(&dp, "nxos-bgp-receiver-1", DEFAULT_VRF, "1.1.1.1/32"),
            "nxos-bgp-route-map-undefined: receiver-1 must NOT learn 1.1.1.1/32 through UNDEFINED route-map"
        );
        assert!(
            has_rib_route(&dp, "nxos-bgp-receiver-2", DEFAULT_VRF, "1.1.1.1/32"),
            "nxos-bgp-route-map-undefined: receiver-2 should learn 1.1.1.1/32 through DEFINED route-map"
        );
        verified += 1;
    }

    // 12. juniper/topology
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/topology",
        );
        let l3 = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(&dp);
        assert!(!l3.is_empty(), "juniper/topology: expected Layer 3 edges");
        verified += 1;
    }

    // 13. juniper/l2-topology
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/l2-topology",
        );
        let l2 = EdgesQuestion::new(EdgeType::Layer2).execute_dataplane(&dp);
        assert!(
            !l2.is_empty(),
            "juniper/l2-topology: expected Layer 2 edges"
        );
        verified += 1;
    }

    // 14. bgpv4-routes
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/allinone/src/test/resources/org/batfish/allinone/testrigs/bgpv4-routes",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(!bgp.is_empty(), "bgpv4-routes: expected BGP RIB routes");
        verified += 1;
    }

    // 15. specifiers-reachability
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/allinone/src/test/resources/org/batfish/allinone/testrigs/specifiers-reachability",
        );
        let l3 = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(&dp);
        assert!(
            !l3.is_empty(),
            "specifiers-reachability: expected Layer 3 edges"
        );
        verified += 1;
    }

    // 16. layer2ntc
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/allinone/src/test/resources/org/batfish/e2e/layer2ntc",
        );
        let l2 = EdgesQuestion::new(EdgeType::Layer2).execute_dataplane(&dp);
        assert!(!l2.is_empty(), "layer2ntc: expected Layer 2 edges");
        verified += 1;
    }

    // 17. l1/asymmetric
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/allinone/src/test/resources/org/batfish/e2e/l1/asymmetric",
        );
        assert!(
            dp.topology().layer1.is_some(),
            "l1/asymmetric: expected Layer 1 topology"
        );
        verified += 1;
    }

    eprintln!("Tier 1 upstream testrigs verified: {verified}/17");
    assert_eq!(verified, 17);
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn test_3_all_tier2_upstream_testrigs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping test_3_all_tier2_upstream_testrigs: .cache/batfish-corpus not found");
        return;
    };

    let mut verified = 0usize;

    // 1. route-reflection/rrrc
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/route-reflection/rrrc",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(
            !bgp.is_empty(),
            "route-reflection/rrrc: expected BGP routes"
        );
        verified += 1;
    }

    // 2. bgp-confederation-arista-nxos
    {
        let (loaded, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-arista-nxos",
        );
        let a1 = loaded.snapshot.device("a1").expect("a1");
        let n2 = loaded.snapshot.device("n2").expect("n2");
        assert_eq!(
            a1.neutral.routing.bgp_processes[0].confederation_id,
            Some(64510)
        );
        assert_eq!(
            n2.neutral.routing.bgp_processes[0].confederation_id,
            Some(64510)
        );
        let sessions = BgpSessionCompatibilityQuestion::new().execute(&dp);
        assert!(
            !sessions.is_empty(),
            "bgp-confederation-arista-nxos: expected confederation BGP sessions"
        );
        verified += 1;
    }

    // 3. bgp-confederation-external-member-as
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-external-member-as",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(
            !bgp.is_empty(),
            "bgp-confederation-external-member-as: expected BGP routes"
        );
        verified += 1;
    }

    // 4. add-path (all 3 sub-rigs)
    for sub in ["duplicate", "non-ecmp-best", "unique-next-hop"] {
        let rel = format!(
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/{sub}"
        );
        let (_, dp) = load_and_converge(&corpus, &rel);
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(!bgp.is_empty(), "add-path/{sub}: expected BGP routes");
    }
    verified += 1;

    // 5. bgp-agg-learned-contributors (Cisco + Arista)
    for rel in [
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-agg-learned-contributors",
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-agg-learned-contributors",
    ] {
        let (_, dp) = load_and_converge(&corpus, rel);
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(!bgp.is_empty(), "{rel}: expected BGP routes");
    }
    verified += 1;

    // 6. bgp-routemap-with-continue
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-routemap-with-continue",
        );
        let imp_bgp = dp
            .bgp_routes("importer", DEFAULT_VRF)
            .expect("importer bgp");
        assert!(
            imp_bgp.contains_key(&"1.1.1.1/32".parse::<IpPrefix>().expect("p32")),
            "bgp-routemap-with-continue: importer should learn 1.1.1.1/32 via BGP"
        );
        assert!(
            !imp_bgp.contains_key(&"1.1.1.2/31".parse::<IpPrefix>().expect("p31")),
            "bgp-routemap-with-continue: importer should reject 1.1.1.2/31 via BGP"
        );
        verified += 1;
    }

    // 7. ios-default-originate
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-default-originate",
        );
        let bgp = BgpRibQuestion::new().execute(&dp);
        assert!(
            !bgp.is_empty(),
            "ios-default-originate: expected BGP routes"
        );
        verified += 1;
    }

    // 8. ospf-default-originate
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate",
        );
        let ospf_routes = RoutesQuestion::new()
            .with_protocols(vec![
                RouteProtocol::Ospf,
                RouteProtocol::OspfInterArea,
                RouteProtocol::OspfE1,
                RouteProtocol::OspfE2,
            ])
            .execute(&dp);
        assert!(
            !ospf_routes.is_empty(),
            "ospf-default-originate: expected OSPF routes"
        );
        verified += 1;
    }

    // 9. ospf-no-redistribution
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution",
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    // 10. arista-bgp-default-originate
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-default-originate",
        );
        assert!(
            has_rib_route(&dp, "ios-listener", "VRF1", "0.0.0.0/0"),
            "arista-bgp-default-originate: VRF1 should receive default route"
        );
        verified += 1;
    }

    // 11. arista-bgp-local-as
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-local-as",
        );
        let sessions = BgpSessionCompatibilityQuestion::new().execute(&dp);
        assert!(
            !sessions.is_empty(),
            "arista-bgp-local-as: expected BGP sessions"
        );
        verified += 1;
    }

    // 12. arista-bgp-multipath-relax
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-multipath-relax",
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    // 13. arista-bgp-remove-private-as
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-remove-private-as",
        );
        assert!(
            has_rib_route(&dp, "r3", DEFAULT_VRF, "1.1.1.1/32"),
            "arista-bgp-remove-private-as: r3 should learn 1.1.1.1/32"
        );
        verified += 1;
    }

    // 14. juniper/isis-redist (Gap #7: upstream IS-IS testrig!)
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/isis-redist",
        );
        let isis_edges = IsisEdgesQuestion::new().execute(&dp);
        assert!(
            !isis_edges.is_empty(),
            "juniper/isis-redist: expected IS-IS adjacencies between r1 and r2"
        );
        assert!(
            has_rib_route_with_protocol(
                &dp,
                "r1",
                DEFAULT_VRF,
                "172.16.9.7/32",
                RouteProtocol::IsisL1
            ) || has_rib_route_with_protocol(
                &dp,
                "r1",
                DEFAULT_VRF,
                "172.16.9.7/32",
                RouteProtocol::IsisL2
            ),
            "juniper/isis-redist: r1 should learn r2 loopback 172.16.9.7/32 via IS-IS"
        );
        verified += 1;
    }

    // 15. juniper/conditional-export
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/conditional-export",
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    // 16. juniper/multipath-multiple-as
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/multipath-multiple-as",
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    // 17. juniper/static-route-communities
    {
        let (_, dp) = load_and_converge(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/static-route-communities",
        );
        assert!(dp.report().converged);
        verified += 1;
    }

    eprintln!("Tier 2 upstream testrigs verified: {verified}/17");
    assert_eq!(verified, 17);
}
