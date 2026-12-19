//! End-to-end upstream Batfish parity test suite running against a local
//! checkout in `.cache/batfish-corpus/` (marked `#[ignore]` so offline
//! `cargo test --workspace` stays self-contained).
//!
//! Covers:
//! 1. `tests/basic/commands` end-to-end (`Failed == 0`, exact `Passed / Failed / SkippedUnmodeled`).
//! 2. All 17 Tier 1 upstream Batfish testrigs.
//! 3. All 17 Tier 2 upstream Batfish testrigs (including IS-IS, confederations,
//!    route reflection, add-path, default-originate, multipath, and Junos policy).

use std::path::Path;

use hier_config_batfish_compat::{BatfishRefTestRunner, LoadedSnapshot};
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::{DEFAULT_VRF, IpPrefix};
use hier_config_questions::{
    BgpRibQuestion, BgpSessionCompatibilityQuestion, EdgeType, EdgesQuestion, IsisEdgesQuestion,
    OspfSessionCompatibilityQuestion, RoutesQuestion,
};

use crate::common::{
    find_corpus_with_subdir, has_rib_route, has_rib_route_with_protocol, load_and_converge,
};

const BF_RES: &str = "projects/batfish/src/test/resources/org/batfish";
const ALLINONE_RES: &str = "projects/allinone/src/test/resources/org/batfish";

enum RigCheck {
    Converged,
    BgpRib,
    BgpSessions,
    OspfSessions,
    OspfRoutes(&'static [RouteProtocol]),
    Edges(EdgeType),
    HasLayer1,
    Custom(fn(&LoadedSnapshot, &Dataplane)),
}

fn verify_rigs<S: AsRef<str>>(corpus: &Path, rigs: &[(&str, S, RigCheck)]) -> usize {
    for (label, rel, check) in rigs {
        let (loaded, dp) = load_and_converge(corpus, rel.as_ref());
        match check {
            RigCheck::Converged => assert!(dp.report().converged, "{label}: not converged"),
            RigCheck::BgpRib => {
                assert!(
                    !BgpRibQuestion::new().execute(&dp).is_empty(),
                    "{label}: expected BGP RIB routes"
                );
            }
            RigCheck::BgpSessions => {
                assert!(
                    !BgpSessionCompatibilityQuestion::new()
                        .execute(&dp)
                        .is_empty(),
                    "{label}: expected BGP session rows"
                );
            }
            RigCheck::OspfSessions => {
                assert!(
                    !OspfSessionCompatibilityQuestion::new()
                        .execute(&dp)
                        .is_empty(),
                    "{label}: expected OSPF session rows"
                );
            }
            RigCheck::OspfRoutes(protos) => {
                assert!(
                    !RoutesQuestion::new()
                        .with_protocols(protos.to_vec())
                        .execute(&dp)
                        .is_empty(),
                    "{label}: expected OSPF routes"
                );
            }
            RigCheck::Edges(kind) => {
                assert!(
                    !EdgesQuestion::new(*kind).execute_dataplane(&dp).is_empty(),
                    "{label}: expected {kind:?} edges"
                );
            }
            RigCheck::HasLayer1 => {
                assert!(
                    dp.topology().layer1.is_some(),
                    "{label}: expected Layer 1 topology"
                );
            }
            RigCheck::Custom(f) => f(&loaded, &dp),
        }
    }
    rigs.len()
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn test_1_basic_commands_end_to_end() {
    let Some(corpus) = find_corpus_with_subdir(None) else {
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
#[allow(clippy::too_many_lines)]
fn test_2_all_tier1_upstream_testrigs() {
    let Some(corpus) = find_corpus_with_subdir(None) else {
        eprintln!("skipping test_2_all_tier1_upstream_testrigs: .cache/batfish-corpus not found");
        return;
    };

    let rigs: [(&str, String, RigCheck); 17] = [
        (
            "ospf-edge",
            format!("{BF_RES}/dataplane/ibdp/ospf-edge"),
            RigCheck::OspfSessions,
        ),
        (
            "ospf-loopback-routes",
            format!("{BF_RES}/dataplane/ibdp/ospf-loopback-routes"),
            RigCheck::OspfRoutes(&[RouteProtocol::Ospf, RouteProtocol::OspfInterArea]),
        ),
        (
            "bgp-local-pref-ebgp",
            format!("{BF_RES}/dataplane/ibdp/bgp-local-pref-ebgp"),
            RigCheck::BgpRib,
        ),
        (
            "ibgp-reject-own-as",
            format!("{BF_RES}/dataplane/ibdp/testrigs/ibgp-reject-own-as"),
            RigCheck::BgpSessions,
        ),
        (
            "ibgp-reject-routerid-match",
            format!("{BF_RES}/dataplane/ibdp/testrigs/ibgp-reject-routerid-match"),
            RigCheck::Converged,
        ),
        (
            "ebgp-accept-routerid-match",
            format!("{BF_RES}/dataplane/ibdp/testrigs/ebgp-accept-routerid-match"),
            RigCheck::BgpRib,
        ),
        (
            "access-group-acl",
            format!("{BF_RES}/grammar/cisco/testrigs/access-group-acl"),
            RigCheck::Custom(|loaded, dp| {
                assert!(
                    loaded
                        .snapshot
                        .devices()
                        .values()
                        .any(|d| !d.neutral.ipv4_acls_or_empty().is_empty()),
                    "access-group-acl: expected lowered IPv4 ACLs"
                );
                assert!(dp.report().converged);
            }),
        ),
        (
            "ios-ospf-passive",
            format!("{BF_RES}/grammar/cisco/testrigs/ios-ospf-passive"),
            RigCheck::Custom(|loaded, dp| {
                let has_passive =
                    loaded.snapshot.devices().values().any(|d| {
                        d.neutral.routing.ospf_processes.iter().any(|p| {
                            !p.passive_interfaces.is_empty() || p.passive_interface_default
                        })
                    });
                assert!(
                    has_passive,
                    "ios-ospf-passive: expected passive OSPF config"
                );
                assert!(dp.report().converged);
            }),
        ),
        (
            "ibgp-no-update-source",
            format!("{BF_RES}/grammar/cisco/testrigs/ibgp-no-update-source"),
            RigCheck::BgpSessions,
        ),
        (
            "bgp-local-preference",
            format!("{BF_RES}/vendor/arista/grammar/snapshots/bgp-local-preference"),
            RigCheck::BgpRib,
        ),
        (
            "nxos-bgp-route-map-undefined",
            format!(
                "{BF_RES}/vendor/cisco_nxos/grammar/bgp/snapshots/nxos-bgp-route-map-undefined"
            ),
            RigCheck::Custom(|_, dp| {
                assert!(
                    !has_rib_route(dp, "nxos-bgp-receiver-1", DEFAULT_VRF, "1.1.1.1/32"),
                    "nxos-bgp-route-map-undefined: receiver-1 must NOT learn 1.1.1.1/32 through UNDEFINED route-map"
                );
                assert!(
                    has_rib_route(dp, "nxos-bgp-receiver-2", DEFAULT_VRF, "1.1.1.1/32"),
                    "nxos-bgp-route-map-undefined: receiver-2 should learn 1.1.1.1/32 through DEFINED route-map"
                );
            }),
        ),
        (
            "juniper/topology",
            format!("{BF_RES}/grammar/juniper/testrigs/topology"),
            RigCheck::Edges(EdgeType::Layer3),
        ),
        (
            "juniper/l2-topology",
            format!("{BF_RES}/grammar/juniper/testrigs/l2-topology"),
            RigCheck::Edges(EdgeType::Layer2),
        ),
        (
            "bgpv4-routes",
            format!("{ALLINONE_RES}/allinone/testrigs/bgpv4-routes"),
            RigCheck::BgpRib,
        ),
        (
            "specifiers-reachability",
            format!("{ALLINONE_RES}/allinone/testrigs/specifiers-reachability"),
            RigCheck::Edges(EdgeType::Layer3),
        ),
        (
            "layer2ntc",
            format!("{ALLINONE_RES}/e2e/layer2ntc"),
            RigCheck::Edges(EdgeType::Layer2),
        ),
        (
            "l1/asymmetric",
            format!("{ALLINONE_RES}/e2e/l1/asymmetric"),
            RigCheck::HasLayer1,
        ),
    ];
    let verified = verify_rigs(&corpus, &rigs);
    eprintln!("Tier 1 upstream testrigs verified: {verified}/17");
    assert_eq!(verified, 17);
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
#[allow(clippy::too_many_lines)]
fn test_3_all_tier2_upstream_testrigs() {
    let Some(corpus) = find_corpus_with_subdir(None) else {
        eprintln!("skipping test_3_all_tier2_upstream_testrigs: .cache/batfish-corpus not found");
        return;
    };

    let mut verified = verify_rigs(
        &corpus,
        &[
            (
                "route-reflection/rrrc",
                "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/route-reflection/rrrc",
                RigCheck::BgpRib,
            ),
            (
                "bgp-confederation-arista-nxos",
                "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-arista-nxos",
                RigCheck::Custom(|loaded, dp| {
                    for node in ["a1", "n2"] {
                        let dev = loaded.snapshot.device(node).expect(node);
                        assert_eq!(
                            dev.neutral.routing.bgp_processes[0].confederation_id,
                            Some(64510)
                        );
                    }
                    assert!(
                        !BgpSessionCompatibilityQuestion::new()
                            .execute(dp)
                            .is_empty(),
                        "bgp-confederation-arista-nxos: expected confederation BGP sessions"
                    );
                }),
            ),
            (
                "bgp-confederation-external-member-as",
                "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-external-member-as",
                RigCheck::BgpRib,
            ),
            (
                "bgp-routemap-with-continue",
                "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-routemap-with-continue",
                RigCheck::Custom(|_, dp| {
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
                }),
            ),
            (
                "ios-default-originate",
                "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-default-originate",
                RigCheck::BgpRib,
            ),
            (
                "ospf-default-originate",
                "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate",
                RigCheck::OspfRoutes(&[
                    RouteProtocol::Ospf,
                    RouteProtocol::OspfInterArea,
                    RouteProtocol::OspfE1,
                    RouteProtocol::OspfE2,
                ]),
            ),
            (
                "ospf-no-redistribution",
                "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution",
                RigCheck::Converged,
            ),
            (
                "arista-bgp-default-originate",
                "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-default-originate",
                RigCheck::Custom(|_, dp| {
                    assert!(
                        has_rib_route(dp, "ios-listener", "VRF1", "0.0.0.0/0"),
                        "arista-bgp-default-originate: VRF1 should receive default route"
                    );
                }),
            ),
            (
                "arista-bgp-local-as",
                "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-local-as",
                RigCheck::BgpSessions,
            ),
            (
                "arista-bgp-multipath-relax",
                "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-multipath-relax",
                RigCheck::Converged,
            ),
            (
                "arista-bgp-remove-private-as",
                "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-remove-private-as",
                RigCheck::Custom(|_, dp| {
                    assert!(
                        has_rib_route(dp, "r3", DEFAULT_VRF, "1.1.1.1/32"),
                        "arista-bgp-remove-private-as: r3 should learn 1.1.1.1/32"
                    );
                }),
            ),
            (
                "juniper/isis-redist",
                "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/isis-redist",
                RigCheck::Custom(|_, dp| {
                    assert!(
                        !IsisEdgesQuestion::new().execute(dp).is_empty(),
                        "juniper/isis-redist: expected IS-IS adjacencies between r1 and r2"
                    );
                    assert!(
                        has_rib_route_with_protocol(
                            dp,
                            "r1",
                            DEFAULT_VRF,
                            "172.16.9.7/32",
                            RouteProtocol::IsisL1
                        ) || has_rib_route_with_protocol(
                            dp,
                            "r1",
                            DEFAULT_VRF,
                            "172.16.9.7/32",
                            RouteProtocol::IsisL2
                        ),
                        "juniper/isis-redist: r1 should learn r2 loopback 172.16.9.7/32 via IS-IS"
                    );
                }),
            ),
            (
                "juniper/conditional-export",
                "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/conditional-export",
                RigCheck::Converged,
            ),
            (
                "juniper/multipath-multiple-as",
                "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/multipath-multiple-as",
                RigCheck::Converged,
            ),
            (
                "juniper/static-route-communities",
                "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/static-route-communities",
                RigCheck::Converged,
            ),
        ],
    );

    // 4. add-path (all 3 sub-rigs) & 5. bgp-agg-learned-contributors (Cisco + Arista)
    for sub in ["duplicate", "non-ecmp-best", "unique-next-hop"] {
        let rel = format!("{BF_RES}/dataplane/ibdp/add-path/{sub}");
        let (_, dp) = load_and_converge(&corpus, &rel);
        assert!(
            !BgpRibQuestion::new().execute(&dp).is_empty(),
            "add-path/{sub}: expected BGP routes"
        );
    }
    verified += 1;
    for rel in [
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-agg-learned-contributors",
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-agg-learned-contributors",
    ] {
        let (_, dp) = load_and_converge(&corpus, rel);
        assert!(
            !BgpRibQuestion::new().execute(&dp).is_empty(),
            "{rel}: expected BGP routes"
        );
    }
    verified += 1;

    eprintln!("Tier 2 upstream testrigs verified: {verified}/17");
    assert_eq!(verified, 17);
}
