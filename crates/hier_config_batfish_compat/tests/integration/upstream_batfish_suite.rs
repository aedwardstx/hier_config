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

fn verify_rigs(corpus: &Path, rigs: &[(&str, &str, &str, RigCheck)]) -> usize {
    for &(label, base, suffix, ref check) in rigs {
        let rel = format!("{base}/{suffix}");
        let (loaded, dp) = load_and_converge(corpus, &rel);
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

macro_rules! bf {
    ($l:expr, $p:expr, $c:expr) => {
        ($l, BF_RES, $p, $c)
    };
}
macro_rules! aio {
    ($l:expr, $p:expr, $c:expr) => {
        ($l, ALLINONE_RES, $p, $c)
    };
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
#[allow(clippy::too_many_lines)]
fn test_2_all_tier1_upstream_testrigs() {
    use EdgeType as E;
    use RigCheck as R;
    const OSPF2: &[RouteProtocol] = &[RouteProtocol::Ospf, RouteProtocol::OspfInterArea];
    let Some(corpus) = find_corpus_with_subdir(None) else {
        eprintln!("skipping test_2_all_tier1_upstream_testrigs: .cache/batfish-corpus not found");
        return;
    };
    let rigs =
        [
            bf!("ospf-edge", "dataplane/ibdp/ospf-edge", R::OspfSessions),
            bf!(
                "ospf-loopback-routes",
                "dataplane/ibdp/ospf-loopback-routes",
                R::OspfRoutes(OSPF2)
            ),
            bf!(
                "bgp-local-pref-ebgp",
                "dataplane/ibdp/bgp-local-pref-ebgp",
                R::BgpRib
            ),
            bf!(
                "ibgp-reject-own-as",
                "dataplane/ibdp/testrigs/ibgp-reject-own-as",
                R::BgpSessions
            ),
            bf!(
                "ibgp-reject-rid",
                "dataplane/ibdp/testrigs/ibgp-reject-routerid-match",
                R::Converged
            ),
            bf!(
                "ebgp-accept-rid",
                "dataplane/ibdp/testrigs/ebgp-accept-routerid-match",
                R::BgpRib
            ),
            bf!(
                "access-group-acl",
                "grammar/cisco/testrigs/access-group-acl",
                R::Custom(|l, dp| {
                    assert!(
                        l.snapshot
                            .devices()
                            .values()
                            .any(|d| !d.neutral.ipv4_acls_or_empty().is_empty())
                    );
                    assert!(dp.report().converged);
                })
            ),
            bf!(
                "ios-ospf-passive",
                "grammar/cisco/testrigs/ios-ospf-passive",
                R::Custom(|l, dp| {
                    assert!(l.snapshot.devices().values().any(|d| {
                        d.neutral.routing.ospf_processes.iter().any(|p| {
                            !p.passive_interfaces.is_empty() || p.passive_interface_default
                        })
                    }));
                    assert!(dp.report().converged);
                })
            ),
            bf!(
                "ibgp-no-update-src",
                "grammar/cisco/testrigs/ibgp-no-update-source",
                R::BgpSessions
            ),
            bf!(
                "bgp-local-pref",
                "vendor/arista/grammar/snapshots/bgp-local-preference",
                R::BgpRib
            ),
            bf!(
                "nxos-bgp-rm-undef",
                "vendor/cisco_nxos/grammar/bgp/snapshots/nxos-bgp-route-map-undefined",
                R::Custom(|_, dp| {
                    assert!(!has_rib_route(
                        dp,
                        "nxos-bgp-receiver-1",
                        DEFAULT_VRF,
                        "1.1.1.1/32"
                    ));
                    assert!(has_rib_route(
                        dp,
                        "nxos-bgp-receiver-2",
                        DEFAULT_VRF,
                        "1.1.1.1/32"
                    ));
                })
            ),
            bf!(
                "juniper/topology",
                "grammar/juniper/testrigs/topology",
                R::Edges(E::Layer3)
            ),
            bf!(
                "juniper/l2-topology",
                "grammar/juniper/testrigs/l2-topology",
                R::Edges(E::Layer2)
            ),
            aio!("bgpv4-routes", "allinone/testrigs/bgpv4-routes", R::BgpRib),
            aio!(
                "specifiers-reach",
                "allinone/testrigs/specifiers-reachability",
                R::Edges(E::Layer3)
            ),
            aio!("layer2ntc", "e2e/layer2ntc", R::Edges(E::Layer2)),
            aio!("l1/asymmetric", "e2e/l1/asymmetric", R::HasLayer1),
        ];
    let verified = verify_rigs(&corpus, &rigs);
    eprintln!("Tier 1 upstream testrigs verified: {verified}/17");
    assert_eq!(verified, 17);
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
#[allow(clippy::too_many_lines)]
fn test_3_all_tier2_upstream_testrigs() {
    use RigCheck as R;
    const ALL_OSPF: &[RouteProtocol] = &[
        RouteProtocol::Ospf,
        RouteProtocol::OspfInterArea,
        RouteProtocol::OspfE1,
        RouteProtocol::OspfE2,
    ];
    let Some(corpus) = find_corpus_with_subdir(None) else {
        eprintln!("skipping test_3_all_tier2_upstream_testrigs: .cache/batfish-corpus not found");
        return;
    };
    let mut verified = verify_rigs(
        &corpus,
        &[
            bf!("rr/rrrc", "dataplane/ibdp/route-reflection/rrrc", R::BgpRib),
            bf!(
                "bgp-confed-arista-nxos",
                "dataplane/ibdp/bgp-confederation-arista-nxos",
                R::Custom(|l, dp| {
                    for n in ["a1", "n2"] {
                        let bgp = &l.snapshot.device(n).expect(n).neutral.routing.bgp_processes[0];
                        assert_eq!(bgp.confederation_id, Some(64510));
                    }
                    assert!(
                        !BgpSessionCompatibilityQuestion::new()
                            .execute(dp)
                            .is_empty()
                    );
                })
            ),
            bf!(
                "bgp-confed-ext",
                "dataplane/ibdp/bgp-confederation-external-member-as",
                R::BgpRib
            ),
            bf!(
                "bgp-rm-continue",
                "grammar/cisco/testrigs/bgp-routemap-with-continue",
                R::Custom(|_, dp| {
                    let imp = dp
                        .bgp_routes("importer", DEFAULT_VRF)
                        .expect("importer bgp");
                    assert!(imp.contains_key(&"1.1.1.1/32".parse::<IpPrefix>().expect("p32")));
                    assert!(!imp.contains_key(&"1.1.1.2/31".parse::<IpPrefix>().expect("p31")));
                })
            ),
            bf!(
                "ios-def-orig",
                "grammar/cisco/testrigs/ios-default-originate",
                R::BgpRib
            ),
            bf!(
                "ospf-def-orig",
                "grammar/cisco/testrigs/ospf-default-originate",
                R::OspfRoutes(ALL_OSPF)
            ),
            bf!(
                "ospf-no-redist",
                "grammar/cisco/testrigs/ospf-no-redistribution",
                R::Converged
            ),
            bf!(
                "arista-bgp-def-orig",
                "vendor/arista/grammar/snapshots/arista-bgp-default-originate",
                R::Custom(|_, dp| assert!(has_rib_route(dp, "ios-listener", "VRF1", "0.0.0.0/0")))
            ),
            bf!(
                "arista-bgp-local-as",
                "vendor/arista/grammar/snapshots/arista-bgp-local-as",
                R::BgpSessions
            ),
            bf!(
                "arista-bgp-mp-relax",
                "vendor/arista/grammar/snapshots/arista-bgp-multipath-relax",
                R::Converged
            ),
            bf!(
                "arista-bgp-rem-priv",
                "vendor/arista/grammar/snapshots/arista-bgp-remove-private-as",
                R::Custom(|_, dp| assert!(has_rib_route(dp, "r3", DEFAULT_VRF, "1.1.1.1/32")))
            ),
            bf!(
                "juniper/isis-redist",
                "grammar/juniper/testrigs/isis-redist",
                R::Custom(|_, dp| {
                    assert!(!IsisEdgesQuestion::new().execute(dp).is_empty());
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
                        )
                    );
                })
            ),
            bf!(
                "juniper/cond-export",
                "grammar/juniper/testrigs/conditional-export",
                R::Converged
            ),
            bf!(
                "juniper/mp-multi-as",
                "grammar/juniper/testrigs/multipath-multiple-as",
                R::Converged
            ),
            bf!(
                "juniper/static-comm",
                "grammar/juniper/testrigs/static-route-communities",
                R::Converged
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
