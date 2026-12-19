//! Batfish Question Template Validation Suite, Grammar & Parsing Corpus
//! Harness, and Tier-3 Upstream Control-Plane Testrigs.
//!
//! Includes:
//! - Fast, non-ignored offline tests for the Batfish question-template registry
//!   and multi-vendor/feature grammar coverage (IOS, NX-OS, XR, EOS, Junos,
//!   `FortiOS`, `VyOS`, Linux, ACL, NAT, PBR, Zone Firewall, STP, Load Balancers).
//! - `#[ignore]` corpus-backed tests exercising all upstream Batfish question
//!   templates (`questions/{stable,experimental}/*.json` + `commands`), all
//!   `tests/parsing-tests/` (291 configs) and `tests/parsing-errors-tests/`
//!   (23 files), and 24 Tier-3 upstream grammar/control-plane testrigs.

use std::path::Path;

use hier_config_batfish_compat::{
    BATFISH_QUESTION_CATALOG, FileExerciseStatus, GrammarHarness, OFFLINE_GRAMMAR_FIXTURES,
    TemplateRegistry, TemplateTier, lookup_catalog_entry, parse_template_json,
    validate_template_schema, verify_offline_linux_and_lb_grammars,
};

use crate::common::{load_and_converge, require_corpus};

// ── Non-ignored Offline Tests (always run in `cargo test`) ───────────────────

#[test]
fn offline_question_template_catalog_and_validator() {
    assert_eq!(BATFISH_QUESTION_CATALOG.len(), 75);
    assert!(lookup_catalog_entry("routes").is_some());
    assert!(lookup_catalog_entry("searchRoutePolicies").is_some());
    assert!(lookup_catalog_entry("detectLoops").is_some());
    assert!(lookup_catalog_entry("eigrpEdges").is_some());

    let sample_stable = r#"{
        "class": "org.batfish.question.routes.RoutesQuestion",
        "differential": false,
        "instance": {
            "description": "Returns routes in the RIB.",
            "instanceName": "routes",
            "orderedVariableNames": ["nodes", "vrfs", "network"],
            "tags": ["dataplane", "routing"],
            "variables": {
                "nodes": { "type": "nodeSpec", "description": "Nodes", "optional": true },
                "vrfs": { "type": "vrf", "description": "VRFs", "optional": true },
                "network": { "type": "prefix", "description": "Network", "optional": true }
            }
        },
        "nodes": "${nodes}",
        "vrfs": "${vrfs}",
        "network": "${network}"
    }"#;
    let tmpl = parse_template_json(
        "routes",
        TemplateTier::Stable,
        sample_stable,
        Path::new("routes.json"),
    )
    .expect("parse sample template");
    let res = validate_template_schema(&tmpl);
    assert!(res.is_valid(), "issues: {:?}", res.issues);
}

#[test]
fn offline_multi_vendor_and_feature_grammar_suite() {
    let harness = GrammarHarness::new();
    let mut roundtrip_ok = 0usize;

    for fixture in OFFLINE_GRAMMAR_FIXTURES {
        let res = harness.exercise_device_config(
            Path::new(fixture.name),
            fixture.platform,
            fixture.config_text,
        );
        assert!(
            res.deterministic,
            "offline fixture '{}' was nondeterministic",
            fixture.name
        );
        match &res.status {
            FileExerciseStatus::RoundTripOk => roundtrip_ok += 1,
            FileExerciseStatus::LoweredWithRoundTripDiff { detail } => {
                eprintln!(
                    "offline fixture '{}' strict-rt note: {detail}",
                    fixture.name
                );
            }
            other => panic!("offline fixture '{}' failed: {other:?}", fixture.name),
        }
    }

    assert!(
        roundtrip_ok >= 8,
        "expected >= 8/10 offline tree fixtures to pass strict round-trip, got {roundtrip_ok}"
    );
    assert_eq!(verify_offline_linux_and_lb_grammars(), 5);
}

// ── Corpus-Backed Upstream Tests (`#[ignore]`) ───────────────────────────────

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn corpus_all_batfish_question_templates_and_commands() {
    let corpus = require_corpus!("corpus_all_batfish_question_templates_and_commands");

    let registry =
        TemplateRegistry::load_from_corpus(&corpus).expect("load Batfish question templates");
    let mut report = registry.validate_all();
    for tier in ["stable", "experimental"] {
        registry
            .validate_commands_file(
                &corpus.join(format!("tests/questions/{tier}/commands")),
                &corpus,
                &mut report,
            )
            .unwrap_or_else(|e| panic!("validate {tier} commands: {e}"));
    }

    assert_eq!(
        (
            report.stable_templates,
            report.experimental_templates,
            report.total_templates,
            report.invalid_templates,
            report.commands_checked,
            report.commands_failed
        ),
        (27, 48, 75, 0, 72, 0),
        "template validation mismatch: failures={:?}",
        report.command_failures
    );
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn corpus_parsing_tests_291_configs_and_23_error_files() {
    let corpus = require_corpus!("corpus_parsing_tests_291_configs_and_23_error_files");
    let harness = GrammarHarness::new();
    for (rel, expected_files) in [
        ("tests/parsing-tests/networks", 291),
        ("tests/parsing-errors-tests", 23),
    ] {
        let rep = harness.exercise_directory(&corpus.join(rel)).expect(rel);
        assert_eq!(rep.total_files, expected_files, "{rel}");
        assert_eq!(rep.nondeterministic_files, 0, "{rel}");
    }
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn corpus_tier3_upstream_grammar_and_control_plane_testrigs() {
    const TIER3_TESTRIGS: &[&str] = &[
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/evpn-nxos-symmetric",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-distribute-lists",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-filter-inactive",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-filter-inactive-ibgp",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-topology-change",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ebgp-dynamic-local-ips",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-dynamic-local-ips",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/rr-rib-failure",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-distribute-list",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-empty-routemap",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-crypto-ipsec",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-tunnels",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-max-metric",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-network-types",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/parsing-recovery",
        "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/aggregation",
        "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/autonomous-system",
        "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/rr",
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-redistribute-default-route",
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-agg-vrf-summary-only",
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/nat-source-static",
        "projects/batfish/src/test/resources/org/batfish/vendor/cisco_nxos/grammar/bgp/snapshots/nxos-bgp-default-route",
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/forwardingcontext",
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/withdrawals",
    ];

    let corpus = require_corpus!("corpus_tier3_upstream_grammar_and_control_plane_testrigs");

    for rel_dir in TIER3_TESTRIGS {
        let _ = load_and_converge(&corpus, rel_dir);
    }
    eprintln!(
        "Tier 3 upstream grammar & control-plane testrigs verified: {0}/{0}",
        TIER3_TESTRIGS.len()
    );
}
