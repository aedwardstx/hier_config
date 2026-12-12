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

use std::fs;
use std::path::{Path, PathBuf};

use hier_config_batfish_compat::{
    BATFISH_QUESTION_CATALOG, BatfishSnapshotLoader, FileExerciseStatus, GrammarHarness,
    OFFLINE_GRAMMAR_FIXTURES, TemplateRegistry, TemplateTier, lookup_catalog_entry,
    parse_template_json, validate_template_schema, verify_offline_linux_and_lb_grammars,
};
use hier_config_dataplane::Dataplane;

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
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping corpus_all_batfish_question_templates_and_commands: corpus not found");
        return;
    };

    let registry =
        TemplateRegistry::load_from_corpus(&corpus).expect("load Batfish question templates");
    let mut report = registry.validate_all();

    registry
        .validate_commands_file(
            &corpus.join("tests/questions/stable/commands"),
            &corpus,
            &mut report,
        )
        .expect("validate stable commands");
    registry
        .validate_commands_file(
            &corpus.join("tests/questions/experimental/commands"),
            &corpus,
            &mut report,
        )
        .expect("validate experimental commands");

    eprintln!(
        "Batfish Question Templates => total={} (stable={}, experimental={}) valid={} invalid={} | commands checked={} passed={} failed={}",
        report.total_templates,
        report.stable_templates,
        report.experimental_templates,
        report.valid_templates,
        report.invalid_templates,
        report.commands_checked,
        report.commands_passed,
        report.commands_failed
    );

    for res in &report.template_results {
        if !res.is_valid() {
            eprintln!("  [INVALID] {}: {:?}", res.name, res.issues);
        }
    }
    for fail in &report.command_failures {
        eprintln!("  [CMD FAIL] {fail}");
    }

    assert_eq!(report.stable_templates, 27, "expected 27 stable templates");
    assert_eq!(
        report.experimental_templates, 48,
        "expected 48 experimental templates"
    );
    assert_eq!(report.total_templates, 75, "expected 75 total templates");
    assert_eq!(
        report.invalid_templates, 0,
        "expected 0 invalid templates across all 75 upstream Batfish question templates"
    );
    assert_eq!(
        report.commands_checked, 72,
        "expected 72 validate-template commands (27 stable + 45 experimental)"
    );
    assert_eq!(
        report.commands_failed, 0,
        "expected 0 command validation failures: {:?}",
        report.command_failures
    );
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn corpus_parsing_tests_291_configs_and_23_error_files() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping corpus_parsing_tests_291_configs_and_23_error_files: corpus not found");
        return;
    };

    let harness = GrammarHarness::new();

    // 1. Exercise all 291 files under tests/parsing-tests/networks/
    let parsing_report = harness
        .exercise_directory(&corpus.join("tests/parsing-tests/networks"))
        .expect("exercise tests/parsing-tests/networks");

    eprintln!(
        "tests/parsing-tests/networks => total={} device_configs={} auxiliary={} nondeterministic={}",
        parsing_report.total_files,
        parsing_report.device_config_files,
        parsing_report.auxiliary_files,
        parsing_report.nondeterministic_files
    );
    for (vendor, metrics) in &parsing_report.by_vendor {
        eprintln!(
            "  [{vendor}] files={} parsed_ok={} parse_err={} lowered_ok={} lower_err={} strict_rt_ok={} strict_rt_diff={} residual_ratio={:.2}%",
            metrics.files_total,
            metrics.parsed_ok,
            metrics.parse_errors,
            metrics.lowered_ok,
            metrics.lower_errors,
            metrics.strict_roundtrip_ok,
            metrics.strict_roundtrip_diff,
            metrics.residual_ratio() * 100.0
        );
    }

    assert_eq!(
        parsing_report.total_files, 291,
        "expected 291 files in tests/parsing-tests/networks"
    );
    assert_eq!(
        parsing_report.nondeterministic_files, 0,
        "expected 0 nondeterministic lowerings in tests/parsing-tests/networks"
    );

    // 2. Exercise all 23 files under tests/parsing-errors-tests/
    let errors_report = harness
        .exercise_directory(&corpus.join("tests/parsing-errors-tests"))
        .expect("exercise tests/parsing-errors-tests");

    eprintln!(
        "tests/parsing-errors-tests => total={} device_configs={} auxiliary={} nondeterministic={}",
        errors_report.total_files,
        errors_report.device_config_files,
        errors_report.auxiliary_files,
        errors_report.nondeterministic_files
    );

    assert_eq!(
        errors_report.total_files, 23,
        "expected 23 files in tests/parsing-errors-tests"
    );
    assert_eq!(
        errors_report.nondeterministic_files, 0,
        "expected 0 nondeterministic lowerings in tests/parsing-errors-tests"
    );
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

    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping corpus_tier3_upstream_grammar_and_control_plane_testrigs: corpus not found"
        );
        return;
    };

    let snapshot_loader = BatfishSnapshotLoader::new();
    let mut converged = 0usize;

    for rel_dir in TIER3_TESTRIGS {
        let dir = corpus.join(rel_dir);
        assert!(dir.is_dir(), "expected Tier-3 testrig at {}", dir.display());
        let snap = snapshot_loader
            .load(&dir)
            .unwrap_or_else(|err| panic!("failed to load Tier-3 testrig '{rel_dir}': {err}"));
        assert!(
            !snap.snapshot.devices().is_empty(),
            "Tier-3 testrig '{rel_dir}' loaded 0 devices"
        );
        let dp = Dataplane::from_snapshot(&snap.snapshot);
        assert!(
            dp.report().converged,
            "Tier-3 testrig '{rel_dir}' did not converge: {:?}",
            dp.report()
        );
        converged += 1;
    }

    eprintln!(
        "Tier 3 upstream grammar & control-plane testrigs verified: {converged}/{}",
        TIER3_TESTRIGS.len()
    );
    assert_eq!(converged, TIER3_TESTRIGS.len());
}
