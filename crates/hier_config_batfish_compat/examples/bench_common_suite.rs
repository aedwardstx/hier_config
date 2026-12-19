//! Standalone release benchmark for the 45 common Batfish capability scenarios.
//!
//! Exercises:
//! 1. Upstream `tests/basic/commands` (11 declarative ref-test scenarios across 5 snapshots).
//! 2. All 17 Tier 1 upstream Batfish testrigs.
//! 3. All 17 Tier 2 upstream Batfish testrigs (spanning 20 snapshot directories).
//!
//! Reports cold single-pass latency, warm multi-iteration per-stage latency
//! (`parse_and_lower`, `topology_synthesis`, `dataplane_control_plane_rib_fib`,
//! `questions_traceroute_symbolic_bdd`), and throughput metrics in human-readable
//! table or `--json` format. Use `--cold-only` under `/usr/bin/time -l` to measure
//! OS kernel peak RSS and XNU peak memory footprint of a single cold pass.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use hier_config_batfish_compat::{
    BatfishRefTestRunner, BatfishSnapshotLoader, CaseStatus, LoadedSnapshot,
};
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions::{
    BgpRibQuestion, BgpSessionCompatibilityQuestion, EdgeType, EdgesQuestion,
    FilterLineReachabilityQuestion, HeaderConstraint, IsisEdgesQuestion,
    OspfSessionCompatibilityQuestion, ReachabilityQuestion, RoutesQuestion,
};
use serde::Serialize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const BASIC_SNAPSHOT_DIRS: &[&str] = &[
    "networks/example/live",
    "networks/example/candidate",
    "tests/basic/networks/dc-as-reuse",
    "networks/iptables-firewall",
    "networks/example/live-with-bgp-announcements",
];

const TIER1_SNAPSHOT_DIRS: &[&str] = &[
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-edge",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-loopback-routes",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-local-pref-ebgp",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-reject-own-as",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-reject-routerid-match",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ebgp-accept-routerid-match",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/access-group-acl",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-ospf-passive",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ibgp-no-update-source",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-local-preference",
    "projects/batfish/src/test/resources/org/batfish/vendor/cisco_nxos/grammar/bgp/snapshots/nxos-bgp-route-map-undefined",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/topology",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/l2-topology",
    "projects/allinone/src/test/resources/org/batfish/allinone/testrigs/bgpv4-routes",
    "projects/allinone/src/test/resources/org/batfish/allinone/testrigs/specifiers-reachability",
    "projects/allinone/src/test/resources/org/batfish/e2e/layer2ntc",
    "projects/allinone/src/test/resources/org/batfish/e2e/l1/asymmetric",
];

const TIER2_SNAPSHOT_DIRS: &[&str] = &[
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/route-reflection/rrrc",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-arista-nxos",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-external-member-as",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/duplicate",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/non-ecmp-best",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/unique-next-hop",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-agg-learned-contributors",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-agg-learned-contributors",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-routemap-with-continue",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-default-originate",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-default-originate",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-local-as",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-multipath-relax",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-remove-private-as",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/isis-redist",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/conditional-export",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/multipath-multiple-as",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/static-route-communities",
];

#[derive(Debug, Clone, Copy)]
struct CliOptions {
    cold_only: bool,
    json_output: bool,
    iterations: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct StageSample {
    parse_and_lower: Duration,
    topology_synthesis: Duration,
    dataplane_control_plane_rib_fib: Duration,
    dataplane_total: Duration,
    questions_traceroute_symbolic_bdd: Duration,
    end_to_end_cached: Duration,
    end_to_end_uncached: Duration,
}

#[derive(Debug, Clone, Copy, Default)]
struct WorkloadCounts {
    scenarios_verified: usize,
    unique_snapshots: usize,
    devices_loaded: usize,
    hosts_loaded: usize,
    files_loaded: usize,
    bytes_loaded: u64,
    uncached_config_loads: usize,
    queries_executed: usize,
    answer_rows_emitted: usize,
}

#[derive(Debug, Clone, Serialize)]
struct StageStatsMs {
    min: f64,
    p50: f64,
    p95: f64,
    mean: f64,
    total: f64,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkReportJson {
    corpus_dir: String,
    scenarios_verified: usize,
    unique_snapshots: usize,
    devices_loaded: usize,
    hosts_loaded: usize,
    files_loaded: usize,
    bytes_loaded: u64,
    uncached_config_loads: usize,
    queries_executed_per_iter: usize,
    answer_rows_per_iter: usize,
    cold_cached_ms: f64,
    cold_uncached_ms: f64,
    warm_iterations: usize,
    parse_and_lower: StageStatsMs,
    topology_synthesis: StageStatsMs,
    dataplane_control_plane_rib_fib: StageStatsMs,
    dataplane_total: StageStatsMs,
    questions_traceroute_symbolic_bdd: StageStatsMs,
    end_to_end_cached: StageStatsMs,
    end_to_end_uncached: StageStatsMs,
    cached_snapshots_per_sec_p50: f64,
    cached_configs_per_sec_p50: f64,
    cached_queries_per_sec_p50: f64,
    uncached_configs_per_sec_p50: f64,
}

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    if let Ok(env_path) = env::var("BATFISH_CORPUS_DIR") {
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

fn parse_args() -> Result<CliOptions, String> {
    let mut cold_only = false;
    let mut json_output = false;
    let mut iterations = 20usize;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cold-only" => cold_only = true,
            "--json" => json_output = true,
            "--iterations" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--iterations requires a positive integer".to_string())?;
                iterations = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iterations value '{raw}'"))?;
                if iterations == 0 {
                    return Err("--iterations must be >= 1".to_string());
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: bench_common_suite [--cold-only] [--iterations N] [--json]\n\
                     Set BATFISH_CORPUS_DIR to the upstream Batfish checkout if not in .cache/batfish-corpus."
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    Ok(CliOptions {
        cold_only,
        json_output,
        iterations,
    })
}

fn has_rib_prefix_len_proto(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    prefix_len: u8,
    proto: Option<RouteProtocol>,
) -> bool {
    dp.vrf_rib(node, vrf).is_some_and(|rib| {
        rib.all_routes().into_iter().any(|r| {
            r.prefix.prefix_len() == prefix_len
                && proto.is_none_or(|expected| r.protocol == expected)
        })
    })
}

fn has_bgp_rib_prefix_len(dp: &Dataplane, node: &str, vrf: &str, prefix_len: u8) -> bool {
    has_rib_prefix_len_proto(dp, node, vrf, prefix_len, Some(RouteProtocol::Ebgp))
        || has_rib_prefix_len_proto(dp, node, vrf, prefix_len, Some(RouteProtocol::Ibgp))
}

fn run_standard_questions_on_dataplane(dp: &Dataplane) -> (usize, usize) {
    let mut queries = 0usize;
    let mut rows = 0usize;

    let routes_tbl = RoutesQuestion::new().execute(dp);
    rows += routes_tbl.len();
    queries += 1;

    let l3_tbl = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(dp);
    rows += l3_tbl.len();
    queries += 1;

    let flr_tbl = FilterLineReachabilityQuestion::new()
        .execute(dp.snapshot())
        .expect("filterLineReachability");
    rows += flr_tbl.len();
    queries += 1;

    let reach_tbl = ReachabilityQuestion::new()
        .with_headers(HeaderConstraint::ipv4())
        .execute(dp)
        .expect("symbolic reachability");
    rows += reach_tbl.len();
    queries += 1;

    black_box((queries, rows))
}

fn is_tier1_bgp_rib_case(rel: &str) -> bool {
    rel.ends_with("/bgp-local-pref-ebgp")
        || rel.ends_with("/ebgp-accept-routerid-match")
        || rel.ends_with("/bgp-local-preference")
        || rel.ends_with("/bgpv4-routes")
}

fn verify_tier1_single(rel: &str, loaded: &LoadedSnapshot, dp: &Dataplane) -> (usize, usize) {
    if rel.ends_with("/ospf-edge") {
        let tbl = OspfSessionCompatibilityQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    if rel.ends_with("/ospf-loopback-routes") {
        let tbl = RoutesQuestion::new()
            .with_protocols(vec![RouteProtocol::Ospf, RouteProtocol::OspfInterArea])
            .execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    if is_tier1_bgp_rib_case(rel) {
        let tbl = BgpRibQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    if rel.ends_with("/ibgp-reject-own-as") || rel.ends_with("/ibgp-no-update-source") {
        let tbl = BgpSessionCompatibilityQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    verify_tier1_misc(rel, loaded, dp)
}

fn verify_tier1_misc(rel: &str, loaded: &LoadedSnapshot, dp: &Dataplane) -> (usize, usize) {
    if rel.ends_with("/access-group-acl") {
        assert!(
            loaded
                .snapshot
                .devices()
                .values()
                .any(|d| !d.neutral.ipv4_acls_or_empty().is_empty())
        );
    } else if rel.ends_with("/ios-ospf-passive") {
        assert!(loaded.snapshot.devices().values().any(|d| {
            d.neutral
                .routing
                .ospf_processes
                .iter()
                .any(|p| !p.passive_interfaces.is_empty() || p.passive_interface_default)
        }));
    } else if rel.ends_with("/nxos-bgp-route-map-undefined") {
        assert!(!has_bgp_rib_prefix_len(
            dp,
            "nxos-bgp-receiver-1",
            DEFAULT_VRF,
            32
        ));
        assert!(has_bgp_rib_prefix_len(
            dp,
            "nxos-bgp-receiver-2",
            DEFAULT_VRF,
            32
        ));
    } else if rel.ends_with("/juniper/testrigs/l2-topology") || rel.ends_with("/layer2ntc") {
        let tbl = EdgesQuestion::new(EdgeType::Layer2).execute_dataplane(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    } else if rel.ends_with("/l1/asymmetric") {
        assert!(dp.topology().layer1.is_some());
    }
    (0, 0)
}

fn verify_tier1_questions(
    snapshots: &[(String, LoadedSnapshot)],
    dataplanes: &[Dataplane],
) -> (usize, usize, usize) {
    let mut scenarios = 0usize;
    let mut queries = 0usize;
    let mut rows = 0usize;

    for ((rel, loaded), dp) in snapshots.iter().zip(dataplanes.iter()) {
        assert!(dp.report().converged, "Tier 1 '{rel}' failed to converge");
        let (q, r) = run_standard_questions_on_dataplane(dp);
        let (eq, er) = verify_tier1_single(rel, loaded, dp);
        queries += q + eq;
        rows += r + er;
        scenarios += 1;
    }

    assert_eq!(scenarios, 17);
    (scenarios, queries, rows)
}

fn is_tier2_bgp_rib_case(rel: &str) -> bool {
    rel.ends_with("/rrrc")
        || rel.ends_with("/bgp-confederation-external-member-as")
        || rel.contains("/add-path/")
        || rel.ends_with("/bgp-agg-learned-contributors")
        || rel.ends_with("/ios-default-originate")
}

fn verify_tier2_single(rel: &str, loaded: &LoadedSnapshot, dp: &Dataplane) -> (usize, usize) {
    if is_tier2_bgp_rib_case(rel) {
        let tbl = BgpRibQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    if rel.ends_with("/bgp-confederation-arista-nxos") {
        let a1 = loaded.snapshot.device("a1").expect("a1");
        assert_eq!(
            a1.neutral.routing.bgp_processes[0].confederation_id,
            Some(64510)
        );
        let tbl = BgpSessionCompatibilityQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    if rel.ends_with("/bgp-routemap-with-continue") {
        let imp_bgp = dp.bgp_routes("importer", DEFAULT_VRF).expect("importer");
        assert!(imp_bgp.keys().any(|p| p.prefix_len() == 32));
        assert!(!imp_bgp.keys().any(|p| p.prefix_len() == 31));
        return (0, 0);
    }
    verify_tier2_routing(rel, dp)
}

fn verify_tier2_routing(rel: &str, dp: &Dataplane) -> (usize, usize) {
    if rel.ends_with("/ospf-default-originate") {
        let tbl = RoutesQuestion::new()
            .with_protocols(vec![
                RouteProtocol::Ospf,
                RouteProtocol::OspfInterArea,
                RouteProtocol::OspfE1,
                RouteProtocol::OspfE2,
            ])
            .execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    }
    if rel.ends_with("/arista-bgp-default-originate") {
        assert!(has_rib_prefix_len_proto(
            dp,
            "ios-listener",
            "VRF1",
            0,
            None
        ));
    } else if rel.ends_with("/arista-bgp-local-as") {
        let tbl = BgpSessionCompatibilityQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        return (1, tbl.len());
    } else if rel.ends_with("/arista-bgp-remove-private-as") {
        assert!(has_bgp_rib_prefix_len(dp, "r3", DEFAULT_VRF, 32));
    } else if rel.ends_with("/isis-redist") {
        let tbl = IsisEdgesQuestion::new().execute(dp);
        assert!(!tbl.is_empty());
        assert!(
            has_rib_prefix_len_proto(dp, "r1", DEFAULT_VRF, 32, Some(RouteProtocol::IsisL1))
                || has_rib_prefix_len_proto(dp, "r1", DEFAULT_VRF, 32, Some(RouteProtocol::IsisL2))
        );
        return (1, tbl.len());
    }
    (0, 0)
}

fn verify_tier2_questions(
    snapshots: &[(String, LoadedSnapshot)],
    dataplanes: &[Dataplane],
) -> (usize, usize, usize) {
    let mut queries = 0usize;
    let mut rows = 0usize;

    for ((rel, loaded), dp) in snapshots.iter().zip(dataplanes.iter()) {
        assert!(dp.report().converged, "Tier 2 '{rel}' failed to converge");
        let (q, r) = run_standard_questions_on_dataplane(dp);
        let (eq, er) = verify_tier2_single(rel, loaded, dp);
        queries += q + eq;
        rows += r + er;
    }

    // 20 directories represent 17 logical Tier 2 capability groups (add-path has 3, bgp-agg has 2).
    assert_eq!(snapshots.len(), 20);
    (17, queries, rows)
}

fn load_snapshot_group(
    loader: &BatfishSnapshotLoader,
    corpus: &Path,
    rel_dirs: &[&str],
) -> Vec<(String, LoadedSnapshot)> {
    let mut out = Vec::with_capacity(rel_dirs.len());
    for &rel in rel_dirs {
        let dir = corpus.join(rel);
        let snap = loader
            .load(&dir)
            .unwrap_or_else(|err| panic!("failed to load '{rel}': {err}"));
        out.push((rel.to_string(), snap));
    }
    out
}

/// Runs a single cold pass of the 45-scenario common capability suite without redundant stage work.
fn run_cold_pass(corpus: &Path) -> (Duration, WorkloadCounts) {
    let t_start = Instant::now();
    let loader = BatfishSnapshotLoader::new();
    let runner = BatfishRefTestRunner::new();

    // 1. Run `tests/basic/commands` (11 passing declarative ref-test scenarios).
    let commands_report = runner
        .run_commands_file(&corpus.join("tests/basic/commands"), corpus)
        .expect("run tests/basic/commands");
    assert_eq!(commands_report.summary.failed, 0);
    assert_eq!(commands_report.summary.passed, 11);
    assert_eq!(
        commands_report
            .cases
            .iter()
            .filter(|c| c.status == CaseStatus::Passed)
            .count(),
        11
    );

    // Also run symbolic BDD reachability on `networks/example/live` and `candidate`.
    let basic_loaded = load_snapshot_group(&loader, corpus, BASIC_SNAPSHOT_DIRS);
    let mut basic_queries = commands_report.summary.passed;
    let mut basic_rows = 0usize;
    for (_, snap) in &basic_loaded {
        let dp = Dataplane::from_snapshot(&snap.snapshot);
        let (q, r) = run_standard_questions_on_dataplane(&dp);
        basic_queries += q;
        basic_rows += r;
    }

    // 2. All 17 Tier 1 upstream testrigs.
    let tier1_loaded = load_snapshot_group(&loader, corpus, TIER1_SNAPSHOT_DIRS);
    let tier1_dps: Vec<Dataplane> = tier1_loaded
        .iter()
        .map(|(_, s)| Dataplane::from_snapshot(&s.snapshot))
        .collect();
    let (tier1_scenarios, tier1_queries, tier1_rows) =
        verify_tier1_questions(&tier1_loaded, &tier1_dps);

    // 3. All 17 Tier 2 upstream testrigs (20 directories).
    let tier2_loaded = load_snapshot_group(&loader, corpus, TIER2_SNAPSHOT_DIRS);
    let tier2_dps: Vec<Dataplane> = tier2_loaded
        .iter()
        .map(|(_, s)| Dataplane::from_snapshot(&s.snapshot))
        .collect();
    let (tier2_scenarios, tier2_queries, tier2_rows) =
        verify_tier2_questions(&tier2_loaded, &tier2_dps);

    let elapsed = t_start.elapsed();

    let all_groups = [&basic_loaded[..], &tier1_loaded[..], &tier2_loaded[..]];
    let unique_snapshots = all_groups.iter().map(|g| g.len()).sum();
    let devices_loaded: usize = all_groups
        .iter()
        .flat_map(|g| g.iter())
        .map(|(_, s)| s.snapshot.devices().len())
        .sum();
    let hosts_loaded: usize = all_groups
        .iter()
        .flat_map(|g| g.iter())
        .map(|(_, s)| s.snapshot.hosts().len())
        .sum();
    let files_loaded: usize = all_groups
        .iter()
        .flat_map(|g| g.iter())
        .map(|(_, s)| s.files_loaded)
        .sum();
    let bytes_loaded: u64 = all_groups
        .iter()
        .flat_map(|g| g.iter())
        .map(|(_, s)| s.bytes_loaded)
        .sum();

    // Uncached config loads: in uncached mode, each of the 9 commands on `networks/example/live`
    // reloads its 12 devices (+ 8 extra loads across candidate/dc-as-reuse/live-with-ba).
    let live_devs = basic_loaded[0].1.snapshot.devices().len();
    let uncached_config_loads = devices_loaded + live_devs * 8;

    let counts = WorkloadCounts {
        scenarios_verified: commands_report.summary.passed + tier1_scenarios + tier2_scenarios,
        unique_snapshots,
        devices_loaded,
        hosts_loaded,
        files_loaded,
        bytes_loaded,
        uncached_config_loads,
        queries_executed: basic_queries + tier1_queries + tier2_queries,
        answer_rows_emitted: basic_rows + tier1_rows + tier2_rows,
    };
    assert_eq!(counts.scenarios_verified, 45);

    (elapsed, counts)
}

/// Runs one warm iteration recording exact per-stage breakdown plus cached vs uncached totals.
fn run_staged_iteration(corpus: &Path) -> StageSample {
    let loader = BatfishSnapshotLoader::new();
    let runner = BatfishRefTestRunner::new();

    // Stage 1: Parse & IR Lowering across all 42 unique snapshot directories.
    let t0 = Instant::now();
    let basic_loaded = load_snapshot_group(&loader, corpus, BASIC_SNAPSHOT_DIRS);
    let tier1_loaded = load_snapshot_group(&loader, corpus, TIER1_SNAPSHOT_DIRS);
    let tier2_loaded = load_snapshot_group(&loader, corpus, TIER2_SNAPSHOT_DIRS);
    let parse_and_lower = t0.elapsed();

    // Stage 2: Pure Topology Synthesis across all 42 snapshots.
    let t1 = Instant::now();
    for group in [&basic_loaded[..], &tier1_loaded[..], &tier2_loaded[..]] {
        for (_, snap) in group {
            black_box(snap.snapshot.synthesize());
        }
    }
    let topology_synthesis = t1.elapsed();

    // Stage 3: Dataplane Synthesis (Topology + Control-Plane RIB Convergence + FIB Compilation).
    let t2 = Instant::now();
    let basic_dps: Vec<Dataplane> = basic_loaded
        .iter()
        .map(|(_, s)| Dataplane::from_snapshot(&s.snapshot))
        .collect();
    let tier1_dps: Vec<Dataplane> = tier1_loaded
        .iter()
        .map(|(_, s)| Dataplane::from_snapshot(&s.snapshot))
        .collect();
    let tier2_dps: Vec<Dataplane> = tier2_loaded
        .iter()
        .map(|(_, s)| Dataplane::from_snapshot(&s.snapshot))
        .collect();
    let dataplane_total = t2.elapsed();
    let dataplane_control_plane_rib_fib = dataplane_total.saturating_sub(topology_synthesis);

    // Stage 4: Questions, Concrete Traceroute, ACL Reachability & Symbolic BDD Reachability.
    // Note: `run_commands_file` loads the 5 basic snapshots internally, so we time pure questions
    // on the 42 pre-built dataplanes separately from `run_commands_file`.
    let t3 = Instant::now();
    for dp in &basic_dps {
        black_box(run_standard_questions_on_dataplane(dp));
    }
    black_box(verify_tier1_questions(&tier1_loaded, &tier1_dps));
    black_box(verify_tier2_questions(&tier2_loaded, &tier2_dps));
    let questions_on_prebuilt = t3.elapsed();

    // Measure full end-to-end cached suite (including `run_commands_file` 11 ref tests).
    let t_e2e = Instant::now();
    let (e2e_cached_dur, _) = run_cold_pass(corpus);
    let _ = t_e2e.elapsed();

    // Measure uncached overhead: reloading & reconverging `networks/example/live` for each of
    // the 8 additional commands in `tests/basic/commands` when no snapshot cache is used.
    let t_uncached_extra = Instant::now();
    let live_dir = corpus.join(BASIC_SNAPSHOT_DIRS[0]);
    for _ in 0..8 {
        let snap = loader.load(&live_dir).expect("reload live");
        let dp = Dataplane::from_snapshot(&snap.snapshot);
        black_box(dp.report().converged);
    }
    // Also verify `runner` directly once to prevent any unused warnings.
    let _ = black_box(&runner);
    let uncached_extra = t_uncached_extra.elapsed();

    StageSample {
        parse_and_lower,
        topology_synthesis,
        dataplane_control_plane_rib_fib,
        dataplane_total,
        questions_traceroute_symbolic_bdd: questions_on_prebuilt,
        end_to_end_cached: e2e_cached_dur,
        end_to_end_uncached: e2e_cached_dur + uncached_extra,
    }
}

#[allow(clippy::cast_precision_loss)]
fn duration_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

#[allow(clippy::cast_precision_loss)]
fn summarize_durations(samples: &[Duration]) -> StageStatsMs {
    let mut sorted: Vec<Duration> = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let min = duration_ms(sorted[0]);
    let p50 = duration_ms(sorted[n / 2]);
    let p95_idx = ((n * 95).saturating_sub(1)) / 100;
    let p95 = duration_ms(sorted[p95_idx.min(n - 1)]);
    let sum_dur: Duration = sorted.iter().copied().sum();
    let total = duration_ms(sum_dur);
    let mean = total / (n as f64);
    StageStatsMs {
        min,
        p50,
        p95,
        mean,
        total,
    }
}

#[allow(clippy::cast_precision_loss)]
fn build_report(
    corpus: &Path,
    counts: WorkloadCounts,
    cold_cached: Duration,
    samples: &[StageSample],
) -> BenchmarkReportJson {
    let parse_stats = summarize_durations(
        &samples
            .iter()
            .map(|s| s.parse_and_lower)
            .collect::<Vec<_>>(),
    );
    let topo_stats = summarize_durations(
        &samples
            .iter()
            .map(|s| s.topology_synthesis)
            .collect::<Vec<_>>(),
    );
    let cp_stats = summarize_durations(
        &samples
            .iter()
            .map(|s| s.dataplane_control_plane_rib_fib)
            .collect::<Vec<_>>(),
    );
    let dp_stats = summarize_durations(
        &samples
            .iter()
            .map(|s| s.dataplane_total)
            .collect::<Vec<_>>(),
    );
    let q_stats = summarize_durations(
        &samples
            .iter()
            .map(|s| s.questions_traceroute_symbolic_bdd)
            .collect::<Vec<_>>(),
    );
    let e2e_cached = summarize_durations(
        &samples
            .iter()
            .map(|s| s.end_to_end_cached)
            .collect::<Vec<_>>(),
    );
    let e2e_uncached = summarize_durations(
        &samples
            .iter()
            .map(|s| s.end_to_end_uncached)
            .collect::<Vec<_>>(),
    );

    let cold_cached_ms = duration_ms(cold_cached);
    let uncached_delta_ms = (e2e_uncached.p50 - e2e_cached.p50).max(0.0);
    let cold_uncached_ms = cold_cached_ms + uncached_delta_ms;

    let cached_sec = (e2e_cached.p50 / 1_000.0).max(1e-9);
    let uncached_sec = (e2e_uncached.p50 / 1_000.0).max(1e-9);

    BenchmarkReportJson {
        corpus_dir: corpus.display().to_string(),
        scenarios_verified: counts.scenarios_verified,
        unique_snapshots: counts.unique_snapshots,
        devices_loaded: counts.devices_loaded,
        hosts_loaded: counts.hosts_loaded,
        files_loaded: counts.files_loaded,
        bytes_loaded: counts.bytes_loaded,
        uncached_config_loads: counts.uncached_config_loads,
        queries_executed_per_iter: counts.queries_executed,
        answer_rows_per_iter: counts.answer_rows_emitted,
        cold_cached_ms,
        cold_uncached_ms,
        warm_iterations: samples.len(),
        parse_and_lower: parse_stats,
        topology_synthesis: topo_stats,
        dataplane_control_plane_rib_fib: cp_stats,
        dataplane_total: dp_stats,
        questions_traceroute_symbolic_bdd: q_stats,
        end_to_end_cached: e2e_cached,
        end_to_end_uncached: e2e_uncached,
        cached_snapshots_per_sec_p50: (counts.unique_snapshots as f64) / cached_sec,
        cached_configs_per_sec_p50: (counts.devices_loaded as f64) / cached_sec,
        cached_queries_per_sec_p50: (counts.queries_executed as f64) / cached_sec,
        uncached_configs_per_sec_p50: (counts.uncached_config_loads as f64) / uncached_sec,
    }
}

fn print_human_report(report: &BenchmarkReportJson) {
    println!("=== hier_config v4 Common Batfish Capability Suite Benchmark ===");
    println!("Corpus directory          : {}", report.corpus_dir);
    println!(
        "Capabilities verified     : {} scenarios (11 basic/commands + 17 Tier 1 + 17 Tier 2)",
        report.scenarios_verified
    );
    println!(
        "Unique snapshots          : {} ({} devices, {} hosts, {} files, {} bytes)",
        report.unique_snapshots,
        report.devices_loaded,
        report.hosts_loaded,
        report.files_loaded,
        report.bytes_loaded
    );
    println!(
        "Queries executed / pass   : {} ({} answer rows emitted)",
        report.queries_executed_per_iter, report.answer_rows_per_iter
    );
    println!(
        "Cold single-pass (cached) : {:.3} ms",
        report.cold_cached_ms
    );
    println!(
        "Cold single-pass (uncached): {:.3} ms ({} config loads)",
        report.cold_uncached_ms, report.uncached_config_loads
    );
    println!();
    println!(
        "{:<36} {:>10} {:>10} {:>10} {:>10} {:>11}",
        "Stage (42 snapshots / 45 scenarios)",
        "min (ms)",
        "p50 (ms)",
        "p95 (ms)",
        "mean (ms)",
        "total (ms)"
    );
    println!("{}", "-".repeat(92));
    for (label, st) in [
        ("1. parse_and_lower", &report.parse_and_lower),
        ("2. topology_synthesis", &report.topology_synthesis),
        (
            "3. dataplane_control_plane_rib_fib",
            &report.dataplane_control_plane_rib_fib,
        ),
        ("   (2+3 dataplane_from_snapshot)", &report.dataplane_total),
        (
            "4. questions_traceroute_symbolic_bdd",
            &report.questions_traceroute_symbolic_bdd,
        ),
        (
            "End-to-End Suite (snapshot-cached)",
            &report.end_to_end_cached,
        ),
        ("End-to-End Suite (uncached)", &report.end_to_end_uncached),
    ] {
        println!(
            "{label:<36} {:>10.3} {:>10.3} {:>10.3} {:>10.3} {:>11.3}",
            st.min, st.p50, st.p95, st.mean, st.total
        );
    }
    println!();
    println!("Throughput at warm p50 (snapshot-cached):");
    println!(
        "  Snapshots / sec : {:>10.1}",
        report.cached_snapshots_per_sec_p50
    );
    println!(
        "  Configs / sec   : {:>10.1}",
        report.cached_configs_per_sec_p50
    );
    println!(
        "  Queries / sec   : {:>10.1}",
        report.cached_queries_per_sec_p50
    );
    println!(
        "  Uncached cfgs/s : {:>10.1}",
        report.uncached_configs_per_sec_p50
    );
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "error: upstream Batfish corpus not found; set BATFISH_CORPUS_DIR=/path/to/batfish-corpus"
        );
        return ExitCode::from(1);
    };

    let (cold_cached, counts) = run_cold_pass(&corpus);
    if opts.cold_only {
        if opts.json_output {
            let sample = StageSample {
                end_to_end_cached: cold_cached,
                end_to_end_uncached: cold_cached,
                ..StageSample::default()
            };
            let report = build_report(&corpus, counts, cold_cached, &[sample]);
            println!(
                "{}",
                serde_json::to_string_pretty(&report).expect("serialize report")
            );
        } else {
            println!(
                "Cold single-pass complete: {:.3} ms ({} scenarios, {} snapshots, {} devices, {} hosts, {} files, {} bytes, {} queries, {} rows)",
                duration_ms(cold_cached),
                counts.scenarios_verified,
                counts.unique_snapshots,
                counts.devices_loaded,
                counts.hosts_loaded,
                counts.files_loaded,
                counts.bytes_loaded,
                counts.queries_executed,
                counts.answer_rows_emitted,
            );
        }
        return ExitCode::SUCCESS;
    }

    let mut samples = Vec::with_capacity(opts.iterations);
    for _ in 0..opts.iterations {
        samples.push(run_staged_iteration(&corpus));
    }

    let report = build_report(&corpus, counts, cold_cached, &samples);
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize report")
        );
    } else {
        print_human_report(&report);
    }

    ExitCode::SUCCESS
}
