//! Standalone release benchmark for Tier 1 & Tier 2 apples-to-apples scale and
//! heavy-enterprise-policy workloads.
//!
//! Supports:
//! - Parameterized multi-vendor topologies (`50 -> 200 -> 500 -> 1000 -> 2500` devices)
//! - Cold Pass 1 + Warm p50 iterations (`--iterations N`)
//! - Heavy Enterprise Policy workload (`--heavy`: 2,000-line ACLs + nested object-groups
//!   + deep 16-clause BGP route-maps)
//! - Incremental `O(1)` `CoW` snapshot fork for `differentialReachability`
//! - Unconstrained destination reachability (`* -> *`), `multipathConsistency`,
//!   and Minesweeper (`searchRoutePolicies`, `compareRoutePolicies`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use hier_config_batfish_compat::{BatfishSnapshotLoader, SnapshotLoadConfig};
use hier_config_dataplane::{
    BgpRouteConstraints, Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, PortRange,
    PrefixSpaceConstraint, StartLocation, TcpFlags,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, RoutePolicyAction};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, BidirectionalTracerouteQuestion, CompareRoutePoliciesQuestion,
    DetectLoopsQuestion, DifferentialReachabilityQuestion, EdgeType, EdgesQuestion,
    FilterLineReachabilityQuestion, HeaderConstraint, MultipathConsistencyQuestion,
    OspfSessionCompatibilityQuestion, ReachabilityQuestion, RoutesQuestion,
    SearchRoutePoliciesQuestion, TestFiltersQuestion, TracerouteQuestion,
};
use serde::{Deserialize, Serialize};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Deserialize)]
struct SnapshotMeta {
    target_dst_prefix: String,
    target_dst_ip: String,
    start_edge: String,
    start_src_ip: String,
    start_src_prefix: String,
    delta_dir: String,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    engine: &'static str,
    iterations: usize,
    cold_total_s: f64,
    cold_stages_s: BTreeMap<String, f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warm_p50_total_s: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warm_p50_stages_s: Option<BTreeMap<String, f64>>,
    counts: BTreeMap<String, serde_json::Value>,
}

type RunOutcome = (
    f64,
    BTreeMap<String, f64>,
    BTreeMap<String, serde_json::Value>,
);

fn round4(secs: f64) -> f64 {
    (secs * 10_000.0).round() / 10_000.0
}

fn median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(f64::total_cmp);
    let mid = vals.len() / 2;
    if vals.len().is_multiple_of(2) {
        f64::midpoint(vals[mid - 1], vals[mid])
    } else {
        vals[mid]
    }
}

fn parse_hs_v4_prefix(raw: &str) -> Result<HsIpv4Prefix, String> {
    let (addr_s, len_s) = raw
        .split_once('/')
        .ok_or_else(|| format!("missing prefix length in {raw}"))?;
    let addr: Ipv4Addr = addr_s.parse().map_err(|e| format!("{raw}: {e}"))?;
    let len: u8 = len_s.parse().map_err(|e| format!("{raw}: {e}"))?;
    HsIpv4Prefix::new(addr, len).map_err(|e| e.to_string())
}

fn load_meta(dir: &Path) -> SnapshotMeta {
    let stem = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("diverse_scale_500");
    let meta_path = dir.with_file_name(format!("{stem}_meta.json"));
    if let Ok(raw) = fs::read_to_string(&meta_path)
        && let Ok(parsed) = serde_json::from_str::<SnapshotMeta>(&raw)
    {
        return parsed;
    }
    SnapshotMeta {
        target_dst_prefix: "172.24.241.0/24".to_owned(),
        target_dst_ip: "172.24.241.10".to_owned(),
        start_edge: "edge-0001".to_owned(),
        start_src_ip: "10.252.0.2".to_owned(),
        start_src_prefix: "10.252.0.0/16".to_owned(),
        delta_dir: dir
            .with_file_name(format!("{stem}_delta"))
            .to_string_lossy()
            .into_owned(),
    }
}

const fn make_loader() -> BatfishSnapshotLoader {
    BatfishSnapshotLoader::with_config(
        SnapshotLoadConfig::new()
            .with_max_files(20_000)
            .with_max_total_bytes(512 * 1024 * 1024),
    )
}

#[allow(clippy::too_many_lines)]
fn run_heavy_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let snap_loader = make_loader();

    let t0 = Instant::now();
    let loaded = snap_loader.load(dir).map_err(|e| e.to_string())?;
    let snapshot = loaded.snapshot;
    stages.insert(
        "load_and_lower".to_owned(),
        round4(t0.elapsed().as_secs_f64()),
    );
    counts.insert("devices".to_owned(), snapshot.devices().len().into());

    let dp_start = Instant::now();
    let dp = Dataplane::from_snapshot(&snapshot);
    stages.insert(
        "dataplane_converge".to_owned(),
        round4(dp_start.elapsed().as_secs_f64()),
    );

    let routes_start = Instant::now();
    let routes_n = RoutesQuestion::new().execute(&dp).len();
    stages.insert(
        "routes".to_owned(),
        round4(routes_start.elapsed().as_secs_f64()),
    );
    counts.insert("routes".to_owned(), routes_n.into());

    let flr_start = Instant::now();
    let shadowed = FilterLineReachabilityQuestion::new()
        .with_max_bdd_nodes(8_000_000)
        .execute(&snapshot)
        .map_err(|e| format!("heavy filterLineReachability: {e}"))?
        .len();
    stages.insert(
        "filterLineReachability".to_owned(),
        round4(flr_start.elapsed().as_secs_f64()),
    );
    counts.insert("shadowed_acl_lines".to_owned(), shadowed.into());

    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 30, 16, 10)),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let tf_start = Instant::now();
    let tf_rows = TestFiltersQuestion::new(flow).execute(&snapshot).len();
    stages.insert(
        "testFilters".to_owned(),
        round4(tf_start.elapsed().as_secs_f64()),
    );
    counts.insert("test_filters_rows".to_owned(), tf_rows.into());

    let reach_start = Instant::now();
    let headers = HeaderConstraint::any()
        .with_src_ipv4(parse_hs_v4_prefix("10.1.0.0/16")?)
        .with_dst_ipv4(parse_hs_v4_prefix("172.30.16.0/24")?)
        .with_ip_protocol(6)
        .with_dst_port(PortRange::single(443));
    let reach_rows = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("heavy-edge-01", DEFAULT_VRF))
        .with_headers(headers)
        .with_actions(vec![
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::Accepted,
        ])
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "reachability".to_owned(),
        round4(reach_start.elapsed().as_secs_f64()),
    );
    counts.insert("reachability_rows".to_owned(), reach_rows.into());

    let srp_start = Instant::now();
    let pfx: IpPrefix = "10.2.0.0/16".parse().map_err(|e| format!("{e}"))?;
    let srp_rows = SearchRoutePoliciesQuestion::new(
        BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::subtree(pfx)),
        RoutePolicyAction::Permit,
    )
    .with_nodes(vec!["heavy-spine-01".to_owned()])
    .with_policies(vec!["RM_ENT_POLICY".to_owned()])
    .execute(&snapshot)
    .len();
    stages.insert(
        "searchRoutePolicies".to_owned(),
        round4(srp_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_rp_rows".to_owned(), srp_rows.into());

    let crp_start = Instant::now();
    let crp_rows = CompareRoutePoliciesQuestion::new("RM_ENT_POLICY", "RM_ENT_POLICY_ALT")
        .with_nodes(vec!["heavy-spine-01".to_owned()])
        .execute(&snapshot)
        .len();
    stages.insert(
        "compareRoutePolicies".to_owned(),
        round4(crp_start.elapsed().as_secs_f64()),
    );
    counts.insert("compare_rp_rows".to_owned(), crp_rows.into());

    let mp_start = Instant::now();
    let mp_rows = MultipathConsistencyQuestion::new()
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "multipathConsistency".to_owned(),
        round4(mp_start.elapsed().as_secs_f64()),
    );
    counts.insert("multipath_rows".to_owned(), mp_rows.into());

    Ok((round4(t0.elapsed().as_secs_f64()), stages, counts))
}

#[allow(clippy::too_many_lines)]
fn run_scale_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let meta = load_meta(dir);
    let snap_loader = make_loader();

    let t0 = Instant::now();
    let loaded = snap_loader.load(dir).map_err(|e| e.to_string())?;
    let snapshot = loaded.snapshot;
    stages.insert(
        "load_and_lower".to_owned(),
        round4(t0.elapsed().as_secs_f64()),
    );
    counts.insert("devices".to_owned(), snapshot.devices().len().into());

    let l3_start = Instant::now();
    let l3_edges = EdgesQuestion::new(EdgeType::Layer3)
        .execute(&snapshot)
        .len();
    stages.insert(
        "layer3Edges".to_owned(),
        round4(l3_start.elapsed().as_secs_f64()),
    );
    counts.insert("l3_edges".to_owned(), l3_edges.into());

    let dp_start = Instant::now();
    let dp = Dataplane::from_snapshot(&snapshot);
    stages.insert(
        "dataplane_converge".to_owned(),
        round4(dp_start.elapsed().as_secs_f64()),
    );

    let spine_routes_start = Instant::now();
    let routes_spine01 = RoutesQuestion::new()
        .with_nodes(vec!["spine-01".to_owned()])
        .execute(&dp)
        .len();
    stages.insert(
        "routes_spine01".to_owned(),
        round4(spine_routes_start.elapsed().as_secs_f64()),
    );
    counts.insert("routes_spine01".to_owned(), routes_spine01.into());

    let routes_start = Instant::now();
    let routes_n = RoutesQuestion::new().execute(&dp).len();
    stages.insert(
        "routes_all".to_owned(),
        round4(routes_start.elapsed().as_secs_f64()),
    );
    counts.insert("routes".to_owned(), routes_n.into());

    let bgp_start = Instant::now();
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp).len();
    stages.insert(
        "bgpSessionCompatibility".to_owned(),
        round4(bgp_start.elapsed().as_secs_f64()),
    );
    counts.insert("bgp_compat".to_owned(), bgp_compat.into());

    let ospf_start = Instant::now();
    let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(&dp).len();
    stages.insert(
        "ospfSessionCompatibility".to_owned(),
        round4(ospf_start.elapsed().as_secs_f64()),
    );
    counts.insert("ospf_compat".to_owned(), ospf_compat.into());

    let flr_start = Instant::now();
    let shadowed = FilterLineReachabilityQuestion::new()
        .with_max_bdd_nodes(8_000_000)
        .execute(&snapshot)
        .map_err(|e| format!("heavy filterLineReachability: {e}"))?
        .len();
    stages.insert(
        "filterLineReachability".to_owned(),
        round4(flr_start.elapsed().as_secs_f64()),
    );
    counts.insert("shadowed_acl_lines".to_owned(), shadowed.into());

    let src_ip: Ipv4Addr = meta.start_src_ip.parse().map_err(|e| format!("{e}"))?;
    let dst_ip: Ipv4Addr = meta.target_dst_ip.parse().map_err(|e| format!("{e}"))?;
    let flow = Flow {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };

    let filter_test_start = Instant::now();
    let tf_rows = TestFiltersQuestion::new(flow).execute(&snapshot).len();
    stages.insert(
        "testFilters".to_owned(),
        round4(filter_test_start.elapsed().as_secs_f64()),
    );
    counts.insert("test_filters_rows".to_owned(), tf_rows.into());

    let trace_start = Instant::now();
    let start = StartLocation::node_vrf(&meta.start_edge, DEFAULT_VRF);
    let traces = dp.traceroute(&start, flow);
    let _ = TracerouteQuestion::new(start.clone(), flow)
        .execute(&dp)
        .len();
    stages.insert(
        "traceroute".to_owned(),
        round4(trace_start.elapsed().as_secs_f64()),
    );
    counts.insert(
        "traceroute_disp".to_owned(),
        traces
            .first()
            .map_or_else(|| "none".to_owned(), |t| format!("{:?}", t.disposition))
            .into(),
    );
    counts.insert(
        "traceroute_hops".to_owned(),
        traces.first().map_or(0, |t| t.hops.len()).into(),
    );

    let bi_start = Instant::now();
    let bidir_rows = BidirectionalTracerouteQuestion::new(start.clone(), flow)
        .execute(&dp)
        .len();
    stages.insert(
        "bidirectionalTraceroute".to_owned(),
        round4(bi_start.elapsed().as_secs_f64()),
    );
    counts.insert("bidir_traceroute_rows".to_owned(), bidir_rows.into());

    let src_edge_pfx = parse_hs_v4_prefix(&meta.start_src_prefix)?;
    let src_all_pfx = parse_hs_v4_prefix("10.0.0.0/8")?;
    let src_host_pfx = HsIpv4Prefix::new(src_ip, 32).map_err(|e| e.to_string())?;
    let dst_pfx = parse_hs_v4_prefix(&meta.target_dst_prefix)?;
    let port_443 = PortRange::single(443);
    let success_actions = vec![
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::Accepted,
    ];

    let single_headers = HeaderConstraint::any()
        .with_src_ipv4(src_edge_pfx)
        .with_dst_ipv4(dst_pfx)
        .with_ip_protocol(6)
        .with_dst_port(port_443);

    let r1_start = Instant::now();
    let r1_rows = ReachabilityQuestion::new()
        .with_start_location(start.clone())
        .with_headers(single_headers.clone())
        .with_actions(success_actions.clone())
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "reachability_single_src".to_owned(),
        round4(r1_start.elapsed().as_secs_f64()),
    );
    counts.insert("reachability_single_rows".to_owned(), r1_rows.into());

    let rall_start = Instant::now();
    let rall_rows = ReachabilityQuestion::new()
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(src_all_pfx)
                .with_dst_ipv4(dst_pfx)
                .with_ip_protocol(6)
                .with_dst_port(port_443),
        )
        .with_actions(success_actions.clone())
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "reachability_all_sources".to_owned(),
        round4(rall_start.elapsed().as_secs_f64()),
    );
    counts.insert("reachability_all_rows".to_owned(), rall_rows.into());

    let rany_start = Instant::now();
    if let Ok(tbl) = ReachabilityQuestion::new()
        .with_start_location(start.clone())
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(src_host_pfx)
                .with_ip_protocol(6)
                .with_dst_port(port_443),
        )
        .with_actions(success_actions)
        .with_max_bdd_nodes(8_000_000)
        .execute(&dp)
    {
        stages.insert(
            "reachability_any_dst".to_owned(),
            round4(rany_start.elapsed().as_secs_f64()),
        );
        counts.insert("reachability_any_dst_rows".to_owned(), tbl.len().into());
    } else {
        stages.insert("reachability_any_dst".to_owned(), -1.0);
        counts.insert(
            "reachability_any_dst_rows".to_owned(),
            serde_json::Value::String("bdd_limit_8M".to_owned()),
        );
    }

    let mp_start = Instant::now();
    let mp_rows = MultipathConsistencyQuestion::new()
        .with_max_bdd_nodes(8_000_000)
        .execute(&dp)
        .map_err(|e| format!("multipathConsistency: {e}"))?
        .len();
    stages.insert(
        "multipathConsistency".to_owned(),
        round4(mp_start.elapsed().as_secs_f64()),
    );
    counts.insert("multipath_rows".to_owned(), mp_rows.into());

    let srp_start = Instant::now();
    let rp_pfx: IpPrefix = "10.1.0.0/16".parse().map_err(|e| format!("{e}"))?;
    let srp_rows = SearchRoutePoliciesQuestion::new(
        BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::subtree(rp_pfx)),
        RoutePolicyAction::Permit,
    )
    .with_nodes(vec!["spine-01".to_owned()])
    .with_policies(vec!["RM_TO_LEAF".to_owned()])
    .execute(&snapshot)
    .len();
    stages.insert(
        "searchRoutePolicies".to_owned(),
        round4(srp_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_rp_rows".to_owned(), srp_rows.into());

    let crp_start = Instant::now();
    let crp_rows = CompareRoutePoliciesQuestion::new("RM_TO_LEAF", "RM_TO_LEAF_ALT")
        .with_nodes(vec!["spine-01".to_owned()])
        .execute(&snapshot)
        .len();
    stages.insert(
        "compareRoutePolicies".to_owned(),
        round4(crp_start.elapsed().as_secs_f64()),
    );
    counts.insert("compare_rp_rows".to_owned(), crp_rows.into());

    let loops_start = Instant::now();
    let loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "detectLoops".to_owned(),
        round4(loops_start.elapsed().as_secs_f64()),
    );
    counts.insert("loops".to_owned(), loops.into());

    let delta_dir = PathBuf::from(&meta.delta_dir);
    if delta_dir.exists() {
        let diff_start = Instant::now();
        let delta_loaded = snap_loader.load(&delta_dir).map_err(|e| e.to_string())?;
        let mut forked = snapshot;
        for (name, dev) in delta_loaded.snapshot.devices() {
            forked = forked.with_device(name.clone(), dev.clone());
        }
        let cand_dp = Dataplane::from_snapshot(&forked);
        let diff_rows = DifferentialReachabilityQuestion::new()
            .with_start_location(start)
            .with_headers(single_headers)
            .execute(&dp, &cand_dp)
            .map_err(|e| e.to_string())?
            .len();
        stages.insert(
            "differentialReachability_fork".to_owned(),
            round4(diff_start.elapsed().as_secs_f64()),
        );
        counts.insert("diff_reachability_rows".to_owned(), diff_rows.into());
    }

    Ok((round4(t0.elapsed().as_secs_f64()), stages, counts))
}

fn main() -> ExitCode {
    let mut dir = PathBuf::from("/tmp/diverse_scale_500");
    let mut iterations: usize = 1;
    let mut heavy = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iterations" => {
                if let Some(val) = args.next()
                    && let Ok(n) = val.parse::<usize>()
                {
                    iterations = n.max(1);
                }
            }
            "--heavy" => heavy = true,
            other => dir = PathBuf::from(other),
        }
    }

    let mut runs = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let res = if heavy {
            run_heavy_once(&dir)
        } else {
            run_scale_once(&dir)
        };
        match res {
            Ok(run) => runs.push(run),
            Err(err) => {
                eprintln!("benchmark failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let (cold_total_s, cold_stages_s, counts) = runs[0].clone();
    let (warm_p50_total_s, warm_p50_stages_s) = if runs.len() > 1 {
        let warm = &runs[1..];
        let total = round4(median(warm.iter().map(|r| r.0).collect()));
        let mut stage_meds = BTreeMap::new();
        for key in cold_stages_s.keys() {
            let vals: Vec<f64> = warm.iter().filter_map(|r| r.1.get(key).copied()).collect();
            stage_meds.insert(key.clone(), round4(median(vals)));
        }
        (Some(total), Some(stage_meds))
    } else {
        (None, None)
    };

    let report = BenchReport {
        engine: "hier_config_v4_rust",
        iterations,
        cold_total_s,
        cold_stages_s,
        warm_p50_total_s,
        warm_p50_stages_s,
        counts,
    };
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        println!("{json}");
    }
    ExitCode::SUCCESS
}
