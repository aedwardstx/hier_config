//! Standalone release benchmark for the 500-device 4-vendor diverse scale workload.
//!
//! Exercises 14 apples-to-apples stages across a 500-device multi-protocol snapshot
//! (Arista EOS, Cisco NX-OS, Cisco IOS, Juniper Junos):
//! 1. `load_and_lower`
//! 2. `layer3Edges`
//! 3. `dataplane_converge`
//! 4. `routes_spine01` (filtered single-node RIB, isolating convergence from full dump)
//! 5. `routes_all` (all ~347k converged routes)
//! 6. `bgpSessionCompatibility`
//! 7. `ospfSessionCompatibility`
//! 8. `filterLineReachability`
//! 9. `testFilters`
//! 10. `traceroute` (multi-hop cross-vendor `DELIVERED_TO_SUBNET`)
//! 11. `bidirectionalTraceroute`
//! 12. `reachability_single_src` (multi-hop symbolic BDD)
//! 13. `reachability_all_sources` (unconstrained all-500-devices symbolic BDD)
//! 14. `detectLoops`
//! 15. `differentialReachability` (reference vs candidate ACL change)

#![forbid(unsafe_code)]

use std::env;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use hier_config_batfish_compat::{BatfishSnapshotLoader, SnapshotLoadConfig};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, PortRange, StartLocation,
    TcpFlags,
};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, BidirectionalTracerouteQuestion, DetectLoopsQuestion,
    DifferentialReachabilityQuestion, EdgeType, EdgesQuestion, FilterLineReachabilityQuestion,
    HeaderConstraint, OspfSessionCompatibilityQuestion, ReachabilityQuestion, RoutesQuestion,
    TestFiltersQuestion, TracerouteQuestion,
};
use serde::Serialize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Serialize)]
struct DiverseBenchReport {
    engine: &'static str,
    total_s: f64,
    stages_s: DiverseStages,
    counts: DiverseCounts,
}

#[derive(Debug, Serialize)]
struct DiverseStages {
    load_and_lower: f64,
    layer3_edges: f64,
    dataplane_converge: f64,
    routes_spine01: f64,
    routes_all: f64,
    bgp_session_compatibility: f64,
    ospf_session_compatibility: f64,
    filter_line_reachability: f64,
    test_filters: f64,
    traceroute: f64,
    bidirectional_traceroute: f64,
    reachability_single_src: f64,
    reachability_all_sources: f64,
    detect_loops: f64,
    differential_reachability: f64,
}

#[derive(Debug, Serialize)]
struct DiverseCounts {
    devices: usize,
    l3_edges: usize,
    routes_spine01: usize,
    routes: usize,
    bgp_compat: usize,
    ospf_compat: usize,
    shadowed_acl_lines: usize,
    test_filters_rows: usize,
    traceroute_rows: usize,
    traceroute_disp: String,
    traceroute_hops: usize,
    bidir_traceroute_rows: usize,
    reachability_single_rows: usize,
    reachability_all_rows: usize,
    loops: usize,
    diff_reachability_rows: usize,
}

fn round4(secs: f64) -> f64 {
    (secs * 10_000.0).round() / 10_000.0
}

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    let dir = env::args()
        .nth(1)
        .map_or_else(|| PathBuf::from("/tmp/diverse_scale_500"), PathBuf::from);

    let t0 = Instant::now();
    let snapshot_loader = BatfishSnapshotLoader::with_config(
        SnapshotLoadConfig::new()
            .with_max_files(10_000)
            .with_max_total_bytes(256 * 1024 * 1024),
    );
    let loaded = match snapshot_loader.load(&dir) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to load {}: {err}", dir.display());
            return ExitCode::FAILURE;
        }
    };
    let snapshot = loaded.snapshot;
    let t_load = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let l3_edges = EdgesQuestion::new(EdgeType::Layer3)
        .execute(&snapshot)
        .len();
    let t_l3 = t1.elapsed().as_secs_f64();

    let t_dp0 = Instant::now();
    let dp = Dataplane::from_snapshot(&snapshot);
    let t_dp = t_dp0.elapsed().as_secs_f64();

    let spine_routes_start = Instant::now();
    let routes_spine01 = RoutesQuestion::new()
        .with_nodes(vec!["spine-01".to_owned()])
        .execute(&dp)
        .len();
    let t_routes_spine01 = spine_routes_start.elapsed().as_secs_f64();

    let t2 = Instant::now();
    let routes_n = RoutesQuestion::new().execute(&dp).len();
    let t_routes = t2.elapsed().as_secs_f64();

    let t3 = Instant::now();
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp).len();
    let t_bgp = t3.elapsed().as_secs_f64();

    let t4 = Instant::now();
    let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(&dp).len();
    let t_ospf = t4.elapsed().as_secs_f64();

    let t5 = Instant::now();
    let shadowed_acl_lines = match FilterLineReachabilityQuestion::new().execute(&snapshot) {
        Ok(t) => t.len(),
        Err(err) => {
            eprintln!("filterLineReachability failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_flr = t5.elapsed().as_secs_f64();

    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 252, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 24, 240, 10)),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };

    let filter_test_start = Instant::now();
    let test_filters_rows = TestFiltersQuestion::new(flow).execute(&snapshot).len();
    let t_test_filters = filter_test_start.elapsed().as_secs_f64();

    let t6 = Instant::now();
    let start = StartLocation::node_vrf("edge-001", DEFAULT_VRF);
    let traces = dp.traceroute(&start, flow);
    let traceroute_rows = TracerouteQuestion::new(start.clone(), flow)
        .execute(&dp)
        .len();
    let traceroute_disp = traces
        .first()
        .map_or_else(|| "none".to_owned(), |t| format!("{:?}", t.disposition));
    let traceroute_hops = traces.first().map_or(0, |t| t.hops.len());
    let t_tr = t6.elapsed().as_secs_f64();

    let t_bi = Instant::now();
    let bidir_traceroute_rows = BidirectionalTracerouteQuestion::new(start.clone(), flow)
        .execute(&dp)
        .len();
    let t_bidir = t_bi.elapsed().as_secs_f64();

    let Ok(src_edge_prefix) = HsIpv4Prefix::new(Ipv4Addr::new(10, 252, 0, 0), 16) else {
        return ExitCode::FAILURE;
    };
    let Ok(src_all_prefix) = HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
        return ExitCode::FAILURE;
    };
    let Ok(dst_prefix) = HsIpv4Prefix::new(Ipv4Addr::new(172, 24, 240, 0), 24) else {
        return ExitCode::FAILURE;
    };
    let port_443 = PortRange::single(443);
    let success_actions = vec![
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::Accepted,
    ];

    let t7 = Instant::now();
    let single_headers = HeaderConstraint::any()
        .with_src_ipv4(src_edge_prefix)
        .with_dst_ipv4(dst_prefix)
        .with_ip_protocol(6)
        .with_dst_port(port_443);
    let reachability_single_rows = match ReachabilityQuestion::new()
        .with_start_location(start.clone())
        .with_headers(single_headers.clone())
        .with_actions(success_actions.clone())
        .execute(&dp)
    {
        Ok(t) => t.len(),
        Err(err) => {
            eprintln!("reachability_single_src failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_reach_single = t7.elapsed().as_secs_f64();

    let t7b = Instant::now();
    let all_headers = HeaderConstraint::any()
        .with_src_ipv4(src_all_prefix)
        .with_dst_ipv4(dst_prefix)
        .with_ip_protocol(6)
        .with_dst_port(port_443);
    let reachability_all_rows = match ReachabilityQuestion::new()
        .with_headers(all_headers)
        .with_actions(success_actions)
        .execute(&dp)
    {
        Ok(t) => t.len(),
        Err(err) => {
            eprintln!("reachability_all_sources failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_reach_all = t7b.elapsed().as_secs_f64();

    let t8 = Instant::now();
    let loops = match DetectLoopsQuestion::new().execute(&dp) {
        Ok(t) => t.len(),
        Err(err) => {
            eprintln!("detectLoops failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_loops = t8.elapsed().as_secs_f64();

    let cand_name = format!(
        "{}_candidate",
        dir.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("diverse_scale_500")
    );
    let cand_dir = dir.with_file_name(cand_name);
    let mut t_diff = 0.0;
    let mut diff_reachability_rows = 0;
    if cand_dir.exists() {
        let t9 = Instant::now();
        let Ok(cand_loaded) = snapshot_loader.load(&cand_dir) else {
            eprintln!("failed to load candidate {}", cand_dir.display());
            return ExitCode::FAILURE;
        };
        let cand_dp = Dataplane::from_snapshot(&cand_loaded.snapshot);
        diff_reachability_rows = match DifferentialReachabilityQuestion::new()
            .with_start_location(start)
            .with_headers(single_headers)
            .execute(&dp, &cand_dp)
        {
            Ok(t) => t.len(),
            Err(err) => {
                eprintln!("differentialReachability failed: {err}");
                return ExitCode::FAILURE;
            }
        };
        t_diff = t9.elapsed().as_secs_f64();
    }

    let total_s = t0.elapsed().as_secs_f64();
    let report = DiverseBenchReport {
        engine: "hier_config_v4_rust",
        total_s: round4(total_s),
        stages_s: DiverseStages {
            load_and_lower: round4(t_load),
            layer3_edges: round4(t_l3),
            dataplane_converge: round4(t_dp),
            routes_spine01: round4(t_routes_spine01),
            routes_all: round4(t_routes),
            bgp_session_compatibility: round4(t_bgp),
            ospf_session_compatibility: round4(t_ospf),
            filter_line_reachability: round4(t_flr),
            test_filters: round4(t_test_filters),
            traceroute: round4(t_tr),
            bidirectional_traceroute: round4(t_bidir),
            reachability_single_src: round4(t_reach_single),
            reachability_all_sources: round4(t_reach_all),
            detect_loops: round4(t_loops),
            differential_reachability: round4(t_diff),
        },
        counts: DiverseCounts {
            devices: snapshot.devices().len(),
            l3_edges,
            routes_spine01,
            routes: routes_n,
            bgp_compat,
            ospf_compat,
            shadowed_acl_lines,
            test_filters_rows,
            traceroute_rows,
            traceroute_disp,
            traceroute_hops,
            bidir_traceroute_rows,
            reachability_single_rows,
            reachability_all_rows,
            loops,
            diff_reachability_rows,
        },
    };

    if let Ok(json) = serde_json::to_string_pretty(&report) {
        println!("{json}");
    }
    ExitCode::SUCCESS
}
