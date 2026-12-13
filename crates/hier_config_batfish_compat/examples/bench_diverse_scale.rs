//! Standalone release benchmark for the 500-device 4-vendor diverse scale workload.
//!
//! Exercises 9 stages across a 500-device multi-protocol snapshot (Arista EOS,
//! Cisco NX-OS, Cisco IOS, Juniper Junos):
//! 1. `load_and_lower`
//! 2. `layer3Edges`
//! 3. `dataplane_converge` + `routes`
//! 4. `bgpSessionCompatibility`
//! 5. `ospfSessionCompatibility`
//! 6. `filterLineReachability`
//! 7. `traceroute`
//! 8. `reachability`
//! 9. `detectLoops`

#![forbid(unsafe_code)]

use std::env;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use hier_config_batfish_compat::{BatfishSnapshotLoader, SnapshotLoadConfig};
use hier_config_dataplane::{
    Dataplane, Flow, Ipv4Prefix as HsIpv4Prefix, PortRange, StartLocation, TcpFlags,
};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, DetectLoopsQuestion, EdgeType, EdgesQuestion,
    FilterLineReachabilityQuestion, HeaderConstraint, OspfSessionCompatibilityQuestion,
    ReachabilityQuestion, RoutesQuestion, TracerouteQuestion,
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
    routes: f64,
    bgp_session_compatibility: f64,
    ospf_session_compatibility: f64,
    filter_line_reachability: f64,
    traceroute: f64,
    reachability: f64,
    detect_loops: f64,
}

#[derive(Debug, Serialize)]
struct DiverseCounts {
    devices: usize,
    l3_edges: usize,
    routes: usize,
    bgp_compat: usize,
    ospf_compat: usize,
    shadowed_acl_lines: usize,
    traceroute_rows: usize,
    reachability_rows: usize,
    loops: usize,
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

    let t6 = Instant::now();
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 20, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 30, 1, 10)),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let start = StartLocation::node_vrf("dc-leaf-001", DEFAULT_VRF);
    let traceroute_rows = TracerouteQuestion::new(start.clone(), flow)
        .execute(&dp)
        .len();
    let t_tr = t6.elapsed().as_secs_f64();

    let t7 = Instant::now();
    let dst_prefix = match HsIpv4Prefix::new(Ipv4Addr::new(172, 30, 1, 0), 24) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("prefix error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let port_443 = PortRange::single(443);
    let headers = HeaderConstraint::any()
        .with_dst_ipv4(dst_prefix)
        .with_ip_protocol(6)
        .with_dst_port(port_443);
    let reachability_rows = match ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(headers)
        .execute(&dp)
    {
        Ok(t) => t.len(),
        Err(err) => {
            eprintln!("reachability failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_reach = t7.elapsed().as_secs_f64();

    let t8 = Instant::now();
    let loops = match DetectLoopsQuestion::new().execute(&dp) {
        Ok(t) => t.len(),
        Err(err) => {
            eprintln!("detectLoops failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let t_loops = t8.elapsed().as_secs_f64();

    let total_s = t0.elapsed().as_secs_f64();
    let report = DiverseBenchReport {
        engine: "hier_config_v4_rust",
        total_s: round4(total_s),
        stages_s: DiverseStages {
            load_and_lower: round4(t_load),
            layer3_edges: round4(t_l3),
            dataplane_converge: round4(t_dp),
            routes: round4(t_routes),
            bgp_session_compatibility: round4(t_bgp),
            ospf_session_compatibility: round4(t_ospf),
            filter_line_reachability: round4(t_flr),
            traceroute: round4(t_tr),
            reachability: round4(t_reach),
            detect_loops: round4(t_loops),
        },
        counts: DiverseCounts {
            devices: snapshot.devices().len(),
            l3_edges,
            routes: routes_n,
            bgp_compat,
            ospf_compat,
            shadowed_acl_lines,
            traceroute_rows,
            reachability_rows,
            loops,
        },
    };

    if let Ok(json) = serde_json::to_string_pretty(&report) {
        println!("{json}");
    }
    ExitCode::SUCCESS
}
