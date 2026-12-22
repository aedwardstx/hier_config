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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use hier_config_batfish_compat::{BatfishSnapshotLoader, SnapshotLoadConfig};
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::{
    AclAction, AclLine, AclStore, BgpOrigin, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix as IrIpv4Prefix, Ipv6Prefix as IrIpv6Prefix, NatDirection, NetworkObjectGroup,
    NeutralConfig, PortRange as IrPortRange, RoutePolicyAction, ServiceObjectEntry,
    ServiceObjectGroup,
};
use hier_config_minesweeper::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, CompareFiltersQuestion, CompareRoutePoliciesQuestion,
    DetectLoopsQuestion, MultipathConsistencyQuestion, NatRulesQuestion,
    OspfSessionCompatibilityQuestion, SearchRoutePoliciesQuestion, VrrpHsrpPropertiesQuestion,
    ZonePoliciesQuestion,
};
use hier_config_questions_core::{
    BidirectionalTracerouteQuestion, DifferentialReachabilityQuestion, EdgeType, EdgesQuestion,
    FilterLineReachabilityQuestion, HeaderConstraint, ReachabilityQuestion, RoutesQuestion,
    SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UnusedStructuresQuestion,
};
use hier_config_route_arena::{BgpPathAttrs, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig};
use hier_config_symbolic::{
    FddArena, Flow, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, PortRange, TcpFlags,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const BDD_LIMIT: usize = 8_000_000;

#[derive(Debug, Deserialize)]
struct SnapshotMeta {
    target_dst_prefix: String,
    target_dst_ip: String,
    #[serde(default)]
    target_dst_ipv6_prefix: Option<String>,
    #[serde(default)]
    target_dst_ipv6: Option<String>,
    start_edge: String,
    start_src_ip: String,
    start_src_prefix: String,
    #[serde(default)]
    start_src_ipv6: Option<String>,
    #[serde(default)]
    start_src_ipv6_prefix: Option<String>,
    #[serde(default)]
    delta_dir: String,
    #[serde(default)]
    policy_node: Option<String>,
    #[serde(default)]
    policy_name: Option<String>,
    #[serde(default)]
    policy_alt: Option<String>,
    #[serde(default)]
    policy_prefix: Option<String>,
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

struct Recorder {
    t0: Instant,
    stages: BTreeMap<String, f64>,
    counts: BTreeMap<String, serde_json::Value>,
}

impl Recorder {
    fn new() -> Self {
        Self {
            t0: Instant::now(),
            stages: BTreeMap::new(),
            counts: BTreeMap::new(),
        }
    }

    fn count(&mut self, key: &str, val: impl Into<serde_json::Value>) {
        self.counts.insert(key.to_owned(), val.into());
    }

    fn time<T>(&mut self, stage: &str, f: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let out = f();
        self.stages
            .insert(stage.to_owned(), round6(start.elapsed().as_secs_f64()));
        out
    }

    fn try_time<T>(
        &mut self,
        stage: &str,
        f: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let start = Instant::now();
        let out = f()?;
        self.stages
            .insert(stage.to_owned(), round6(start.elapsed().as_secs_f64()));
        Ok(out)
    }

    fn time_count(&mut self, stage: &str, count_key: &str, f: impl FnOnce() -> usize) -> usize {
        let n = self.time(stage, f);
        self.count(count_key, n);
        n
    }

    fn try_time_count(
        &mut self,
        stage: &str,
        count_key: &str,
        f: impl FnOnce() -> Result<usize, String>,
    ) -> Result<usize, String> {
        let n = self.try_time(stage, f)?;
        self.count(count_key, n);
        Ok(n)
    }

    fn finish(self) -> RunOutcome {
        (
            round6(self.t0.elapsed().as_secs_f64()),
            self.stages,
            self.counts,
        )
    }
}

fn round6(secs: f64) -> f64 {
    (secs * 1_000_000.0).round() / 1_000_000.0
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

const fn tcp_443_flow(src_ip: IpAddr, dst_ip: IpAddr) -> Flow {
    Flow {
        src_ip,
        dst_ip,
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

fn success_dispositions() -> Vec<FlowDisposition> {
    vec![
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::Accepted,
    ]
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
        target_dst_ipv6_prefix: None,
        target_dst_ipv6: None,
        start_edge: "edge-0001".to_owned(),
        start_src_ip: "10.252.0.2".to_owned(),
        start_src_prefix: "10.252.0.0/16".to_owned(),
        start_src_ipv6: None,
        start_src_ipv6_prefix: None,
        delta_dir: dir
            .with_file_name(format!("{stem}_delta"))
            .to_string_lossy()
            .into_owned(),
        policy_node: None,
        policy_name: None,
        policy_alt: None,
        policy_prefix: None,
    }
}

const fn make_loader() -> BatfishSnapshotLoader {
    BatfishSnapshotLoader::with_config(
        SnapshotLoadConfig::new()
            .with_max_files(20_000)
            .with_max_total_bytes(512 * 1024 * 1024),
    )
}

fn load_snapshot(
    rec: &mut Recorder,
    loader: &BatfishSnapshotLoader,
    dir: &Path,
) -> Result<Arc<NetworkSnapshot>, String> {
    let snap = rec.try_time("load_and_lower", || {
        loader.load(dir).map_err(|e| e.to_string())
    })?;
    let snapshot = Arc::new(snap.snapshot);
    rec.count("devices", snapshot.devices().len());
    Ok(snapshot)
}

fn record_filter_and_structure_stages(
    rec: &mut Recorder,
    snapshot: &NetworkSnapshot,
    flow: Flow,
    src_prefix: &str,
    label: &str,
) -> Result<(), String> {
    rec.try_time_count("filterLineReachability", "shadowed_acl_lines", || {
        FilterLineReachabilityQuestion::new()
            .with_max_bdd_nodes(BDD_LIMIT)
            .execute(snapshot)
            .map(|t| t.len())
            .map_err(|e| format!("{label} filterLineReachability: {e}"))
    })?;
    rec.time_count("testFilters", "test_filters_rows", || {
        TestFiltersQuestion::new(flow).execute(snapshot).len()
    });
    rec.try_time_count("searchFilters", "search_filters_rows", || {
        SearchFiltersQuestion::new(AclAction::Permit)
            .with_headers(
                HeaderConstraint::any()
                    .with_src_ipv4(parse_hs_v4_prefix(src_prefix)?)
                    .with_ip_protocol(6)
                    .with_dst_port(PortRange::single(443)),
            )
            .with_max_bdd_nodes(BDD_LIMIT)
            .execute(snapshot)
            .map(|t| t.len())
            .map_err(|e| format!("{label} searchFilters: {e}"))
    })?;
    rec.time_count("unusedStructures", "unused_structures_rows", || {
        UnusedStructuresQuestion::new().execute(snapshot).len()
    });
    rec.time_count("undefinedReferences", "undefined_references_rows", || {
        UndefinedReferencesQuestion::new().execute(snapshot).len()
    });
    Ok(())
}

fn record_route_policy_stages(
    rec: &mut Recorder,
    snapshot: &NetworkSnapshot,
    nodes: Vec<String>,
    policy_name: &str,
    policy_alt: &str,
    prefix_str: &str,
) -> Result<(), String> {
    rec.try_time_count("searchRoutePolicies", "search_rp_rows", || {
        let pfx: IpPrefix = prefix_str.parse().map_err(|e| format!("{e}"))?;
        Ok(SearchRoutePoliciesQuestion::new(
            BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::subtree(pfx)),
            RoutePolicyAction::Permit,
        )
        .with_nodes(nodes.clone())
        .with_policies(vec![policy_name.to_owned()])
        .execute(snapshot)
        .len())
    })?;
    rec.time_count("compareRoutePolicies", "compare_rp_rows", || {
        CompareRoutePoliciesQuestion::new(policy_name, policy_alt)
            .with_nodes(nodes)
            .execute(snapshot)
            .len()
    });
    Ok(())
}

fn record_traceroute(
    rec: &mut Recorder,
    dp: &Dataplane,
    start: &StartLocation,
    flow: Flow,
    stage: &str,
    disp_key: &str,
    hops_key: &str,
) {
    let traces = rec.time(stage, || {
        let traces = dp.traceroute(start, flow);
        let _ = TracerouteQuestion::new(start.clone(), flow)
            .execute(dp)
            .len();
        traces
    });
    rec.count(
        disp_key,
        traces
            .first()
            .map_or_else(|| "none".to_owned(), |t| format!("{:?}", t.disposition)),
    );
    rec.count(hops_key, traces.first().map_or(0, |t| t.hops.len()));
}

#[allow(clippy::too_many_arguments)]
fn record_reachability_v4(
    rec: &mut Recorder,
    dp: &Dataplane,
    stage: &str,
    count_key: &str,
    start_loc: Option<StartLocation>,
    src_pfx: HsIpv4Prefix,
    dst_pfx: Option<HsIpv4Prefix>,
    err_label: &str,
) -> Result<(), String> {
    rec.try_time_count(stage, count_key, || {
        let mut hdr = HeaderConstraint::any()
            .with_src_ipv4(src_pfx)
            .with_ip_protocol(6)
            .with_dst_port(PortRange::single(443));
        if let Some(dst) = dst_pfx {
            hdr = hdr.with_dst_ipv4(dst);
        }
        let mut q = ReachabilityQuestion::new()
            .with_headers(hdr)
            .with_actions(success_dispositions());
        if let Some(loc) = start_loc {
            q = q.with_start_location(loc);
        }
        q.execute(dp)
            .map(|t| t.len())
            .map_err(|e| format!("{err_label}: {e}"))
    })?;
    Ok(())
}

fn load_and_converge(
    rec: &mut Recorder,
    loader: &BatfishSnapshotLoader,
    dir: &Path,
) -> Result<(Arc<NetworkSnapshot>, Dataplane), String> {
    let snapshot = load_snapshot(rec, loader, dir)?;
    let dp = rec.time("dataplane_converge", || {
        let topology = Arc::new(snapshot.synthesize());
        Dataplane::from_snapshot_arc_with_topology(Arc::clone(&snapshot), topology, false)
    });
    Ok((snapshot, dp))
}

fn run_archetype_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut rec = Recorder::new();
    let meta = load_meta(dir);
    let (snapshot, dp) = load_and_converge(&mut rec, &make_loader(), dir)?;
    let mem = dp.memory_stats();
    rec.count(
        "steady_route_bytes",
        mem.packed_route_bytes + mem.arena_bytes,
    );
    rec.time_count("routes", "routes", || {
        RoutesQuestion::new().execute(&dp).len()
    });
    rec.time_count("bgpSessionCompatibility", "bgp_compat", || {
        BgpSessionCompatibilityQuestion::new().execute(&dp).len()
    });

    let src_ip: Ipv4Addr = meta.start_src_ip.parse().map_err(|e| format!("{e}"))?;
    let dst_ip: Ipv4Addr = meta.target_dst_ip.parse().map_err(|e| format!("{e}"))?;
    let flow = tcp_443_flow(IpAddr::V4(src_ip), IpAddr::V4(dst_ip));
    record_filter_and_structure_stages(
        &mut rec,
        &snapshot,
        flow,
        &meta.start_src_prefix,
        "archetype",
    )?;
    let start = StartLocation::node_vrf(&meta.start_edge, DEFAULT_VRF);
    record_reachability_v4(
        &mut rec,
        &dp,
        "reachability",
        "reachability_rows",
        Some(start.clone()),
        parse_hs_v4_prefix(&meta.start_src_prefix)?,
        Some(parse_hs_v4_prefix(&meta.target_dst_prefix)?),
        "archetype reachability",
    )?;

    if let (Some(p_node), Some(p_name), Some(p_alt), Some(p_pfx)) = (
        meta.policy_node.as_deref(),
        meta.policy_name.as_deref(),
        meta.policy_alt.as_deref(),
        meta.policy_prefix.as_deref(),
    ) {
        let stem = p_node.rsplit_once('-').map_or(p_node, |(s, _)| s);
        let mut nodes: Vec<String> = snapshot
            .devices()
            .keys()
            .filter(|name| name.starts_with(stem))
            .cloned()
            .collect();
        if nodes.is_empty() {
            nodes.push(p_node.to_owned());
        }
        record_route_policy_stages(&mut rec, &snapshot, nodes, p_name, p_alt, p_pfx)?;
    }

    rec.time_count("natRules_dnat", "dnat_rows", || {
        NatRulesQuestion::new()
            .with_direction(NatDirection::Destination)
            .execute(&snapshot)
            .len()
    });
    rec.time_count("zonePolicies", "zone_policy_rows", || {
        ZonePoliciesQuestion::new().execute(&snapshot).len()
    });
    rec.time_count("vrrpHsrpProperties", "fhrp_rows", || {
        VrrpHsrpPropertiesQuestion::new().execute(&dp).len()
    });
    rec.time_count("bidirectionalTraceroute", "bidir_traceroute_rows", || {
        BidirectionalTracerouteQuestion::new(start, flow)
            .execute(&dp)
            .len()
    });
    rec.try_time_count("multipathConsistency", "multipath_rows", || {
        MultipathConsistencyQuestion::new()
            .with_max_bdd_nodes(BDD_LIMIT)
            .execute(&dp)
            .map(|t| t.len())
            .map_err(|e| format!("archetype multipathConsistency: {e}"))
    })?;
    rec.try_time_count("detectLoops", "loops", || {
        DetectLoopsQuestion::new()
            .execute(&dp)
            .map(|t| t.len())
            .map_err(|e| e.to_string())
    })?;
    Ok(rec.finish())
}

fn run_heavy_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut rec = Recorder::new();
    let (snapshot, dp) = load_and_converge(&mut rec, &make_loader(), dir)?;
    rec.time_count("routes", "routes", || {
        RoutesQuestion::new().execute(&dp).len()
    });
    let flow = tcp_443_flow(
        IpAddr::V4(Ipv4Addr::new(10, 1, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(172, 30, 16, 10)),
    );
    record_filter_and_structure_stages(&mut rec, &snapshot, flow, "10.1.0.0/16", "heavy")?;
    record_reachability_v4(
        &mut rec,
        &dp,
        "reachability",
        "reachability_rows",
        Some(StartLocation::node_vrf("heavy-edge-01", DEFAULT_VRF)),
        parse_hs_v4_prefix("10.1.0.0/16")?,
        Some(parse_hs_v4_prefix("172.30.16.0/24")?),
        "heavy reachability",
    )?;
    record_route_policy_stages(
        &mut rec,
        &snapshot,
        vec!["heavy-spine-01".to_owned()],
        "RM_ENT_POLICY",
        "RM_ENT_POLICY_ALT",
        "10.2.0.0/16",
    )?;
    rec.try_time_count("multipathConsistency", "multipath_rows", || {
        MultipathConsistencyQuestion::new()
            .execute(&dp)
            .map(|t| t.len())
            .map_err(|e| e.to_string())
    })?;
    Ok(rec.finish())
}

#[allow(clippy::too_many_lines)]
fn run_scale_once(
    dir: &Path,
    stop_after: Option<&str>,
    lazy_fibs: bool,
) -> Result<RunOutcome, String> {
    let mut rec = Recorder::new();
    let meta = load_meta(dir);
    let snap_loader = make_loader();
    let snapshot = load_snapshot(&mut rec, &snap_loader, dir)?;
    if stop_after == Some("load_and_lower") {
        return Ok(rec.finish());
    }

    let topology = rec.time("layer3Edges", || {
        let topo = Arc::new(snapshot.synthesize());
        let edges = EdgesQuestion::new(EdgeType::Layer3)
            .execute_with_topology(&snapshot, &topo)
            .len();
        (topo, edges)
    });
    let (topology, l3_edges) = topology;
    rec.count("l3_edges", l3_edges);

    let dp = rec.time("dataplane_converge", || {
        Dataplane::from_snapshot_arc_with_topology(Arc::clone(&snapshot), topology, lazy_fibs)
    });
    let mem = dp.memory_stats();
    rec.count(
        "steady_route_bytes",
        mem.packed_route_bytes + mem.arena_bytes,
    );
    rec.count("packed_route_bytes", mem.packed_route_bytes);
    rec.count("route_arena_bytes", mem.arena_bytes);
    if stop_after == Some("dataplane_converge") {
        return Ok(rec.finish());
    }

    let (routes_spine01, mut exercised_rows) = rec.time("routes_spine01", || {
        let tbl = RoutesQuestion::new()
            .with_nodes(vec!["spine-01".to_owned()])
            .execute(&dp);
        let len = tbl.len();
        let exercised = (&tbl)
            .into_iter()
            .filter(|r| r.get("network").is_some())
            .count();
        (len, exercised)
    });
    rec.count("routes_spine01", routes_spine01);

    let routes_tbl = rec.time("routes_all", || {
        let tbl = RoutesQuestion::new().execute(&dp);
        let n = tbl.len();
        if n > 0 {
            let stride = (n / n.min(256)).max(1);
            for idx in (0..n).step_by(stride) {
                if tbl.row_at(idx).is_some() {
                    exercised_rows += 1;
                }
            }
        }
        tbl
    });
    rec.count("routes", routes_tbl.len());
    if snapshot.devices().len() <= 500 {
        rec.time_count(
            "routes_all_materialized",
            "routes_all_materialized_rows",
            || {
                (&routes_tbl)
                    .into_iter()
                    .filter(|r| r.get("network").is_some())
                    .count()
            },
        );
    }
    rec.count("exercised_route_rows", exercised_rows);

    let (v4_fib, v6_fib) =
        dp.fibs()
            .values()
            .flat_map(BTreeMap::values)
            .fold((0usize, 0usize), |(v4, v6), fib| {
                (
                    v4 + fib.relative_fib().v4_entry_count()
                        + fib.local_v4_overlay_entries().count(),
                    v6 + fib.relative_fib().v6_entry_count()
                        + fib.local_v6_overlay_entries().count(),
                )
            });
    rec.count("ipv4_fib_entries", v4_fib);
    rec.count("ipv6_fib_entries", v6_fib);
    if stop_after == Some("routes_all") {
        return Ok(rec.finish());
    }

    rec.time_count("bgpSessionCompatibility", "bgp_compat", || {
        BgpSessionCompatibilityQuestion::new().execute(&dp).len()
    });
    rec.time_count("ospfSessionCompatibility", "ospf_compat", || {
        OspfSessionCompatibilityQuestion::new().execute(&dp).len()
    });

    let src_ip: Ipv4Addr = meta.start_src_ip.parse().map_err(|e| format!("{e}"))?;
    let dst_ip: Ipv4Addr = meta.target_dst_ip.parse().map_err(|e| format!("{e}"))?;
    let flow = tcp_443_flow(IpAddr::V4(src_ip), IpAddr::V4(dst_ip));
    record_filter_and_structure_stages(&mut rec, &snapshot, flow, &meta.start_src_prefix, "scale")?;

    let start = StartLocation::node_vrf(&meta.start_edge, DEFAULT_VRF);
    record_traceroute(
        &mut rec,
        &dp,
        &start,
        flow,
        "traceroute",
        "traceroute_disp",
        "traceroute_hops",
    );
    rec.time_count("bidirectionalTraceroute", "bidir_traceroute_rows", || {
        BidirectionalTracerouteQuestion::new(start.clone(), flow)
            .execute(&dp)
            .len()
    });

    let src_edge_pfx = parse_hs_v4_prefix(&meta.start_src_prefix)?;
    let src_all_pfx = parse_hs_v4_prefix("10.0.0.0/8")?;
    let src_host_pfx = HsIpv4Prefix::new(src_ip, 32).map_err(|e| e.to_string())?;
    let dst_pfx = parse_hs_v4_prefix(&meta.target_dst_prefix)?;
    let port_443 = PortRange::single(443);
    let single_headers = HeaderConstraint::any()
        .with_src_ipv4(src_edge_pfx)
        .with_dst_ipv4(dst_pfx)
        .with_ip_protocol(6)
        .with_dst_port(port_443);

    record_reachability_v4(
        &mut rec,
        &dp,
        "reachability_single_src",
        "reachability_single_rows",
        Some(start.clone()),
        src_edge_pfx,
        Some(dst_pfx),
        "reachability_all_sources",
    )?;
    record_reachability_v4(
        &mut rec,
        &dp,
        "reachability_all_sources",
        "reachability_all_rows",
        None,
        src_all_pfx,
        Some(dst_pfx),
        "reachability_all_sources",
    )?;

    let rany_start = Instant::now();
    if let Ok(tbl) = ReachabilityQuestion::new()
        .with_start_location(start.clone())
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(src_host_pfx)
                .with_ip_protocol(6)
                .with_dst_port(port_443),
        )
        .with_actions(success_dispositions())
        .with_max_bdd_nodes(BDD_LIMIT)
        .execute(&dp)
    {
        rec.stages.insert(
            "reachability_any_dst".to_owned(),
            round6(rany_start.elapsed().as_secs_f64()),
        );
        rec.count("reachability_any_dst_rows", tbl.len());
    } else {
        rec.stages.insert("reachability_any_dst".to_owned(), -1.0);
        rec.count("reachability_any_dst_rows", "bdd_limit_8M");
    }

    if let (Some(src_v6_s), Some(dst_v6_s), Some(src_v6_pfx_s), Some(dst_v6_pfx_s)) = (
        meta.start_src_ipv6.as_deref(),
        meta.target_dst_ipv6.as_deref(),
        meta.start_src_ipv6_prefix.as_deref(),
        meta.target_dst_ipv6_prefix.as_deref(),
    ) {
        let flow_v6 = tcp_443_flow(
            IpAddr::V6(src_v6_s.parse::<Ipv6Addr>().map_err(|e| format!("{e}"))?),
            IpAddr::V6(dst_v6_s.parse::<Ipv6Addr>().map_err(|e| format!("{e}"))?),
        );
        record_traceroute(
            &mut rec,
            &dp,
            &start,
            flow_v6,
            "traceroute_v6",
            "traceroute_v6_disp",
            "traceroute_v6_hops",
        );
        let src_v6_ir: IrIpv6Prefix = src_v6_pfx_s.parse().map_err(|e| format!("{e}"))?;
        let dst_v6_ir: IrIpv6Prefix = dst_v6_pfx_s.parse().map_err(|e| format!("{e}"))?;
        let src_v6_hs = HsIpv6Prefix::new(src_v6_ir.addr(), src_v6_ir.prefix_len())
            .map_err(|e| e.to_string())?;
        let dst_v6_hs = HsIpv6Prefix::new(dst_v6_ir.addr(), dst_v6_ir.prefix_len())
            .map_err(|e| e.to_string())?;
        rec.try_time_count("reachability_v6", "reachability_v6_rows", || {
            ReachabilityQuestion::new()
                .with_start_location(start.clone())
                .with_headers(
                    HeaderConstraint::any()
                        .with_src_ipv6(src_v6_hs)
                        .with_dst_ipv6(dst_v6_hs)
                        .with_ip_protocol(6)
                        .with_dst_port(port_443),
                )
                .with_actions(success_dispositions())
                .execute(&dp)
                .map(|t| t.len())
                .map_err(|e| format!("reachability_v6: {e}"))
        })?;
    }

    rec.try_time_count("multipathConsistency", "multipath_rows", || {
        MultipathConsistencyQuestion::new()
            .with_max_bdd_nodes(BDD_LIMIT)
            .execute(&dp)
            .map(|t| t.len())
            .map_err(|e| format!("multipathConsistency: {e}"))
    })?;
    record_route_policy_stages(
        &mut rec,
        &snapshot,
        vec!["spine-01".to_owned()],
        "RM_TO_LEAF",
        "RM_TO_LEAF_ALT",
        "10.1.0.0/16",
    )?;
    rec.try_time_count("detectLoops", "loops", || {
        DetectLoopsQuestion::new()
            .execute(&dp)
            .map(|t| t.len())
            .map_err(|e| format!("detectLoops: {e}"))
    })?;

    let delta_dir = PathBuf::from(&meta.delta_dir);
    if delta_dir.exists() {
        let (delta_loaded, forked) = rec.try_time("differentialReachability_fork", || {
            let delta_loaded = snap_loader.load(&delta_dir).map_err(|e| e.to_string())?;
            let mut forked = (*snapshot).clone();
            for (name, dev) in delta_loaded.snapshot.devices() {
                forked = forked.with_device(name.clone(), dev.clone());
            }
            let cand_dp = dp.fork_with_snapshot(&forked);
            let diff_rows = DifferentialReachabilityQuestion::new()
                .with_start_location(start.clone())
                .with_headers(single_headers)
                .execute(&dp, &cand_dp)
                .map_err(|e| format!("differentialReachability_fork: {e}"))?
                .len();
            Ok((delta_loaded, (forked, diff_rows)))
        })?;
        let (forked, diff_rows) = forked;
        rec.count("diff_reachability_rows", diff_rows);

        rec.try_time_count("compareFilters_fork", "compare_filters_rows", || {
            let delta_nodes: Vec<String> =
                delta_loaded.snapshot.devices().keys().cloned().collect();
            CompareFiltersQuestion::new()
                .with_nodes(delta_nodes)
                .with_max_bdd_nodes(BDD_LIMIT)
                .execute_differential(&forked, &snapshot)
                .map(|t| t.len())
                .map_err(|e| format!("compareFilters_fork: {e}"))
        })?;
    }

    if snapshot.devices().len() == 500 && !lazy_fibs {
        run_concurrent_read_bench(&dp, &snapshot, &start, flow, &mut rec);
    }

    Ok(rec.finish())
}

fn run_concurrent_read_bench(
    dp: &Dataplane,
    snapshot: &NetworkSnapshot,
    start: &StartLocation,
    flow: Flow,
    rec: &mut Recorder,
) {
    const TOTAL_QUERIES: usize = 1_000;
    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 8);
    let per_thread = TOTAL_QUERIES / threads;
    let conc_start = Instant::now();
    let mut latencies_us: Vec<u64> = std::thread::scope(|scope| {
        #[allow(clippy::needless_collect)]
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let count = if tid + 1 == threads {
                    TOTAL_QUERIES - per_thread * (threads - 1)
                } else {
                    per_thread
                };
                scope.spawn(move || {
                    (0..count)
                        .map(|i| {
                            let q0 = Instant::now();
                            match (tid + i) % 3 {
                                0 => {
                                    let _ = dp.traceroute(start, flow).len();
                                }
                                1 => {
                                    let _ = TestFiltersQuestion::new(flow)
                                        .with_nodes(vec!["dc-leaf-0001".to_owned()])
                                        .execute(snapshot)
                                        .len();
                                }
                                _ => {
                                    let _ = RoutesQuestion::new()
                                        .with_nodes(vec!["spine-01".to_owned()])
                                        .execute(dp)
                                        .len();
                                }
                            }
                            u64::try_from(q0.elapsed().as_micros()).unwrap_or(u64::MAX)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .flatten()
            .collect()
    });
    let elapsed = conc_start.elapsed();
    latencies_us.sort_unstable();
    let p99_idx = ((latencies_us.len() * 99) / 100).min(latencies_us.len().saturating_sub(1));
    let p99_us = latencies_us.get(p99_idx).copied().unwrap_or(0);
    let qps = u64::try_from((TOTAL_QUERIES as u128 * 1_000_000) / elapsed.as_micros().max(1))
        .unwrap_or(u64::MAX);
    rec.stages
        .insert("concurrent_1000q".to_owned(), round6(elapsed.as_secs_f64()));
    rec.count("concurrent_qps", qps);
    rec.count("concurrent_p99_us", p99_us);
    rec.count("concurrent_threads", threads);
}

fn mixed_dfz_prefix(k: usize) -> Result<IpPrefix, String> {
    let k32 = u32::try_from(k).unwrap_or(0);
    let hi = u16::try_from((k >> 16) & 0xFFFF).unwrap_or(0);
    let lo = u16::try_from(k & 0xFFFF).unwrap_or(0);
    let v4 = |bits: u32, len: u8| {
        IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), len)
            .map(IpPrefix::V4)
            .map_err(|e| e.to_string())
    };
    let v6 = |seg1: u16, host: u16, len: u8| {
        IrIpv6Prefix::new(Ipv6Addr::new(0x2001, seg1, hi, lo, 0, 0, 0, host), len)
            .map(IpPrefix::V6)
            .map_err(|e| e.to_string())
    };
    match k % 15 {
        0 => {
            let a = u8::try_from(11 + (k % 100)).unwrap_or(11);
            v4((u32::from(a) << 24) | ((k32 & 0xFF) << 16), 16)
        }
        1 | 2 => v4(0x0A00_0000u32.wrapping_add(k32.wrapping_shl(12)), 20),
        3 | 4 => v4(0xAC10_0000u32.wrapping_add(k32.wrapping_shl(10)), 22),
        5..=8 => v4(0x6440_0000u32.wrapping_add(k32.wrapping_shl(8)), 24),
        9 => v4(0xC612_0000u32.wrapping_add(k32.wrapping_shl(6)), 26),
        10 => v4(0xC633_6400u32.wrapping_add(k32.wrapping_shl(4)), 28),
        11 => v4(0xCB00_7100u32.wrapping_add(k32), 32),
        12 => v6(0x0db8, 0, 48),
        13 => v6(0x0db9, 0, 64),
        _ => v6(0x0dba, 1, 128),
    }
}

fn bmp_peer_ip(p: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        198,
        51,
        u8::try_from(p / 250).unwrap_or(0),
        u8::try_from((p % 250) + 1).unwrap_or(1),
    ))
}

fn run_bmp_scale_once(peers: usize, prefixes_per_peer: usize) -> Result<RunOutcome, String> {
    let mut rec = Recorder::new();
    let mut ingestor = BmpFeedIngestor::new(BmpStoreConfig {
        max_bmp_routes: peers.saturating_mul(prefixes_per_peer).max(1),
        page_capacity: 65_536,
        allow_multipath: true,
    });

    let attr_templates: Vec<BgpPathAttrs> = (0..25_000u32)
        .map(|i| {
            let as_path: Vec<u32> = (0..(2 + (i % 7) as usize))
                .map(|hop| 65_000 + ((i + u32::try_from(hop).unwrap_or(0) * 17) % 5000))
                .collect();
            let communities = vec![
                (65_000u64 << 16) | u64::from(100 + (i % 500)),
                (65_100u64 << 16) | u64::from(200 + ((i / 7) % 200)),
            ];
            BgpPathAttrs {
                is_ebgp: true,
                locally_originated: false,
                weight: 0,
                local_pref: 100 + (i % 6) * 10,
                med: (i % 8) * 25,
                origin: BgpOrigin::Igp,
                as_path: as_path.into_boxed_slice(),
                confed_as_path: Box::new([]),
                communities: communities.into_boxed_slice(),
                ext_communities: Box::new([]),
                tag: None,
                aggregator: None,
                color: None,
                color2: None,
            }
        })
        .collect();

    rec.try_time("bmp_ingest", || {
        for p in 0..peers {
            let peer_ip = bmp_peer_ip(p);
            for k in 0..prefixes_per_peer {
                let prefix = mixed_dfz_prefix(k)?;
                let attrs = &attr_templates[(p * 997 + k) % attr_templates.len()];
                ingestor
                    .ingest(peer_ip, prefix, attrs.clone())
                    .map_err(|e| e.to_string())?;
            }
        }
        ingestor.flush();
        Ok(())
    })?;

    let query_hits = rec.try_time("bmp_adj_rib_in_queries", || {
        let mut hits = 0usize;
        for q in 0..1_000usize {
            let prefix = mixed_dfz_prefix((q * 97) % prefixes_per_peer)?;
            if ingestor
                .lookup_peer_adj_rib_in(bmp_peer_ip(q % peers), prefix)
                .is_some()
            {
                hits += 1;
            }
        }
        Ok(hits)
    })?;

    let oracle_diff = rec.time("bmp_oracle_diff", || {
        let live_rib = ingestor.to_bgp_loc_rib();
        let modeled_slice: BTreeMap<IpPrefix, _> = live_rib
            .iter()
            .take(5_000)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        BmpOracleDiff::compare(&modeled_slice, &live_rib)
    });

    let stats = ingestor.memory_stats();
    rec.count("bmp_routes", stats.total_bmp_routes);
    rec.count("unique_prefixes", stats.unique_prefixes);
    rec.count("unique_path_attrs", stats.unique_path_attrs);
    rec.count("packed_route_bytes", stats.packed_route_bytes);
    rec.count("arena_bytes", stats.arena_bytes);
    rec.count("adj_rib_in_bytes", stats.adj_rib_in_bytes);
    rec.count("bmp_query_hits", query_hits);
    rec.count("oracle_matched_prefixes", oracle_diff.matched_prefixes);

    Ok(rec.finish())
}

fn run_acl_scale_once() -> Result<RunOutcome, String> {
    let mut rec = Recorder::new();
    let (templates, lines_per_acl, total_bindings) = (100usize, 5_000usize, 50_000usize);
    let mut store = AclStore::new();
    let mut unique_templates = Vec::with_capacity(templates);
    for t in 0..templates {
        let mut lines = Vec::with_capacity(lines_per_acl);
        for i in 0..lines_per_acl {
            let src = IrIpv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(t % 250).unwrap_or(0),
                    u8::try_from((i / 250) % 250).unwrap_or(0),
                    u8::try_from(i % 250).unwrap_or(0),
                ),
                32,
            )
            .map_err(|e| e.to_string())?;
            let mut line = AclLine::new(if i % 5 == 0 {
                AclAction::Deny
            } else {
                AclAction::Permit
            });
            line.sequence = Some(u32::try_from((i + 1) * 10).unwrap_or(10));
            line.protocol = IpProtocol::Tcp;
            line.src_prefix = Some(src);
            line.dst_ports = vec![IrPortRange::single(443)];
            lines.push(line);
        }
        unique_templates.push(IpAccessList {
            name: format!("ENT_TMPL_{t:03}"),
            lines,
        });
    }

    let bindings = rec.time("acl_intern_250m_lines", || {
        (0..total_bindings)
            .map(|b| store.intern_ipv4(&unique_templates[b % templates]))
            .collect::<Vec<_>>()
    });
    rec.count("deployed_acl_lines", total_bindings * lines_per_acl);
    rec.count("unique_acls", store.unique_count());
    rec.count("interned_acl_bytes", store.total_interned_bytes());
    drop(bindings);

    let mut cfg = NeutralConfig::default();
    let build_og = |name: &str, base: u32| -> Result<NetworkObjectGroup, String> {
        let prefixes = (0..1_000u32)
            .map(|i| {
                IrIpv4Prefix::new(Ipv4Addr::from_bits(base + (i << 8)), 24)
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(NetworkObjectGroup {
            name: name.to_owned(),
            prefixes,
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: Vec::new(),
        })
    };
    let src_og = build_og("SRC_1K", 0x0A01_0000)?;
    let dst_og = build_og("DST_1K", 0xAC10_0000)?;
    let service_group = ServiceObjectGroup {
        name: "SVC_100".to_owned(),
        entries: (0..100u16)
            .map(|p| ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: Vec::new(),
                dst_ports: vec![IrPortRange::single(8000 + p)],
                icmp_type: None,
                icmp_code: None,
            })
            .collect(),
        nested_groups: Vec::new(),
    };
    let sec = cfg.security_mut();
    sec.network_object_groups
        .insert_val(src_og.name.clone(), src_og);
    sec.network_object_groups
        .insert_val(dst_og.name.clone(), dst_og);
    sec.service_object_groups
        .insert_val(service_group.name.clone(), service_group);

    let mut og_line = AclLine::new(AclAction::Permit);
    og_line.sequence = Some(10);
    og_line.src_object_group = Some("SRC_1K".to_owned());
    og_line.dst_object_group = Some("DST_1K".to_owned());
    og_line.service_object_group = Some("SVC_100".to_owned());
    let og_acl = IpAccessList {
        name: "OG_100M".to_owned(),
        lines: vec![og_line],
    };

    let permit_non_empty = rec.time("og_100m_fdd_compile", || {
        let mut fdd = FddArena::new();
        !fdd.compile_ipv4_acl_with_config(&cfg, &og_acl)
            .permit
            .is_false()
    });
    rec.count("og_100m_permit_non_empty", permit_non_empty);

    Ok(rec.finish())
}

fn run_lazy_tier0_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut rec = Recorder::new();
    let mut lazy = rec.try_time("lazy_init", || {
        hier_config_questions::LazySnapshot::from_dir(dir)
            .map_err(|err| format!("lazy from_dir failed: {err}"))
    })?;
    let target = lazy
        .device_names()
        .into_iter()
        .next()
        .ok_or_else(|| format!("no devices found in {}", dir.display()))?;

    let flr = rec.try_time("lazy_tier0_flr", || {
        lazy.filter_line_reachability(std::slice::from_ref(&target))
            .map_err(|err| format!("lazy flr failed: {err}"))
    })?;
    let def = rec.try_time("lazy_tier0_defined", || {
        lazy.defined_structures(std::slice::from_ref(&target))
            .map_err(|err| format!("lazy defined_structures failed: {err}"))
    })?;

    let stats = lazy.stats();
    rec.count("total_devices", stats.total_devices);
    rec.count("hydrated_devices", stats.hydrated_devices);
    rec.count("blobs_read", stats.blobs_read);
    rec.count("dataplane_builds", stats.dataplane_builds);
    rec.count("flr_rows", flr.rows().len());
    rec.count("defined_rows", def.rows().len());
    rec.count("target_device", target);

    Ok(rec.finish())
}

fn parse_pos_usize(args: &mut impl Iterator<Item = String>, dest: &mut usize) {
    if let Some(val) = args.next()
        && let Ok(n) = val.parse::<usize>()
    {
        *dest = n.max(1);
    }
}

fn main() -> ExitCode {
    let mut dir = PathBuf::from("/tmp/diverse_scale_500");
    let mut iterations: usize = 1;
    let mut heavy = false;
    let mut archetype = false;
    let mut bmp_scale = false;
    let mut acl_scale = false;
    let mut bmp_peers: usize = 20;
    let mut bmp_prefixes: usize = 100_000;
    let mut stop_after: Option<String> = None;
    let mut lazy_fibs = false;
    let mut lazy_tier0 = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iterations" => parse_pos_usize(&mut args, &mut iterations),
            "--heavy" => heavy = true,
            "--archetype" => archetype = true,
            "--bmp-scale" => bmp_scale = true,
            "--acl-scale" => acl_scale = true,
            "--lazy-fibs" => lazy_fibs = true,
            "--lazy-tier0" => lazy_tier0 = true,
            "--stop-after" => stop_after = args.next(),
            "--bmp-peers" => parse_pos_usize(&mut args, &mut bmp_peers),
            "--bmp-prefixes" => parse_pos_usize(&mut args, &mut bmp_prefixes),
            other => dir = PathBuf::from(other),
        }
    }

    let mut runs = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let res = if bmp_scale {
            run_bmp_scale_once(bmp_peers, bmp_prefixes)
        } else if acl_scale {
            run_acl_scale_once()
        } else if lazy_tier0 {
            run_lazy_tier0_once(&dir)
        } else if heavy {
            run_heavy_once(&dir)
        } else if archetype {
            run_archetype_once(&dir)
        } else {
            run_scale_once(&dir, stop_after.as_deref(), lazy_fibs)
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
        let total = round6(median(warm.iter().map(|r| r.0).collect()));
        let stage_meds = cold_stages_s
            .keys()
            .map(|key| {
                let vals: Vec<f64> = warm.iter().filter_map(|r| r.1.get(key).copied()).collect();
                (key.clone(), round6(median(vals)))
            })
            .collect();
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
