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
use hier_config_dataplane::{
    BgpPathAttrs, BgpRouteConstraints, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig, Dataplane,
    FddArena, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange, PrefixSpaceConstraint, StartLocation, TcpFlags,
};
use hier_config_ir::{
    AclAction, AclLine, AclStore, BgpOrigin, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix as IrIpv4Prefix, Ipv6Prefix as IrIpv6Prefix, NatDirection, NetworkObjectGroup,
    NeutralConfig, PortRange as IrPortRange, RoutePolicyAction, ServiceObjectEntry,
    ServiceObjectGroup,
};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, BidirectionalTracerouteQuestion, CompareFiltersQuestion,
    CompareRoutePoliciesQuestion, DetectLoopsQuestion, DifferentialReachabilityQuestion, EdgeType,
    EdgesQuestion, FilterLineReachabilityQuestion, HeaderConstraint, MultipathConsistencyQuestion,
    NatRulesQuestion, OspfSessionCompatibilityQuestion, ReachabilityQuestion, RoutesQuestion,
    SearchFiltersQuestion, SearchRoutePoliciesQuestion, TestFiltersQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UnusedStructuresQuestion, VrrpHsrpPropertiesQuestion,
    ZonePoliciesQuestion,
};
use serde::{Deserialize, Serialize};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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

#[allow(clippy::too_many_lines)]
fn run_archetype_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let meta = load_meta(dir);
    let snap_loader = make_loader();

    let t0 = Instant::now();
    let loaded = snap_loader.load(dir).map_err(|e| e.to_string())?;
    let snapshot = Arc::new(loaded.snapshot);
    stages.insert(
        "load_and_lower".to_owned(),
        round6(t0.elapsed().as_secs_f64()),
    );
    counts.insert("devices".to_owned(), snapshot.devices().len().into());

    let dp_start = Instant::now();
    let topology = Arc::new(snapshot.synthesize());
    let dp = Dataplane::from_snapshot_arc_with_topology(Arc::clone(&snapshot), topology, false);
    stages.insert(
        "dataplane_converge".to_owned(),
        round6(dp_start.elapsed().as_secs_f64()),
    );
    let mem = dp.memory_stats();
    counts.insert(
        "steady_route_bytes".to_owned(),
        (mem.packed_route_bytes + mem.arena_bytes).into(),
    );

    let routes_start = Instant::now();
    let routes_n = RoutesQuestion::new().execute(&dp).len();
    stages.insert(
        "routes".to_owned(),
        round6(routes_start.elapsed().as_secs_f64()),
    );
    counts.insert("routes".to_owned(), routes_n.into());

    let bgp_start = Instant::now();
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp).len();
    stages.insert(
        "bgpSessionCompatibility".to_owned(),
        round6(bgp_start.elapsed().as_secs_f64()),
    );
    counts.insert("bgp_compat".to_owned(), bgp_compat.into());

    let flr_start = Instant::now();
    let shadowed = FilterLineReachabilityQuestion::new()
        .with_max_bdd_nodes(8_000_000)
        .execute(&snapshot)
        .map_err(|e| format!("archetype filterLineReachability: {e}"))?
        .len();
    stages.insert(
        "filterLineReachability".to_owned(),
        round6(flr_start.elapsed().as_secs_f64()),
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
    let tf_start = Instant::now();
    let tf_rows = TestFiltersQuestion::new(flow).execute(&snapshot).len();
    stages.insert(
        "testFilters".to_owned(),
        round6(tf_start.elapsed().as_secs_f64()),
    );
    counts.insert("test_filters_rows".to_owned(), tf_rows.into());

    let sf_start = Instant::now();
    let sf_rows = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(parse_hs_v4_prefix(&meta.start_src_prefix)?)
                .with_ip_protocol(6)
                .with_dst_port(PortRange::single(443)),
        )
        .with_max_bdd_nodes(8_000_000)
        .execute(&snapshot)
        .map_err(|e| format!("archetype searchFilters: {e}"))?
        .len();
    stages.insert(
        "searchFilters".to_owned(),
        round6(sf_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_filters_rows".to_owned(), sf_rows.into());

    let unused_start = Instant::now();
    let unused_rows = UnusedStructuresQuestion::new().execute(&snapshot).len();
    stages.insert(
        "unusedStructures".to_owned(),
        round6(unused_start.elapsed().as_secs_f64()),
    );
    counts.insert("unused_structures_rows".to_owned(), unused_rows.into());

    let undef_start = Instant::now();
    let undef_rows = UndefinedReferencesQuestion::new().execute(&snapshot).len();
    stages.insert(
        "undefinedReferences".to_owned(),
        round6(undef_start.elapsed().as_secs_f64()),
    );
    counts.insert("undefined_references_rows".to_owned(), undef_rows.into());

    let reach_start = Instant::now();
    let headers = HeaderConstraint::any()
        .with_src_ipv4(parse_hs_v4_prefix(&meta.start_src_prefix)?)
        .with_dst_ipv4(parse_hs_v4_prefix(&meta.target_dst_prefix)?)
        .with_ip_protocol(6)
        .with_dst_port(PortRange::single(443));
    let reach_rows = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf(&meta.start_edge, DEFAULT_VRF))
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
        round6(reach_start.elapsed().as_secs_f64()),
    );
    counts.insert("reachability_rows".to_owned(), reach_rows.into());

    if let (Some(p_node), Some(p_name), Some(p_alt), Some(p_pfx)) = (
        meta.policy_node.as_deref(),
        meta.policy_name.as_deref(),
        meta.policy_alt.as_deref(),
        meta.policy_prefix.as_deref(),
    ) {
        let policy_prefix_stem = p_node.rsplit_once('-').map_or(p_node, |(stem, _)| stem);
        let policy_nodes: Vec<String> = snapshot
            .devices()
            .keys()
            .filter(|name| name.starts_with(policy_prefix_stem))
            .cloned()
            .collect();
        let target_nodes = if policy_nodes.is_empty() {
            vec![p_node.to_owned()]
        } else {
            policy_nodes
        };

        let srp_start = Instant::now();
        let pfx: IpPrefix = p_pfx.parse().map_err(|e| format!("{e}"))?;
        let srp_rows = SearchRoutePoliciesQuestion::new(
            BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::subtree(pfx)),
            RoutePolicyAction::Permit,
        )
        .with_nodes(target_nodes.clone())
        .with_policies(vec![p_name.to_owned()])
        .execute(&snapshot)
        .len();
        stages.insert(
            "searchRoutePolicies".to_owned(),
            round6(srp_start.elapsed().as_secs_f64()),
        );
        counts.insert("search_rp_rows".to_owned(), srp_rows.into());

        let crp_start = Instant::now();
        let crp_rows = CompareRoutePoliciesQuestion::new(p_name, p_alt)
            .with_nodes(target_nodes)
            .execute(&snapshot)
            .len();
        stages.insert(
            "compareRoutePolicies".to_owned(),
            round6(crp_start.elapsed().as_secs_f64()),
        );
        counts.insert("compare_rp_rows".to_owned(), crp_rows.into());
    }

    let nat_start = Instant::now();
    let dnat_rows = NatRulesQuestion::new()
        .with_direction(NatDirection::Destination)
        .execute(&snapshot)
        .len();
    stages.insert(
        "natRules_dnat".to_owned(),
        round6(nat_start.elapsed().as_secs_f64()),
    );
    counts.insert("dnat_rows".to_owned(), dnat_rows.into());

    let zp_start = Instant::now();
    let zp_rows = ZonePoliciesQuestion::new().execute(&snapshot).len();
    stages.insert(
        "zonePolicies".to_owned(),
        round6(zp_start.elapsed().as_secs_f64()),
    );
    counts.insert("zone_policy_rows".to_owned(), zp_rows.into());

    let fhrp_start = Instant::now();
    let fhrp_rows = VrrpHsrpPropertiesQuestion::new().execute(&dp).len();
    stages.insert(
        "vrrpHsrpProperties".to_owned(),
        round6(fhrp_start.elapsed().as_secs_f64()),
    );
    counts.insert("fhrp_rows".to_owned(), fhrp_rows.into());

    let bidir_start = Instant::now();
    let bidir_flow = Flow {
        src_ip: IpAddr::V4(meta.start_src_ip.parse().map_err(|e| format!("{e}"))?),
        dst_ip: IpAddr::V4(meta.target_dst_ip.parse().map_err(|e| format!("{e}"))?),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let bidir_rows = BidirectionalTracerouteQuestion::new(
        StartLocation::node_vrf(&meta.start_edge, DEFAULT_VRF),
        bidir_flow,
    )
    .execute(&dp)
    .len();
    stages.insert(
        "bidirectionalTraceroute".to_owned(),
        round6(bidir_start.elapsed().as_secs_f64()),
    );
    counts.insert("bidir_traceroute_rows".to_owned(), bidir_rows.into());

    let mp_start = Instant::now();
    let mp_rows = MultipathConsistencyQuestion::new()
        .with_max_bdd_nodes(8_000_000)
        .execute(&dp)
        .map_err(|e| format!("archetype multipathConsistency: {e}"))?
        .len();
    stages.insert(
        "multipathConsistency".to_owned(),
        round6(mp_start.elapsed().as_secs_f64()),
    );
    counts.insert("multipath_rows".to_owned(), mp_rows.into());

    let loops_start = Instant::now();
    let loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "detectLoops".to_owned(),
        round6(loops_start.elapsed().as_secs_f64()),
    );
    counts.insert("loops".to_owned(), loops.into());

    Ok((round6(t0.elapsed().as_secs_f64()), stages, counts))
}

#[allow(clippy::too_many_lines)]
fn run_heavy_once(dir: &Path) -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let snap_loader = make_loader();

    let t0 = Instant::now();
    let loaded = snap_loader.load(dir).map_err(|e| e.to_string())?;
    let snapshot = Arc::new(loaded.snapshot);
    stages.insert(
        "load_and_lower".to_owned(),
        round6(t0.elapsed().as_secs_f64()),
    );
    counts.insert("devices".to_owned(), snapshot.devices().len().into());

    let dp_start = Instant::now();
    let topology = Arc::new(snapshot.synthesize());
    let dp = Dataplane::from_snapshot_arc_with_topology(Arc::clone(&snapshot), topology, false);
    stages.insert(
        "dataplane_converge".to_owned(),
        round6(dp_start.elapsed().as_secs_f64()),
    );

    let routes_start = Instant::now();
    let routes_n = RoutesQuestion::new().execute(&dp).len();
    stages.insert(
        "routes".to_owned(),
        round6(routes_start.elapsed().as_secs_f64()),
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
        round6(flr_start.elapsed().as_secs_f64()),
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
        round6(tf_start.elapsed().as_secs_f64()),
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
        round6(reach_start.elapsed().as_secs_f64()),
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
        round6(srp_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_rp_rows".to_owned(), srp_rows.into());

    let crp_start = Instant::now();
    let crp_rows = CompareRoutePoliciesQuestion::new("RM_ENT_POLICY", "RM_ENT_POLICY_ALT")
        .with_nodes(vec!["heavy-spine-01".to_owned()])
        .execute(&snapshot)
        .len();
    stages.insert(
        "compareRoutePolicies".to_owned(),
        round6(crp_start.elapsed().as_secs_f64()),
    );
    counts.insert("compare_rp_rows".to_owned(), crp_rows.into());

    let mp_start = Instant::now();
    let mp_rows = MultipathConsistencyQuestion::new()
        .execute(&dp)
        .map_err(|e| e.to_string())?
        .len();
    stages.insert(
        "multipathConsistency".to_owned(),
        round6(mp_start.elapsed().as_secs_f64()),
    );
    counts.insert("multipath_rows".to_owned(), mp_rows.into());

    let sf_start = Instant::now();
    let sf_rows = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(parse_hs_v4_prefix("10.1.0.0/16")?)
                .with_ip_protocol(6)
                .with_dst_port(PortRange::single(443)),
        )
        .with_max_bdd_nodes(8_000_000)
        .execute(&snapshot)
        .map_err(|e| format!("heavy searchFilters: {e}"))?
        .len();
    stages.insert(
        "searchFilters".to_owned(),
        round6(sf_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_filters_rows".to_owned(), sf_rows.into());

    let unused_start = Instant::now();
    let unused_rows = UnusedStructuresQuestion::new().execute(&snapshot).len();
    stages.insert(
        "unusedStructures".to_owned(),
        round6(unused_start.elapsed().as_secs_f64()),
    );
    counts.insert("unused_structures_rows".to_owned(), unused_rows.into());

    let undef_start = Instant::now();
    let undef_rows = UndefinedReferencesQuestion::new().execute(&snapshot).len();
    stages.insert(
        "undefinedReferences".to_owned(),
        round6(undef_start.elapsed().as_secs_f64()),
    );
    counts.insert("undefined_references_rows".to_owned(), undef_rows.into());

    Ok((round6(t0.elapsed().as_secs_f64()), stages, counts))
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_scale_once(
    dir: &Path,
    stop_after: Option<&str>,
    lazy_fibs: bool,
) -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let meta = load_meta(dir);
    let snap_loader = make_loader();

    let t0 = Instant::now();
    let loaded = snap_loader.load(dir).map_err(|e| e.to_string())?;
    let snapshot = Arc::new(loaded.snapshot);
    stages.insert(
        "load_and_lower".to_owned(),
        round6(t0.elapsed().as_secs_f64()),
    );
    counts.insert("devices".to_owned(), snapshot.devices().len().into());
    if stop_after == Some("load_and_lower") {
        return Ok((round6(t0.elapsed().as_secs_f64()), stages, counts));
    }

    let l3_start = Instant::now();
    let topology = Arc::new(snapshot.synthesize());
    let l3_edges = EdgesQuestion::new(EdgeType::Layer3)
        .execute_with_topology(&snapshot, &topology)
        .len();
    stages.insert(
        "layer3Edges".to_owned(),
        round6(l3_start.elapsed().as_secs_f64()),
    );
    counts.insert("l3_edges".to_owned(), l3_edges.into());

    let dp_start = Instant::now();
    let dp = Dataplane::from_snapshot_arc_with_topology(Arc::clone(&snapshot), topology, lazy_fibs);
    stages.insert(
        "dataplane_converge".to_owned(),
        round6(dp_start.elapsed().as_secs_f64()),
    );
    let mem = dp.memory_stats();
    counts.insert(
        "steady_route_bytes".to_owned(),
        (mem.packed_route_bytes + mem.arena_bytes).into(),
    );
    counts.insert(
        "packed_route_bytes".to_owned(),
        mem.packed_route_bytes.into(),
    );
    counts.insert("route_arena_bytes".to_owned(), mem.arena_bytes.into());
    if stop_after == Some("dataplane_converge") {
        return Ok((round6(t0.elapsed().as_secs_f64()), stages, counts));
    }

    let spine_routes_start = Instant::now();
    let spine_routes_tbl = RoutesQuestion::new()
        .with_nodes(vec!["spine-01".to_owned()])
        .execute(&dp);
    let routes_spine01 = spine_routes_tbl.len();
    let mut exercised_rows = 0usize;
    for row in &spine_routes_tbl {
        if row.get("network").is_some() {
            exercised_rows += 1;
        }
    }
    stages.insert(
        "routes_spine01".to_owned(),
        round6(spine_routes_start.elapsed().as_secs_f64()),
    );
    counts.insert("routes_spine01".to_owned(), routes_spine01.into());

    let routes_start = Instant::now();
    let routes_tbl = RoutesQuestion::new().execute(&dp);
    let routes_n = routes_tbl.len();
    // Exercise lazy segmented row materialization across the full table (up to 2,048 evenly
    // spaced row decodes across VRF segments) so segment decoding is reflected in wall/RSS.
    if routes_n > 0 {
        let samples = routes_n.min(256);
        let stride = (routes_n / samples).max(1);
        let mut idx = 0usize;
        while idx < routes_n {
            if routes_tbl.row_at(idx).is_some() {
                exercised_rows += 1;
            }
            idx += stride;
        }
    }
    stages.insert(
        "routes_all".to_owned(),
        round6(routes_start.elapsed().as_secs_f64()),
    );
    counts.insert("routes".to_owned(), routes_n.into());
    if snapshot.devices().len() <= 500 {
        let mat_start = Instant::now();
        let mut materialized = 0usize;
        for row in &routes_tbl {
            if row.get("network").is_some() {
                materialized += 1;
            }
        }
        stages.insert(
            "routes_all_materialized".to_owned(),
            round6(mat_start.elapsed().as_secs_f64()),
        );
        counts.insert(
            "routes_all_materialized_rows".to_owned(),
            materialized.into(),
        );
    }
    counts.insert("exercised_route_rows".to_owned(), exercised_rows.into());
    let mut ipv4_fib_entries = 0usize;
    let mut ipv6_fib_entries = 0usize;
    for vrf_map in dp.fibs().values() {
        for fib in vrf_map.values() {
            ipv4_fib_entries +=
                fib.relative_fib().v4_entry_count() + fib.local_v4_overlay_entries().count();
            ipv6_fib_entries +=
                fib.relative_fib().v6_entry_count() + fib.local_v6_overlay_entries().count();
        }
    }
    counts.insert("ipv4_fib_entries".to_owned(), ipv4_fib_entries.into());
    counts.insert("ipv6_fib_entries".to_owned(), ipv6_fib_entries.into());
    if stop_after == Some("routes_all") {
        return Ok((round6(t0.elapsed().as_secs_f64()), stages, counts));
    }

    let bgp_start = Instant::now();
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp).len();
    stages.insert(
        "bgpSessionCompatibility".to_owned(),
        round6(bgp_start.elapsed().as_secs_f64()),
    );
    counts.insert("bgp_compat".to_owned(), bgp_compat.into());

    let ospf_start = Instant::now();
    let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(&dp).len();
    stages.insert(
        "ospfSessionCompatibility".to_owned(),
        round6(ospf_start.elapsed().as_secs_f64()),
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
        round6(flr_start.elapsed().as_secs_f64()),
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
        round6(filter_test_start.elapsed().as_secs_f64()),
    );
    counts.insert("test_filters_rows".to_owned(), tf_rows.into());

    let sf_start = Instant::now();
    let sf_rows = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(parse_hs_v4_prefix(&meta.start_src_prefix)?)
                .with_ip_protocol(6)
                .with_dst_port(PortRange::single(443)),
        )
        .with_max_bdd_nodes(8_000_000)
        .execute(&snapshot)
        .map_err(|e| format!("scale searchFilters: {e}"))?
        .len();
    stages.insert(
        "searchFilters".to_owned(),
        round6(sf_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_filters_rows".to_owned(), sf_rows.into());

    let unused_start = Instant::now();
    let unused_rows = UnusedStructuresQuestion::new().execute(&snapshot).len();
    stages.insert(
        "unusedStructures".to_owned(),
        round6(unused_start.elapsed().as_secs_f64()),
    );
    counts.insert("unused_structures_rows".to_owned(), unused_rows.into());

    let undef_start = Instant::now();
    let undef_rows = UndefinedReferencesQuestion::new().execute(&snapshot).len();
    stages.insert(
        "undefinedReferences".to_owned(),
        round6(undef_start.elapsed().as_secs_f64()),
    );
    counts.insert("undefined_references_rows".to_owned(), undef_rows.into());

    let trace_start = Instant::now();
    let start = StartLocation::node_vrf(&meta.start_edge, DEFAULT_VRF);
    let traces = dp.traceroute(&start, flow);
    let _ = TracerouteQuestion::new(start.clone(), flow)
        .execute(&dp)
        .len();
    stages.insert(
        "traceroute".to_owned(),
        round6(trace_start.elapsed().as_secs_f64()),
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
        round6(bi_start.elapsed().as_secs_f64()),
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
        .map_err(|e| format!("reachability_all_sources: {e}"))?
        .len();
    stages.insert(
        "reachability_single_src".to_owned(),
        round6(r1_start.elapsed().as_secs_f64()),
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
        .map_err(|e| format!("reachability_all_sources: {e}"))?
        .len();
    stages.insert(
        "reachability_all_sources".to_owned(),
        round6(rall_start.elapsed().as_secs_f64()),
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
            round6(rany_start.elapsed().as_secs_f64()),
        );
        counts.insert("reachability_any_dst_rows".to_owned(), tbl.len().into());
    } else {
        stages.insert("reachability_any_dst".to_owned(), -1.0);
        counts.insert(
            "reachability_any_dst_rows".to_owned(),
            serde_json::Value::String("bdd_limit_8M".to_owned()),
        );
    }

    if let (Some(src_v6_s), Some(dst_v6_s), Some(src_v6_pfx_s), Some(dst_v6_pfx_s)) = (
        meta.start_src_ipv6.as_deref(),
        meta.target_dst_ipv6.as_deref(),
        meta.start_src_ipv6_prefix.as_deref(),
        meta.target_dst_ipv6_prefix.as_deref(),
    ) {
        let src_v6: Ipv6Addr = src_v6_s.parse().map_err(|e| format!("{e}"))?;
        let dst_v6: Ipv6Addr = dst_v6_s.parse().map_err(|e| format!("{e}"))?;
        let flow_v6 = Flow {
            src_ip: IpAddr::V6(src_v6),
            dst_ip: IpAddr::V6(dst_v6),
            ip_protocol: 6,
            src_port: 50_000,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let tv6_start = Instant::now();
        let traces_v6 = dp.traceroute(&start, flow_v6);
        let _ = TracerouteQuestion::new(start.clone(), flow_v6)
            .execute(&dp)
            .len();
        stages.insert(
            "traceroute_v6".to_owned(),
            round6(tv6_start.elapsed().as_secs_f64()),
        );
        counts.insert(
            "traceroute_v6_disp".to_owned(),
            traces_v6
                .first()
                .map_or_else(|| "none".to_owned(), |t| format!("{:?}", t.disposition))
                .into(),
        );
        counts.insert(
            "traceroute_v6_hops".to_owned(),
            traces_v6.first().map_or(0, |t| t.hops.len()).into(),
        );

        let src_v6_ir: hier_config_ir::Ipv6Prefix =
            src_v6_pfx_s.parse().map_err(|e| format!("{e}"))?;
        let dst_v6_ir: hier_config_ir::Ipv6Prefix =
            dst_v6_pfx_s.parse().map_err(|e| format!("{e}"))?;
        let src_v6_hs = HsIpv6Prefix::new(src_v6_ir.addr(), src_v6_ir.prefix_len())
            .map_err(|e| e.to_string())?;
        let dst_v6_hs = HsIpv6Prefix::new(dst_v6_ir.addr(), dst_v6_ir.prefix_len())
            .map_err(|e| e.to_string())?;
        let rv6_start = Instant::now();
        let rv6_rows = ReachabilityQuestion::new()
            .with_start_location(start.clone())
            .with_headers(
                HeaderConstraint::any()
                    .with_src_ipv6(src_v6_hs)
                    .with_dst_ipv6(dst_v6_hs)
                    .with_ip_protocol(6)
                    .with_dst_port(port_443),
            )
            .with_actions(vec![
                FlowDisposition::DeliveredToSubnet,
                FlowDisposition::Accepted,
            ])
            .execute(&dp)
            .map_err(|e| format!("reachability_v6: {e}"))?
            .len();
        stages.insert(
            "reachability_v6".to_owned(),
            round6(rv6_start.elapsed().as_secs_f64()),
        );
        counts.insert("reachability_v6_rows".to_owned(), rv6_rows.into());
    }

    let mp_start = Instant::now();
    let mp_rows = MultipathConsistencyQuestion::new()
        .with_max_bdd_nodes(8_000_000)
        .execute(&dp)
        .map_err(|e| format!("multipathConsistency: {e}"))?
        .len();
    stages.insert(
        "multipathConsistency".to_owned(),
        round6(mp_start.elapsed().as_secs_f64()),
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
        round6(srp_start.elapsed().as_secs_f64()),
    );
    counts.insert("search_rp_rows".to_owned(), srp_rows.into());

    let crp_start = Instant::now();
    let crp_rows = CompareRoutePoliciesQuestion::new("RM_TO_LEAF", "RM_TO_LEAF_ALT")
        .with_nodes(vec!["spine-01".to_owned()])
        .execute(&snapshot)
        .len();
    stages.insert(
        "compareRoutePolicies".to_owned(),
        round6(crp_start.elapsed().as_secs_f64()),
    );
    counts.insert("compare_rp_rows".to_owned(), crp_rows.into());

    let loops_start = Instant::now();
    let loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .map_err(|e| format!("detectLoops: {e}"))?
        .len();
    stages.insert(
        "detectLoops".to_owned(),
        round6(loops_start.elapsed().as_secs_f64()),
    );
    counts.insert("loops".to_owned(), loops.into());

    let delta_dir = PathBuf::from(&meta.delta_dir);
    if delta_dir.exists() {
        let diff_start = Instant::now();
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
        stages.insert(
            "differentialReachability_fork".to_owned(),
            round6(diff_start.elapsed().as_secs_f64()),
        );
        counts.insert("diff_reachability_rows".to_owned(), diff_rows.into());

        let cf_start = Instant::now();
        let delta_nodes: Vec<String> = delta_loaded.snapshot.devices().keys().cloned().collect();
        let cf_rows = CompareFiltersQuestion::new()
            .with_nodes(delta_nodes)
            .with_max_bdd_nodes(8_000_000)
            .execute_differential(&forked, &snapshot)
            .map_err(|e| format!("compareFilters_fork: {e}"))?
            .len();
        stages.insert(
            "compareFilters_fork".to_owned(),
            round6(cf_start.elapsed().as_secs_f64()),
        );
        counts.insert("compare_filters_rows".to_owned(), cf_rows.into());
    }

    if snapshot.devices().len() == 500 && !lazy_fibs {
        run_concurrent_read_bench(&dp, &snapshot, &start, flow, &mut stages, &mut counts);
    }

    Ok((round6(t0.elapsed().as_secs_f64()), stages, counts))
}

fn run_concurrent_read_bench(
    dp: &Dataplane,
    snapshot: &hier_config_topology::NetworkSnapshot,
    start: &StartLocation,
    flow: Flow,
    stages: &mut BTreeMap<String, f64>,
    counts: &mut BTreeMap<String, serde_json::Value>,
) {
    const TOTAL_QUERIES: usize = 1_000;
    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 8);
    let per_thread = TOTAL_QUERIES / threads;
    let conc_start = Instant::now();
    let mut latencies_us: Vec<u64> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let count = if tid + 1 == threads {
                TOTAL_QUERIES - per_thread * (threads - 1)
            } else {
                per_thread
            };
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(count);
                for i in 0..count {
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
                    local.push(u64::try_from(q0.elapsed().as_micros()).unwrap_or(u64::MAX));
                }
                local
            }));
        }
        let mut all = Vec::with_capacity(TOTAL_QUERIES);
        for h in handles {
            if let Ok(mut v) = h.join() {
                all.append(&mut v);
            }
        }
        all
    });
    let elapsed = conc_start.elapsed();
    let conc_secs = elapsed.as_secs_f64();
    latencies_us.sort_unstable();
    let p99_idx = (latencies_us.len() * 99) / 100;
    let p99_us = latencies_us
        .get(p99_idx.min(latencies_us.len().saturating_sub(1)))
        .copied()
        .unwrap_or(0);
    let elapsed_us = elapsed.as_micros().max(1);
    let qps = u64::try_from((TOTAL_QUERIES as u128 * 1_000_000) / elapsed_us).unwrap_or(u64::MAX);
    stages.insert("concurrent_1000q".to_owned(), round6(conc_secs));
    counts.insert("concurrent_qps".to_owned(), qps.into());
    counts.insert("concurrent_p99_us".to_owned(), p99_us.into());
    counts.insert("concurrent_threads".to_owned(), threads.into());
}

fn mixed_dfz_prefix(k: usize) -> Result<IpPrefix, String> {
    let k32 = u32::try_from(k).unwrap_or(0);
    // DFZ-like weighted mix of IPv4 (/8, /12, /16, /20, /22, /24, /26, /28, /30, /32)
    // and IPv6 (/32, /48, /56, /64, /128) prefix lengths.
    match k % 15 {
        0 => {
            let a = u8::try_from(11 + (k % 100)).unwrap_or(11);
            let bits = (u32::from(a) << 24) | ((k32 & 0xFF) << 16);
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 16)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        1 | 2 => {
            let bits = 0x0A00_0000u32.wrapping_add(k32.wrapping_shl(12));
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 20)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        3 | 4 => {
            let bits = 0xAC10_0000u32.wrapping_add(k32.wrapping_shl(10));
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 22)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        5..=8 => {
            let bits = 0x6440_0000u32.wrapping_add(k32.wrapping_shl(8));
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 24)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        9 => {
            let bits = 0xC612_0000u32.wrapping_add(k32.wrapping_shl(6));
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 26)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        10 => {
            let bits = 0xC633_6400u32.wrapping_add(k32.wrapping_shl(4));
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 28)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        11 => {
            let bits = 0xCB00_7100u32.wrapping_add(k32);
            IrIpv4Prefix::new(Ipv4Addr::from_bits(bits), 32)
                .map(IpPrefix::V4)
                .map_err(|e| e.to_string())
        }
        12 => {
            let hi = u16::try_from((k >> 16) & 0xFFFF).unwrap_or(0);
            let lo = u16::try_from(k & 0xFFFF).unwrap_or(0);
            IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0x0db8, hi, lo, 0, 0, 0, 0), 48)
                .map(IpPrefix::V6)
                .map_err(|e| e.to_string())
        }
        13 => {
            let hi = u16::try_from((k >> 16) & 0xFFFF).unwrap_or(0);
            let lo = u16::try_from(k & 0xFFFF).unwrap_or(0);
            IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0x0db9, hi, lo, 0, 0, 0, 0), 64)
                .map(IpPrefix::V6)
                .map_err(|e| e.to_string())
        }
        _ => {
            let hi = u16::try_from((k >> 16) & 0xFFFF).unwrap_or(0);
            let lo = u16::try_from(k & 0xFFFF).unwrap_or(0);
            IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0x0dba, hi, lo, 0, 0, 0, 1), 128)
                .map(IpPrefix::V6)
                .map_err(|e| e.to_string())
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_bmp_scale_once(peers: usize, prefixes_per_peer: usize) -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let t0 = Instant::now();

    let cfg = BmpStoreConfig {
        max_bmp_routes: peers.saturating_mul(prefixes_per_peer).max(1),
        page_capacity: 65_536,
        allow_multipath: true,
    };
    let mut ingestor = BmpFeedIngestor::new(cfg);

    // 25,000 realistic unique BGP path-attribute vectors (AS-path lengths 2..8, multiple communities).
    let attr_templates: Vec<BgpPathAttrs> = (0..25_000u32)
        .map(|i| {
            let path_len = 2 + (i % 7) as usize;
            let as_path: Vec<u32> = (0..path_len)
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

    let ingest_start = Instant::now();
    for p in 0..peers {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(
            198,
            51,
            u8::try_from(p / 250).unwrap_or(0),
            u8::try_from((p % 250) + 1).unwrap_or(1),
        ));
        for k in 0..prefixes_per_peer {
            let prefix = mixed_dfz_prefix(k)?;
            let attrs = &attr_templates[(p * 997 + k) % attr_templates.len()];
            ingestor
                .ingest(peer_ip, prefix, attrs.clone())
                .map_err(|e| e.to_string())?;
        }
    }
    ingestor.flush();
    stages.insert(
        "bmp_ingest".to_owned(),
        round6(ingest_start.elapsed().as_secs_f64()),
    );

    // Exercise 1,000 Adj-RIB-In lookups across peers and mixed prefix lengths.
    let query_start = Instant::now();
    let mut query_hits = 0usize;
    for q in 0..1_000usize {
        let p = q % peers;
        let peer_ip = IpAddr::V4(Ipv4Addr::new(
            198,
            51,
            u8::try_from(p / 250).unwrap_or(0),
            u8::try_from((p % 250) + 1).unwrap_or(1),
        ));
        let prefix = mixed_dfz_prefix((q * 97) % prefixes_per_peer)?;
        if ingestor.lookup_peer_adj_rib_in(peer_ip, prefix).is_some() {
            query_hits += 1;
        }
    }
    stages.insert(
        "bmp_adj_rib_in_queries".to_owned(),
        round6(query_start.elapsed().as_secs_f64()),
    );

    // Exercise BmpOracleDiff::compare against a 5,000-prefix modeled Loc-RIB slice.
    let diff_start = Instant::now();
    let live_rib = ingestor.to_bgp_loc_rib();
    let modeled_slice: BTreeMap<IpPrefix, _> = live_rib
        .iter()
        .take(5_000)
        .map(|(&k, v)| (k, v.clone()))
        .collect();
    let oracle_diff = BmpOracleDiff::compare(&modeled_slice, &live_rib);
    stages.insert(
        "bmp_oracle_diff".to_owned(),
        round6(diff_start.elapsed().as_secs_f64()),
    );

    let stats = ingestor.memory_stats();
    counts.insert("bmp_routes".to_owned(), stats.total_bmp_routes.into());
    counts.insert("unique_prefixes".to_owned(), stats.unique_prefixes.into());
    counts.insert(
        "unique_path_attrs".to_owned(),
        stats.unique_path_attrs.into(),
    );
    counts.insert(
        "packed_route_bytes".to_owned(),
        stats.packed_route_bytes.into(),
    );
    counts.insert("arena_bytes".to_owned(), stats.arena_bytes.into());
    counts.insert("adj_rib_in_bytes".to_owned(), stats.adj_rib_in_bytes.into());
    counts.insert("bmp_query_hits".to_owned(), query_hits.into());
    counts.insert(
        "oracle_matched_prefixes".to_owned(),
        oracle_diff.matched_prefixes.into(),
    );

    Ok((round6(t0.elapsed().as_secs_f64()), stages, counts))
}

#[allow(clippy::too_many_lines)]
fn run_acl_scale_once() -> Result<RunOutcome, String> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let t0 = Instant::now();

    let templates = 100usize;
    let lines_per_acl = 5_000usize;
    let total_bindings = 50_000usize;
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
            lines.push(AclLine {
                name: None,
                sequence: Some(u32::try_from((i + 1) * 10).unwrap_or(10)),
                action: if i % 5 == 0 {
                    AclAction::Deny
                } else {
                    AclAction::Permit
                },
                protocol: IpProtocol::Tcp,
                src_prefix: Some(src),
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![IrPortRange::single(443)],
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            });
        }
        unique_templates.push(IpAccessList {
            name: format!("ENT_TMPL_{t:03}"),
            lines,
        });
    }

    let intern_start = Instant::now();
    let mut bindings = Vec::with_capacity(total_bindings);
    for b in 0..total_bindings {
        let tmpl = &unique_templates[b % templates];
        bindings.push(store.intern_ipv4(tmpl));
    }
    stages.insert(
        "acl_intern_250m_lines".to_owned(),
        round6(intern_start.elapsed().as_secs_f64()),
    );
    counts.insert(
        "deployed_acl_lines".to_owned(),
        (total_bindings * lines_per_acl).into(),
    );
    counts.insert("unique_acls".to_owned(), store.unique_count().into());
    counts.insert(
        "interned_acl_bytes".to_owned(),
        store.total_interned_bytes().into(),
    );
    drop(bindings);

    let mut cfg = NeutralConfig::default();
    let mut src_og = NetworkObjectGroup {
        name: "SRC_1K".to_owned(),
        prefixes: Vec::with_capacity(1_000),
        ipv6_prefixes: Vec::new(),
        fqdns: Vec::new(),
        nested_groups: Vec::new(),
    };
    let mut dst_og = NetworkObjectGroup {
        name: "DST_1K".to_owned(),
        prefixes: Vec::with_capacity(1_000),
        ipv6_prefixes: Vec::new(),
        fqdns: Vec::new(),
        nested_groups: Vec::new(),
    };
    for i in 0..1_000u32 {
        src_og.prefixes.push(
            IrIpv4Prefix::new(Ipv4Addr::from_bits(0x0A01_0000 + (i << 8)), 24)
                .map_err(|e| e.to_string())?,
        );
        dst_og.prefixes.push(
            IrIpv4Prefix::new(Ipv4Addr::from_bits(0xAC10_0000 + (i << 8)), 24)
                .map_err(|e| e.to_string())?,
        );
    }
    let mut service_group = ServiceObjectGroup {
        name: "SVC_100".to_owned(),
        entries: Vec::with_capacity(100),
        nested_groups: Vec::new(),
    };
    for p in 0..100u16 {
        service_group.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Tcp,
            src_ports: Vec::new(),
            dst_ports: vec![IrPortRange::single(8000 + p)],
            icmp_type: None,
            icmp_code: None,
        });
    }
    cfg.security_mut()
        .network_object_groups
        .insert(src_og.name.clone(), src_og.into());
    cfg.security_mut()
        .network_object_groups
        .insert(dst_og.name.clone(), dst_og.into());
    cfg.security_mut()
        .service_object_groups
        .insert(service_group.name.clone(), service_group.into());

    let og_acl = IpAccessList {
        name: "OG_100M".to_owned(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log: false,
            src_object_group: Some("SRC_1K".to_owned()),
            dst_object_group: Some("DST_1K".to_owned()),
            service_object_group: Some("SVC_100".to_owned()),
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        }],
    };
    let og_start = Instant::now();
    let mut fdd = FddArena::new();
    let compiled = fdd.compile_ipv4_acl_with_config(&cfg, &og_acl);
    stages.insert(
        "og_100m_fdd_compile".to_owned(),
        round6(og_start.elapsed().as_secs_f64()),
    );
    counts.insert(
        "og_100m_permit_non_empty".to_owned(),
        (!compiled.permit.is_false()).into(),
    );

    Ok((round6(t0.elapsed().as_secs_f64()), stages, counts))
}

fn run_lazy_tier0_once(
    dir: &Path,
) -> Result<
    (
        f64,
        BTreeMap<String, f64>,
        BTreeMap<String, serde_json::Value>,
    ),
    String,
> {
    let mut stages = BTreeMap::new();
    let mut counts = BTreeMap::new();
    let t0 = Instant::now();

    let t = Instant::now();
    let mut lazy = hier_config_questions::LazySnapshot::from_dir(dir)
        .map_err(|err| format!("lazy from_dir failed: {err}"))?;
    stages.insert("lazy_init".to_string(), round6(t.elapsed().as_secs_f64()));

    let target = lazy
        .device_names()
        .into_iter()
        .next()
        .ok_or_else(|| format!("no devices found in {}", dir.display()))?;

    let t = Instant::now();
    let flr = lazy
        .filter_line_reachability(std::slice::from_ref(&target))
        .map_err(|err| format!("lazy flr failed: {err}"))?;
    stages.insert(
        "lazy_tier0_flr".to_string(),
        round6(t.elapsed().as_secs_f64()),
    );

    let t = Instant::now();
    let def = lazy
        .defined_structures(std::slice::from_ref(&target))
        .map_err(|err| format!("lazy defined_structures failed: {err}"))?;
    stages.insert(
        "lazy_tier0_defined".to_string(),
        round6(t.elapsed().as_secs_f64()),
    );

    let stats = lazy.stats();
    counts.insert(
        "total_devices".to_string(),
        serde_json::json!(stats.total_devices),
    );
    counts.insert(
        "hydrated_devices".to_string(),
        serde_json::json!(stats.hydrated_devices),
    );
    counts.insert(
        "blobs_read".to_string(),
        serde_json::json!(stats.blobs_read),
    );
    counts.insert(
        "dataplane_builds".to_string(),
        serde_json::json!(stats.dataplane_builds),
    );
    counts.insert("flr_rows".to_string(), serde_json::json!(flr.rows().len()));
    counts.insert(
        "defined_rows".to_string(),
        serde_json::json!(def.rows().len()),
    );
    counts.insert("target_device".to_string(), serde_json::json!(target));

    Ok((round6(t0.elapsed().as_secs_f64()), stages, counts))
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
            "--iterations" => {
                if let Some(val) = args.next()
                    && let Ok(n) = val.parse::<usize>()
                {
                    iterations = n.max(1);
                }
            }
            "--heavy" => heavy = true,
            "--archetype" => archetype = true,
            "--bmp-scale" => bmp_scale = true,
            "--acl-scale" => acl_scale = true,
            "--lazy-fibs" => lazy_fibs = true,
            "--lazy-tier0" => lazy_tier0 = true,
            "--stop-after" => {
                stop_after = args.next();
            }
            "--bmp-peers" => {
                if let Some(val) = args.next()
                    && let Ok(n) = val.parse::<usize>()
                {
                    bmp_peers = n.max(1);
                }
            }
            "--bmp-prefixes" => {
                if let Some(val) = args.next()
                    && let Ok(n) = val.parse::<usize>()
                {
                    bmp_prefixes = n.max(1);
                }
            }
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
        let mut stage_meds = BTreeMap::new();
        for key in cold_stages_s.keys() {
            let vals: Vec<f64> = warm.iter().filter_map(|r| r.1.get(key).copied()).collect();
            stage_meds.insert(key.clone(), round6(median(vals)));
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
