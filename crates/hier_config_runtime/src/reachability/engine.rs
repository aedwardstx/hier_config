//! Unified Reachability Analysis Engine (`analyze_reachability`) and Hop Card
//! Enricher (`enrich_trace_hops`, `enrich_trace_branch`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_dataplane::symbolic::PathConstraints;
use hier_config_dataplane::{
    Dataplane, FactoredReachabilityEngine, FlowDisposition, PacketMeta, StartLocation,
    SymbolicReachabilityEngine, Trace, TraceHopStep, TracerouteEngine, firewall_nodes_share_state,
    verify_ipv6_pmtud_return,
};
use hier_config_forwarding::FirewallSessionTable;
use hier_config_forwarding::{firewall::build_return_flow, firewall::interface_security_zone};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, StaticRoute, StaticRouteNextHop, effective_mtu,
    is_loopback_interface_name,
};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, IsisSessionCompatibilityQuestion,
    OspfSessionCompatibilityQuestion,
};
use hier_config_questions_core::{
    AnswerValue, DifferentialReachabilityQuestion, EpistemicVerdict, HeaderConstraint, IpVersion,
    UnknownsLedger, UnknownsLedgerQuestion, disposition_name,
};
use hier_config_route_arena::TrackEvaluator;
use hier_config_symbolic::{
    BddArena, BddId, DEFAULT_MAX_BDD_NODES, FddArena, FddField, FddId, Flow, FlowWitness,
    HeaderSpace, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags, TcpFlagsMatch, test_filter_with_config,
    test_ipv6_filter_with_config,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};
use serde_json::{Value, json};

use super::{
    CohortMatrixCellDto, DualStackSummaryDto, FlowChangeDto, HeaderCubeSummaryDto,
    ReachabilityAnalyzeRequest, ReachabilityAnalyzeResponse, ReachabilityWhatIfDto,
    ResolveEndpointRequest, ResolveEndpointResponse, RichTraceBranchDto, RichTraceHopDto,
    SessionCheckReportDto, SessionChecklistRowDto, StageLookup, WhatIfDiffDto,
    resolve_endpoint_spec,
};
use crate::datasets::LoadedDataset;
use crate::error::ServerError;
use crate::questions::expand_node_patterns;

fn to_json_val<T: serde::Serialize>(val: &T) -> Result<Value, ServerError> {
    serde_json::to_value(val)
        .map_err(|err| ServerError::Internal(format!("serialization error: {err}")))
}

/// Executes unified reachability, trace, cohort-matrix, or control-plane session
/// analysis over `dataset`, automatically hydrating the complete transit cone on
/// multi-thousand-device lazy repos and applying optional `what_if` overlays.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] on invalid parameters or missing stage IDs.
#[allow(clippy::too_many_lines)]
pub fn analyze_reachability(
    stage_lookup: &dyn StageLookup,
    dataset: &LoadedDataset,
    snapshot_id: &str,
    req: &ReachabilityAnalyzeRequest,
) -> Result<ReachabilityAnalyzeResponse, ServerError> {
    let mode = normalize_mode(&req.mode)?;

    // 1. Build or reuse the converged baseline snapshot & dataplane (transit-cone hydrated on lazy repos).
    let (base_snap, base_dp) = prepare_cone_snapshot_and_dataplane(dataset, req)?;
    let hydrated_cone_devices = base_snap.devices().len();

    // 2. Apply optional What-If overlay (`stage_id`, `fail_nodes`, `fail_edges`, `assume_wan_default`, `sla_overrides`).
    let has_what_if = req.what_if.as_ref().is_some_and(what_if_is_active);
    let (active_snap, active_dp, failed_nodes, failed_edges) = if let Some(wi) =
        req.what_if.as_ref()
        && has_what_if
    {
        build_what_if_dataplane(stage_lookup, dataset, snapshot_id, &base_snap, &base_dp, wi)?
    } else {
        (
            Arc::clone(&base_snap),
            Arc::clone(&base_dp),
            BTreeSet::new(),
            Vec::new(),
        )
    };

    // 3. Resolve `src` and `dst` against the active snapshot.
    let resolved_src = if req.src.trim().is_empty() {
        default_src_resolution(&active_snap)
    } else {
        resolve_endpoint_spec(
            dataset,
            Some(&active_snap),
            &ResolveEndpointRequest {
                spec: req.src.clone(),
                role: Some("src".to_string()),
                vrf: None,
            },
        )?
    };
    let resolved_dst = if req.dst.trim().is_empty() {
        default_dst_resolution(&active_snap)
    } else {
        resolve_endpoint_spec(
            dataset,
            Some(&active_snap),
            &ResolveEndpointRequest {
                spec: req.dst.clone(),
                role: Some("dst".to_string()),
                vrf: None,
            },
        )?
    };

    // 4. Parse header constraints and path constraints.
    let base_headers = build_header_constraint(req, &resolved_src, &resolved_dst)?;
    let path_constraints = build_path_constraints(&active_snap, req.path_constraints.as_ref());

    let mut resp = ReachabilityAnalyzeResponse {
        mode: mode.to_string(),
        accepted: false,
        intent_satisfied: None,
        epistemic_verdict: "proven".to_string(),
        resolved_src: resolved_src.clone(),
        resolved_dst: resolved_dst.clone(),
        hydrated_cone_devices,
        unknowns: json!({ "columns": [], "rows": [] }),
        ..ReachabilityAnalyzeResponse::default()
    };

    match mode {
        "trace" => {
            execute_trace_mode(
                &active_snap,
                &active_dp,
                req,
                &base_headers,
                &path_constraints,
                &failed_nodes,
                &failed_edges,
                &mut resp,
            );
        }
        "control_plane_session" => {
            execute_session_mode(&active_snap, &active_dp, req, &failed_edges, &mut resp)?;
        }
        "symbolic" => {
            execute_symbolic_mode(
                &active_snap,
                &active_dp,
                req,
                &base_headers,
                &path_constraints,
                &mut resp,
            )?;
        }
        "matrix" => {
            execute_matrix_mode(
                &active_snap,
                &active_dp,
                req,
                &base_headers,
                &path_constraints,
                &mut resp,
            )?;
        }
        _ => {}
    }

    // 5. Compute What-If Differential Blast Radius when active.
    if has_what_if {
        resp.what_if_diff = Some(compute_what_if_diff(
            &base_dp,
            &active_dp,
            &resolved_src.start_locations,
            &base_headers,
        )?);
    }

    // 6. Collect traversed nodes + path-scoped Unknowns Ledger + Epistemic Verdict.
    let mut traversed = BTreeSet::new();
    for br in resp.forward_traces.iter().chain(resp.return_traces.iter()) {
        for h in &br.hops {
            if active_snap.device(&h.node).is_some() {
                traversed.insert(h.node.clone());
            }
        }
    }
    if traversed.is_empty() {
        for a in resolved_src
            .resolved
            .iter()
            .chain(resolved_dst.resolved.iter())
        {
            if active_snap.device(&a.node).is_some() {
                traversed.insert(a.node.clone());
            }
        }
    }
    let traversed_vec: Vec<String> = traversed.into_iter().collect();
    let unknowns_tbl = if traversed_vec.is_empty() {
        UnknownsLedgerQuestion::new().execute(&active_snap)
    } else {
        UnknownsLedgerQuestion::new()
            .with_nodes(traversed_vec.clone())
            .execute(&active_snap)
    };
    resp.unknowns = to_json_val(&unknowns_tbl)?;

    let has_conditional_hop = resp
        .forward_traces
        .iter()
        .chain(resp.return_traces.iter())
        .flat_map(|b| &b.hops)
        .any(|h| h.epistemic_verdict == "conditional");
    let dev_verdict = traversed_vec
        .iter()
        .map(|n| UnknownsLedger::from_device(&active_snap, n).verdict)
        .max()
        .unwrap_or(EpistemicVerdict::Proven);
    let final_verdict = if dev_verdict == EpistemicVerdict::Proven && has_conditional_hop {
        EpistemicVerdict::Conditional
    } else {
        dev_verdict
    };
    resp.epistemic_verdict = final_verdict.as_str().to_string();
    resp.traversed_nodes = traversed_vec;

    // 7. Evaluate `intent` and generate 1-click `NetworkAssertion` JSON snippet.
    resp.intent_satisfied = evaluate_intent(req.intent.as_deref(), &resp);
    resp.assertion_json = Some(build_assertion_snippet(req, &resp));

    Ok(resp)
}

fn normalize_mode(raw: &str) -> Result<&'static str, ServerError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "trace" | "concrete" => Ok("trace"),
        "symbolic" | "all_packets" | "proof" => Ok("symbolic"),
        "matrix" | "cohort_matrix" => Ok("matrix"),
        "control_plane_session" | "session" | "bgp_session" | "bgp" => Ok("control_plane_session"),
        other => Err(ServerError::BadRequest(format!(
            "unsupported reachability mode '{other}'; expected 'trace', 'symbolic', 'matrix', or 'control_plane_session'"
        ))),
    }
}

fn what_if_is_active(wi: &ReachabilityWhatIfDto) -> bool {
    wi.stage_id.as_deref().is_some_and(|s| !s.trim().is_empty())
        || !wi.fail_nodes.is_empty()
        || !wi.fail_edges.is_empty()
        || wi.assume_wan_default
        || !wi.sla_overrides.is_empty()
}

fn prepare_cone_snapshot_and_dataplane(
    dataset: &LoadedDataset,
    req: &ReachabilityAnalyzeRequest,
) -> Result<(Arc<NetworkSnapshot>, Arc<Dataplane>), ServerError> {
    if !dataset.is_large_lazy_fleet() {
        let snap = dataset.snapshot()?;
        let dp = dataset.dataplane()?;
        return Ok((snap, dp));
    }

    let mut src_seeds = collect_spec_lazy_seeds(dataset, &req.src);
    let mut dst_seeds = collect_spec_lazy_seeds(dataset, &req.dst);
    let mut target_ips: Vec<IpAddr> = Vec::new();

    for raw in req
        .dst_ips
        .iter()
        .chain(req.dst_ip.iter())
        .chain(std::iter::once(&req.dst))
    {
        let clean = raw.split('@').next().unwrap_or(raw).trim();
        if let Ok(ip) = clean.parse::<IpAddr>() {
            target_ips.push(ip);
        } else if let Ok(pfx) = clean.parse::<IpPrefix>() {
            dst_seeds.extend(dataset.resolve_lazy_ip_or_prefix_seeds(clean));
            target_ips.push(pfx.addr());
        }
    }
    for raw in req.src_ips.iter().chain(req.src_ip.iter()) {
        let clean = raw.split('@').next().unwrap_or(raw).trim();
        src_seeds.extend(dataset.resolve_lazy_ip_or_prefix_seeds(clean));
    }
    if let Some(pc) = &req.path_constraints {
        src_seeds.extend(dataset.match_device_names(&pc.required_transit));
        src_seeds.extend(dataset.match_device_names(&pc.forbidden_transit));
    }
    if let Some(wi) = &req.what_if {
        src_seeds.extend(dataset.match_device_names(&wi.fail_nodes));
    }

    let max_interactive_transit_cone = 256_usize;
    let mut cone = dataset.expand_transit_cone(&src_seeds, &dst_seeds, &target_ips);
    if cone.len() > max_interactive_transit_cone {
        let mut prioritized: Vec<String> = Vec::with_capacity(max_interactive_transit_cone);
        let mut seen = BTreeSet::new();
        for n in src_seeds.iter().chain(dst_seeds.iter()).chain(cone.iter()) {
            if prioritized.len() >= max_interactive_transit_cone {
                break;
            }
            if seen.insert(n.clone()) {
                prioritized.push(n.clone());
            }
        }
        cone = prioritized;
    }
    if cone.is_empty() {
        let mut all = dataset.device_names();
        all.truncate(32);
        cone = all;
    }
    let snap = Arc::new(dataset.build_scoped_snapshot(&cone)?);
    let dp = Arc::new(Dataplane::from_snapshot_lazy(&snap));
    Ok((snap, dp))
}

fn collect_spec_lazy_seeds(dataset: &LoadedDataset, spec: &str) -> Vec<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let core = trimmed
        .split("@vrf")
        .next()
        .unwrap_or(trimmed)
        .split('[')
        .next()
        .unwrap_or(trimmed)
        .trim();
    if let Some((_, _, Some(node))) = core.rsplit_once('@').map(|(l, r)| (l, "", Some(r)))
        && core.to_ascii_lowercase().starts_with("fe80:")
    {
        return dataset.match_device_names(&[node.to_string()]);
    }
    let by_ip = dataset.resolve_lazy_ip_or_prefix_seeds(core);
    if !by_ip.is_empty() {
        return by_ip;
    }
    if let Some(role) = core
        .strip_prefix("role:")
        .or_else(|| core.strip_prefix("@role:"))
    {
        let r = role.trim();
        return dataset
            .lazy_device_summaries()
            .into_iter()
            .filter(|s| s.role.eq_ignore_ascii_case(r))
            .map(|s| s.id)
            .collect();
    }
    let by_glob = dataset.match_device_names(&[core.to_string()]);
    if !by_glob.is_empty() {
        return by_glob;
    }
    dataset.match_devices_regex(core)
}

type WhatIfDataplaneBundle = (
    Arc<NetworkSnapshot>,
    Arc<Dataplane>,
    BTreeSet<String>,
    Vec<(String, String)>,
);

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_what_if_dataplane(
    stage_lookup: &dyn StageLookup,
    dataset: &LoadedDataset,
    snapshot_id: &str,
    base_snap: &NetworkSnapshot,
    base_dp: &Dataplane,
    wi: &ReachabilityWhatIfDto,
) -> Result<WhatIfDataplaneBundle, ServerError> {
    let mut cand = if let Some(stage_id) = wi
        .stage_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let session = stage_lookup.get_stage_overlay(snapshot_id, stage_id)?;
        let base_nodes: Vec<String> = base_snap.devices().keys().cloned().collect();
        let mut union_nodes: BTreeSet<String> = base_nodes.iter().cloned().collect();
        let extra_scope: Vec<String> = session
            .scope_nodes
            .iter()
            .filter(|n| !union_nodes.contains(*n))
            .cloned()
            .collect();
        union_nodes.extend(session.scope_nodes.iter().cloned());
        if !extra_scope.is_empty() && dataset.is_large_lazy_fleet() {
            union_nodes.extend(dataset.expand_transit_cone(&base_nodes, &extra_scope, &[]));
        }

        let mut scoped_cand = NetworkSnapshot::new();
        for name in &union_nodes {
            if let Ok(dev) = session.staged.candidate().hydrate_single_device(name) {
                scoped_cand = scoped_cand.with_device(name.clone(), (*dev).clone());
            } else if let Some(dev) = base_snap.device(name) {
                scoped_cand = scoped_cand.with_device(name.clone(), dev.clone());
            }
        }
        if let Some(raw_l1) = base_snap.raw_layer1() {
            scoped_cand = scoped_cand.with_layer1(raw_l1.clone());
        }
        for host in base_snap.hosts().values() {
            scoped_cand = scoped_cand.with_host(host.clone());
        }
        scoped_cand
    } else {
        base_snap.clone()
    };

    let failed_nodes: BTreeSet<String> = expand_node_patterns(&cand, &wi.fail_nodes)
        .into_iter()
        .collect();
    let failed_edges = parse_fail_edges(&wi.fail_edges);
    let failed_edge_set: BTreeSet<(String, String)> = failed_edges.iter().cloned().collect();

    if !failed_nodes.is_empty() || !failed_edge_set.is_empty() || wi.assume_wan_default {
        let mut rebuilt = NetworkSnapshot::new();
        for (dev_name, dev) in cand.devices() {
            let mut d = dev.clone();
            if failed_nodes.contains(dev_name) {
                for iface in d.neutral.interfaces.values_mut() {
                    iface.enabled = Some(false);
                }
            } else {
                for iface in d.neutral.interfaces.values_mut() {
                    if failed_edge_set.contains(&(dev_name.clone(), iface.name.to_string())) {
                        iface.enabled = Some(false);
                    }
                }
            }
            if wi.assume_wan_default && is_wan_or_border_device(dev_name, &d) {
                inject_wan_default_routes(&mut d);
            }
            rebuilt = rebuilt.with_device(dev_name.clone(), d);
        }
        if let Some(raw_l1) = cand.raw_layer1() {
            let mut filtered_l1 = Layer1Topology::new();
            for edge in raw_l1.edges() {
                let drop_e = failed_nodes.contains(&edge.node1.node)
                    || failed_nodes.contains(&edge.node2.node)
                    || failed_edge_set
                        .contains(&(edge.node1.node.clone(), edge.node1.interface.clone()))
                    || failed_edge_set
                        .contains(&(edge.node2.node.clone(), edge.node2.interface.clone()));
                if !drop_e {
                    filtered_l1.add_edge(Layer1Edge::new(
                        NodeInterface::new(&edge.node1.node, &edge.node1.interface),
                        NodeInterface::new(&edge.node2.node, &edge.node2.interface),
                    ));
                }
            }
            rebuilt = rebuilt.with_layer1(filtered_l1);
        }
        for host in cand.hosts().values() {
            rebuilt = rebuilt.with_host(host.clone());
        }
        cand = rebuilt;
    }

    let mut tracks = TrackEvaluator::new();
    let mut has_track_override = false;
    for (key, val) in &wi.sla_overrides {
        // Supports `"<node>:<track_id>"`, `"track:<node>:<track_id>"`, or `"<track_id>"` -> bool
        let trimmed = key.strip_prefix("track:").unwrap_or(key);
        let tid_str = trimmed.rsplit_once(':').map_or(trimmed, |(_, t)| t);
        if let Ok(tid) = tid_str.parse::<u32>()
            && let Some(up) = val.as_bool()
        {
            tracks = tracks.with_override(tid, up);
            has_track_override = true;
        }
    }

    let dp = if has_track_override {
        Dataplane::from_snapshot_with_tracks(&cand, &tracks)
    } else {
        base_dp.fork_with_snapshot(&cand)
    };
    Ok((Arc::new(cand), Arc::new(dp), failed_nodes, failed_edges))
}

fn is_wan_or_border_device(name: &str, dev: &hier_config_ir::DeviceConfig) -> bool {
    let lower = name.to_ascii_lowercase();
    if ["wan", "edge", "border", "isp", "inet", "igw"]
        .iter()
        .any(|k| lower.contains(k))
    {
        return true;
    }
    dev.neutral.interfaces.values().any(|i| {
        let il = i.name.to_ascii_lowercase();
        let dl = i.description.as_deref().unwrap_or("").to_ascii_lowercase();
        il.contains("wan") || dl.contains("wan") || dl.contains("isp") || dl.contains("internet")
    })
}

fn inject_wan_default_routes(dev: &mut hier_config_ir::DeviceConfig) {
    let has_v4_def = dev
        .neutral
        .routing
        .static_routes
        .iter()
        .any(|r| matches!(r.prefix, IpPrefix::V4(p) if p.prefix_len() == 0));
    let has_v6_def = dev
        .neutral
        .routing
        .static_routes
        .iter()
        .any(|r| matches!(r.prefix, IpPrefix::V6(p) if p.prefix_len() == 0));
    let wan_iface = dev
        .neutral
        .interfaces
        .values()
        .find(|i| {
            i.is_enabled()
                && !is_loopback_interface_name(&i.name)
                && (!i.ipv4_addresses().is_empty() || !i.ipv6_addresses().is_empty())
        })
        .map(|i| i.name.clone());
    let Some(if_name) = wan_iface else {
        return;
    };
    if !has_v4_def && let Ok(p4) = "0.0.0.0/0".parse::<IpPrefix>() {
        dev.neutral
            .routing_mut()
            .static_routes
            .push(StaticRoute::new(
                p4,
                StaticRouteNextHop::Interface {
                    interface: if_name.to_string(),
                },
            ));
    }
    if !has_v6_def && let Ok(p6) = "::/0".parse::<IpPrefix>() {
        dev.neutral
            .routing_mut()
            .static_routes
            .push(StaticRoute::new(
                p6,
                StaticRouteNextHop::Interface {
                    interface: if_name.to_string(),
                },
            ));
    }
}

fn parse_fail_edges(raw: &[Value]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in raw {
        if let Some(obj) = item.as_object() {
            if let (Some(n), Some(i)) = (
                obj.get("node")
                    .or_else(|| obj.get("device"))
                    .and_then(Value::as_str),
                obj.get("interface")
                    .or_else(|| obj.get("iface"))
                    .and_then(Value::as_str),
            ) {
                out.push((n.trim().to_string(), i.trim().to_string()));
            }
            if let (Some(n1), Some(i1), Some(n2), Some(i2)) = (
                obj.get("node1").and_then(Value::as_str),
                obj.get("iface1")
                    .or_else(|| obj.get("interface1"))
                    .and_then(Value::as_str),
                obj.get("node2").and_then(Value::as_str),
                obj.get("iface2")
                    .or_else(|| obj.get("interface2"))
                    .and_then(Value::as_str),
            ) {
                out.push((n1.trim().to_string(), i1.trim().to_string()));
                out.push((n2.trim().to_string(), i2.trim().to_string()));
            }
            continue;
        }
        let Some(s) = item.as_str() else {
            continue;
        };
        for side in s.split([';', ',']) {
            for ep in side.split("<->").flat_map(|p| p.split("->")) {
                let ep = ep.trim();
                if let Some(open) = ep.find('[')
                    && let Some(close) = ep.rfind(']')
                    && close > open + 1
                {
                    out.push((
                        ep[..open].trim().to_string(),
                        ep[open + 1..close].trim().to_string(),
                    ));
                } else if let Some((n, i)) = ep.split_once(':') {
                    out.push((n.trim().to_string(), i.trim().to_string()));
                }
            }
        }
    }
    out
}

fn default_src_resolution(snap: &NetworkSnapshot) -> ResolveEndpointResponse {
    let first = snap
        .devices()
        .keys()
        .next()
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    ResolveEndpointResponse {
        spec: first.clone(),
        start_locations: vec![StartLocation::node_vrf(first, DEFAULT_VRF)],
        ..ResolveEndpointResponse::default()
    }
}

fn default_dst_resolution(snap: &NetworkSnapshot) -> ResolveEndpointResponse {
    let second = snap
        .devices()
        .keys()
        .nth(1)
        .or_else(|| snap.devices().keys().next())
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    ResolveEndpointResponse {
        spec: second,
        ..ResolveEndpointResponse::default()
    }
}

fn parse_proto_str(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "icmp" => 1,
        "igmp" => 2,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "icmpv6" => 58,
        "ospf" => 89,
        "vrrp" => 112,
        other => other.parse::<u8>().unwrap_or(6),
    }
}

fn parse_port_val(v: &Value) -> Option<HsPortRange> {
    if let Some(n) = v.as_u64().and_then(|x| u16::try_from(x).ok()) {
        return Some(HsPortRange::single(n));
    }
    if let Some(s) = v.as_str() {
        if let Some((lo, hi)) = s.split_once('-') {
            let l = lo.trim().parse::<u16>().ok()?;
            let h = hi.trim().parse::<u16>().ok()?;
            return HsPortRange::new(l, h).ok();
        }
        return s.trim().parse::<u16>().ok().map(HsPortRange::single);
    }
    None
}

fn parse_hs_cidr(raw: &str) -> Result<HsIpPrefix, ServerError> {
    let clean = raw.split('%').next().unwrap_or(raw).trim();
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => HsIpv4Prefix::new(v4, 32)
                .map(HsIpPrefix::V4)
                .map_err(|e| ServerError::BadRequest(e.to_string())),
            IpAddr::V6(v6) => HsIpv6Prefix::new(v6, 128)
                .map(HsIpPrefix::V6)
                .map_err(|e| ServerError::BadRequest(e.to_string())),
        };
    }
    let pfx: IpPrefix = clean
        .parse()
        .map_err(|e| ServerError::BadRequest(format!("invalid IP/CIDR '{raw}': {e}")))?;
    match pfx {
        IpPrefix::V4(v4) => HsIpv4Prefix::new(v4.network(), v4.prefix_len())
            .map(HsIpPrefix::V4)
            .map_err(|e| ServerError::BadRequest(e.to_string())),
        IpPrefix::V6(v6) => HsIpv6Prefix::new(v6.network(), v6.prefix_len())
            .map(HsIpPrefix::V6)
            .map_err(|e| ServerError::BadRequest(e.to_string())),
    }
}

fn parse_tcp_flags_list(flags: &[String]) -> Option<TcpFlagsMatch> {
    if flags.is_empty() {
        return None;
    }
    let mut mask = 0u8;
    let mut val = 0u8;
    for raw in flags {
        for tok in raw.split(['|', ',', '+', ' ']).map(str::trim) {
            if tok.is_empty() {
                continue;
            }
            let neg = tok.starts_with('!');
            let name = tok.trim_start_matches('!').to_ascii_uppercase();
            let bit = match name.as_str() {
                "FIN" => TcpFlags::FIN,
                "SYN" => TcpFlags::SYN,
                "RST" => TcpFlags::RST,
                "PSH" | "PUSH" => TcpFlags::PSH,
                "ACK" => TcpFlags::ACK,
                "URG" => TcpFlags::URG,
                "ECE" => TcpFlags::ECE,
                "CWR" => TcpFlags::CWR,
                other => other.parse::<u8>().unwrap_or(0),
            };
            if bit != 0 {
                mask |= bit;
                if !neg {
                    val |= bit;
                }
            }
        }
    }
    (mask != 0).then(|| TcpFlagsMatch::new(mask, val))
}

fn build_header_constraint(
    req: &ReachabilityAnalyzeRequest,
    resolved_src: &ResolveEndpointResponse,
    resolved_dst: &ResolveEndpointResponse,
) -> Result<HeaderConstraint, ServerError> {
    let mut hc = HeaderConstraint::any();
    match req
        .ip_version
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("v4" | "ipv4" | "4") => hc.ip_version = Some(IpVersion::V4),
        Some("v6" | "ipv6" | "6") => hc.ip_version = Some(IpVersion::V6),
        _ => {}
    }

    for raw in req.src_ips.iter().chain(req.src_ip.iter()) {
        hc.src_prefixes.push(parse_hs_cidr(raw)?);
    }
    if hc.src_prefixes.is_empty()
        && let Ok(p) = parse_hs_cidr(req.src.split('@').next().unwrap_or(&req.src))
    {
        hc.src_prefixes.push(p);
    }

    for raw in req.dst_ips.iter().chain(req.dst_ip.iter()) {
        hc.dst_prefixes.push(parse_hs_cidr(raw)?);
    }
    if hc.dst_prefixes.is_empty() {
        hc.dst_prefixes
            .clone_from(&resolved_dst.dst_headers.dst_prefixes);
    }
    let _ = resolved_src;

    for p in req.protocols.iter().chain(req.protocol.iter()) {
        hc.ip_protocols.push(parse_proto_str(p));
    }
    for sp in &req.src_ports {
        if let Some(r) = parse_port_val(sp) {
            hc.src_ports.push(r);
        }
    }
    if let Some(sp) = req.src_port {
        hc.src_ports.push(HsPortRange::single(sp));
    }
    for dp in &req.dst_ports {
        if let Some(r) = parse_port_val(dp) {
            hc.dst_ports.push(r);
        }
    }
    if let Some(dp) = req.dst_port {
        hc.dst_ports.push(HsPortRange::single(dp));
    }
    if let Some(it) = req.icmp_type {
        hc.icmp_types.push(it);
    }
    if let Some(ic) = req.icmp_code {
        hc.icmp_codes.push(ic);
    }
    hc.tcp_flags = parse_tcp_flags_list(&req.tcp_flags);

    Ok(hc)
}

fn build_path_constraints(
    snap: &NetworkSnapshot,
    dto: Option<&super::ReachabilityPathConstraintsDto>,
) -> PathConstraints {
    let mut pc = PathConstraints::default();
    if let Some(d) = dto {
        for n in expand_node_patterns(snap, &d.required_transit) {
            pc.required_transit_nodes.insert(n);
        }
        for n in expand_node_patterns(snap, &d.forbidden_transit) {
            pc.forbidden_transit_nodes.insert(n);
        }
    }
    pc
}

fn encode_header_with_meta(
    arena: &mut BddArena,
    hc: &HeaderConstraint,
    dscp: Option<u8>,
    ttl: Option<u8>,
) -> Result<BddId, ServerError> {
    let mut bdd = hc
        .encode(arena)
        .map_err(|e| ServerError::BadRequest(e.to_string()))?;
    if let Some(d) = dscp {
        let vars = HeaderSpace::dscp_vars();
        let val = d & 0x3f;
        for (idx, &var) in vars.iter().enumerate() {
            let bit = ((val >> (5 - idx)) & 1) == 1;
            let lit = arena
                .literal(var, bit)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
            bdd = arena
                .and(bdd, lit)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
        }
    }
    if let Some(t) = ttl {
        let vars = HeaderSpace::ttl_vars();
        for (idx, &var) in vars.iter().enumerate() {
            let bit = ((t >> (7 - idx)) & 1) == 1;
            let lit = arena
                .literal(var, bit)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
            bdd = arena
                .and(bdd, lit)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
        }
    }
    Ok(bdd)
}

fn choose_families(
    req: &ReachabilityAnalyzeRequest,
    src_res: &ResolveEndpointResponse,
    dst_res: &ResolveEndpointResponse,
) -> Vec<IpVersion> {
    match req
        .ip_version
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("v4" | "ipv4" | "4") => vec![IpVersion::V4],
        Some("v6" | "ipv6" | "6") => vec![IpVersion::V6],
        Some("dual" | "both") => vec![IpVersion::V4, IpVersion::V6],
        _ => {
            let both_v4 = src_res.ip_families.iter().any(|f| f == "ipv4")
                && dst_res.ip_families.iter().any(|f| f == "ipv4");
            let both_v6 = src_res.ip_families.iter().any(|f| f == "ipv6")
                && dst_res.ip_families.iter().any(|f| f == "ipv6");
            match (both_v4, both_v6) {
                (true, true) => vec![IpVersion::V4, IpVersion::V6],
                (false, true) => vec![IpVersion::V6],
                _ => vec![IpVersion::V4],
            }
        }
    }
}

fn pick_concrete_dst_ip(
    family: IpVersion,
    req: &ReachabilityAnalyzeRequest,
    dst_res: &ResolveEndpointResponse,
) -> Option<IpAddr> {
    for raw in req.dst_ips.iter().chain(req.dst_ip.iter()) {
        if let Ok(ip) = raw.trim().parse::<IpAddr>()
            && (ip.is_ipv6() == (family == IpVersion::V6))
        {
            return Some(ip);
        }
    }
    if let Ok(ip) = req
        .dst
        .split('@')
        .next()
        .unwrap_or(&req.dst)
        .split('%')
        .next()
        .unwrap_or(&req.dst)
        .trim()
        .parse::<IpAddr>()
        && (ip.is_ipv6() == (family == IpVersion::V6))
    {
        return Some(ip);
    }
    for anchor in &dst_res.resolved {
        let list = if family == IpVersion::V6 {
            &anchor.ipv6
        } else {
            &anchor.ipv4
        };
        if let Some(first) = list.first()
            && let Ok(ip) = first.parse::<IpAddr>()
        {
            return Some(ip);
        }
    }
    for pfx in &dst_res.dst_headers.dst_prefixes {
        match (family, pfx) {
            (IpVersion::V4, HsIpPrefix::V4(v4)) => {
                let host = if v4.prefix_len() < 31 {
                    Ipv4Addr::from_bits(v4.addr().to_bits().saturating_add(1))
                } else {
                    v4.addr()
                };
                return Some(IpAddr::V4(host));
            }
            (IpVersion::V6, HsIpPrefix::V6(v6)) => {
                let host = if v6.prefix_len() < 127 {
                    Ipv6Addr::from_bits(v6.addr().to_bits().saturating_add(1))
                } else {
                    v6.addr()
                };
                return Some(IpAddr::V6(host));
            }
            _ => {}
        }
    }
    None
}

fn pick_concrete_src_ip(
    dataplane: &Dataplane,
    start: &StartLocation,
    dst_ip: IpAddr,
    req: &ReachabilityAnalyzeRequest,
) -> Option<IpAddr> {
    for raw in req.src_ips.iter().chain(req.src_ip.iter()) {
        if let Ok(ip) = raw.trim().parse::<IpAddr>()
            && ip.is_ipv6() == dst_ip.is_ipv6()
        {
            return Some(ip);
        }
    }
    let clean_src = req
        .src
        .split('@')
        .next()
        .unwrap_or(&req.src)
        .split('%')
        .next()
        .unwrap_or(&req.src)
        .trim();
    if let Ok(ip) = clean_src.parse::<IpAddr>()
        && ip.is_ipv6() == dst_ip.is_ipv6()
    {
        return Some(ip);
    }
    TracerouteEngine::new(dataplane).infer_source_ip(start, dst_ip)
}

fn concrete_flow_for_family(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    req: &ReachabilityAnalyzeRequest,
    base_headers: &HeaderConstraint,
) -> Flow {
    let default_proto = if dst_ip.is_ipv6() && req.icmp_type.is_some() {
        58
    } else if req.icmp_type.is_some() {
        1
    } else {
        6
    };
    let ip_protocol = base_headers
        .ip_protocols
        .first()
        .copied()
        .unwrap_or_else(|| {
            if dst_ip.is_ipv6() && base_headers.ip_protocols == [1] {
                58
            } else {
                default_proto
            }
        });
    let src_port = base_headers.src_ports.first().map_or(54_321, |r| r.start());
    let dst_port = if ip_protocol == 1 || ip_protocol == 58 {
        0
    } else {
        base_headers.dst_ports.first().map_or(443, |r| r.start())
    };
    let icmp_type = req.icmp_type.unwrap_or(if ip_protocol == 1 {
        8
    } else if ip_protocol == 58 {
        128
    } else {
        0
    });
    let icmp_code = req.icmp_code.unwrap_or(0);
    let tcp_flags = if let Some(m) = base_headers.tcp_flags {
        TcpFlags::from_bits(m.value())
    } else if ip_protocol == 6 {
        TcpFlags::from_bits(TcpFlags::SYN)
    } else {
        TcpFlags::NONE
    };

    Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    }
}

fn trace_satisfies_path_constraints(trace: &Trace, pc: &PathConstraints) -> bool {
    if pc.is_empty() {
        return true;
    }
    let visited: BTreeSet<&str> = trace.hops.iter().map(|h| h.node.as_str()).collect();
    if pc
        .forbidden_transit_nodes
        .iter()
        .any(|f| visited.contains(f.as_str()))
    {
        return false;
    }
    pc.required_transit_nodes
        .iter()
        .all(|r| visited.contains(r.as_str()))
}

fn is_branch_accepted(disp: &str) -> bool {
    matches!(disp, "accepted" | "delivered_to_subnet" | "exits_network")
}

#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::too_many_arguments
)]
fn execute_trace_mode(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    req: &ReachabilityAnalyzeRequest,
    base_headers: &HeaderConstraint,
    path_constraints: &PathConstraints,
    failed_nodes: &BTreeSet<String>,
    failed_edges: &[(String, String)],
    resp: &mut ReachabilityAnalyzeResponse,
) {
    let families = choose_families(req, &resp.resolved_src, &resp.resolved_dst);
    let starts = if resp.resolved_src.start_locations.is_empty() {
        default_src_resolution(snap).start_locations
    } else {
        resp.resolved_src.start_locations.clone()
    };

    let failed_edge_set: BTreeSet<(String, String)> = failed_edges.iter().cloned().collect();
    let mut engine = TracerouteEngine::new(dataplane)
        .with_ignore_filters(req.ignore_filters)
        .with_packet_size(
            req.packet_size_bytes.unwrap_or(0),
            req.df_bit.unwrap_or(false),
        )
        .with_mpls_label_stack(&req.mpls_label_stack)
        .with_fast_reroute(true)
        .with_stateful_return_check(req.stateful_firewall)
        .with_check_ipv6_pmtud(req.check_ipv6_pmtud);
    if !failed_nodes.is_empty() || !failed_edge_set.is_empty() {
        engine = engine.with_failure_mask(failed_nodes, &failed_edge_set);
    }

    let mut meta = PacketMeta::with_dscp(req.dscp.unwrap_or(0));
    if let Some(ttl) = req.ttl {
        meta = meta.with_ttl(ttl);
    }

    let mut v4_ok: Option<bool> = None;
    let mut v6_ok: Option<bool> = None;
    let mut v4_any_drop = false;
    let mut v6_any_drop = false;
    let mut v4_disp: Option<String> = None;
    let mut v6_disp: Option<String> = None;
    let mut any_asymmetric = false;

    for &family in &families {
        let Some(dst_ip) = pick_concrete_dst_ip(family, req, &resp.resolved_dst) else {
            continue;
        };
        let fam_label = if family == IpVersion::V6 {
            "ipv6"
        } else {
            "ipv4"
        };

        for start in starts.iter().take(4) {
            let Some(src_ip) = pick_concrete_src_ip(dataplane, start, dst_ip, req) else {
                continue;
            };
            let flow = concrete_flow_for_family(src_ip, dst_ip, req, base_headers);
            let witness = FlowWitness { flow, meta };
            let start_str = format_start(start);

            let raw_fwd_traces = engine.trace_witness(start, witness);
            let ecmp_total = raw_fwd_traces.len().max(1);

            for (idx, tr) in raw_fwd_traces.iter().enumerate() {
                let mut rich = enrich_trace_branch(
                    snap,
                    dataplane,
                    tr,
                    Some(flow),
                    Some(&start_str),
                    Some(fam_label),
                    req.ttl,
                    &req.mpls_label_stack,
                    req.packet_size_bytes,
                    req.df_bit,
                    idx + 1,
                    ecmp_total,
                );
                if !trace_satisfies_path_constraints(tr, path_constraints) {
                    rich.disposition = "waypoint_constraint_violated".to_string();
                }
                let ok = is_branch_accepted(&rich.disposition);
                if family == IpVersion::V6 {
                    v6_ok = Some(v6_ok.unwrap_or(false) || ok);
                    v6_any_drop |= !ok;
                    if v6_disp.is_none() || (ok && !v6_any_drop) {
                        v6_disp = Some(rich.disposition.clone());
                    }
                } else {
                    v4_ok = Some(v4_ok.unwrap_or(false) || ok);
                    v4_any_drop |= !ok;
                    if v4_disp.is_none() || (ok && !v4_any_drop) {
                        v4_disp = Some(rich.disposition.clone());
                    }
                }
                resp.forward_traces.push(rich);
            }

            if req.bidirectional {
                let (ret_branches, asym) = evaluate_return_traces(
                    snap,
                    dataplane,
                    &engine,
                    start,
                    witness,
                    &raw_fwd_traces,
                    req.stateful_firewall,
                    fam_label,
                    req.ttl,
                    req.packet_size_bytes,
                    req.df_bit,
                );
                any_asymmetric |= asym;
                let ret_ok = ret_branches
                    .iter()
                    .any(|b| is_branch_accepted(&b.disposition));
                if !ret_branches.is_empty() && !ret_ok {
                    if family == IpVersion::V6 {
                        v6_ok = Some(false);
                        v6_disp = ret_branches
                            .first()
                            .map(|b| format!("return_{}", b.disposition));
                    } else {
                        v4_ok = Some(false);
                        v4_disp = ret_branches
                            .first()
                            .map(|b| format!("return_{}", b.disposition));
                    }
                }
                resp.return_traces.extend(ret_branches);
            }

            if req.check_ipv6_pmtud && family == IpVersion::V6 {
                let empty_sessions = FirewallSessionTable::new();
                let (pmtud_ok, pmtud_msg) = if raw_fwd_traces.is_empty() {
                    (
                        false,
                        "No forward IPv6 hop available to originate ICMPv6 Packet Too Big probe"
                            .to_string(),
                    )
                } else {
                    let ok = raw_fwd_traces
                        .iter()
                        .all(|tr| verify_ipv6_pmtud_return(dataplane, flow, tr, &empty_sessions));
                    let origin = raw_fwd_traces
                        .first()
                        .and_then(|t| t.hops.last())
                        .map_or("unknown", |h| h.node.as_str());
                    let detail = if ok {
                        format!(
                            "ICMPv6 Type 2 (Packet Too Big) from {origin} -> {src_ip} is permitted end-to-end"
                        )
                    } else {
                        format!(
                            "ICMPv6 Type 2 (Packet Too Big) along forward path -> {src_ip} failed — IPv6 Path MTU Discovery will blackhole oversized flows!"
                        )
                    };
                    (ok, detail)
                };
                resp.ipv6_pmtud_ok = Some(pmtud_ok);
                resp.ipv6_pmtud_detail = Some(pmtud_msg);
            }
        }
    }

    if req.bidirectional {
        resp.asymmetric_return = Some(any_asymmetric);
    }

    if families.len() > 1 || (v4_disp.is_some() && v6_disp.is_some()) {
        if v4_ok == Some(true) && v4_any_drop {
            v4_disp = Some("partial".to_string());
        }
        if v6_ok == Some(true) && v6_any_drop {
            v6_disp = Some("partial".to_string());
        }
        let drift = match (v4_ok, v4_any_drop, v6_ok, v6_any_drop) {
            (Some(a), ad, Some(b), bd) => a != b || ad != bd,
            _ => false,
        };
        let summary = if drift {
            format!(
                "Dual-stack policy drift detected: IPv4 is '{}' while IPv6 is '{}'",
                v4_disp.as_deref().unwrap_or("unconfigured"),
                v6_disp.as_deref().unwrap_or("unconfigured")
            )
        } else {
            format!(
                "IPv4 ({}) and IPv6 ({}) policies are aligned",
                v4_disp.as_deref().unwrap_or("n/a"),
                v6_disp.as_deref().unwrap_or("n/a")
            )
        };
        resp.dual_stack = Some(DualStackSummaryDto {
            ipv4_verdict: v4_disp,
            ipv6_verdict: v6_disp,
            policy_drift: drift,
            summary: Some(summary),
        });
    }

    resp.accepted = match (v4_ok, v6_ok) {
        (Some(a), Some(b)) => a || b,
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => false,
    };
    if req.bidirectional && !resp.return_traces.is_empty() {
        let ret_any_ok = resp
            .return_traces
            .iter()
            .any(|b| is_branch_accepted(&b.disposition));
        resp.accepted &= ret_any_ok;
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_return_traces(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    engine: &TracerouteEngine<'_>,
    start: &StartLocation,
    witness: FlowWitness,
    fwd_traces: &[Trace],
    stateful_firewall: bool,
    fam_label: &str,
    initial_ttl: Option<u8>,
    packet_size_bytes: Option<u32>,
    df_bit: Option<bool>,
) -> (Vec<RichTraceBranchDto>, bool) {
    let mut out = Vec::new();
    let mut asymmetric = false;

    if stateful_firewall {
        let bidir = engine.trace_bidirectional_witness(start, witness);
        for bt in bidir {
            let fwd_nodes: Vec<&str> = bt
                .forward_trace
                .hops
                .iter()
                .map(|h| h.node.as_str())
                .collect();
            let rev_total = bt.reverse_traces.len().max(1);
            for (idx, rev) in bt.reverse_traces.iter().enumerate() {
                let rev_nodes: Vec<&str> = rev.hops.iter().map(|h| h.node.as_str()).collect();
                let mut rev_reversed = rev_nodes.clone();
                rev_reversed.reverse();
                let path_differs =
                    !fwd_nodes.is_empty() && !rev_nodes.is_empty() && fwd_nodes != rev_reversed;
                if path_differs {
                    asymmetric = true;
                }
                let mut rich = enrich_trace_branch(
                    snap,
                    dataplane,
                    rev,
                    bt.reverse_flow,
                    rev.hops.first().map(|h| h.node.as_str()),
                    Some(fam_label),
                    initial_ttl,
                    &[],
                    packet_size_bytes,
                    df_bit,
                    idx + 1,
                    rev_total,
                );
                // Detect Asymmetric Stateful Firewall Drop when reverse path drops on a firewall not sharing HA state with any forward hop.
                if path_differs
                    && matches!(rich.disposition.as_str(), "denied_in" | "denied_out")
                    && let Some(drop_hop) = rich.hops.last()
                    && !fwd_nodes
                        .iter()
                        .any(|&fn_name| firewall_nodes_share_state(snap, fn_name, &drop_hop.node))
                {
                    rich.disposition = "asymmetric_firewall_drop".to_string();
                }
                out.push(rich);
            }
        }
    } else {
        for fwd in fwd_traces {
            let Some(last_hop) = fwd.hops.last() else {
                continue;
            };
            let rev_start = StartLocation::node_vrf(last_hop.node.clone(), last_hop.vrf.clone());
            let rev_flow = build_return_flow(witness.flow);
            let rev_traces = engine.trace_witness(
                &rev_start,
                FlowWitness {
                    flow: rev_flow,
                    meta: witness.meta,
                },
            );
            let fwd_nodes: Vec<&str> = fwd.hops.iter().map(|h| h.node.as_str()).collect();
            let rev_total = rev_traces.len().max(1);
            for (idx, rev) in rev_traces.iter().enumerate() {
                let mut rev_reversed: Vec<&str> =
                    rev.hops.iter().map(|h| h.node.as_str()).collect();
                rev_reversed.reverse();
                if !fwd_nodes.is_empty() && fwd_nodes != rev_reversed {
                    asymmetric = true;
                }
                out.push(enrich_trace_branch(
                    snap,
                    dataplane,
                    rev,
                    Some(rev_flow),
                    Some(&last_hop.node),
                    Some(fam_label),
                    initial_ttl,
                    &[],
                    packet_size_bytes,
                    df_bit,
                    idx + 1,
                    rev_total,
                ));
            }
        }
    }

    (out, asymmetric)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn execute_session_mode(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    req: &ReachabilityAnalyzeRequest,
    failed_edges: &[(String, String)],
    resp: &mut ReachabilityAnalyzeResponse,
) -> Result<(), ServerError> {
    let Some(src_anchor) = resp.resolved_src.resolved.first().cloned() else {
        return Err(ServerError::BadRequest(format!(
            "could not resolve source BGP speaker '{}'",
            req.src
        )));
    };
    let Some(dst_anchor) = resp.resolved_dst.resolved.first().cloned() else {
        return Err(ServerError::BadRequest(format!(
            "could not resolve peer BGP speaker '{}'",
            req.dst
        )));
    };

    let src_node = &src_anchor.node;
    let dst_node = &dst_anchor.node;

    // Pick IPv6 if explicitly requested or only IPv6 exists on both; else IPv4.
    let use_v6 = req
        .ip_version
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("v6") || v.eq_ignore_ascii_case("ipv6"))
        || (src_anchor.ipv4.is_empty() && !src_anchor.ipv6.is_empty());
    let fam_label = if use_v6 { "ipv6" } else { "ipv4" };

    // Prefer an explicitly configured BGP neighbor on `src_node` matching `dst_node` (or `req.dst`)
    // so multi-interface / multi-VRF routers test the exact configured peering IP & VRF!
    let matched_peer = resp.resolved_src.bgp_peers.iter().find(|p| {
        let fam_matches = p
            .peer_ip
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_ipv6() == use_v6);
        fam_matches
            && (p.remote_node.as_deref() == Some(dst_node.as_str()) || p.peer_ip == req.dst.trim())
    });

    let src_vrf = matched_peer
        .and_then(|p| p.vrf.as_deref())
        .or(src_anchor.vrf.as_deref())
        .unwrap_or(DEFAULT_VRF);
    let dst_vrf = dst_anchor.vrf.as_deref().unwrap_or(DEFAULT_VRF);

    let dst_ip: IpAddr = matched_peer
        .and_then(|p| p.peer_ip.parse().ok())
        .or_else(|| {
            (if use_v6 {
                dst_anchor.ipv6.first()
            } else {
                dst_anchor.ipv4.first()
            })
            .and_then(|s| s.parse().ok())
        })
        .ok_or_else(|| {
            ServerError::BadRequest(format!(
                "peer '{dst_node}' has no active {fam_label} address"
            ))
        })?;

    let start_loc = StartLocation::node_vrf(src_node.clone(), src_vrf.to_string());
    let src_ip = lookup_configured_bgp_source_ip(snap, src_node, src_vrf, dst_ip)
        .or_else(|| pick_concrete_src_ip(dataplane, &start_loc, dst_ip, req))
        .ok_or_else(|| {
            ServerError::BadRequest(format!(
                "speaker '{src_node}' has no active {fam_label} source address"
            ))
        })?;

    let mut checks: Vec<SessionChecklistRowDto> = Vec::new();

    // 1. ASN & Address-Family Compatibility + Configured Neighbor Lookup
    let local_cfg = find_bgp_neighbor_cfg(snap, src_node, src_vrf, dst_ip);
    let remote_cfg = find_bgp_neighbor_cfg(snap, dst_node, dst_vrf, src_ip);
    let (asn_ok, asn_detail, is_ebgp, ttl_budget, gtsm_hops) = evaluate_bgp_config_pair(
        snap,
        src_node,
        dst_node,
        src_ip,
        dst_ip,
        local_cfg.as_ref(),
        remote_cfg.as_ref(),
        req.ttl,
    );
    checks.push(SessionChecklistRowDto {
        name: "ASN & Address-Family Match".to_string(),
        passed: asn_ok,
        detail: asn_detail,
    });

    // 2. Auth (MD5 / TCP-AO) & Passive-Peer Deadlock Check
    let local_passive = is_bgp_peer_passive(snap, src_node, dst_ip);
    let remote_passive = is_bgp_peer_passive(snap, dst_node, src_ip);
    let both_passive = local_passive && remote_passive;
    let auth_mismatch = match (&local_cfg, &remote_cfg) {
        (Some((_, ln)), Some((_, rn))) => ln.password.is_some() != rn.password.is_some(),
        _ => false,
    };
    let auth_ok = !both_passive && !auth_mismatch;
    let auth_detail = if both_passive {
        format!(
            "BOTH_PEERS_PASSIVE: both {src_node} and {dst_node} configure passive mode — neither initiates TCP/179"
        )
    } else if auth_mismatch {
        format!("MD5 authentication mismatch between {src_node} and {dst_node}")
    } else {
        format!(
            "Initiator active (local_passive={local_passive}, remote_passive={remote_passive}), auth consistent"
        )
    };
    checks.push(SessionChecklistRowDto {
        name: "Auth (MD5/TCP-AO) & Active Initiator".to_string(),
        passed: auth_ok,
        detail: auth_detail,
    });

    // 3. Bidirectional TCP/179 SYN + SYN-ACK Dataplane Traces (testing both initiators!)
    let engine = TracerouteEngine::new(dataplane).with_ignore_filters(req.ignore_filters);
    let tcp_flow = |s_ip: IpAddr, d_ip: IpAddr, sp: u16, dp: u16, flags: u8| Flow {
        src_ip: s_ip,
        dst_ip: d_ip,
        ip_protocol: 6,
        src_port: sp,
        dst_port: dp,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(flags),
    };
    let eph = req.src_port.unwrap_or(51_179);
    let syn_fwd = tcp_flow(src_ip, dst_ip, eph, 179, TcpFlags::SYN);
    let syn_rev = tcp_flow(dst_ip, src_ip, eph, 179, TcpFlags::SYN);

    let failed_edge_set: BTreeSet<(String, String)> = failed_edges.iter().cloned().collect();
    let empty_nodes = BTreeSet::new();
    let mut fwd_sessions = FirewallSessionTable::new();
    let fwd_syn_traces = if failed_edge_set.is_empty() {
        engine.trace_with_sessions(&start_loc, syn_fwd, &mut fwd_sessions)
    } else {
        engine
            .with_fast_reroute(true)
            .with_failure_mask(&empty_nodes, &failed_edge_set)
            .trace_with_sessions(&start_loc, syn_fwd, &mut fwd_sessions)
    };
    let syn_ack_fwd = tcp_flow(dst_ip, src_ip, 179, eph, TcpFlags::SYN | TcpFlags::ACK);
    let rev_start = StartLocation::node_vrf(dst_node.clone(), dst_vrf.to_string());
    let fwd_synack_traces = engine.trace_with_sessions(&rev_start, syn_ack_fwd, &mut fwd_sessions);

    // Also test reverse initiator (`dst -> src:179`) in case `src -> dst:179` is blocked one-way!
    let mut rev_init_sessions = FirewallSessionTable::new();
    let rev_init_syn = engine.trace_with_sessions(&rev_start, syn_rev, &mut rev_init_sessions);
    let rev_init_synack_flow = tcp_flow(src_ip, dst_ip, 179, eph, TcpFlags::SYN | TcpFlags::ACK);
    let rev_init_synack =
        engine.trace_with_sessions(&start_loc, rev_init_synack_flow, &mut rev_init_sessions);

    // Check Zero-NAT invariant along forward & return traces
    let has_nat_interference = fwd_syn_traces
        .iter()
        .chain(fwd_synack_traces.iter())
        .any(|t| {
            t.hops.iter().any(|h| {
                h.steps.iter().any(|s| {
                    matches!(
                        s,
                        TraceHopStep::Transformed { .. } | TraceHopStep::LoadBalanced { .. }
                    )
                })
            })
        });
    checks.push(SessionChecklistRowDto {
        name: "Source IP & Zero-NAT Invariant".to_string(),
        passed: !has_nat_interference,
        detail: if has_nat_interference {
            format!("NAT_CORRUPTED_5TUPLE: transit SNAT/DNAT rewrote BGP 5-tuple ({src_ip} <-> {dst_ip})")
        } else {
            format!("Source {src_ip} -> Peer {dst_ip} arrives untranslated (zero SNAT/DNAT)")
        },
    });

    // Check Hop Count <= TTL / ebgp-multihop / GTSM
    let max_observed_hops = fwd_syn_traces
        .iter()
        .map(|t| t.hops.len().saturating_sub(1))
        .max()
        .unwrap_or(0);
    let ttl_ok = usize::from(ttl_budget) >= max_observed_hops.max(1)
        && gtsm_hops.is_none_or(|allowed| max_observed_hops <= usize::from(allowed));
    let ttl_detail = if ttl_ok {
        format!(
            "Path hop count {max_observed_hops} <= TTL budget {ttl_budget}{}",
            gtsm_hops.map_or_else(String::new, |g| format!(" (GTSM hops <= {g})"))
        )
    } else if let Some(allowed) = gtsm_hops
        && max_observed_hops > usize::from(allowed)
    {
        format!(
            "GTSM_TTL_TOO_LOW: path traverses {max_observed_hops} router hop(s) > ttl-security hops {allowed}"
        )
    } else {
        format!(
            "TTL_EXCEEDED_MULTIHOP: path traverses {max_observed_hops} router hop(s) > configured {} TTL budget {ttl_budget} (configure ebgp-multihop {max_observed_hops})",
            if is_ebgp { "eBGP" } else { "iBGP" }
        )
    };
    checks.push(SessionChecklistRowDto {
        name: "Hop Count <= ebgp-multihop / GTSM".to_string(),
        passed: ttl_ok,
        detail: ttl_detail,
    });

    // Check CoPP & lo0 Receive Filters on both endpoints
    let (local_copp_ok, local_copp_msg) = check_copp_or_lo0_filter(snap, src_node, syn_ack_fwd);
    let (remote_copp_ok, remote_copp_msg) = check_copp_or_lo0_filter(snap, dst_node, syn_fwd);
    let copp_ok = local_copp_ok && remote_copp_ok;

    // Enrich forward & return trace branches
    let fwd_total = fwd_syn_traces.len().max(1);
    for (idx, tr) in fwd_syn_traces.iter().enumerate() {
        resp.forward_traces.push(enrich_trace_branch(
            snap,
            dataplane,
            tr,
            Some(syn_fwd),
            Some(src_node),
            Some(fam_label),
            Some(ttl_budget),
            &[],
            req.packet_size_bytes,
            req.df_bit,
            idx + 1,
            fwd_total,
        ));
    }
    let ret_total = fwd_synack_traces.len().max(1);
    for (idx, tr) in fwd_synack_traces.iter().enumerate() {
        resp.return_traces.push(enrich_trace_branch(
            snap,
            dataplane,
            tr,
            Some(syn_ack_fwd),
            Some(dst_node),
            Some(fam_label),
            Some(ttl_budget),
            &[],
            req.packet_size_bytes,
            req.df_bit,
            idx + 1,
            ret_total,
        ));
    }

    let fwd_all_ecmp_ok = !fwd_syn_traces.is_empty()
        && fwd_syn_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
        && remote_copp_ok;
    let fwd_any_ecmp_ok = fwd_syn_traces
        .iter()
        .any(|t| t.disposition == FlowDisposition::Accepted)
        && remote_copp_ok;
    let fwd_ret_ok = !fwd_synack_traces.is_empty()
        && fwd_synack_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
        && local_copp_ok;

    let rev_init_ok = !remote_passive
        && !rev_init_syn.is_empty()
        && rev_init_syn
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
        && !rev_init_synack.is_empty()
        && rev_init_synack
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
        && copp_ok;
    let fwd_init_ok = !local_passive && fwd_all_ecmp_ok && fwd_ret_ok;

    checks.push(SessionChecklistRowDto {
        name: "Forward TCP/179 SYN (All ECMP Branches)".to_string(),
        passed: fwd_all_ecmp_ok || rev_init_ok,
        detail: if fwd_all_ecmp_ok {
            format!(
                "All {} ECMP branch(es) delivered TCP/179 SYN {} -> {}",
                fwd_syn_traces.len(),
                src_node,
                dst_node
            )
        } else if fwd_any_ecmp_ok {
            format!(
                "HALF_ECMP flap risk: some ECMP branches delivered TCP/179 SYN while others dropped across {} branches",
                fwd_syn_traces.len()
            )
        } else if rev_init_ok {
            format!(
                "Forward SYN ({src_node} -> {dst_node}:179) blocked, rescued by reverse initiator ({dst_node} -> {src_node}:179)"
            )
        } else {
            format!(
                "TCP/179 SYN failed from {src_node} -> {dst_node} ({})",
                fwd_syn_traces
                    .first()
                    .map_or("no_route", |t| disposition_name(t.disposition))
            )
        },
    });

    checks.push(SessionChecklistRowDto {
        name: "Return TCP/179 SYN-ACK".to_string(),
        passed: fwd_ret_ok || rev_init_ok,
        detail: if fwd_ret_ok {
            format!("Return SYN-ACK {dst_node}:179 -> {src_node} accepted")
        } else if rev_init_ok {
            format!("Return SYN-ACK {src_node}:179 -> {dst_node} accepted via reverse initiator")
        } else {
            format!(
                "Return SYN-ACK failed ({})",
                fwd_synack_traces
                    .first()
                    .map_or("no_route", |t| disposition_name(t.disposition))
            )
        },
    });

    checks.push(SessionChecklistRowDto {
        name: "Local & Remote CoPP / lo0 Receive Filter".to_string(),
        passed: copp_ok,
        detail: format!("{local_copp_msg}; {remote_copp_msg}"),
    });

    let established = asn_ok
        && auth_ok
        && !has_nat_interference
        && ttl_ok
        && copp_ok
        && (fwd_init_ok || rev_init_ok);
    let initiator_dir = match (fwd_init_ok, rev_init_ok) {
        (true, true) => "both",
        (true, false) => "forward_only",
        (false, true) => "reverse_only",
        (false, false) => "none",
    };

    resp.accepted = established;
    resp.session_check = Some(SessionCheckReportDto {
        established,
        initiator_direction: Some(initiator_dir.to_string()),
        checks,
        forward_traces: resp.forward_traces.clone(),
        return_traces: resp.return_traces.clone(),
    });
    Ok(())
}

fn find_bgp_neighbor_cfg<'a>(
    snap: &'a NetworkSnapshot,
    node: &str,
    vrf: &str,
    peer_ip: IpAddr,
) -> Option<(&'a hier_config_ir::BgpProcess, hier_config_ir::BgpNeighbor)> {
    let dev = snap.device(node)?;
    for proc in &dev.neutral.routing.bgp_processes {
        if proc.vrf != vrf {
            continue;
        }
        if let Some(nbr) = proc.neighbors.get(&peer_ip) {
            let mut eff = nbr.clone();
            if let Some(pg_name) = &nbr.peer_group
                && let Some(pg) = proc.peer_groups.get(pg_name)
            {
                eff.apply_peer_group(pg);
            }
            return Some((proc, eff));
        }
    }
    None
}

fn lookup_configured_bgp_source_ip(
    snap: &NetworkSnapshot,
    node: &str,
    vrf: &str,
    peer_ip: IpAddr,
) -> Option<IpAddr> {
    let (_, nbr) = find_bgp_neighbor_cfg(snap, node, vrf, peer_ip)?;
    if let Some(la) = nbr.local_address {
        return Some(la);
    }
    let us = nbr.update_source.as_deref()?;
    if let Ok(ip) = us.parse::<IpAddr>() {
        return Some(ip);
    }
    let dev = snap.device(node)?;
    let iface = dev
        .neutral
        .interfaces
        .values()
        .find(|i| i.name.eq_ignore_ascii_case(us))?;
    if peer_ip.is_ipv6() {
        iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))
    } else {
        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    }
}

fn is_bgp_peer_passive(snap: &NetworkSnapshot, node: &str, peer_ip: IpAddr) -> bool {
    snap.device(node)
        .and_then(|d| d.vendor_ext.as_ref())
        .and_then(|ve| {
            ve.data()
                .extra_attributes
                .get(&format!("bgp_passive:{peer_ip}"))
        })
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bgp_config_pair(
    snap: &NetworkSnapshot,
    src_node: &str,
    dst_node: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    local_cfg: Option<&(&hier_config_ir::BgpProcess, hier_config_ir::BgpNeighbor)>,
    remote_cfg: Option<&(&hier_config_ir::BgpProcess, hier_config_ir::BgpNeighbor)>,
    explicit_ttl: Option<u8>,
) -> (bool, String, bool, u8, Option<u8>) {
    let gtsm_hops = snap
        .device(src_node)
        .and_then(|d| d.vendor_ext.as_ref())
        .and_then(|ve| {
            ve.data()
                .extra_attributes
                .get(&format!("bgp_ttl_security:{dst_ip}"))
        })
        .and_then(|v| v.parse::<u8>().ok());

    if let (Some((lp, ln)), Some((rp, rn))) = (local_cfg, remote_cfg) {
        let local_as = ln.local_as.unwrap_or(lp.local_as);
        let remote_as = rn.local_as.unwrap_or(rp.local_as);
        let ok = ln.remote_as.is_none_or(|ras| ras == remote_as)
            && rn.remote_as.is_none_or(|ras| ras == local_as);
        let is_ebgp = local_as != remote_as;
        let ttl = explicit_ttl.unwrap_or_else(|| {
            if is_ebgp {
                ln.ebgp_multihop.unwrap_or(1)
            } else {
                255
            }
        });
        let detail = if ok {
            format!(
                "{src_node} AS {local_as} ({src_ip}) <-> {dst_node} AS {remote_as} ({dst_ip}) ({})",
                if is_ebgp { "eBGP" } else { "iBGP" }
            )
        } else {
            format!(
                "ASN mismatch: {src_node} (AS {local_as}, expects {:?}) vs {dst_node} (AS {remote_as}, expects {:?})",
                ln.remote_as, rn.remote_as
            )
        };
        (ok, detail, is_ebgp, ttl, gtsm_hops)
    } else {
        let src_as = snap
            .device(src_node)
            .and_then(|d| d.neutral.routing.bgp_processes.first())
            .map(|p| p.local_as);
        let dst_as = snap
            .device(dst_node)
            .and_then(|d| d.neutral.routing.bgp_processes.first())
            .map(|p| p.local_as);
        let is_ebgp = match (src_as, dst_as) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let ttl = explicit_ttl.unwrap_or(if is_ebgp { 64 } else { 255 });
        (
            true,
            format!(
                "Hypothetical BGP peering {src_node} ({src_ip}, AS {src_as:?}) <-> {dst_node} ({dst_ip}, AS {dst_as:?})"
            ),
            is_ebgp,
            ttl,
            gtsm_hops,
        )
    }
}

fn check_copp_or_lo0_filter(snap: &NetworkSnapshot, node: &str, flow: Flow) -> (bool, String) {
    let Some(dev) = snap.device(node) else {
        return (true, format!("{node}: host endpoint"));
    };
    let check_acl = |acl_name: &str, label: &str| -> Option<(bool, String)> {
        if flow.dst_ip.is_ipv6() {
            let acl = dev.neutral.ipv6_acls_or_empty().get(acl_name)?;
            let res = test_ipv6_filter_with_config(&dev.neutral, acl, flow);
            let ok = res.action == AclAction::Permit;
            Some((
                ok,
                format!(
                    "{node} {label} '{acl_name}': {:?} (line {:?})",
                    res.action, res.matched_line
                ),
            ))
        } else {
            let acl = dev.neutral.ipv4_acls_or_empty().get(acl_name)?;
            let res = test_filter_with_config(&dev.neutral, acl, flow);
            let ok = res.action == AclAction::Permit;
            Some((
                ok,
                format!(
                    "{node} {label} '{acl_name}': {:?} (line {:?})",
                    res.action, res.matched_line
                ),
            ))
        }
    };

    // 1. Check Loopback0 / lo0 ingress ACL (Junos protect-RE / EOS/IOS loopback receive filter).
    for iface in dev.neutral.interfaces.values() {
        if is_loopback_interface_name(&iface.name)
            && let Some(sec) = &iface.security
        {
            let acl_opt = if flow.dst_ip.is_ipv6() {
                sec.ingress_ipv6_acl.as_deref()
            } else {
                sec.ingress_ipv4_acl.as_deref()
            };
            if let Some(acl_name) = acl_opt
                && let Some((ok, msg)) = check_acl(acl_name, &format!("{} filter", iface.name))
                && !ok
            {
                return (false, format!("BLOCKED_BY_COPP_OR_LO0: {msg}"));
            }
        }
    }

    // 2. Check Control-Plane Policing (`management.copp`).
    if let Some(mgmt) = &dev.neutral.management {
        let copp = &mgmt.copp;
        let host_acl = if flow.dst_ip.is_ipv6() {
            copp.host_protect_acl_v6.as_deref()
        } else {
            copp.host_protect_acl_v4.as_deref()
        }
        .or(copp.service_policy_in.as_deref());
        if let Some(policy_name) = host_acl
            && let Some((ok, msg)) = check_acl(policy_name, "CoPP")
            && !ok
        {
            return (false, format!("BLOCKED_BY_COPP_OR_LO0: {msg}"));
        }
    }

    (true, format!("{node}: CoPP/lo0 permits TCP/179"))
}

#[allow(clippy::too_many_lines)]
fn execute_symbolic_mode(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    req: &ReachabilityAnalyzeRequest,
    base_headers: &HeaderConstraint,
    path_constraints: &PathConstraints,
    resp: &mut ReachabilityAnalyzeResponse,
) -> Result<(), ServerError> {
    let starts = if resp.resolved_src.start_locations.is_empty() {
        default_src_resolution(snap).start_locations
    } else {
        resp.resolved_src.start_locations.clone()
    };

    if !req.ignore_filters
        && path_constraints.is_empty()
        && FactoredReachabilityEngine::is_eligible(dataplane)
        && try_execute_symbolic_mode_factored(
            snap,
            dataplane,
            req,
            base_headers,
            path_constraints,
            &starts,
            resp,
        )?
    {
        return Ok(());
    }

    let mut arena = BddArena::with_max_nodes(DEFAULT_MAX_BDD_NODES);
    let header_bdd = encode_header_with_meta(&mut arena, base_headers, req.dscp, req.ttl)?;

    let mut sym =
        SymbolicReachabilityEngine::new(dataplane).with_ignore_filters(req.ignore_filters);
    if !path_constraints.is_empty() {
        sym = sym.with_path_constraints(path_constraints);
    }
    let results = sym
        .reachability_many(&mut arena, &starts, header_bdd)
        .map_err(|e| ServerError::BadRequest(e.to_string()))?;

    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena)
        .map_err(|e| ServerError::BadRequest(e.to_string()))?;
    let v6_only = HeaderSpace::encode_ipv6_only(&mut arena)
        .map_err(|e| ServerError::BadRequest(e.to_string()))?;

    let mut union_by_disp: BTreeMap<FlowDisposition, BddId> = BTreeMap::new();
    let trace_engine = TracerouteEngine::new(dataplane).with_ignore_filters(req.ignore_filters);
    let mut v4_any_ok = false;
    let mut v4_any_drop = false;
    let mut v6_any_ok = false;
    let mut v6_any_drop = false;

    for (start, res) in starts.iter().zip(results.iter()) {
        let start_str = format_start(start);
        for (&disp, &bdd) in res.dispositions() {
            if bdd.is_false() {
                continue;
            }
            let prev = union_by_disp.get(&disp).copied().unwrap_or(BddId::FALSE);
            let merged = arena
                .or(prev, bdd)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
            union_by_disp.insert(disp, merged);

            let has_v4 = !arena
                .and(bdd, v4_only)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
                .is_false();
            let has_v6 = !arena
                .and(bdd, v6_only)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
                .is_false();
            if disp.is_successful() {
                v4_any_ok |= has_v4;
                v6_any_ok |= has_v6;
            } else {
                v4_any_drop |= has_v4;
                v6_any_drop |= has_v6;
            }

            if resp.forward_traces.len() < 12
                && let Some(witness) = HeaderSpace::sat_witness(&arena, bdd)
            {
                let traces = trace_engine.trace_witness(start, witness);
                if let Some(tr) = traces
                    .iter()
                    .find(|t| t.disposition == disp)
                    .or_else(|| traces.first())
                {
                    let fam = if witness.flow.dst_ip.is_ipv6() {
                        "ipv6"
                    } else {
                        "ipv4"
                    };
                    resp.forward_traces.push(enrich_trace_branch(
                        snap,
                        dataplane,
                        tr,
                        Some(witness.flow),
                        Some(&start_str),
                        Some(fam),
                        req.ttl.or(witness.meta.ttl),
                        &req.mpls_label_stack,
                        req.packet_size_bytes,
                        req.df_bit,
                        1,
                        traces.len().max(1),
                    ));
                }
            }
        }
    }

    resp.header_cubes = summarize_bdd_header_cubes(
        snap,
        dataplane,
        &mut arena,
        &union_by_disp,
        starts.first(),
        &trace_engine,
    )?;

    let v4_verdict = match (v4_any_ok, v4_any_drop) {
        (true, false) => Some("permitted".to_string()),
        (true, true) => Some("partial".to_string()),
        (false, true) => Some("blocked".to_string()),
        (false, false) => None,
    };
    let v6_verdict = match (v6_any_ok, v6_any_drop) {
        (true, false) => Some("permitted".to_string()),
        (true, true) => Some("partial".to_string()),
        (false, true) => Some("blocked".to_string()),
        (false, false) => None,
    };
    if v4_verdict.is_some() && v6_verdict.is_some() {
        let drift = v4_verdict != v6_verdict;
        resp.dual_stack = Some(DualStackSummaryDto {
            summary: Some(format!(
                "Symbolic IPv4={} vs IPv6={}",
                v4_verdict.as_deref().unwrap_or("n/a"),
                v6_verdict.as_deref().unwrap_or("n/a")
            )),
            ipv4_verdict: v4_verdict,
            ipv6_verdict: v6_verdict,
            policy_drift: drift,
        });
    }

    resp.accepted = v4_any_ok || v6_any_ok;

    // Also populate Cohort Matrix when multiple source or destination anchors matched!
    if resp.resolved_src.resolved.len() > 1 || resp.resolved_dst.resolved.len() > 1 {
        resp.matrix = build_cohort_matrix_cells(
            snap,
            dataplane,
            &resp.resolved_src,
            &resp.resolved_dst,
            base_headers,
            path_constraints,
            req.ignore_filters,
        )?;
    }

    Ok(())
}

fn encode_header_with_meta_fdd(
    arena: &mut FddArena,
    hc: &HeaderConstraint,
    dscp: Option<u8>,
    ttl: Option<u8>,
    is_v6: bool,
) -> Option<FddId> {
    let mut fdd = if is_v6 {
        hc.encode_ipv6_fdd(arena)?
    } else {
        hc.encode_ipv4_fdd(arena)?
    };
    if let Some(d) = dscp {
        let val = u128::from(d & 0x3f);
        let d_fdd = arena.encode_interval(FddField::Dscp, val, val);
        fdd = arena.and(fdd, d_fdd);
    }
    if let Some(t) = ttl {
        let val = u128::from(t);
        let t_fdd = arena.encode_interval(FddField::Ttl, val, val);
        fdd = arena.and(fdd, t_fdd);
    }
    arena.check_limit().ok()?;
    Some(fdd)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn try_execute_symbolic_mode_factored(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    req: &ReachabilityAnalyzeRequest,
    base_headers: &HeaderConstraint,
    path_constraints: &PathConstraints,
    starts: &[StartLocation],
    resp: &mut ReachabilityAnalyzeResponse,
) -> Result<bool, ServerError> {
    let mut v4_arena = FddArena::new();
    let v4_fdd = encode_header_with_meta_fdd(&mut v4_arena, base_headers, req.dscp, req.ttl, false);
    let mut v6_arena = FddArena::new();
    let v6_fdd = encode_header_with_meta_fdd(&mut v6_arena, base_headers, req.dscp, req.ttl, true);
    if v4_fdd.is_none() && v6_fdd.is_none() {
        return Ok(false);
    }

    let factored = FactoredReachabilityEngine::new(dataplane);
    let v4_results = v4_fdd.map(|fdd| factored.reachability_many(starts, &v4_arena, fdd));
    let v6_results = v6_fdd.map(|fdd| factored.reachability_many_v6(starts, &v6_arena, fdd));

    let trace_engine = TracerouteEngine::new(dataplane).with_ignore_filters(req.ignore_filters);
    let mut v4_any_ok = false;
    let mut v4_any_drop = false;
    let mut v6_any_ok = false;
    let mut v6_any_drop = false;
    let mut seen_cubes: BTreeSet<(String, String, String, String)> = BTreeSet::new();

    for (idx, start) in starts.iter().enumerate() {
        let start_str = format_start(start);
        for (is_v6, res_opt) in [
            (false, v4_results.as_ref().and_then(|v| v.get(idx))),
            (true, v6_results.as_ref().and_then(|v| v.get(idx))),
        ] {
            let Some(res) = res_opt else {
                continue;
            };
            let fam_name = if is_v6 { "ipv6" } else { "ipv4" };
            for (&disp, &witness) in &res.witnesses_with_meta() {
                if disp.is_successful() {
                    if is_v6 {
                        v6_any_ok = true;
                    } else {
                        v4_any_ok = true;
                    }
                } else if is_v6 {
                    v6_any_drop = true;
                } else {
                    v4_any_drop = true;
                }

                if resp.forward_traces.len() < 12 {
                    let traces = trace_engine.trace_witness(start, witness);
                    if let Some(tr) = traces
                        .iter()
                        .find(|t| t.disposition == disp)
                        .or_else(|| traces.first())
                    {
                        resp.forward_traces.push(enrich_trace_branch(
                            snap,
                            dataplane,
                            tr,
                            Some(witness.flow),
                            Some(&start_str),
                            Some(fam_name),
                            req.ttl.or(witness.meta.ttl),
                            &req.mpls_label_stack,
                            req.packet_size_bytes,
                            req.df_bit,
                            1,
                            traces.len().max(1),
                        ));
                    }
                }

                if resp.header_cubes.len() < 32 {
                    let action = if disp.is_successful() {
                        "permit"
                    } else {
                        "deny"
                    };
                    let disp_str = disposition_name(disp);
                    for cube in res.summarize_cubes_for(disp, 4) {
                        if resp.header_cubes.len() >= 32 {
                            break;
                        }
                        let key = (
                            disp_str.to_string(),
                            cube.ip_version.clone(),
                            cube.protocol.clone(),
                            cube.dst_ports.clone(),
                        );
                        if seen_cubes.insert(key) {
                            let ports = (cube.dst_ports != "any").then_some(cube.dst_ports.clone());
                            resp.header_cubes.push(build_cube_dto(
                                snap,
                                dataplane,
                                action,
                                &cube.ip_version,
                                &cube.protocol,
                                ports,
                                disp_str,
                                Some(cube.witness_with_meta()),
                                starts.first(),
                                &trace_engine,
                            ));
                        }
                    }
                }
            }
        }
    }

    let v4_verdict = match (v4_any_ok, v4_any_drop) {
        (true, false) => Some("permitted".to_string()),
        (true, true) => Some("partial".to_string()),
        (false, true) => Some("blocked".to_string()),
        (false, false) => None,
    };
    let v6_verdict = match (v6_any_ok, v6_any_drop) {
        (true, false) => Some("permitted".to_string()),
        (true, true) => Some("partial".to_string()),
        (false, true) => Some("blocked".to_string()),
        (false, false) => None,
    };
    if v4_verdict.is_some() && v6_verdict.is_some() {
        let drift = v4_verdict != v6_verdict;
        resp.dual_stack = Some(DualStackSummaryDto {
            summary: Some(format!(
                "Symbolic IPv4={} vs IPv6={}",
                v4_verdict.as_deref().unwrap_or("n/a"),
                v6_verdict.as_deref().unwrap_or("n/a")
            )),
            ipv4_verdict: v4_verdict,
            ipv6_verdict: v6_verdict,
            policy_drift: drift,
        });
    }

    resp.accepted = v4_any_ok || v6_any_ok;

    if resp.resolved_src.resolved.len() > 1 || resp.resolved_dst.resolved.len() > 1 {
        resp.matrix = build_cohort_matrix_cells(
            snap,
            dataplane,
            &resp.resolved_src,
            &resp.resolved_dst,
            base_headers,
            path_constraints,
            req.ignore_filters,
        )?;
    }

    Ok(true)
}

fn execute_matrix_mode(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    req: &ReachabilityAnalyzeRequest,
    base_headers: &HeaderConstraint,
    path_constraints: &PathConstraints,
    resp: &mut ReachabilityAnalyzeResponse,
) -> Result<(), ServerError> {
    execute_symbolic_mode(snap, dataplane, req, base_headers, path_constraints, resp)?;
    if resp.matrix.is_empty() {
        resp.matrix = build_cohort_matrix_cells(
            snap,
            dataplane,
            &resp.resolved_src,
            &resp.resolved_dst,
            base_headers,
            path_constraints,
            req.ignore_filters,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_cohort_matrix_cells(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    src_res: &ResolveEndpointResponse,
    dst_res: &ResolveEndpointResponse,
    base_headers: &HeaderConstraint,
    path_constraints: &PathConstraints,
    ignore_filters: bool,
) -> Result<Vec<CohortMatrixCellDto>, ServerError> {
    let mut cells = Vec::new();
    let trace_engine = TracerouteEngine::new(dataplane).with_ignore_filters(ignore_filters);

    let src_anchors: Vec<_> = src_res.resolved.iter().take(12).collect();
    let dst_anchors: Vec<_> = dst_res.resolved.iter().take(12).collect();

    for sa in src_anchors {
        let start = sa.interface.as_ref().map_or_else(
            || {
                StartLocation::node_vrf(
                    sa.node.clone(),
                    sa.vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string(),
                )
            },
            |ifn| StartLocation::interface(sa.node.clone(), ifn.clone()),
        );
        for da in &dst_anchors {
            let mut pair_hc = base_headers.clone();
            pair_hc.dst_prefixes.clear();
            for v4 in &da.ipv4 {
                if let Ok(p) = parse_hs_cidr(v4) {
                    pair_hc.dst_prefixes.push(p);
                }
            }
            for v6 in &da.ipv6 {
                if let Ok(p) = parse_hs_cidr(v6) {
                    pair_hc.dst_prefixes.push(p);
                }
            }
            if pair_hc.dst_prefixes.is_empty() {
                pair_hc
                    .dst_prefixes
                    .clone_from(&dst_res.dst_headers.dst_prefixes);
            }

            let mut any_ok = false;
            let mut any_denied = false;
            let mut any_no_route = false;
            let mut v4_ok = false;
            let mut v6_ok = false;
            let mut witness_json = None;

            let mut used_factored = false;
            if !ignore_filters
                && path_constraints.is_empty()
                && FactoredReachabilityEngine::is_eligible(dataplane)
            {
                let mut v4_arena = FddArena::new();
                let v4_fdd = pair_hc.encode_ipv4_fdd(&mut v4_arena);
                let mut v6_arena = FddArena::new();
                let v6_fdd = pair_hc.encode_ipv6_fdd(&mut v6_arena);
                if v4_fdd.is_some() || v6_fdd.is_some() {
                    used_factored = true;
                    let factored = FactoredReachabilityEngine::new(dataplane);
                    let v4_res = v4_fdd.map(|fdd| factored.reachability(&start, v4_arena, fdd));
                    let v6_res = v6_fdd.map(|fdd| factored.reachability_v6(&start, v6_arena, fdd));
                    for (is_v6, res_opt) in [(false, v4_res.as_ref()), (true, v6_res.as_ref())] {
                        let Some(res) = res_opt else {
                            continue;
                        };
                        for (&disp, &w) in &res.witnesses_with_meta() {
                            if disp.is_successful() {
                                any_ok = true;
                                if is_v6 {
                                    v6_ok = true;
                                } else {
                                    v4_ok = true;
                                }
                            } else if matches!(
                                disp,
                                FlowDisposition::DeniedIn | FlowDisposition::DeniedOut
                            ) {
                                any_denied = true;
                            } else {
                                any_no_route = true;
                            }
                            if witness_json.is_none() {
                                let traces = trace_engine.trace_witness(&start, w);
                                let hops = traces.first().map(|t| {
                                    enrich_trace_hops_for_flow(
                                        snap,
                                        dataplane,
                                        t,
                                        Some(w.flow),
                                        w.meta.ttl,
                                        &[],
                                        None,
                                        None,
                                        1,
                                        1,
                                    )
                                });
                                witness_json = Some(json!({
                                    "start_node": sa.node,
                                    "src_ip": w.flow.src_ip.to_string(),
                                    "dst_ip": w.flow.dst_ip.to_string(),
                                    "protocol": proto_label(w.flow.ip_protocol),
                                    "src_port": w.flow.src_port,
                                    "dst_port": w.flow.dst_port,
                                    "disposition": disposition_name(disp),
                                    "hops": hops,
                                }));
                            }
                        }
                    }
                }
            }

            if !used_factored {
                let mut arena = BddArena::with_max_nodes(DEFAULT_MAX_BDD_NODES);
                let h_bdd = pair_hc
                    .encode(&mut arena)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                let v4_only = HeaderSpace::encode_ipv4_only(&mut arena)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                let v6_only = HeaderSpace::encode_ipv6_only(&mut arena)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;

                let mut sym =
                    SymbolicReachabilityEngine::new(dataplane).with_ignore_filters(ignore_filters);
                if !path_constraints.is_empty() {
                    sym = sym.with_path_constraints(path_constraints);
                }
                let res = sym
                    .reachability(&mut arena, &start, h_bdd)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;

                for (&disp, &bdd) in res.dispositions() {
                    if bdd.is_false() {
                        continue;
                    }
                    if disp.is_successful() {
                        any_ok = true;
                        v4_ok |= !arena
                            .and(bdd, v4_only)
                            .map_err(|e| ServerError::BadRequest(e.to_string()))?
                            .is_false();
                        v6_ok |= !arena
                            .and(bdd, v6_only)
                            .map_err(|e| ServerError::BadRequest(e.to_string()))?
                            .is_false();
                    } else if matches!(disp, FlowDisposition::DeniedIn | FlowDisposition::DeniedOut)
                    {
                        any_denied = true;
                    } else {
                        any_no_route = true;
                    }
                    if witness_json.is_none()
                        && let Some(w) = HeaderSpace::sat_witness(&arena, bdd)
                    {
                        let traces = trace_engine.trace_witness(&start, w);
                        let hops = traces.first().map(|t| {
                            enrich_trace_hops_for_flow(
                                snap,
                                dataplane,
                                t,
                                Some(w.flow),
                                w.meta.ttl,
                                &[],
                                None,
                                None,
                                1,
                                1,
                            )
                        });
                        witness_json = Some(json!({
                            "start_node": sa.node,
                            "src_ip": w.flow.src_ip.to_string(),
                            "dst_ip": w.flow.dst_ip.to_string(),
                            "protocol": proto_label(w.flow.ip_protocol),
                            "src_port": w.flow.src_port,
                            "dst_port": w.flow.dst_port,
                            "disposition": disposition_name(disp),
                            "hops": hops,
                        }));
                    }
                }
            }

            let verdict = match (any_ok, any_denied || any_no_route) {
                (true, false) => "permitted",
                (true, true) => "partial",
                (false, _) if any_denied => "blocked",
                _ => "no_route",
            };
            cells.push(CohortMatrixCellDto {
                src_group: anchor_label(sa),
                dst_group: anchor_label(da),
                verdict: verdict.to_string(),
                ipv4_verdict: (!da.ipv4.is_empty())
                    .then(|| if v4_ok { "permitted" } else { "blocked" }.to_string()),
                ipv6_verdict: (!da.ipv6.is_empty())
                    .then(|| if v6_ok { "permitted" } else { "blocked" }.to_string()),
                summary: Some(format!(
                    "{} -> {}: {verdict}",
                    anchor_label(sa),
                    anchor_label(da)
                )),
                witness: witness_json,
            });
        }
    }

    Ok(cells)
}

fn anchor_label(a: &super::ResolvedEndpointAnchor) -> String {
    match (&a.interface, &a.vrf) {
        (Some(i), _) => format!("{}[{i}]", a.node),
        (None, Some(v)) if v != DEFAULT_VRF => format!("{}@vrf({v})", a.node),
        _ => a.node.clone(),
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn summarize_bdd_header_cubes(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    arena: &mut BddArena,
    union_by_disp: &BTreeMap<FlowDisposition, BddId>,
    sample_start: Option<&StartLocation>,
    trace_engine: &TracerouteEngine<'_>,
) -> Result<Vec<HeaderCubeSummaryDto>, ServerError> {
    const PROTOS: &[(u8, &str)] = &[(6, "TCP"), (17, "UDP"), (1, "ICMP"), (58, "ICMPv6")];
    const SERVICE_PORTS: &[u16] = &[22, 53, 80, 179, 443, 3389, 5432, 8080, 8443];

    let v4_bdd =
        HeaderSpace::encode_ipv4_only(arena).map_err(|e| ServerError::BadRequest(e.to_string()))?;
    let v6_bdd =
        HeaderSpace::encode_ipv6_only(arena).map_err(|e| ServerError::BadRequest(e.to_string()))?;

    let mut cubes = Vec::new();

    for (&disp, &disp_bdd) in union_by_disp {
        if disp_bdd.is_false() {
            continue;
        }
        let action = if disp.is_successful() {
            "permit"
        } else {
            "deny"
        };
        let disp_str = disposition_name(disp).to_string();

        for &(fam_name, fam_bdd) in &[("ipv4", v4_bdd), ("ipv6", v6_bdd)] {
            let fam_slice = arena
                .and(disp_bdd, fam_bdd)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
            if fam_slice.is_false() {
                continue;
            }
            let mut push_cube =
                |proto: &str, ports: Option<String>, witness: Option<FlowWitness>| {
                    cubes.push(build_cube_dto(
                        snap,
                        dataplane,
                        action,
                        fam_name,
                        proto,
                        ports,
                        &disp_str,
                        witness,
                        sample_start,
                        trace_engine,
                    ));
                };
            let mut remaining_fam = fam_slice;

            for &(proto_num, proto_name) in PROTOS {
                if (fam_name == "ipv4" && proto_num == 58) || (fam_name == "ipv6" && proto_num == 1)
                {
                    continue;
                }
                let proto_bdd = HeaderSpace::encode_ip_protocol(arena, proto_num)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                let proto_slice = arena
                    .and(remaining_fam, proto_bdd)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                if proto_slice.is_false() {
                    continue;
                }
                remaining_fam = arena
                    .diff(remaining_fam, proto_bdd)
                    .map_err(|e| ServerError::BadRequest(e.to_string()))?;

                if proto_num == 6 || proto_num == 17 {
                    let mut matched_ports = Vec::new();
                    let mut first_witness: Option<FlowWitness> = None;
                    let mut rem_ports = proto_slice;

                    for &port in SERVICE_PORTS {
                        let p_bdd =
                            HeaderSpace::encode_dst_port_range(arena, HsPortRange::single(port))
                                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                        let hit = arena
                            .and(rem_ports, p_bdd)
                            .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                        if !hit.is_false() {
                            matched_ports.push(port.to_string());
                            if first_witness.is_none() {
                                first_witness = HeaderSpace::sat_witness(arena, hit);
                            }
                            rem_ports = arena
                                .diff(rem_ports, p_bdd)
                                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
                        }
                    }

                    let (port_lbl, witness) = if !matched_ports.is_empty() && rem_ports.is_false() {
                        (Some(matched_ports.join(", ")), first_witness)
                    } else if matched_ports.is_empty() {
                        let w = HeaderSpace::sat_witness(arena, proto_slice);
                        (w.map(|f| f.flow.dst_port.to_string()), w)
                    } else {
                        let lbl = if matched_ports.len() >= 6 {
                            "any / broad port range".to_string()
                        } else {
                            format!("{} (+ additional ports)", matched_ports.join(", "))
                        };
                        (
                            Some(lbl),
                            first_witness.or_else(|| HeaderSpace::sat_witness(arena, rem_ports)),
                        )
                    };
                    push_cube(proto_name, port_lbl, witness);
                } else {
                    let w = HeaderSpace::sat_witness(arena, proto_slice);
                    let icmp_lbl =
                        w.map(|f| format!("type {} code {}", f.flow.icmp_type, f.flow.icmp_code));
                    push_cube(proto_name, icmp_lbl, w);
                }
            }

            if !remaining_fam.is_false()
                && let Some(w) = HeaderSpace::sat_witness(arena, remaining_fam)
            {
                push_cube(&format!("IP proto {}", w.flow.ip_protocol), None, Some(w));
            }
        }
    }

    cubes.truncate(24);
    Ok(cubes)
}

#[allow(clippy::too_many_arguments)]
fn build_cube_dto(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    action: &str,
    fam_name: &str,
    proto_name: &str,
    ports: Option<String>,
    disp_str: &str,
    witness: Option<FlowWitness>,
    sample_start: Option<&StartLocation>,
    trace_engine: &TracerouteEngine<'_>,
) -> HeaderCubeSummaryDto {
    let mut blocked_by = None;
    let mut src_ips = None;
    let mut dst_ips = None;
    let mut witness_val = None;

    if let Some(w) = witness {
        src_ips = Some(w.flow.src_ip.to_string());
        dst_ips = Some(w.flow.dst_ip.to_string());
        if let Some(start) = sample_start {
            let traces = trace_engine.trace_witness(start, w);
            if let Some(tr) = traces.first() {
                let hops = enrich_trace_hops_for_flow(
                    snap,
                    dataplane,
                    tr,
                    Some(w.flow),
                    w.meta.ttl,
                    &[],
                    None,
                    None,
                    1,
                    1,
                );
                if action == "deny"
                    && let Some(last) = hops.last()
                {
                    blocked_by = Some(match (&last.acl_name, &last.acl_line) {
                        (Some(acl), Some(line)) => format!("{}: {acl} ({line})", last.node),
                        (Some(acl), None) => format!("{}: {acl}", last.node),
                        _ => format!("{}: {disp_str}", last.node),
                    });
                }
                witness_val = Some(json!({
                    "src_ip": w.flow.src_ip.to_string(),
                    "dst_ip": w.flow.dst_ip.to_string(),
                    "protocol": proto_label(w.flow.ip_protocol),
                    "src_port": w.flow.src_port,
                    "dst_port": w.flow.dst_port,
                    "hops": hops,
                }));
            }
        }
    }

    HeaderCubeSummaryDto {
        action: action.to_string(),
        ip_version: Some(fam_name.to_string()),
        protocol: proto_name.to_string(),
        src_ips,
        dst_ips,
        ports,
        blocked_by,
        disposition: disp_str.to_string(),
        witness: witness_val,
    }
}

fn compute_what_if_diff(
    base_dp: &Dataplane,
    cand_dp: &Dataplane,
    starts: &[StartLocation],
    headers: &HeaderConstraint,
) -> Result<WhatIfDiffDto, ServerError> {
    let mut dq = DifferentialReachabilityQuestion::new().with_headers(headers.clone());
    for s in starts.iter().take(16) {
        dq = dq.with_start_location(s.clone());
    }
    let tbl = dq
        .execute(base_dp, cand_dp)
        .map_err(|e| ServerError::BadRequest(e.to_string()))?;

    let mut lost_flows = Vec::new();
    let mut gained_flows = Vec::new();
    for row in tbl.rows() {
        let change = row
            .get("change")
            .or_else(|| row.get("change_kind"))
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let start_loc = row
            .get("start_location")
            .and_then(AnswerValue::as_str)
            .unwrap_or("")
            .to_string();
        let ref_disp = row
            .get("reference_disposition")
            .and_then(AnswerValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        let cand_disp = row
            .get("candidate_disposition")
            .and_then(AnswerValue::as_str)
            .unwrap_or("unknown")
            .to_string();
        let ref_ok = is_branch_accepted(&ref_disp);
        let cand_ok = is_branch_accepted(&cand_disp);
        let is_lost = (ref_ok && !cand_ok)
            || change.eq_ignore_ascii_case("lost")
            || change.eq_ignore_ascii_case("dropped")
            || change.eq_ignore_ascii_case("regressed");
        let flow_str = row
            .get("witness_flow")
            .and_then(|v| serde_json::to_string(v).ok())
            .unwrap_or_default();
        let rec = FlowChangeDto {
            start_location: start_loc,
            flow: flow_str,
            reference_disposition: ref_disp,
            candidate_disposition: cand_disp,
        };
        if is_lost {
            lost_flows.push(rec);
        } else {
            gained_flows.push(rec);
        }
    }

    // Also compute BGP / OSPF / IS-IS session status changes!
    let mut session_impacts = Vec::new();
    collect_session_diffs(
        "bgp",
        &BgpSessionCompatibilityQuestion::new().execute(base_dp),
        &BgpSessionCompatibilityQuestion::new().execute(cand_dp),
        "configured_status",
        &mut session_impacts,
    );
    collect_session_diffs(
        "ospf",
        &OspfSessionCompatibilityQuestion::new().execute(base_dp),
        &OspfSessionCompatibilityQuestion::new().execute(cand_dp),
        "session_status",
        &mut session_impacts,
    );
    collect_session_diffs(
        "isis",
        &IsisSessionCompatibilityQuestion::new().execute(base_dp),
        &IsisSessionCompatibilityQuestion::new().execute(cand_dp),
        "status",
        &mut session_impacts,
    );

    let dropped_count = lost_flows.len();
    let added_count = gained_flows.len();
    Ok(WhatIfDiffDto {
        changed_flow_count: dropped_count + added_count,
        dropped_count,
        added_count,
        lost_flows,
        gained_flows,
        session_impacts,
    })
}

fn collect_session_diffs(
    proto: &str,
    base_tbl: &hier_config_questions_core::AnswerTable,
    cand_tbl: &hier_config_questions_core::AnswerTable,
    status_col: &str,
    out: &mut Vec<Value>,
) {
    let extract =
        |tbl: &hier_config_questions_core::AnswerTable| -> BTreeMap<(String, String), String> {
            let mut map = BTreeMap::new();
            for r in tbl.rows() {
                let n1 = r
                    .get("node")
                    .or_else(|| r.get("local_node"))
                    .and_then(AnswerValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let n2 = r
                    .get("remote_node")
                    .or_else(|| r.get("remote_ip"))
                    .and_then(AnswerValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let st = r
                    .get(status_col)
                    .and_then(AnswerValue::as_str)
                    .unwrap_or("UNKNOWN")
                    .to_string();
                if !n1.is_empty() {
                    map.insert((n1, n2), st);
                }
            }
            map
        };
    let base_map = extract(base_tbl);
    let cand_map = extract(cand_tbl);
    for (pair, base_st) in &base_map {
        let cand_st = cand_map.get(pair).map_or("REMOVED", String::as_str);
        if cand_st != base_st {
            out.push(json!({
                "protocol": proto,
                "local_node": pair.0,
                "remote_peer": pair.1,
                "baseline_status": base_st,
                "what_if_status": cand_st,
            }));
        }
    }
}

fn evaluate_intent(intent: Option<&str>, resp: &ReachabilityAnalyzeResponse) -> Option<bool> {
    match intent?.trim().to_ascii_lowercase().as_str() {
        "must_reach" => Some(resp.accepted),
        "must_isolate" => Some(!resp.accepted),
        "session_must_establish" => Some(
            resp.session_check
                .as_ref()
                .map_or(resp.accepted, |s| s.established),
        ),
        _ => None,
    }
}

fn build_assertion_snippet(
    req: &ReachabilityAnalyzeRequest,
    resp: &ReachabilityAnalyzeResponse,
) -> Value {
    let intent = req
        .intent
        .as_deref()
        .unwrap_or(if resp.mode == "control_plane_session" {
            "session_must_establish"
        } else if resp.accepted {
            "must_reach"
        } else {
            "must_isolate"
        });

    if intent.eq_ignore_ascii_case("session_must_establish") || resp.mode == "control_plane_session"
    {
        let a = resp
            .resolved_src
            .resolved
            .first()
            .map_or_else(|| req.src.clone(), |r| r.node.clone());
        let b = resp
            .resolved_dst
            .resolved
            .first()
            .map_or_else(|| req.dst.clone(), |r| r.node.clone());
        return json!({
            "name": format!("bgp_session_{a}_to_{b}"),
            "type": "bgp_adjacency",
            "device_a": a,
            "device_b": b,
        });
    }

    let make_selector = |raw: &str, res: &ResolveEndpointResponse| -> Value {
        if raw.parse::<IpPrefix>().is_ok() {
            return json!({ "type": "network", "value": raw });
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            let cidr = if ip.is_ipv6() {
                format!("{ip}/128")
            } else {
                format!("{ip}/32")
            };
            return json!({ "type": "network", "value": cidr });
        }
        if let Some(first) = res.resolved.first() {
            if let Some(iface) = &first.interface {
                return json!({ "type": "interface", "value": [first.node, iface] });
            }
            if let Some(vrf) = &first.vrf
                && vrf != DEFAULT_VRF
            {
                return json!({ "type": "device_vrf", "value": [first.node, vrf] });
            }
            return json!({ "type": "device", "value": first.node });
        }
        json!({ "type": "device", "value": raw })
    };

    let assertion_type = if intent.eq_ignore_ascii_case("must_isolate") {
        "network_cannot_reach"
    } else {
        "network_can_reach"
    };
    let mut headers_obj = serde_json::Map::new();
    let protos: Vec<u8> = req
        .protocols
        .iter()
        .chain(req.protocol.iter())
        .map(|s| parse_proto_str(s))
        .collect();
    if !protos.is_empty() {
        headers_obj.insert("ip_protocols".to_string(), json!(protos));
    }
    if let Some(dp) = req.dst_port {
        headers_obj.insert("dst_ports".to_string(), json!([dp]));
    } else if !req.dst_ports.is_empty() {
        headers_obj.insert("dst_ports".to_string(), json!(req.dst_ports));
    }
    if let Some(ver) = &req.ip_version
        && (ver.eq_ignore_ascii_case("v4") || ver.eq_ignore_ascii_case("v6"))
    {
        headers_obj.insert(
            "ip_version".to_string(),
            json!(ver.to_ascii_lowercase().trim_start_matches("ip")),
        );
    }

    let slug_src = sanitize_slug(&req.src);
    let slug_dst = sanitize_slug(&req.dst);
    let mut out = json!({
        "name": format!("{assertion_type}_{slug_src}_to_{slug_dst}"),
        "type": assertion_type,
        "src": make_selector(req.src.trim(), &resp.resolved_src),
        "dst": make_selector(req.dst.trim(), &resp.resolved_dst),
    });
    if !headers_obj.is_empty()
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("headers".to_string(), Value::Object(headers_obj));
    }
    out
}

fn sanitize_slug(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    out.trim_matches('_').to_string()
}

fn format_start(loc: &StartLocation) -> String {
    match loc {
        StartLocation::NodeVrf { node, vrf } => {
            if vrf == DEFAULT_VRF {
                node.clone()
            } else {
                format!("{node}[vrf={vrf}]")
            }
        }
        StartLocation::Interface { node, interface } => format!("{node}[{interface}]"),
    }
}

const fn proto_label(proto: u8) -> &'static str {
    match proto {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        47 => "gre",
        50 => "esp",
        58 => "icmpv6",
        89 => "ospf",
        _ => "ip",
    }
}

/// Converts a concrete [`Trace`] into a [`RichTraceBranchDto`] with 6-field structured hop cards.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn enrich_trace_branch(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    trace: &Trace,
    flow: Option<Flow>,
    start_location: Option<&str>,
    ip_family: Option<&str>,
    initial_ttl: Option<u8>,
    initial_mpls_stack: &[u32],
    packet_size_bytes: Option<u32>,
    df_bit: Option<bool>,
    ecmp_index: usize,
    ecmp_total: usize,
) -> RichTraceBranchDto {
    let mut hops = enrich_trace_hops_for_flow(
        snap,
        dataplane,
        trace,
        flow,
        initial_ttl,
        initial_mpls_stack,
        packet_size_bytes,
        df_bit.or_else(|| flow.map(|f| f.dst_ip.is_ipv6())),
        ecmp_index,
        ecmp_total,
    );

    let mut branch_disp = disposition_name(trace.disposition).to_string();
    if let Some(mtu_drop_idx) = hops.iter().position(|h| h.mtu_ok == Some(false)) {
        hops.truncate(mtu_drop_idx + 1);
        if let Some(h) = hops.last_mut() {
            h.disposition = Some("mtu_exceeded".to_string());
        }
        branch_disp = "mtu_exceeded".to_string();
    } else if let Some(ttl_drop_idx) = hops
        .iter()
        .enumerate()
        .position(|(i, h)| i + 1 < hops.len() && h.ttl.is_some_and(|t| t <= 1))
    {
        hops.truncate(ttl_drop_idx + 1);
        if let Some(h) = hops.last_mut() {
            h.disposition = Some("ttl_exceeded".to_string());
        }
        branch_disp = "ttl_exceeded".to_string();
    } else if let Some(last) = hops.last_mut()
        && last.disposition.is_none()
    {
        last.disposition = Some(branch_disp.clone());
    }

    let flow_json = flow.map(|f| {
        json!({
            "src_ip": f.src_ip.to_string(),
            "dst_ip": f.dst_ip.to_string(),
            "protocol": proto_label(f.ip_protocol),
            "ip_protocol": f.ip_protocol,
            "src_port": f.src_port,
            "dst_port": f.dst_port,
            "icmp_type": f.icmp_type,
            "icmp_code": f.icmp_code,
            "tcp_flags": f.tcp_flags.bits(),
        })
    });

    RichTraceBranchDto {
        disposition: branch_disp,
        ip_family: ip_family.map(ToString::to_string),
        start_location: start_location.map(ToString::to_string),
        flow: flow_json,
        hops,
    }
}

/// Enriches every hop in `trace` into [`RichTraceHopDto`] cards using typed
/// [`TraceHopStep`] matching and zero-unpack `PackedVrfRib` LPM attribution.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn enrich_trace_hops(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    trace: &Trace,
    initial_ttl: Option<u8>,
    initial_mpls_stack: &[u32],
    packet_size_bytes: Option<u32>,
    df_enforced: Option<bool>,
    ecmp_index: usize,
    ecmp_total: usize,
) -> Vec<RichTraceHopDto> {
    enrich_trace_hops_for_flow(
        snap,
        dataplane,
        trace,
        None,
        initial_ttl,
        initial_mpls_stack,
        packet_size_bytes,
        df_enforced,
        ecmp_index,
        ecmp_total,
    )
}

#[must_use]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::too_many_arguments
)]
fn enrich_trace_hops_for_flow(
    snap: &NetworkSnapshot,
    dataplane: &Dataplane,
    trace: &Trace,
    flow: Option<Flow>,
    initial_ttl: Option<u8>,
    initial_mpls_stack: &[u32],
    packet_size_bytes: Option<u32>,
    df_enforced: Option<bool>,
    ecmp_index: usize,
    ecmp_total: usize,
) -> Vec<RichTraceHopDto> {
    let start_ttl = initial_ttl.unwrap_or(64);
    let mut cur_dst_ip: Option<IpAddr> = flow.map(|f| f.dst_ip);
    let mut live_mpls: Vec<u32> = initial_mpls_stack.to_vec();
    let mut live_srv6: Vec<String> = Vec::new();
    let mut out = Vec::with_capacity(trace.hops.len());

    for (hop_idx, hop) in trace.hops.iter().enumerate() {
        let hop_ttl = start_ttl.saturating_sub(u8::try_from(hop_idx).unwrap_or(u8::MAX));
        let dev_opt = snap.device(&hop.node);
        let has_residual = dev_opt.is_some_and(|d| !d.residual.is_empty());

        let mut ingress_iface: Option<String> = None;
        let mut egress_iface: Option<String> = None;
        let mut acl_name: Option<String> = None;
        let mut acl_line: Option<String> = None;
        let mut security_verdict: Option<String> = None;
        let mut nat_pre: Option<String> = None;
        let mut nat_post: Option<String> = None;
        let mut mpls_action: Option<String> = None;
        let mut srv6_action: Option<String> = None;
        let mut matched_prefix: Option<String> = None;
        let mut route_protocol: Option<String> = None;
        let mut hop_disp: Option<String> = None;
        let mut primary_action: Option<String> = None;
        let mut conditional_l7 = false;
        let mut step_jsons = Vec::with_capacity(hop.steps.len());

        for step in &hop.steps {
            step_jsons.push(serde_json::to_value(step).unwrap_or(Value::Null));

            match step {
                TraceHopStep::EnteredInterface { interface } => {
                    ingress_iface = Some(interface.clone());
                }
                TraceHopStep::PermittedByIngressAcl {
                    acl_name: name,
                    matched_line,
                }
                | TraceHopStep::PermittedByEgressAcl {
                    acl_name: name,
                    matched_line,
                } => {
                    acl_name = Some(name.clone());
                    acl_line = matched_line.map(|l| format!("line {l}"));
                    security_verdict = Some("PERMIT".to_string());
                }
                TraceHopStep::DeniedByIngressAcl {
                    acl_name: name,
                    matched_line,
                }
                | TraceHopStep::DeniedByEgressAcl {
                    acl_name: name,
                    matched_line,
                } => {
                    acl_name = Some(name.clone());
                    acl_line = matched_line.map_or_else(
                        || Some("implicit deny".to_string()),
                        |l| Some(format!("line {l}")),
                    );
                    let is_lo = ingress_iface
                        .as_deref()
                        .is_some_and(is_loopback_interface_name);
                    security_verdict = Some(if is_lo { "COPP_DROP" } else { "DENY" }.to_string());
                    primary_action = Some("denied".to_string());
                }
                TraceHopStep::PermittedByZonePolicy {
                    src_zone,
                    dst_zone,
                    rule_name,
                    matched_session,
                } => {
                    acl_name = Some(format!("{src_zone} -> {dst_zone}"));
                    acl_line = if *matched_session {
                        Some("stateful-return-session".to_string())
                    } else {
                        rule_name.clone()
                    };
                    security_verdict = Some("PERMIT".to_string());
                }
                TraceHopStep::DeniedByZonePolicy {
                    src_zone,
                    dst_zone,
                    rule_name,
                } => {
                    acl_name = Some(format!("{src_zone} -> {dst_zone}"));
                    acl_line = rule_name
                        .clone()
                        .or_else(|| Some("implicit-zone-deny".to_string()));
                    security_verdict = Some("DENY".to_string());
                    primary_action = Some("denied_zone".to_string());
                }
                TraceHopStep::FilterSkipped {
                    filter_name,
                    direction,
                } => {
                    acl_name = Some(filter_name.clone());
                    acl_line = Some(format!("skipped ({direction})"));
                    security_verdict = Some("FILTER_SKIPPED".to_string());
                }
                TraceHopStep::Routed { vrf, action } => {
                    primary_action = Some("routed".to_string());
                    if let Some((pfx, proto)) =
                        resolve_routed_provenance(dataplane, &hop.node, vrf, action, cur_dst_ip)
                    {
                        matched_prefix = Some(pfx);
                        route_protocol = Some(proto);
                    }
                    match action {
                        hier_config_route_arena::FibAction::Forward {
                            egress_iface: eif, ..
                        }
                        | hier_config_route_arena::FibAction::DeliverToSubnet { iface: eif } => {
                            egress_iface = Some(eif.clone());
                        }
                        _ => {}
                    }
                }
                TraceHopStep::Transmitted {
                    egress_iface: eif, ..
                } => {
                    egress_iface = Some(eif.clone());
                    primary_action = Some("forwarded".to_string());
                }
                TraceHopStep::Accepted { .. } => {
                    hop_disp = Some("accepted".to_string());
                    primary_action = Some("accepted".to_string());
                }
                TraceHopStep::DeliveredToSubnet { egress_iface: eif } => {
                    egress_iface = Some(eif.clone());
                    hop_disp = Some("delivered_to_subnet".to_string());
                    primary_action = Some("delivered_to_subnet".to_string());
                }
                TraceHopStep::ExitsNetwork { egress_iface: eif } => {
                    egress_iface = Some(eif.clone());
                    hop_disp = Some("exits_network".to_string());
                    primary_action = Some("exits_network".to_string());
                }
                TraceHopStep::NoRoute { .. } => {
                    hop_disp = Some("no_route".to_string());
                    primary_action = Some("no_route".to_string());
                }
                TraceHopStep::NullRouted { .. } => {
                    hop_disp = Some("null_routed".to_string());
                    primary_action = Some("null_routed".to_string());
                }
                TraceHopStep::NeighborUnreachable {
                    egress_iface: eif, ..
                } => {
                    egress_iface = Some(eif.clone());
                    hop_disp = Some("neighbor_unreachable".to_string());
                    primary_action = Some("neighbor_unreachable".to_string());
                }
                TraceHopStep::Transformed {
                    rule_name,
                    direction,
                    original_ip,
                    translated_ip,
                    ..
                } => {
                    if *direction == hier_config_ir::NatDirection::Destination {
                        cur_dst_ip = Some(*translated_ip);
                    }
                    nat_pre = Some(original_ip.to_string());
                    nat_post = Some(format!("{translated_ip} ({rule_name})"));
                }
                TraceHopStep::LoadBalanced {
                    virtual_server,
                    vip,
                    member_ip,
                    member_port,
                    ..
                } => {
                    cur_dst_ip = Some(*member_ip);
                    nat_pre = Some(vip.to_string());
                    nat_post = Some(format!("{member_ip}:{member_port} (VIP {virtual_server})"));
                }
                TraceHopStep::MplsLabelPushed {
                    labels,
                    protocol,
                    fec,
                } => {
                    for &l in labels {
                        live_mpls.insert(0, l);
                    }
                    mpls_action = Some(format!("PUSH {labels:?} ({protocol:?} {fec})"));
                    route_protocol = Some(format!("mpls_{protocol:?}").to_ascii_lowercase());
                }
                TraceHopStep::MplsLabelSwapped {
                    in_label,
                    out_label,
                    protocol,
                } => {
                    if let Some(top) = live_mpls.first_mut() {
                        *top = *out_label;
                    } else {
                        live_mpls = vec![*out_label];
                    }
                    mpls_action = Some(format!("SWAP {in_label} -> {out_label} ({protocol:?})"));
                    route_protocol = Some("mpls_lfib".to_string());
                    if security_verdict.is_none() {
                        security_verdict = Some("MPLS_BYPASSED".to_string());
                    }
                }
                TraceHopStep::MplsLabelPopped {
                    in_label,
                    remaining_stack,
                    disposition,
                } => {
                    live_mpls.clone_from(remaining_stack);
                    mpls_action = Some(format!("POP {in_label} ({disposition})"));
                }
                TraceHopStep::MplsFastRerouted {
                    protected_iface,
                    backup_iface,
                    repair_labels,
                    ..
                } => {
                    egress_iface = Some(backup_iface.clone());
                    for &l in repair_labels.iter().rev() {
                        live_mpls.insert(0, l);
                    }
                    mpls_action = Some(format!(
                        "FRR TI-LFA {protected_iface} -> {backup_iface} PUSH {repair_labels:?}"
                    ));
                }
                TraceHopStep::Srv6Encapsulated {
                    outer_dst,
                    srh_sids,
                    behavior,
                    ..
                } => {
                    live_srv6.clear();
                    live_srv6.push(outer_dst.to_string());
                    live_srv6.extend(srh_sids.iter().map(ToString::to_string));
                    srv6_action = Some(format!("{behavior} -> {outer_dst}"));
                }
                TraceHopStep::Srv6SidExecuted {
                    sid,
                    behavior,
                    next_dst,
                    ..
                } => {
                    srv6_action = Some(format!(
                        "{behavior:?} {sid}{}",
                        next_dst.map_or_else(String::new, |n| format!(" -> {n}"))
                    ));
                }
                TraceHopStep::Srv6Decapsulated { sid, vrf } => {
                    live_srv6.clear();
                    srv6_action = Some(format!("Decap {sid} -> VRF {vrf}"));
                }
                TraceHopStep::Srv6FastRerouted {
                    protected_iface,
                    backup_iface,
                    repair_sids,
                    ..
                } => {
                    egress_iface = Some(backup_iface.clone());
                    srv6_action = Some(format!(
                        "SRv6 TI-LFA {protected_iface} -> {backup_iface} ({} SIDs)",
                        repair_sids.len()
                    ));
                }
                TraceHopStep::MplsBypassedL3Acl { acl_name: name, .. } => {
                    security_verdict = Some("MPLS_BYPASSED".to_string());
                    acl_name = Some(name.clone());
                }
                TraceHopStep::CoppOrLo0Evaluated {
                    filter_name,
                    permitted,
                    ..
                } => {
                    acl_name = Some(filter_name.clone());
                    security_verdict =
                        Some(if *permitted { "PERMIT" } else { "COPP_DROP" }.to_string());
                }
                TraceHopStep::ConditionalL7Match { .. } => {
                    conditional_l7 = true;
                }
                TraceHopStep::Nat64Translated {
                    original_dst,
                    translated_dst,
                    ..
                } => {
                    cur_dst_ip = Some(*translated_dst);
                    nat_pre = Some(original_dst.to_string());
                    nat_post = Some(translated_dst.to_string());
                }
                TraceHopStep::MplsLspBroken { .. } => {
                    hop_disp = Some("mpls_lsp_broken".to_string());
                }
                TraceHopStep::MtuExceeded { .. } => {
                    hop_disp = Some("mtu_exceeded".to_string());
                }
                TraceHopStep::TtlExceeded { .. } => {
                    hop_disp = Some("ttl_exceeded".to_string());
                }
                TraceHopStep::LoopDetected => {
                    hop_disp = Some("loop".to_string());
                    primary_action = Some("loop".to_string());
                }
                _ => {}
            }
        }

        let zone_idx = dataplane.zone_policy_index(&hop.node);
        let zone_in = ingress_iface.as_deref().and_then(|ifn| {
            zone_idx
                .and_then(|idx| idx.interface_zone(ifn).map(ToString::to_string))
                .or_else(|| {
                    dev_opt
                        .and_then(|d| interface_security_zone(&d.neutral, ifn))
                        .map(|z| z.name.clone())
                })
        });
        let zone_out = egress_iface.as_deref().and_then(|ifn| {
            zone_idx
                .and_then(|idx| idx.interface_zone(ifn).map(ToString::to_string))
                .or_else(|| {
                    dev_opt
                        .and_then(|d| interface_security_zone(&d.neutral, ifn))
                        .map(|z| z.name.clone())
                })
        });

        // Detect VXLAN VNI if egressing over Vxlan* or L3 VNI
        let vni = dev_opt.and_then(|d| {
            let ov = d.neutral.overlays.as_ref()?;
            ov.vxlan_vnis
                .values()
                .find(|v| v.vrf.as_deref() == Some(hop.vrf.as_str()))
                .map(|v| v.vni)
        });

        let encap = if !live_mpls.is_empty() {
            Some(format!(
                "MPLS [{}]",
                live_mpls
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("/")
            ))
        } else if !live_srv6.is_empty() {
            Some(format!("SRv6 uSID {}", live_srv6[0]))
        } else {
            vni.map(|id| format!("VXLAN VNI {id}"))
        };

        // Compute effective MTU & RFC 8754/8986 encapsulation-aware wire frame size.
        let eff_mtu = egress_iface
            .as_deref()
            .or(ingress_iface.as_deref())
            .and_then(|ifn| dev_opt.map(|d| effective_mtu(d, ifn).mtu));
        let mpls_overhead = u32::try_from(live_mpls.len()).unwrap_or(0) * 4;
        let vxlan_overhead = if vni.is_some() { 50 } else { 0 };
        let srv6_overhead = match live_srv6.len() {
            0 => 0,
            1 => 40, // H.Encaps.Red single-carrier: outer IPv6 header only (no SRH)
            n => 40 + 8 + u32::try_from(n).unwrap_or(0) * 16, // IPv6 + 8B SRH base + 16B * N
        };
        let total_overhead = mpls_overhead + vxlan_overhead + srv6_overhead;

        let wire_packet_bytes = packet_size_bytes.map(|sz| sz.saturating_add(total_overhead));
        let mtu_ok = match (wire_packet_bytes, eff_mtu) {
            (Some(wb), Some(mtu)) => {
                if wb <= mtu {
                    Some(true)
                } else {
                    Some(!df_enforced.unwrap_or(true))
                }
            }
            _ => None,
        };

        let epistemic = if conditional_l7 || has_residual {
            "conditional"
        } else {
            "proven"
        };

        let mut citations: Vec<crate::assertions::ConfigCitationDto> =
            hier_config_questions_core::citations_for_trace_hop(snap, Some(dataplane), hop, None)
                .into_iter()
                .map(crate::assertions::ConfigCitationDto::from)
                .collect();
        if let Some(pfx) = matched_prefix.as_deref()
            && route_protocol.as_deref() == Some("static")
            && let Some(sr_cit) = hier_config_questions_core::resolve_stanza_citation(
                snap,
                &hop.node,
                hier_config_questions_core::CitationKind::StaticRoute,
                pfx,
                None,
            )
        {
            let dto = crate::assertions::ConfigCitationDto::from(sr_cit);
            if !citations.contains(&dto) {
                citations.push(dto);
            }
        }

        out.push(RichTraceHopDto {
            node: hop.node.clone(),
            vrf: hop.vrf.clone(),
            ingress_interface: ingress_iface,
            egress_interface: egress_iface,
            zone_in,
            zone_out,
            ttl: Some(hop_ttl),
            matched_prefix,
            route_protocol,
            ecmp_index: Some(ecmp_index),
            ecmp_total: Some(ecmp_total),
            acl_name,
            acl_line,
            security_verdict,
            nat_pre,
            nat_post,
            encap,
            vni,
            mpls_labels: live_mpls.clone(),
            mpls_action,
            srv6_sids: live_srv6.clone(),
            srv6_action,
            mtu_ok,
            effective_mtu: eff_mtu,
            wire_packet_bytes,
            epistemic_verdict: epistemic.to_string(),
            disposition: hop_disp,
            action: primary_action,
            steps: step_jsons,
            citations,
        });
    }

    out
}

fn resolve_routed_provenance(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    action: &hier_config_route_arena::FibAction,
    dst_ip: Option<IpAddr>,
) -> Option<(String, String)> {
    match action {
        hier_config_route_arena::FibAction::DropNullRoute => {
            return Some(("null0".to_string(), "null_route".to_string()));
        }
        hier_config_route_arena::FibAction::NextVrf(next_vrf) => {
            return Some((format!("vrf-leak -> {next_vrf}"), "vrf_leak".to_string()));
        }
        hier_config_route_arena::FibAction::Accept => {
            return Some(("local".to_string(), "connected".to_string()));
        }
        hier_config_route_arena::FibAction::Forward { .. }
        | hier_config_route_arena::FibAction::DeliverToSubnet { .. } => {}
    }
    let ip = dst_ip?;
    let (prefix, proto) = dataplane.lookup_lpm_route_provenance(node, vrf, ip)?;
    Some((
        prefix.to_string(),
        format!("{proto:?}").to_ascii_lowercase(),
    ))
}
