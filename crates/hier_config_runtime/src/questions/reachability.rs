//! Reachability question helpers, start-location resolution, and path-constraint parsing.

use hier_config_dataplane::symbolic::PathConstraints;
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions_core::{AnswerRow, AnswerTable, ReachabilityQuestion};
use hier_config_symbolic::{Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use crate::error::ServerError;

use super::params::{
    bad_req, expand_device_or_host_patterns, expand_node_patterns, param_bool, param_int,
    param_str, param_str_list, param_str_or, parse_disposition, parse_header_constraint,
};

pub(super) fn parse_start_locations_for_question(
    snapshot: &NetworkSnapshot,
    nodes: &[String],
    params: &Value,
) -> Result<Vec<StartLocation>, ServerError> {
    if let Some(arr) = params.get("start_locations").and_then(Value::as_array) {
        let mut locs = Vec::with_capacity(arr.len());
        for item in arr {
            if let Ok(loc) = serde_json::from_value::<StartLocation>(item.clone()) {
                locs.push(loc);
            } else if let Some(s) = item.as_str() {
                let start_vrf = param_str(params, "start_vrf").unwrap_or(DEFAULT_VRF);
                for node in expand_device_or_host_patterns(snapshot, &[s.to_string()]) {
                    locs.push(StartLocation::node_vrf(&node, start_vrf));
                }
            } else {
                return Err(ServerError::BadRequest(format!(
                    "invalid start_locations entry: {item}"
                )));
            }
        }
        return Ok(locs);
    }

    let mut raw_starts = param_str_list(params, "src_nodes");
    if raw_starts.is_empty() {
        raw_starts = param_str_list(params, "start_nodes");
    }
    if raw_starts.is_empty()
        && let Some(s) = param_str_or(params, "start_node", "start")
    {
        raw_starts.push(s.to_string());
    }
    if raw_starts.is_empty() && !nodes.is_empty() {
        raw_starts.extend(nodes.iter().cloned());
    }
    if raw_starts.is_empty() {
        return Ok(Vec::new());
    }

    let start_vrf = param_str(params, "start_vrf").unwrap_or(DEFAULT_VRF);
    let start_iface = param_str(params, "start_interface");
    Ok(expand_device_or_host_patterns(snapshot, &raw_starts)
        .into_iter()
        .map(|node| {
            start_iface.map_or_else(
                || StartLocation::node_vrf(&node, start_vrf),
                |iface| StartLocation::interface(&node, iface),
            )
        })
        .collect())
}

pub(super) fn collect_dst_node_prefixes(
    snapshot: &NetworkSnapshot,
    dst_nodes: &[String],
    out: &mut Vec<hier_config_symbolic::IpPrefix>,
) {
    for dst_name in dst_nodes {
        if let Some(dev) = snapshot.device(dst_name) {
            for iface in dev.neutral.interfaces.values() {
                if !iface.is_enabled() || iface.bundle_id().is_some() {
                    continue;
                }
                for v4 in iface.ipv4_addresses() {
                    if let Ok(hp) = HsIpv4Prefix::new(v4.addr(), 32) {
                        out.push(hier_config_symbolic::IpPrefix::V4(hp));
                    }
                }
                for v6 in iface.ipv6_addresses() {
                    if let Ok(hp) = HsIpv6Prefix::new(v6.addr(), 128) {
                        out.push(hier_config_symbolic::IpPrefix::V6(hp));
                    }
                }
            }
        }
        if let Some(host) = snapshot.host(dst_name)
            && host.enabled
        {
            for v4 in &host.ipv4_addresses {
                if let Ok(hp) = HsIpv4Prefix::new(v4.addr(), 32) {
                    out.push(hier_config_symbolic::IpPrefix::V4(hp));
                }
            }
            for v6 in &host.ipv6_addresses {
                if let Ok(hp) = HsIpv6Prefix::new(v6.addr(), 128) {
                    out.push(hier_config_symbolic::IpPrefix::V6(hp));
                }
            }
        }
    }
}

pub(super) fn parse_path_constraints_from_params(
    snapshot: &NetworkSnapshot,
    params: &Value,
) -> PathConstraints {
    let mut raw_req = param_str_list(params, "required_transit_nodes");
    raw_req.extend(param_str_list(params, "required_transit"));
    let mut raw_forb = param_str_list(params, "forbidden_transit_nodes");
    raw_forb.extend(param_str_list(params, "forbidden_transit"));
    if let Some(pc_obj) = params.get("path_constraints").filter(|v| v.is_object()) {
        raw_req.extend(param_str_list(pc_obj, "required_transit_nodes"));
        raw_req.extend(param_str_list(pc_obj, "required_transit"));
        raw_forb.extend(param_str_list(pc_obj, "forbidden_transit_nodes"));
        raw_forb.extend(param_str_list(pc_obj, "forbidden_transit"));
    }
    let mut pc = PathConstraints::new();
    for node in expand_node_patterns(snapshot, &raw_req) {
        pc.required_transit_nodes.insert(node);
    }
    for node in expand_node_patterns(snapshot, &raw_forb) {
        pc.forbidden_transit_nodes.insert(node);
    }
    pc
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn execute_reachability_with_globbing(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    req_nodes: &[String],
    params: &Value,
    epistemic: bool,
) -> Result<AnswerTable, ServerError> {
    let mut headers = parse_header_constraint(params);

    // Expand optional dst_nodes glob patterns into interface/host IP prefixes if dst_prefixes not set.
    let dst_nodes = expand_device_or_host_patterns(snapshot, &param_str_list(params, "dst_nodes"));
    if !dst_nodes.is_empty() && headers.dst_prefixes.is_empty() {
        collect_dst_node_prefixes(snapshot, &dst_nodes, &mut headers.dst_prefixes);
    }

    // Collect source node patterns from src_nodes, start_nodes, start_node, start, req.nodes, or params.nodes.
    let mut raw_src_nodes = param_str_list(params, "src_nodes");
    if raw_src_nodes.is_empty() {
        raw_src_nodes = param_str_list(params, "start_nodes");
    }
    if raw_src_nodes.is_empty() {
        if let Some(s) = param_str_or(params, "start_node", "start") {
            raw_src_nodes.push(s.to_string());
        } else if !req_nodes.is_empty() {
            raw_src_nodes.extend(req_nodes.iter().cloned());
        } else {
            raw_src_nodes = param_str_list(params, "nodes");
        }
    }

    let actions: Vec<FlowDisposition> = param_str_list(params, "actions")
        .iter()
        .map(|s| parse_disposition(s))
        .collect::<Result<Vec<_>, _>>()?;
    let max_hops: Option<usize> = param_int(params, "max_hops");
    let max_bdd_nodes: Option<usize> = param_int(params, "max_bdd_nodes");
    let ignore_filters = param_bool(params, "ignore_filters").unwrap_or(false);
    let path_constraints = parse_path_constraints_from_params(snapshot, params);
    let start_vrf = param_str(params, "start_vrf").unwrap_or(DEFAULT_VRF);
    let start_iface = param_str(params, "start_interface");

    let req_transit = param_str_list(params, "required_transit_nodes");
    let forb_transit = param_str_list(params, "forbidden_transit_nodes");

    let mut q = ReachabilityQuestion::new().with_headers(headers);
    if !raw_src_nodes.is_empty() {
        let expanded_starts = expand_device_or_host_patterns(snapshot, &raw_src_nodes);
        if expanded_starts.is_empty() {
            return Ok(AnswerTable::new("reachability", Vec::new()));
        }
        for node in expanded_starts {
            let loc = start_iface.map_or_else(
                || StartLocation::node_vrf(&node, start_vrf),
                |iface| StartLocation::interface(&node, iface),
            );
            q = q.with_start_location(loc);
        }
    }
    with_nonempty!(q, with_actions, actions);
    with_nonempty!(q, with_required_transit_nodes, req_transit);
    for forb in &forb_transit {
        q = q.with_forbidden_transit_node(forb.clone());
    }
    with_some!(q, with_max_hops, max_hops);
    with_some!(q, with_max_bdd_nodes, max_bdd_nodes);
    if ignore_filters {
        q = q.with_ignore_filters(true);
    }
    if !path_constraints.is_empty() {
        q = q.with_path_constraints(path_constraints);
    }
    if epistemic {
        let (t, ledger) = q.execute_with_epistemic(dataplane).map_err(bad_req)?;
        if ledger.verdict.as_str() == "proven" {
            Ok(t)
        } else {
            let cols = t.columns().to_vec();
            let updated_rows: Vec<AnswerRow> = t
                .rows()
                .iter()
                .cloned()
                .map(|r| r.with_value("epistemic_verdict", ledger.verdict.as_str()))
                .collect();
            Ok(AnswerTable::new(t.question(), cols).with_rows(updated_rows))
        }
    } else {
        q.execute(dataplane).map_err(bad_req)
    }
}
