//! Two-snapshot ("differential") question dispatch.
//!
//! Runs a question against a reference and a candidate dataset and compares
//! the two answers with [`diff_tables`]. Row exclusions from the `exclusions`
//! parameter apply after the comparison.

use hier_config_dataplane::{FlowDisposition, Trace, TraceHop, TracerouteEngine};
use hier_config_questions::{
    CompareFiltersQuestion, ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion,
};
use hier_config_questions_core::answer::{RowMatcher, exclude_rows};
use hier_config_questions_core::dsl::{flow_to_value, format_start_location, trace_to_value};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
    DifferentialReachabilityQuestion, SearchFiltersQuestion, TableDiffOptions, diff_tables,
    disposition_name,
};
use serde_json::Value;

use super::dispatch::dispatch_question;
use super::params::{
    bad_req, param_bool, param_int, param_str, param_str_list, parse_acl_action,
    parse_bgp_route_constraints, parse_disposition, parse_flow_from_params,
    parse_header_constraint, parse_policy_eval_options, parse_route_policy_direction,
    parse_start_location,
};
use super::reachability::{
    collect_dst_node_prefixes, parse_path_constraints_from_params,
    parse_start_locations_for_question,
};
use crate::datasets::LoadedDataset;
use crate::error::ServerError;

/// Parses the optional `exclusions` parameter: a list of partial-row objects.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] when `exclusions` is not a list of objects.
pub fn parse_exclusions(params: &Value) -> Result<Vec<RowMatcher>, ServerError> {
    match params.get("exclusions") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(value) => serde_json::from_value(value.clone()).map_err(|err| {
            ServerError::BadRequest(format!(
                "'exclusions' must be a list of column/value objects: {err}"
            ))
        }),
    }
}

/// Answers `question` on both datasets and returns the row-level difference.
///
/// # Errors
///
/// Propagates dispatch errors from either snapshot and invalid `exclusions`.
pub fn dispatch_question_differential(
    reference: &LoadedDataset,
    candidate: &LoadedDataset,
    question: &str,
    req_nodes: &[String],
    params: &Value,
    options: &TableDiffOptions,
) -> Result<AnswerTable, ServerError> {
    let exclusions = parse_exclusions(params)?;
    let diff = match question {
        "reachability" | "differential_reachability" => {
            differential_reachability(reference, candidate, req_nodes, params)?
        }
        "traceroute" | "traceroute_question" => {
            differential_traceroute(reference, candidate, params, options.include_unchanged)?
        }
        "compare_filters"
        | "compare_route_policies"
        | "compare_peer_group_policies"
        | "search_filters" => {
            differential_symbolic(reference, candidate, question, req_nodes, params)?
        }
        _ => {
            let reference_table = dispatch_question(reference, question, req_nodes, params)?;
            let candidate_table = dispatch_question(candidate, question, req_nodes, params)?;
            diff_tables(&reference_table, &candidate_table, options)
        }
    };
    Ok(exclude_rows(&diff, &exclusions))
}

/// Answers a symbolic filter/route-policy question across both snapshots.
///
/// The candidate snapshot plays the `_A` role and the reference plays `_B`, so
/// each row is a concrete witness on which the two snapshots disagree. Without
/// an explicit `_b` name the `_a` name is compared against itself.
fn differential_symbolic(
    reference: &LoadedDataset,
    candidate: &LoadedDataset,
    question: &str,
    req_nodes: &[String],
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    let ref_snap = reference.snapshot()?;
    let cand_snap = candidate.snapshot()?;
    let nodes = if req_nodes.is_empty() {
        param_str_list(params, "nodes")
    } else {
        req_nodes.to_vec()
    };
    let paired = |a: &str, b: &str| {
        let first = param_str(params, a).unwrap_or("").to_owned();
        let second = param_str(params, b).map_or_else(|| first.clone(), str::to_owned);
        (first, second)
    };
    let input = parse_bgp_route_constraints(params, "input_constraints");
    match question {
        "compare_filters" => {
            let q = with_opts!(
                CompareFiltersQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_reference_filter(param_str(params, "reference_filter")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            );
            q.execute_differential(&cand_snap, &ref_snap)
                .map_err(bad_req)
        }
        "search_filters" => {
            let action = parse_acl_action(param_str(params, "action").unwrap_or("permit"))?;
            let q = with_opts!(
                SearchFiltersQuestion::new(action).with_headers(parse_header_constraint(params)),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            );
            q.execute_differential(&cand_snap, &ref_snap)
                .map_err(bad_req)
        }
        "compare_route_policies" => {
            let (policy_a, policy_b) = paired("policy_a", "policy_b");
            let q = with_opts!(
                CompareRoutePoliciesQuestion::new(policy_a, policy_b),
                nonempty with_nodes(nodes),
                some with_input_constraints(input)
            );
            Ok(with_policy_eval_options(q, params).execute_differential(&cand_snap, &ref_snap))
        }
        _ => {
            let (group_a, group_b) = paired("peer_group_a", "peer_group_b");
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"))?;
            let q = with_opts!(
                ComparePeerGroupPoliciesQuestion::new(group_a, group_b, dir),
                nonempty with_nodes(nodes),
                some with_input_constraints(input),
                some with_eval_options(parse_policy_eval_options(params, "eval_options"))
            );
            Ok(q.execute_differential(&cand_snap, &ref_snap))
        }
    }
}

/// Applies `options_a`/`options_b` (falling back to `eval_options`) when supplied.
fn with_policy_eval_options(
    q: CompareRoutePoliciesQuestion,
    params: &Value,
) -> CompareRoutePoliciesQuestion {
    let shared = || parse_policy_eval_options(params, "eval_options");
    let opts_a = parse_policy_eval_options(params, "options_a").or_else(shared);
    let opts_b = parse_policy_eval_options(params, "options_b").or_else(shared);
    if opts_a.is_none() && opts_b.is_none() {
        return q;
    }
    q.with_eval_options(opts_a.unwrap_or_default(), opts_b.unwrap_or_default())
}

/// Builds a [`DifferentialReachabilityQuestion`] from reachability params.
///
/// Node patterns resolve against the candidate snapshot first, then the reference, so
/// devices added or removed by the change are still addressable.
fn differential_reachability(
    reference: &LoadedDataset,
    candidate: &LoadedDataset,
    req_nodes: &[String],
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    let ref_snap = reference.snapshot()?;
    let cand_snap = candidate.snapshot()?;
    let mut headers = parse_header_constraint(params);
    let dst_nodes = param_str_list(params, "dst_nodes");
    if !dst_nodes.is_empty() && headers.dst_prefixes.is_empty() {
        collect_dst_node_prefixes(&ref_snap, &dst_nodes, &mut headers.dst_prefixes);
        collect_dst_node_prefixes(&cand_snap, &dst_nodes, &mut headers.dst_prefixes);
        headers.dst_prefixes.sort_unstable();
        headers.dst_prefixes.dedup();
    }
    let mut starts = parse_start_locations_for_question(&cand_snap, req_nodes, params)?;
    if starts.is_empty() {
        starts = parse_start_locations_for_question(&ref_snap, req_nodes, params)?;
    }
    let actions = param_str_list(params, "actions")
        .iter()
        .map(|s| parse_disposition(s))
        .collect::<Result<Vec<FlowDisposition>, _>>()?;
    let mut constraints = parse_path_constraints_from_params(&ref_snap, params);
    let cand_constraints = parse_path_constraints_from_params(&cand_snap, params);
    constraints
        .required_transit_nodes
        .extend(cand_constraints.required_transit_nodes);
    constraints
        .forbidden_transit_nodes
        .extend(cand_constraints.forbidden_transit_nodes);

    let mut q = DifferentialReachabilityQuestion::new()
        .with_headers(headers)
        .with_ignore_filters(param_bool(params, "ignore_filters").unwrap_or(false))
        .with_invert_search(param_bool(params, "invert_search").unwrap_or(false))
        .with_path_constraints(constraints);
    for start in starts {
        q = q.with_start_location(start);
    }
    with_nonempty!(q, with_target_dispositions, actions);
    with_some!(q, with_max_hops, param_int::<usize>(params, "max_hops"));
    with_some!(
        q,
        with_max_bdd_nodes,
        param_int::<usize>(params, "max_bdd_nodes")
    );
    with_some!(q, with_max_traces, param_int::<usize>(params, "max_traces"));
    q.execute(&*reference.dataplane()?, &*candidate.dataplane()?)
        .map_err(bad_req)
}

/// Traces one flow in both snapshots (Batfish differential `traceroute`).
///
/// Emits a row only when the traces differ, unless `include_unchanged` is set.
fn differential_traceroute(
    reference: &LoadedDataset,
    candidate: &LoadedDataset,
    params: &Value,
    include_unchanged: bool,
) -> Result<AnswerTable, ServerError> {
    let start = parse_start_location(params, None)?;
    let flow = parse_flow_from_params(params)?;
    let ignore_filters = param_bool(params, "ignore_filters").unwrap_or(false);
    let max_hops = param_int::<usize>(params, "max_hops");
    let run = |dataset: &LoadedDataset| -> Result<Vec<Trace>, ServerError> {
        let dataplane = dataset.dataplane()?;
        let mut engine = TracerouteEngine::new(&dataplane).with_ignore_filters(ignore_filters);
        if let Some(hops) = max_hops {
            engine = engine.with_max_hops(hops);
        }
        Ok(engine.trace(&start, flow))
    };
    let ref_traces = run(reference)?;
    let cand_traces = run(candidate)?;
    let ref_values: Vec<AnswerValue> = ref_traces.iter().map(trace_to_value).collect();
    let cand_values: Vec<AnswerValue> = cand_traces.iter().map(trace_to_value).collect();
    let changed = ref_values != cand_values;

    let columns = vec![
        AnswerColumn::new("start_location", AnswerColumnType::String),
        AnswerColumn::new("flow", AnswerColumnType::Object),
        AnswerColumn::new("changed", AnswerColumnType::Boolean),
        AnswerColumn::new("first_divergence_hop", AnswerColumnType::Integer),
        AnswerColumn::new("reference_dispositions", AnswerColumnType::List),
        AnswerColumn::new("candidate_dispositions", AnswerColumnType::List),
        AnswerColumn::new("reference_traces", AnswerColumnType::List),
        AnswerColumn::new("reference_trace_count", AnswerColumnType::Integer),
        AnswerColumn::new("candidate_traces", AnswerColumnType::List),
        AnswerColumn::new("candidate_trace_count", AnswerColumnType::Integer),
    ];
    let mut table = AnswerTable::new("differential_traceroute", columns);
    if changed || include_unchanged {
        let row = AnswerRow::new()
            .with_value("start_location", format_start_location(&start))
            .with_value("flow", flow_to_value(flow))
            .with_value("changed", changed)
            .with_value(
                "first_divergence_hop",
                first_divergence_hop(&ref_traces, &cand_traces).map(count_value),
            )
            .with_value("reference_dispositions", dispositions(&ref_traces))
            .with_value("candidate_dispositions", dispositions(&cand_traces))
            .with_value("reference_trace_count", count_value(ref_traces.len()))
            .with_value("reference_traces", AnswerValue::List(ref_values))
            .with_value("candidate_trace_count", count_value(cand_traces.len()))
            .with_value("candidate_traces", AnswerValue::List(cand_values));
        table = table.with_rows(vec![row]);
    }
    Ok(table)
}

fn count_value(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn dispositions(traces: &[Trace]) -> AnswerValue {
    AnswerValue::List(
        traces
            .iter()
            .map(|t| AnswerValue::from(disposition_name(t.disposition)))
            .collect(),
    )
}

/// Index of the first hop at which the primary reference and candidate paths differ.
fn first_divergence_hop(reference: &[Trace], candidate: &[Trace]) -> Option<usize> {
    let ref_hops = reference.first().map_or(&[][..], |t| t.hops.as_slice());
    let cand_hops = candidate.first().map_or(&[][..], |t| t.hops.as_slice());
    let same = |(a, b): &(&TraceHop, &TraceHop)| a.node == b.node && a.vrf == b.vrf;
    let common = ref_hops.iter().zip(cand_hops).take_while(same).count();
    let disposition_differs =
        reference.first().map(|t| t.disposition) != candidate.first().map(|t| t.disposition);
    (common < ref_hops.len().max(cand_hops.len()) || disposition_differs).then_some(common)
}
