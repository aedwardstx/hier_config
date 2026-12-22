#[allow(clippy::wildcard_imports)]
use super::*;

pub(super) fn start_location_devices(starts: &[StartLocation]) -> BTreeSet<String> {
    starts
        .iter()
        .map(|s| match s {
            StartLocation::NodeVrf { node, .. } | StartLocation::Interface { node, .. } => {
                node.clone()
            }
        })
        .collect()
}

pub(super) fn verdict_for_pair(
    snapshot: &NetworkSnapshot,
    device_a: &str,
    device_b: &str,
) -> EpistemicVerdict {
    UnknownsLedger::summarize_device(snapshot, device_a)
        .0
        .max(UnknownsLedger::summarize_device(snapshot, device_b).0)
}

pub(super) fn verdict_for_traces_or_starts(
    snapshot: &NetworkSnapshot,
    traces: &[Trace],
    starts: &[StartLocation],
) -> EpistemicVerdict {
    if traces.is_empty() {
        let devices = start_location_devices(starts);
        if devices.is_empty() {
            EpistemicVerdict::Proven
        } else {
            UnknownsLedger::verdict_for_devices(snapshot, &devices)
        }
    } else {
        UnknownsLedger::for_traces(snapshot, traces).verdict
    }
}

pub(super) fn verdict_for_pair_indexed(
    query_index: &SnapshotQueryIndex,
    device_a: &str,
    device_b: &str,
) -> EpistemicVerdict {
    query_index
        .verdict_for_device(device_a)
        .max(query_index.verdict_for_device(device_b))
}

pub(super) fn format_shadowed_acls_failure(
    name: &str,
    snapshot: &NetworkSnapshot,
    table: &crate::answer::AnswerTable,
    query_index: Option<&SnapshotQueryIndex>,
) -> AuditFinding {
    let sample = table
        .slice_iter(0, 1)
        .next()
        .map_or_else(String::new, |row| {
            let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let acl = row
                .get("filter_name")
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            let idx = row_u64(&row, "unreachable_line_index");
            format!(" (e.g. {node} ACL '{acl}' line {idx})")
        });
    let mut citations = Vec::new();
    for row in table.slice_iter(0, 10) {
        let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("");
        let acl = row
            .get("filter_name")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let idx = row_u64(&row, "unreachable_line_index");
        let detail = format!("index {}", idx + 1);
        let cit = if let Some(qi) = query_index {
            qi.citation_cache()
                .resolve(snapshot, node, CitationKind::Acl, acl, Some(&detail))
        } else {
            resolve_stanza_citation(snapshot, node, CitationKind::Acl, acl, Some(&detail))
        };
        if let Some(cit) = cit {
            citations.push(cit);
        }
    }
    AuditFinding::fail(
        name,
        format!(
            "detected {} shadowed or unreachable ACL line(s){sample}",
            table.len()
        ),
    )
    .with_citations(citations)
}

pub(super) fn attach_trace_or_cone_verdict(
    snapshot: &NetworkSnapshot,
    query_index: &SnapshotQueryIndex,
    finding: AuditFinding,
    starts: &[StartLocation],
    dst: &EndpointSelector,
    max_hops: usize,
) -> AuditFinding {
    let trace_verdict = finding
        .witness_trace
        .as_ref()
        .map(|t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict);
    // When passing with a witness trace (e.g. NetworkCanReach passed), trace verdict suffices;
    // when unreachable / no trace (failed NetworkCanReach or passing NetworkCannotReach), include
    // the transitive forwarding cone between `starts` and `dst`.
    let verdict = if finding.passed && trace_verdict.is_some() {
        trace_verdict.unwrap_or(EpistemicVerdict::Proven)
    } else {
        let dst_starts = query_index.resolve_start_locations(snapshot, dst);
        let cone = query_index.forwarding_cone_devices(starts, &dst_starts, max_hops);
        let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
        cone_verdict.max(trace_verdict.unwrap_or(EpistemicVerdict::Proven))
    };
    finding.with_epistemic_verdict(verdict)
}

pub(super) fn attach_trace_or_starts_verdict(
    snapshot: &NetworkSnapshot,
    finding: AuditFinding,
    starts: &[StartLocation],
) -> AuditFinding {
    let verdict = finding.witness_trace.as_ref().map_or_else(
        || verdict_for_traces_or_starts(snapshot, &[], starts),
        |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
    );
    finding.with_epistemic_verdict(verdict)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_can_reach_any_header(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    sym_engine: SymbolicReachabilityEngine<'_>,
    trace_engine: TracerouteEngine<'_>,
) -> Result<AuditFinding, BddLimitError> {
    let mut sample_failure: Option<(StartLocation, FlowWitness, Option<Trace>)> = None;
    for start in starts {
        let res = sym_engine.reachability(arena, start, query_bdd)?;
        let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if !success_bdd.is_false() {
            let witness = HeaderSpace::sat_witness(arena, success_bdd);
            let trace = witness.and_then(|w| {
                trace_engine
                    .trace_witness(start, w)
                    .into_iter()
                    .find(|t| t.disposition.is_successful())
            });
            let disp = trace
                .as_ref()
                .map_or("reachable", |t| disposition_name(t.disposition));
            return Ok(AuditFinding::pass_with_witness(
                name,
                format!(
                    "'{src}' can reach '{dst}' from '{}' ({disp})",
                    format_start(start)
                ),
                witness.map(|w| w.flow),
                trace,
            ));
        }
        if sample_failure.is_none()
            && let Some(w) = HeaderSpace::sat_witness(arena, query_bdd)
        {
            let trace = trace_engine.trace_witness(start, w).into_iter().next();
            sample_failure = Some((start.clone(), w, trace));
        }
    }
    Ok(if let Some((start, witness, trace)) = sample_failure {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        AuditFinding::fail_with_witness(
            name,
            format!(
                "'{src}' cannot reach '{dst}' (e.g. from '{}' -> '{disp}')",
                format_start(&start)
            ),
            Some(witness.flow),
            trace,
        )
    } else {
        AuditFinding::fail(name, format!("'{src}' cannot reach '{dst}'"))
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_can_reach_all_headers(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    sym_engine: SymbolicReachabilityEngine<'_>,
    trace_engine: TracerouteEngine<'_>,
) -> Result<AuditFinding, BddLimitError> {
    let mut proof: Option<(FlowWitness, Option<Trace>)> = None;
    for start in starts {
        let res = sym_engine.reachability(arena, start, query_bdd)?;
        let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        let non_success_bdd = res.union_for(arena, &FAILURE_DISPOSITIONS)?;
        let uncovered_bdd = arena.diff(query_bdd, success_bdd)?;
        let failed_bdd = arena.or(non_success_bdd, uncovered_bdd)?;
        if !failed_bdd.is_false() {
            let witness = HeaderSpace::sat_witness(arena, failed_bdd);
            let trace = witness.and_then(|w| {
                let traces = trace_engine.trace_witness(start, w);
                traces
                    .iter()
                    .find(|t| !t.disposition.is_successful())
                    .or_else(|| traces.first())
                    .cloned()
            });
            let disp = trace
                .as_ref()
                .map_or("unreachable", |t| disposition_name(t.disposition));
            return Ok(AuditFinding::fail_with_witness(
                name,
                format!(
                    "not all headers from '{}' ({src}) reach '{dst}' (counterexample disposition: '{disp}')",
                    format_start(start)
                ),
                witness.map(|w| w.flow),
                trace,
            ));
        }
        if proof.is_none()
            && let Some(w) = HeaderSpace::sat_witness(arena, success_bdd)
        {
            let trace = trace_engine
                .trace_witness(start, w)
                .into_iter()
                .find(|t| t.disposition.is_successful());
            proof = Some((w, trace));
        }
    }
    let (flow, trace) = proof.map_or((None, None), |(w, t)| (Some(w.flow), t));
    Ok(AuditFinding::pass_with_witness(
        name,
        format!(
            "all matching headers from '{src}' reach '{dst}' across {} start location(s)",
            starts.len()
        ),
        flow,
        trace,
    ))
}

pub(super) fn row_pair_direction(
    row: &crate::answer::AnswerRow,
    device_a: &str,
    device_b: &str,
) -> Option<bool> {
    let node = row.get("node").and_then(AnswerValue::as_str);
    let remote = row.get("remote_node").and_then(AnswerValue::as_str);
    if node == Some(device_a) && remote == Some(device_b) {
        Some(true)
    } else if node == Some(device_b) && remote == Some(device_a) {
        Some(false)
    } else {
        None
    }
}

pub(super) fn row_u32(row: &crate::answer::AnswerRow, col: &str) -> Option<u32> {
    row.get(col)
        .and_then(AnswerValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

pub(super) fn adjacency_fail(
    name: &str,
    device_a: &str,
    device_b: &str,
    none_msg: &str,
    incompat_prefix: &str,
    diagnostics: &[String],
) -> AuditFinding {
    if diagnostics.is_empty() {
        AuditFinding::fail(
            name,
            format!("{none_msg} between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail(
            name,
            format!(
                "{incompat_prefix} between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

pub(super) fn eval_adjacency_expectation<T: PartialEq>(
    name: &str,
    matched: &[T],
    expected: Option<&T>,
    pass_msg: impl FnOnce(&T) -> String,
    mismatch_msg: impl FnOnce(&T, &T) -> String,
) -> Option<AuditFinding> {
    let actual = matched.first()?;
    Some(match expected {
        Some(exp) if matched.contains(exp) => AuditFinding::pass(name, pass_msg(exp)),
        Some(exp) => AuditFinding::fail(name, mismatch_msg(actual, exp)),
        None => AuditFinding::pass(name, pass_msg(actual)),
    })
}

pub(super) fn eval_bgp_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_as_pair: Option<(u32, u32)>,
    dataplane: &Dataplane,
) -> AuditFinding {
    let table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(vec![device_a.to_string(), device_b.to_string()])
        .execute(dataplane);

    let mut matched_as_pairs = Vec::new();
    let mut diagnostics = Vec::new();
    for row in table.rows() {
        let Some(forward) = row_pair_direction(row, device_a, device_b) else {
            continue;
        };
        let status = row_str(row, "status");
        if status == BgpSessionStatus::UniqueMatch.as_str() {
            if let (Some(l_as), Some(r_as)) = (row_u32(row, "local_as"), row_u32(row, "remote_as"))
            {
                matched_as_pairs.push(if forward { (l_as, r_as) } else { (r_as, l_as) });
            }
        } else {
            diagnostics.push(format!("{status} ({})", row_str(row, "reason")));
        }
    }

    if let Some(finding) = eval_adjacency_expectation(
        name,
        &matched_as_pairs,
        expected_as_pair.as_ref(),
        |&(a, b)| {
            format!(
                "compatible BGP adjacency between '{device_a}' (AS {a}) and '{device_b}' (AS {b})"
            )
        },
        |&(a, b), &(ea, eb)| {
            format!(
                "BGP adjacency between '{device_a}' and '{device_b}' has AS pair ({a}, {b}), expected ({ea}, {eb})"
            )
        },
    ) {
        return finding;
    }

    adjacency_fail(
        name,
        device_a,
        device_b,
        "no BGP session configured",
        "BGP session",
        &diagnostics,
    )
}

pub(super) fn eval_ospf_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_area: Option<u32>,
    dataplane: &Dataplane,
) -> AuditFinding {
    let table = OspfSessionCompatibilityQuestion::new()
        .with_nodes(vec![device_a.to_string(), device_b.to_string()])
        .execute(dataplane);

    let mut matched_areas = Vec::new();
    let mut diagnostics = Vec::new();
    for row in table.rows() {
        if row_pair_direction(row, device_a, device_b).is_none() {
            continue;
        }
        let status = row_str(row, "status");
        if status == OspfSessionStatus::UniqueMatch.as_str() {
            if let Some(a) = row_u32(row, "area") {
                matched_areas.push(a);
            }
        } else {
            diagnostics.push(format!("{status} ({})", row_str(row, "reason")));
        }
    }

    if let Some(finding) = eval_adjacency_expectation(
        name,
        &matched_areas,
        expected_area.as_ref(),
        |&area| {
            format!(
                "compatible OSPF adjacency between '{device_a}' and '{device_b}' in area {area}"
            )
        },
        |&act, &exp| {
            format!(
                "OSPF adjacency between '{device_a}' and '{device_b}' is in area {act}, expected area {exp}"
            )
        },
    ) {
        return finding;
    }

    adjacency_fail(
        name,
        device_a,
        device_b,
        "no OSPF adjacency found",
        "OSPF adjacency",
        &diagnostics,
    )
}

pub(super) fn eval_isis_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_level: Option<IsisLevel>,
    dataplane: &Dataplane,
) -> AuditFinding {
    let nodes = vec![device_a.to_string(), device_b.to_string()];
    let edges_table = IsisEdgesQuestion::new()
        .with_nodes(nodes.clone())
        .execute(dataplane);
    let matched_levels: Vec<&str> = edges_table
        .rows()
        .iter()
        .filter(|row| row_pair_direction(row, device_a, device_b).is_some())
        .filter_map(|row| row.get("level").and_then(AnswerValue::as_str))
        .collect();

    if let Some(finding) = eval_adjacency_expectation(
        name,
        &matched_levels,
        expected_level.map(IsisLevel::as_str).as_ref(),
        |&lvl| {
            format!(
                "compatible IS-IS adjacency between '{device_a}' and '{device_b}' at level '{lvl}'"
            )
        },
        |&act, &exp| {
            format!(
                "IS-IS adjacency between '{device_a}' and '{device_b}' is at level '{act}', expected level '{exp}'"
            )
        },
    ) {
        return finding;
    }

    let compat_table = IsisSessionCompatibilityQuestion::new()
        .with_nodes(nodes)
        .execute(dataplane);
    let diagnostics: Vec<String> = compat_table
        .rows()
        .iter()
        .filter(|row| row_pair_direction(row, device_a, device_b).is_some())
        .filter_map(|row| {
            let status = row_str(row, "status");
            (status != IsisSessionStatus::UniqueMatch.as_str())
                .then(|| format!("{status} ({})", row_str(row, "reason")))
        })
        .collect();

    adjacency_fail(
        name,
        device_a,
        device_b,
        "no IS-IS adjacency found",
        "IS-IS adjacency",
        &diagnostics,
    )
}

pub(super) fn eval_l3_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    dataplane: &Dataplane,
) -> AuditFinding {
    let edge = dataplane.topology().layer3.edges().iter().find(|e| {
        (e.node1.node == device_a && e.node2.node == device_b)
            || (e.node1.node == device_b && e.node2.node == device_a)
    });

    if let Some(e) = edge {
        AuditFinding::pass(
            name,
            format!(
                "Layer 3 adjacency between {} ({}) and {} ({}) in VRF '{}'",
                e.node1, e.ip1, e.node2, e.ip2, e.vrf
            ),
        )
    } else {
        AuditFinding::fail(
            name,
            format!("no Layer 3 adjacency between '{device_a}' and '{device_b}'"),
        )
    }
}

pub(super) fn eval_no_protocol_adjacency(
    name: &str,
    protocol: AdjacencyProtocol,
    device_a: &str,
    device_b: &str,
    dataplane: &Dataplane,
) -> AuditFinding {
    let probe = match protocol {
        AdjacencyProtocol::Bgp => eval_bgp_adjacency(name, device_a, device_b, None, dataplane),
        AdjacencyProtocol::Ospf => eval_ospf_adjacency(name, device_a, device_b, None, dataplane),
        AdjacencyProtocol::Isis => eval_isis_adjacency(name, device_a, device_b, None, dataplane),
        AdjacencyProtocol::L3 => eval_l3_adjacency(name, device_a, device_b, dataplane),
    };

    if probe.passed {
        AuditFinding::fail(
            name,
            format!(
                "unexpected {protocol} adjacency exists between '{device_a}' and '{device_b}': {}",
                probe.summary
            ),
        )
    } else {
        AuditFinding::pass(
            name,
            format!("no {protocol} adjacency exists between '{device_a}' and '{device_b}'"),
        )
    }
}

pub(super) fn eval_zero_undefined_references_cached(
    name: &str,
    snapshot: &NetworkSnapshot,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let table = shared_tables.undefined_references(snapshot);
    format_undefined_references_finding(name, table)
}

pub(super) fn eval_zero_undefined_references(
    name: &str,
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    let table = UndefinedReferencesQuestion::new().execute(snapshot);
    format_undefined_references_finding(name, &table)
}

pub(super) fn format_undefined_references_finding(
    name: &str,
    table: &crate::answer::AnswerTable,
) -> AuditFinding {
    if table.is_empty() {
        AuditFinding::pass(name, "0 undefined structure references detected")
    } else {
        let sample = table
            .slice_iter(0, 1)
            .next()
            .map_or_else(String::new, |row| {
                let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
                let kind = row
                    .get("structure_kind")
                    .and_then(AnswerValue::as_str)
                    .unwrap_or("?");
                let sname = row
                    .get("structure_name")
                    .and_then(AnswerValue::as_str)
                    .unwrap_or("?");
                format!(" (e.g. {node} {kind} '{sname}')")
            });
        AuditFinding::fail(
            name,
            format!(
                "detected {} undefined structure reference(s){sample}",
                table.len()
            ),
        )
    }
}

pub(super) fn preferred_witness_for_start(
    arena: &mut BddArena,
    base_bdd: BddId,
    start: &StartLocation,
    snapshot: &NetworkSnapshot,
    prefer_tcp_syn: bool,
) -> Result<Option<FlowWitness>, QuestionError> {
    if base_bdd.is_false() {
        return Ok(None);
    }
    let mut start_ips = BTreeSet::new();
    match start {
        StartLocation::NodeVrf { node, vrf } => {
            collect_device_or_host_ips(snapshot, node, Some(vrf), &mut start_ips);
        }
        StartLocation::Interface { node, interface } => {
            collect_interface_ips(snapshot, node, interface, &mut start_ips);
        }
    }
    let start_vec: Vec<HsIpPrefix> = start_ips.into_iter().collect();
    let mut candidate = if start_vec.is_empty() {
        base_bdd
    } else {
        let src_bdd = intersect_prefix_disjunction(
            arena,
            BddId::TRUE,
            &start_vec,
            HeaderSpace::encode_src_prefix,
        )?;
        let narrowed = arena.and(base_bdd, src_bdd)?;
        if narrowed.is_false() {
            base_bdd
        } else {
            narrowed
        }
    };
    if prefer_tcp_syn {
        let syn_hc = HeaderConstraint::default().with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK | TcpFlags::RST | TcpFlags::FIN,
            TcpFlags::SYN,
        ));
        let syn_bdd = syn_hc.encode(arena)?;
        let with_syn = arena.and(candidate, syn_bdd)?;
        if !with_syn.is_false() {
            candidate = with_syn;
        }
    }
    Ok(HeaderSpace::sat_witness(arena, candidate))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn eval_bidir_across_starts(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    snapshot: &NetworkSnapshot,
    sym_engine: SymbolicReachabilityEngine<'_>,
    trace_engine: TracerouteEngine<'_>,
) -> Result<AuditFinding, QuestionError> {
    let mut proof: Option<(StartLocation, FlowWitness, Trace)> = None;
    let mut sample_fwd_fail: Option<(StartLocation, FlowWitness, Option<Trace>)> = None;

    // Evaluate EVERY resolved start symbolically via `reachability_bidirectional`, scoping
    // `query_bdd` to each start's own configured source IPs so return routing is tested
    // against real originating addresses rather than unroutable 0.0.0.0 / ::.
    for start in starts {
        let mut start_ips = BTreeSet::new();
        match start {
            StartLocation::NodeVrf { node, vrf } => {
                collect_device_or_host_ips(snapshot, node, Some(vrf), &mut start_ips);
            }
            StartLocation::Interface { node, interface } => {
                collect_interface_ips(snapshot, node, interface, &mut start_ips);
            }
        }
        let start_vec: Vec<HsIpPrefix> = start_ips.into_iter().collect();
        let start_query_bdd = if start_vec.is_empty() {
            query_bdd
        } else {
            let src_bdd = intersect_prefix_disjunction(
                arena,
                BddId::TRUE,
                &start_vec,
                HeaderSpace::encode_src_prefix,
            )?;
            let narrowed = arena.and(query_bdd, src_bdd)?;
            if narrowed.is_false() {
                query_bdd
            } else {
                narrowed
            }
        };

        let sym_bidir = sym_engine.reachability_bidirectional(arena, start, start_query_bdd)?;
        let fwd_success_bdd = sym_bidir
            .forward_result
            .union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if fwd_success_bdd.is_false() {
            if sample_fwd_fail.is_none()
                && let Some(w) =
                    preferred_witness_for_start(arena, start_query_bdd, start, snapshot, true)?
            {
                let trace = trace_engine.trace_witness(start, w).into_iter().next();
                sample_fwd_fail = Some((start.clone(), w, trace));
            }
            continue;
        }

        let asym_bdd = sym_bidir.bdd_for(BidirectionalDisposition::PotentialAsymmetricFirewallDrop);
        let ret_drop_bdd = sym_bidir.bdd_for(BidirectionalDisposition::ReturnDropped);
        let bidir_acc_bdd = sym_bidir.bdd_for(BidirectionalDisposition::BidirectionalAccepted);

        // 1. Any symbolic asymmetric firewall drop across ECMP branches fails immediately.
        if !asym_bdd.is_false()
            && let Some(w) = preferred_witness_for_start(arena, asym_bdd, start, snapshot, true)?
        {
            let bidir = trace_engine.trace_bidirectional_witness(start, w);
            let fwd_ok: Vec<_> = bidir
                .iter()
                .filter(|bt| bt.forward_trace.disposition.is_successful())
                .collect();
            let bad_rev = fwd_ok
                .iter()
                .flat_map(|bt| &bt.reverse_traces)
                .find(|rt| !rt.disposition.is_successful())
                .cloned();
            let rev_disp = bad_rev
                .as_ref()
                .map_or("asymmetric_firewall_drop", |rt| {
                    disposition_name(rt.disposition)
                })
                .to_string();
            let trace = bad_rev.or_else(|| fwd_ok.first().map(|bt| bt.forward_trace.clone()));
            return Ok(AuditFinding::fail_with_witness(
                name,
                format!(
                    "forward flow from '{}' ({src}) reached '{dst}', but stateful return failed with '{rev_disp}'",
                    format_start(start)
                ),
                Some(w.flow),
                trace,
            ));
        }

        // 2. If forward traffic succeeded from this start but ZERO flows returned, fail with witness.
        if bidir_acc_bdd.is_false() && !ret_drop_bdd.is_false() {
            let witness_bdd = ret_drop_bdd;
            if let Some(w) = preferred_witness_for_start(arena, witness_bdd, start, snapshot, true)?
            {
                let bidir = trace_engine.trace_bidirectional_witness(start, w);
                let fwd_ok: Vec<_> = bidir
                    .iter()
                    .filter(|bt| bt.forward_trace.disposition.is_successful())
                    .collect();
                let bad_rev = fwd_ok
                    .iter()
                    .flat_map(|bt| &bt.reverse_traces)
                    .find(|rt| !rt.disposition.is_successful())
                    .cloned();
                let rev_disp = bad_rev
                    .as_ref()
                    .map_or("no_return_trace", |rt| disposition_name(rt.disposition))
                    .to_string();
                let trace = bad_rev.or_else(|| fwd_ok.first().map(|bt| bt.forward_trace.clone()));
                return Ok(AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "forward flow from '{}' ({src}) reached '{dst}', but stateful return failed with '{rev_disp}'",
                        format_start(start)
                    ),
                    Some(w.flow),
                    trace,
                ));
            }
        }

        // 3. Verify concrete bidirectional trace on a witness from `bidir_acc_bdd` (or `fwd_success_bdd`).
        let probe_bdd = if bidir_acc_bdd.is_false() {
            fwd_success_bdd
        } else {
            bidir_acc_bdd
        };
        let Some(w) = preferred_witness_for_start(arena, probe_bdd, start, snapshot, true)? else {
            continue;
        };
        let bidir = trace_engine.trace_bidirectional_witness(start, w);
        let fwd_ok: Vec<_> = bidir
            .iter()
            .filter(|bt| bt.forward_trace.disposition.is_successful())
            .collect();
        if !fwd_ok.is_empty()
            && fwd_ok.iter().all(|bt| {
                !bt.reverse_traces.is_empty()
                    && bt
                        .reverse_traces
                        .iter()
                        .all(|rt| rt.disposition.is_successful())
            })
        {
            if proof.is_none() {
                proof = Some((start.clone(), w, fwd_ok[0].forward_trace.clone()));
            }
        } else if !fwd_ok.is_empty() {
            let bad_rev = fwd_ok
                .iter()
                .flat_map(|bt| &bt.reverse_traces)
                .find(|rt| !rt.disposition.is_successful())
                .cloned();
            let rev_disp = bad_rev
                .as_ref()
                .map_or("no_return_trace", |rt| disposition_name(rt.disposition))
                .to_string();
            let trace = bad_rev.or_else(|| Some(fwd_ok[0].forward_trace.clone()));
            return Ok(AuditFinding::fail_with_witness(
                name,
                format!(
                    "forward flow from '{}' ({src}) reached '{dst}', but stateful return failed with '{rev_disp}'",
                    format_start(start)
                ),
                Some(w.flow),
                trace,
            ));
        }
    }

    if let Some((start, w, fwd_trace)) = proof {
        let disp = disposition_name(fwd_trace.disposition);
        return Ok(AuditFinding::pass_with_witness(
            name,
            format!(
                "bidirectional stateful reachability verified between '{src}' and '{dst}' from '{}' ({disp})",
                format_start(&start)
            ),
            Some(w.flow),
            Some(fwd_trace),
        ));
    }
    if let Some((start, w, trace)) = sample_fwd_fail {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        return Ok(AuditFinding::fail_with_witness(
            name,
            format!(
                "'{src}' cannot reach '{dst}' in forward direction (from '{}' -> '{disp}')",
                format_start(&start)
            ),
            Some(w.flow),
            trace,
        ));
    }
    Ok(AuditFinding::fail(
        name,
        format!("'{src}' cannot reach '{dst}' bidirectionally"),
    ))
}

pub(super) fn eval_stateless_assertion(
    name: &str,
    assertion: &NetworkAssertion,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    failover_cache: &std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>,
) -> AuditFinding {
    match assertion {
        NetworkAssertion::BgpAdjacency {
            device_a,
            device_b,
            expected_as_pair,
        } => eval_bgp_adjacency(name, device_a, device_b, *expected_as_pair, dataplane)
            .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
        NetworkAssertion::OspfAdjacency {
            device_a,
            device_b,
            expected_area,
        } => eval_ospf_adjacency(name, device_a, device_b, *expected_area, dataplane)
            .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
        NetworkAssertion::IsisAdjacency {
            device_a,
            device_b,
            expected_level,
        } => eval_isis_adjacency(name, device_a, device_b, *expected_level, dataplane)
            .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
        NetworkAssertion::L3Adjacency { device_a, device_b } => {
            eval_l3_adjacency(name, device_a, device_b, dataplane)
                .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b))
        }
        NetworkAssertion::NoProtocolAdjacency {
            protocol,
            device_a,
            device_b,
        } => eval_no_protocol_adjacency(name, *protocol, device_a, device_b, dataplane)
            .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
        NetworkAssertion::ZeroUndefinedReferences => eval_zero_undefined_references(name, snapshot)
            .with_epistemic_verdict(UnknownsLedger::verdict_for_snapshot(snapshot)),
        NetworkAssertion::ZeroResiliencyIssues {
            nodes,
            kinds,
            recovery_slos,
        } => eval_zero_resiliency_issues(
            name,
            nodes,
            kinds,
            recovery_slos,
            snapshot,
            dataplane,
            failover_cache,
        ),
        NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes } => {
            eval_zero_control_plane_security_issues(name, nodes, snapshot)
        }
        NetworkAssertion::RouteLeakContained {
            peer_node,
            leaked_prefix,
        } => eval_route_leak_contained(name, peer_node, *leaked_prefix, snapshot, dataplane),
        _ => unreachable!("handled by NetworkAuditSuite::evaluate_single"),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_waypoints_across_starts(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    waypoints: &[String],
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    max_hops: usize,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    shared_seed: Option<&SymbolicBddSeed>,
) -> Result<AuditFinding, QuestionError> {
    let waypoint_set: BTreeSet<&str> = waypoints.iter().map(String::as_str).collect();
    // Collect all L3 edges whose `inline_nfv_chain` includes a required waypoint node so the
    // symbolic `bypass_engine` fails those NFV-bearing edges alongside `forbidden_transit_nodes`,
    // keeping `WaypointRequired` 100% symbolic even on inline-NFV topologies.
    let empty_fail_nodes: BTreeSet<String> = BTreeSet::new();
    let mut nfv_waypoint_edges: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in dataplane.topology().layer3.edges() {
        if edge
            .inline_nfv_chain
            .iter()
            .any(|hop| waypoint_set.contains(hop.node.as_str()))
        {
            nfv_waypoint_edges.insert((edge.node1.node.clone(), edge.node1.interface.clone()));
            nfv_waypoint_edges.insert((edge.node2.node.clone(), edge.node2.interface.clone()));
        }
    }

    let forbid_constraints = waypoints.iter().fold(PathConstraints::new(), |pc, w| {
        pc.with_forbidden_transit_node(w.as_str())
    });
    let mut sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
    let mut bypass_engine = SymbolicReachabilityEngine::new(dataplane)
        .with_max_hops(max_hops)
        .with_path_constraints(&forbid_constraints);
    if !nfv_waypoint_edges.is_empty() {
        bypass_engine = bypass_engine.with_failure_mask(&empty_fail_nodes, &nfv_waypoint_edges);
    }
    if let Some(seed) = shared_seed {
        sym_engine = sym_engine.with_bdd_seed(seed);
        bypass_engine = bypass_engine.with_bdd_seed(seed);
    }
    let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
    let mut proof: Option<(Flow, Trace)> = None;
    let mut sample_unreach: Option<(StartLocation, Flow, Option<Trace>)> = None;

    for start in starts {
        let res = sym_engine.reachability(arena, start, query_bdd)?;
        let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if success_bdd.is_false() {
            if sample_unreach.is_none()
                && let Some(w) =
                    preferred_witness_for_start(arena, query_bdd, start, snapshot, false)?
            {
                let trace = trace_engine.trace_witness(start, w).into_iter().next();
                sample_unreach = Some((start.clone(), w.flow, trace));
            }
            continue;
        }
        if let Some(w) = preferred_witness_for_start(arena, success_bdd, start, snapshot, false)? {
            for trace in trace_engine
                .trace_witness(start, w)
                .into_iter()
                .filter(|t| t.disposition.is_successful())
            {
                if !trace_traverses_waypoint(&trace, &waypoint_set) {
                    return Ok(waypoint_bypass_finding(
                        name, src, dst, waypoints, start, w.flow, trace,
                    ));
                }
                if proof.is_none() {
                    proof = Some((w.flow, trace));
                }
            }
        }
        // Always run symbolic bypass detection (now sound for both L3 and inline-NFV waypoints).
        let bypass_bdd = bypass_engine
            .reachability(arena, start, query_bdd)?
            .union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if !bypass_bdd.is_false()
            && let Some(bw) =
                preferred_witness_for_start(arena, bypass_bdd, start, snapshot, false)?
            && let Some(btrace) = trace_engine.trace_witness(start, bw).into_iter().find(|t| {
                t.disposition.is_successful() && !trace_traverses_waypoint(t, &waypoint_set)
            })
        {
            return Ok(waypoint_bypass_finding(
                name, src, dst, waypoints, start, bw.flow, btrace,
            ));
        }
    }

    Ok(finalize_waypoint_result(
        name,
        src,
        dst,
        waypoints,
        proof,
        sample_unreach,
    ))
}

pub(super) fn waypoint_bypass_finding(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    waypoints: &[String],
    start: &StartLocation,
    flow: Flow,
    trace: Trace,
) -> AuditFinding {
    AuditFinding::fail_with_witness(
        name,
        format!(
            "active path from '{}' ({src}) to '{dst}' bypassed required waypoint(s) [{}]",
            format_start(start),
            waypoints.join(", ")
        ),
        Some(flow),
        Some(trace),
    )
}

pub(super) fn finalize_waypoint_result(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    waypoints: &[String],
    proof: Option<(Flow, Trace)>,
    sample_unreach: Option<(StartLocation, Flow, Option<Trace>)>,
) -> AuditFinding {
    if let Some((flow, trace)) = proof {
        return AuditFinding::pass_with_witness(
            name,
            format!(
                "all active paths from '{src}' to '{dst}' traverse required waypoint(s) [{}]",
                waypoints.join(", ")
            ),
            Some(flow),
            Some(trace),
        );
    }
    if let Some((start, flow, trace)) = sample_unreach {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        return AuditFinding::fail_with_witness(
            name,
            format!(
                "no active paths from '{src}' to '{dst}' (from '{}' -> '{disp}') to traverse waypoint(s) [{}]",
                format_start(&start),
                waypoints.join(", ")
            ),
            Some(flow),
            trace,
        );
    }
    AuditFinding::fail(
        name,
        format!(
            "no active paths from '{src}' to '{dst}' to traverse waypoint(s) [{}]",
            waypoints.join(", ")
        ),
    )
}

pub(super) fn trace_traverses_waypoint(trace: &Trace, waypoint_set: &BTreeSet<&str>) -> bool {
    trace
        .hops
        .iter()
        .any(|hop| waypoint_set.contains(hop.node.as_str()))
}

pub(super) fn verdict_for_node_scope(
    snapshot: &NetworkSnapshot,
    nodes: &[String],
) -> EpistemicVerdict {
    if nodes.is_empty() {
        UnknownsLedger::verdict_for_snapshot(snapshot)
    } else {
        let set: BTreeSet<String> = nodes.iter().cloned().collect();
        UnknownsLedger::verdict_for_devices(snapshot, &set)
    }
}
