use super::{
    AnswerRow, AnswerTable, AnswerValue, Arc, BTreeMap, BTreeSet, BddArena, DEFAULT_MAX_BDD_NODES,
    Dataplane, EpistemicVerdict, FactoredReachabilityEngine, FactoredReachabilityResult, FddArena,
    FlowDisposition, FlowWitness, HeaderConstraint, HeaderSpace, MAX_TRACEROUTE_HOPS,
    NetworkSnapshot, PathConstraints, QuestionError, SUCCESS_DISPOSITIONS, StartLocation,
    SymbolicReachabilityEngine, Trace, TracerouteEngine, UnknownsLedger, default_start_locations,
    disposition_name, flow_to_value, format_start_location, trace_hops_to_value, trace_to_value,
};

// ============================================================================
// 2. ReachabilityQuestion & DifferentialReachabilityQuestion
// ============================================================================

define_question! {
    /// Batfish-analogous symbolic all-packets `reachability` question.
    pub struct ReachabilityQuestion {
        /// Start locations to analyze (empty defaults to all devices and hosts in default VRF).
        start_locations: Vec<StartLocation> => push(StartLocation) with_start_location,
        /// Symbolic packet header constraint.
        headers: HeaderConstraint => set with_headers,
        /// Optional disposition filter (empty reports all satisfiable dispositions).
        actions: Vec<FlowDisposition> => set with_actions,
        /// Optional hop-count cap override.
        max_hops: Option<usize> => const_some(usize) with_max_hops,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
        /// When `true`, skips ACL/firewall filters during symbolic reachability (#7884).
        ignore_filters: bool => const_set with_ignore_filters,
        /// Optional required/forbidden transit-node path constraints (#5233).
        path_constraints: PathConstraints => set with_path_constraints,
    }
}

impl ReachabilityQuestion {
    /// Adds a required transit node to the path constraints (#5233).
    #[must_use]
    pub fn with_required_transit_node(mut self, node: impl Into<String>) -> Self {
        self.path_constraints
            .required_transit_nodes
            .insert(node.into());
        self
    }

    /// Adds multiple required transit nodes to the path constraints (#5233).
    #[must_use]
    pub fn with_required_transit_nodes<I, S>(mut self, nodes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for node in nodes {
            self.path_constraints
                .required_transit_nodes
                .insert(node.into());
        }
        self
    }

    /// Adds a forbidden transit node to the path constraints (#5233).
    #[must_use]
    pub fn with_forbidden_transit_node(mut self, node: impl Into<String>) -> Self {
        self.path_constraints
            .forbidden_transit_nodes
            .insert(node.into());
        self
    }

    /// Executes symbolic reachability over `dataplane` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        self.execute_inner(dataplane, false).map(|(table, _)| table)
    }

    /// Executes symbolic reachability over `dataplane` and returns both the sorted
    /// [`AnswerTable`] (with a per-row path-scoped `epistemic_verdict` column) and
    /// the combined path-scoped [`UnknownsLedger`] across all witness traces.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_with_epistemic(
        &self,
        dataplane: &Dataplane,
    ) -> Result<(AnswerTable, UnknownsLedger), QuestionError> {
        let (table, ledger) = self.execute_inner(dataplane, true)?;
        Ok((
            table,
            ledger.unwrap_or_else(|| UnknownsLedger::for_traces(dataplane.snapshot(), &[])),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn execute_inner(
        &self,
        dataplane: &Dataplane,
        build_ledger: bool,
    ) -> Result<(AnswerTable, Option<UnknownsLedger>), QuestionError> {
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let snapshot = dataplane.snapshot();
        let starts = if self.start_locations.is_empty() {
            default_start_locations(snapshot)
        } else {
            self.start_locations.clone()
        };
        let has_any_residuals = snapshot.devices().values().any(|d| {
            d.residual
                .tree
                .get(d.residual.tree.root)
                .is_some_and(|root| !root.children.is_empty())
        });

        let trace_engine = TracerouteEngine::new(dataplane)
            .with_max_hops(max_hops)
            .with_ignore_filters(self.ignore_filters);

        let columns = answer_columns! {
            "start_location": Str, "disposition": Str, "witness_flow": Obj,
            "trace_count": Int, "sample_hops": List, "epistemic_verdict": Str,
            "citations": List,
        };

        // Fast path: unconstrained IPv4, IPv6, or dual-stack destination (`* -> *`)
        // uses the factored `DEC × Policy-AP` engine backed by 8-level FDDs to avoid
        // BDD blowup over large FIB tables.
        let push_witness = |start: &StartLocation,
                            start_label: &str,
                            disp: FlowDisposition,
                            witness: FlowWitness,
                            rows: &mut Vec<AnswerRow>,
                            traces_out: &mut Vec<Trace>| {
            let traces = trace_engine.trace_witness(start, witness);
            let row_verdict =
                if has_any_residuals && traces_touch_residual_device(snapshot, &traces) {
                    UnknownsLedger::for_traces(snapshot, &traces).verdict
                } else {
                    EpistemicVerdict::Proven
                };
            let sample_trace = traces
                .iter()
                .find(|t| t.disposition == disp)
                .or_else(|| traces.first());
            let sample_hops = sample_trace.map_or(AnswerValue::Null, trace_hops_to_value);
            let citations = sample_trace.map_or_default(|t| {
                crate::citations::citations_for_trace(
                    snapshot,
                    Some(dataplane),
                    t,
                    Some(witness.flow.dst_ip),
                )
                .iter()
                .map(crate::citations::citation_to_answer_value)
                .collect::<Vec<_>>()
            });
            let trace_count = traces.len();
            if build_ledger {
                traces_out.extend(traces);
            }
            rows.push(answer_row! {
                "start_location" => start_label, "disposition" => disposition_name(disp),
                "witness_flow" => flow_to_value(witness.flow), "trace_count" => trace_count,
                "sample_hops" => sample_hops, "epistemic_verdict" => row_verdict.as_str(),
                "citations" => AnswerValue::List(citations),
            });
        };

        if !self.ignore_filters
            && self.path_constraints.is_empty()
            && (self.headers.dst_prefixes.is_empty()
                || starts.len() > 1
                || dataplane.has_factored_index())
            && FactoredReachabilityEngine::is_structurally_eligible(dataplane)
            && let Some(all_witnesses) =
                self.try_factored_witnesses_many(dataplane, &starts, max_hops)
        {
            let mut rows = Vec::with_capacity(starts.len());
            let mut all_traces = Vec::new();
            for (start, witnesses) in starts.iter().zip(all_witnesses.iter()) {
                let start_label = format_start_location(start);
                for (&disp, &witness) in witnesses {
                    if self.actions.is_empty() || self.actions.contains(&disp) {
                        push_witness(
                            start,
                            &start_label,
                            disp,
                            witness,
                            &mut rows,
                            &mut all_traces,
                        );
                    }
                }
            }
            let ledger = build_ledger.then(|| UnknownsLedger::for_traces(snapshot, &all_traces));
            return Ok((
                AnswerTable::new("reachability", columns).with_rows(rows),
                ledger,
            ));
        }

        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let shared_seed = (starts.len() > 1)
            .then(|| dataplane.symbolic_bdd_seed(max_bdd_nodes).ok())
            .flatten();
        let parts = crate::dsl::parallel_eval_chunks(&starts, |chunk| {
            let mut arena = match &shared_seed {
                Some(seed) => {
                    BddArena::with_seed_and_max_nodes(Arc::clone(seed.bdd_seed()), max_bdd_nodes)
                }
                None => BddArena::with_max_nodes(max_bdd_nodes),
            };
            let header_bdd = self.headers.encode(&mut arena)?;
            let mut sym_engine = SymbolicReachabilityEngine::new(dataplane)
                .with_max_hops(max_hops)
                .with_ignore_filters(self.ignore_filters);
            if let Some(seed) = &shared_seed {
                sym_engine = sym_engine.with_bdd_seed(seed);
            }
            if !self.path_constraints.is_empty() {
                sym_engine = sym_engine.with_path_constraints(&self.path_constraints);
            }
            let all_results = sym_engine.reachability_many(&mut arena, chunk, header_bdd)?;
            let mut local_rows = Vec::with_capacity(chunk.len());
            let mut local_traces = Vec::new();
            for (start, result) in chunk.iter().zip(all_results.iter()) {
                let start_label = format_start_location(start);
                for (&disp, &bdd) in result.dispositions() {
                    if (self.actions.is_empty() || self.actions.contains(&disp))
                        && let Some(witness) = HeaderSpace::sat_witness(&arena, bdd)
                    {
                        push_witness(
                            start,
                            &start_label,
                            disp,
                            witness,
                            &mut local_rows,
                            &mut local_traces,
                        );
                    }
                }
            }
            Ok::<_, QuestionError>(vec![(local_rows, local_traces)])
        })?;

        let mut rows = Vec::with_capacity(starts.len());
        let mut all_traces = Vec::new();
        for (part_rows, part_traces) in parts {
            rows.extend(part_rows);
            if build_ledger {
                all_traces.extend(part_traces);
            }
        }

        let ledger = build_ledger.then(|| UnknownsLedger::for_traces(snapshot, &all_traces));
        Ok((
            AnswerTable::new("reachability", columns).with_rows(rows),
            ledger,
        ))
    }

    fn try_factored_witnesses_many(
        &self,
        dataplane: &Dataplane,
        starts: &[StartLocation],
        max_hops: usize,
    ) -> Option<Vec<BTreeMap<FlowDisposition, FlowWitness>>> {
        let factored = FactoredReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        if self.headers.is_explicitly_ipv4() {
            let mut fdd_arena = FddArena::new();
            let header_fdd = self.headers.encode_ipv4_fdd(&mut fdd_arena)?;
            return Some(
                factored
                    .reachability_many(starts, &fdd_arena, header_fdd)
                    .into_iter()
                    .map(|res| res.witnesses_with_meta())
                    .collect(),
            );
        }
        if self.headers.is_explicitly_ipv6() {
            let mut fdd_arena = FddArena::new();
            let header_fdd = self.headers.encode_ipv6_fdd(&mut fdd_arena)?;
            return Some(
                factored
                    .reachability_many_v6(starts, &fdd_arena, header_fdd)
                    .into_iter()
                    .map(|res| res.witnesses_with_meta())
                    .collect(),
            );
        }
        if self.headers.is_unconstrained_dual_stack() {
            let mut v4_arena = FddArena::new();
            let v4_fdd = self.headers.encode_ipv4_fdd(&mut v4_arena)?;
            let mut v6_arena = FddArena::new();
            let v6_fdd = self.headers.encode_ipv6_fdd(&mut v6_arena)?;
            let v4_results = factored.reachability_many(starts, &v4_arena, v4_fdd);
            let v6_results = factored.reachability_many_v6(starts, &v6_arena, v6_fdd);
            return Some(
                v4_results
                    .into_iter()
                    .zip(v6_results)
                    .map(|(r4, r6)| {
                        let mut merged = r4.witnesses_with_meta();
                        for (disp, witness) in r6.witnesses_with_meta() {
                            merged.entry(disp).or_insert(witness);
                        }
                        merged
                    })
                    .collect(),
            );
        }
        None
    }
}

fn traces_touch_residual_device(snapshot: &NetworkSnapshot, traces: &[Trace]) -> bool {
    traces.iter().any(|t| {
        t.hops.iter().any(|h| {
            snapshot.devices().get(&h.node).is_some_and(|d| {
                d.residual
                    .tree
                    .get(d.residual.tree.root)
                    .is_some_and(|root| !root.children.is_empty())
            })
        })
    })
}

/// Batfish-analogous two-snapshot `differentialReachability` question.
///
/// Compares reachability between a reference snapshot (e.g. running config) and a
/// candidate snapshot (e.g. `HConfig.future(remediation)`), surfacing concrete
/// witness flows whose reachability was gained or lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialReachabilityQuestion {
    /// Start locations to compare (empty defaults to union of nodes/hosts in both snapshots).
    pub start_locations: Vec<StartLocation>,
    /// Symbolic packet header constraint.
    pub headers: HeaderConstraint,
    /// Target dispositions considered "reachable" (defaults to successful deliveries).
    pub target_dispositions: Vec<FlowDisposition>,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
    /// When `true`, skips ACL/firewall filters in both snapshots (Batfish `ignoreFilters`).
    pub ignore_filters: bool,
    /// Required/forbidden transit-node constraints applied to both snapshots.
    pub path_constraints: PathConstraints,
    /// When `true`, searches packets outside `headers` (Batfish `invertSearch`).
    pub invert_search: bool,
    /// Caps the traces reported per snapshot and witness flow (Batfish `maxTraces`).
    pub max_traces: Option<usize>,
}

impl Default for DifferentialReachabilityQuestion {
    fn default() -> Self {
        Self {
            start_locations: Vec::new(),
            headers: HeaderConstraint::default(),
            target_dispositions: SUCCESS_DISPOSITIONS.to_vec(),
            max_hops: None,
            max_bdd_nodes: None,
            ignore_filters: false,
            path_constraints: PathConstraints::default(),
            invert_search: false,
            max_traces: None,
        }
    }
}

impl_question_builders!(DifferentialReachabilityQuestion {
    new_default,
    push start_locations: StartLocation => with_start_location,
    set headers: HeaderConstraint => with_headers,
    set target_dispositions: Vec<FlowDisposition> => with_target_dispositions,
    const_some max_hops: usize => with_max_hops,
    const_some max_bdd_nodes: usize => with_max_bdd_nodes,
    const_set ignore_filters: bool => with_ignore_filters,
    set path_constraints: PathConstraints => with_path_constraints,
    const_set invert_search: bool => with_invert_search,
    const_some max_traces: usize => with_max_traces,
});

impl DifferentialReachabilityQuestion {
    /// Compares reachability between two parsed snapshots.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_snapshots(
        &self,
        reference: &NetworkSnapshot,
        candidate: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let ref_dp = Dataplane::from_snapshot_lazy(reference);
        let cand_dp = Dataplane::from_snapshot_lazy(candidate);
        self.execute(&ref_dp, &cand_dp)
    }

    /// Compares `reference` against `candidate` and returns a sorted [`AnswerTable`]
    /// containing one row per reachability regression or gain.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    #[allow(clippy::too_many_lines)]
    pub fn execute(
        &self,
        reference: &Dataplane,
        candidate: &Dataplane,
    ) -> Result<AnswerTable, QuestionError> {
        const DIFF_BATCH_SIZE: usize = 64;
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);

        let starts = if self.start_locations.is_empty() {
            let mut merged = BTreeSet::new();
            for loc in default_start_locations(reference.snapshot()) {
                merged.insert(loc);
            }
            for loc in default_start_locations(candidate.snapshot()) {
                merged.insert(loc);
            }
            merged.into_iter().collect()
        } else {
            self.start_locations.clone()
        };

        let columns = answer_columns! {
            "start_location": Str, "change": Str, "reference_disposition": Str,
            "candidate_disposition": Str, "witness_flow": Obj,
            "reference_traces": List, "reference_trace_count": Int,
            "candidate_traces": List, "candidate_trace_count": Int,
        };

        if starts.is_empty() {
            let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
            let _ = self.headers.encode(&mut arena)?;
            return Ok(AnswerTable::new("differential_reachability", columns));
        }

        let ref_trace = TracerouteEngine::new(reference)
            .with_max_hops(max_hops)
            .with_ignore_filters(self.ignore_filters);
        let cand_trace = TracerouteEngine::new(candidate)
            .with_max_hops(max_hops)
            .with_ignore_filters(self.ignore_filters);
        let max_traces = self.max_traces;

        if self.uses_default_search()
            && FactoredReachabilityEngine::is_eligible(reference)
            && FactoredReachabilityEngine::is_eligible(candidate)
            && let Some(rows) = self.try_execute_factored(
                reference,
                candidate,
                &starts,
                max_hops,
                &ref_trace,
                &cand_trace,
            )
        {
            return Ok(AnswerTable::new("differential_reachability", columns).with_rows(rows));
        }

        let ref_seed = (starts.len() > 1)
            .then(|| reference.symbolic_bdd_seed(max_bdd_nodes).ok())
            .flatten();
        let mut ref_sym = SymbolicReachabilityEngine::new(reference)
            .with_max_hops(max_hops)
            .with_ignore_filters(self.ignore_filters);
        if let Some(seed) = &ref_seed {
            ref_sym = ref_sym.with_bdd_seed(seed);
        }
        let mut cand_sym = SymbolicReachabilityEngine::new(candidate)
            .with_max_hops(max_hops)
            .with_ignore_filters(self.ignore_filters);
        if !self.path_constraints.is_empty() {
            ref_sym = ref_sym.with_path_constraints(&self.path_constraints);
            cand_sym = cand_sym.with_path_constraints(&self.path_constraints);
        }

        let eval_chunk = |chunk: &[StartLocation]| -> Result<Vec<AnswerRow>, QuestionError> {
            let mut arena = match &ref_seed {
                Some(seed) => {
                    BddArena::with_seed_and_max_nodes(Arc::clone(seed.bdd_seed()), max_bdd_nodes)
                }
                None => BddArena::with_max_nodes(max_bdd_nodes),
            };
            let mut header_bdd = self.headers.encode(&mut arena)?;
            if self.invert_search {
                header_bdd = arena.not(header_bdd)?;
            }
            let ref_results = ref_sym.reachability_many(&mut arena, chunk, header_bdd)?;
            let cand_results = cand_sym.reachability_many(&mut arena, chunk, header_bdd)?;

            let mut local_rows = Vec::new();
            for ((start, ref_res), cand_res) in chunk
                .iter()
                .zip(ref_results.iter())
                .zip(cand_results.iter())
            {
                let ref_target = ref_res.union_for(&mut arena, &self.target_dispositions)?;
                let cand_target = cand_res.union_for(&mut arena, &self.target_dispositions)?;
                if ref_target == cand_target {
                    continue;
                }

                let increased = arena.diff(cand_target, ref_target)?;
                let decreased = arena.diff(ref_target, cand_target)?;
                let start_label = format_start_location(start);

                for (bdd, change) in [(increased, "increased"), (decreased, "decreased")] {
                    if !bdd.is_false()
                        && let Some(witness) = HeaderSpace::sat_witness(&arena, bdd)
                    {
                        local_rows.push(build_diff_row(
                            &start_label,
                            change,
                            witness,
                            start,
                            (&ref_trace, &cand_trace),
                            max_traces,
                        ));
                    }
                }
            }
            Ok(local_rows)
        };

        let batches: Vec<&[StartLocation]> = starts.chunks(DIFF_BATCH_SIZE).collect();
        let rows: Vec<AnswerRow> = crate::dsl::parallel_eval_chunks(&batches, |batch_slice| {
            let mut out = Vec::new();
            for batch in batch_slice {
                out.extend(eval_chunk(batch)?);
            }
            Ok::<_, QuestionError>(out)
        })?;

        Ok(AnswerTable::new("differential_reachability", columns).with_rows(rows))
    }

    fn uses_default_search(&self) -> bool {
        !self.ignore_filters && !self.invert_search && self.path_constraints.is_empty()
    }

    fn try_execute_factored(
        &self,
        reference: &Dataplane,
        candidate: &Dataplane,
        starts: &[StartLocation],
        max_hops: usize,
        ref_trace: &TracerouteEngine<'_>,
        cand_trace: &TracerouteEngine<'_>,
    ) -> Option<Vec<AnswerRow>> {
        // Warm reference index first so a forked `candidate` automatically refines it via
        // `BranchPredicateOverlay::try_refine` when routing inputs match.
        if reference.factored_index().is_err() {
            reference.record_factored_fallback();
            return None;
        }
        if candidate.factored_index().is_err() {
            candidate.record_factored_fallback();
            return None;
        }
        let ref_eng = FactoredReachabilityEngine::new(reference).with_max_hops(max_hops);
        let cand_eng = FactoredReachabilityEngine::new(candidate).with_max_hops(max_hops);

        let eval_family = |is_v6: bool| -> Option<Vec<(Option<FlowWitness>, Option<FlowWitness>)>> {
            let mut fdd_arena = FddArena::new();
            let header_fdd = if is_v6 {
                self.headers.encode_ipv6_fdd(&mut fdd_arena)?
            } else {
                self.headers.encode_ipv4_fdd(&mut fdd_arena)?
            };
            let ref_res = if is_v6 {
                ref_eng.reachability_many_v6(starts, &fdd_arena, header_fdd)
            } else {
                ref_eng.reachability_many(starts, &fdd_arena, header_fdd)
            };
            let cand_res = if is_v6 {
                cand_eng.reachability_many_v6(starts, &fdd_arena, header_fdd)
            } else {
                cand_eng.reachability_many(starts, &fdd_arena, header_fdd)
            };
            let mut diffs = Vec::with_capacity(starts.len());
            for (r, c) in ref_res.iter().zip(cand_res.iter()) {
                let pair =
                    FactoredReachabilityResult::diff_witnesses(r, c, &self.target_dispositions)
                        .ok()?;
                diffs.push(pair);
            }
            Some(diffs)
        };

        let diffs: Vec<(Option<FlowWitness>, Option<FlowWitness>)> =
            if self.headers.is_explicitly_ipv4() {
                eval_family(false)?
            } else if self.headers.is_explicitly_ipv6() {
                eval_family(true)?
            } else if self.headers.is_unconstrained_dual_stack() {
                let v4 = eval_family(false)?;
                let v6 = eval_family(true)?;
                v4.into_iter()
                    .zip(v6)
                    .map(|((i4, d4), (i6, d6))| (i4.or(i6), d4.or(d6)))
                    .collect()
            } else {
                return None;
            };

        let mut rows = Vec::new();
        for (start, (increased, decreased)) in starts.iter().zip(diffs) {
            let start_label = format_start_location(start);
            for (witness_opt, change) in [(increased, "increased"), (decreased, "decreased")] {
                if let Some(witness) = witness_opt {
                    rows.push(build_diff_row(
                        &start_label,
                        change,
                        witness,
                        start,
                        (ref_trace, cand_trace),
                        self.max_traces,
                    ));
                }
            }
        }
        Some(rows)
    }
}

fn build_diff_row(
    start_label: &str,
    change: &str,
    witness: FlowWitness,
    start: &StartLocation,
    (ref_trace, cand_trace): (&TracerouteEngine<'_>, &TracerouteEngine<'_>),
    max_traces: Option<usize>,
) -> AnswerRow {
    let ref_traces = ref_trace.trace_witness(start, witness);
    let cand_traces = cand_trace.trace_witness(start, witness);
    let traces_value = |traces: &[Trace]| {
        AnswerValue::List(
            traces
                .iter()
                .take(max_traces.unwrap_or(usize::MAX))
                .map(trace_to_value)
                .collect(),
        )
    };

    answer_row! {
        "start_location" => start_label, "change" => change,
        "reference_disposition" => ref_traces.first().map(|t| disposition_name(t.disposition)),
        "candidate_disposition" => cand_traces.first().map(|t| disposition_name(t.disposition)),
        "witness_flow" => flow_to_value(witness.flow),
        "reference_traces" => traces_value(&ref_traces),
        "reference_trace_count" => i64::try_from(ref_traces.len()).unwrap_or(i64::MAX),
        "candidate_traces" => traces_value(&cand_traces),
        "candidate_trace_count" => i64::try_from(cand_traces.len()).unwrap_or(i64::MAX),
    }
}
