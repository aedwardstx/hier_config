use super::*;

// ============================================================================
// 7. FilterTableQuestion (`filterTable`)
// ============================================================================

/// Comparison operator supported by [`TablePredicate`] in [`FilterTableQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableFilterOp {
    /// Exact string equality (`column == value`).
    Equals,
    /// Exact string inequality (`column != value`).
    NotEquals,
    /// Regular expression match (`column ~= regex`).
    RegexMatch,
}

/// Structured row predicate for [`FilterTableQuestion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePredicate {
    /// Column name to inspect.
    pub column: String,
    /// Comparison operator.
    pub op: TableFilterOp,
    /// Right-hand comparison value or regex pattern.
    pub value: String,
}

impl TablePredicate {
    /// Creates a new [`TablePredicate`].
    pub fn new(column: impl Into<String>, op: TableFilterOp, value: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            op,
            value: value.into(),
        }
    }

    /// Parses a simple predicate expression of the form `column == value`,
    /// `column != value`, or `column ~= regex`.
    ///
    /// Surrounding matching single or double quotes on `value` are stripped.
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if the expression lacks a supported
    /// operator or specifies an empty column name.
    pub fn parse(expr: &str) -> Result<Self, QuestionError> {
        let trimmed = expr.trim();
        let candidates = [
            ("==", TableFilterOp::Equals),
            ("!=", TableFilterOp::NotEquals),
            ("~=", TableFilterOp::RegexMatch),
        ];

        let mut best: Option<(usize, &str, TableFilterOp)> = None;
        for (sym, op) in candidates {
            if let Some(pos) = trimmed.find(sym)
                && best.is_none_or(|(best_pos, _, _)| pos < best_pos)
            {
                best = Some((pos, sym, op));
            }
        }

        let Some((pos, sym, op)) = best else {
            return Err(QuestionError::InvalidParameter(format!(
                "filter predicate {expr:?} must contain '==', '!=', or '~='"
            )));
        };

        let column = trimmed[..pos].trim();
        if column.is_empty() {
            return Err(QuestionError::InvalidParameter(format!(
                "filter predicate {expr:?} is missing a column name"
            )));
        }

        let raw_val = trimmed[pos + sym.len()..].trim();
        let value = strip_matching_quotes(raw_val).to_string();
        Ok(Self {
            column: column.to_string(),
            op,
            value,
        })
    }
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

define_question! {
    /// Batfish-analogous `filterTable` generic post-processor over any [`AnswerTable`],
    /// supporting column projection (`columns`) and simple predicate filtering
    /// (`column == value`, `column != value`, `column ~= regex`).
    pub struct FilterTableQuestion {
        /// Ordered list of columns to project (empty keeps all original columns).
        columns: Vec<String> => set with_columns,
        /// Optional predicate expression string (`column == value`, `column != value`, `column ~= regex`).
        filter_expr: Option<String> => some_into with_filter,
        /// Optional additional structured predicates (AND-combined with `filter_expr`).
        predicates: Vec<TablePredicate> => push(TablePredicate) with_predicate,
    }
}

impl FilterTableQuestion {
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if a predicate expression or regex is
    /// invalid, or if a requested projected column does not exist in `table`.
    pub fn execute(&self, table: &AnswerTable) -> Result<AnswerTable, QuestionError> {
        let mut all_predicates =
            Vec::with_capacity(self.predicates.len() + usize::from(self.filter_expr.is_some()));
        if let Some(expr) = &self.filter_expr {
            all_predicates.push(TablePredicate::parse(expr)?);
        }
        all_predicates.extend(self.predicates.iter().cloned());

        let mut compiled_regexes: Vec<Option<MatchRegex>> =
            Vec::with_capacity(all_predicates.len());
        for pred in &all_predicates {
            if pred.op == TableFilterOp::RegexMatch {
                let re =
                    MatchRegex::cached(&pred.value).map_err(QuestionError::InvalidParameter)?;
                compiled_regexes.push(Some(re));
            } else {
                compiled_regexes.push(None);
            }
        }

        let projected_columns: Vec<AnswerColumn> = if self.columns.is_empty() {
            table.columns().to_vec()
        } else {
            let mut cols = Vec::with_capacity(self.columns.len());
            for name in &self.columns {
                let Some(col) = table.columns().iter().find(|c| &c.name == name) else {
                    return Err(QuestionError::InvalidParameter(format!(
                        "unknown column {name:?} in table {:?}",
                        table.question()
                    )));
                };
                cols.push(col.clone());
            }
            cols
        };

        let mut rows = Vec::new();
        for row in table.rows() {
            let mut matched = true;
            for (pred, maybe_re) in all_predicates.iter().zip(compiled_regexes.iter()) {
                let cell_str = row
                    .get(&pred.column)
                    .map_or_else(|| "null".to_string(), ToString::to_string);
                let ok = match pred.op {
                    TableFilterOp::Equals => cell_str == pred.value,
                    TableFilterOp::NotEquals => cell_str != pred.value,
                    TableFilterOp::RegexMatch => {
                        let Some(re) = maybe_re else {
                            return Err(QuestionError::InvalidParameter(
                                "missing compiled regex".to_string(),
                            ));
                        };
                        re.is_match(&cell_str)
                            .map_err(QuestionError::InvalidParameter)?
                    }
                };
                if !ok {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }

            if self.columns.is_empty() {
                rows.push(row.clone());
            } else {
                let mut projected = AnswerRow::new();
                for col in &projected_columns {
                    let val = row.get(&col.name).cloned().unwrap_or(AnswerValue::Null);
                    projected.insert(col.name.clone(), val);
                }
                rows.push(projected);
            }
        }

        Ok(AnswerTable::new(table.question(), projected_columns).with_rows(rows))
    }
}

/// Destination-focused reachability assurance check (#5147) verifying that **only**
/// explicitly allowed flows can reach a target destination header space.
///
/// Computes the symbolic complement `destination ∧ ¬(⋃ allowed_flows)` over a
/// [`BddArena`] and runs [`SymbolicReachabilityEngine`] across `start_locations`.
/// Any flow in the complement that achieves a reaching disposition
/// (`Accepted`, `DeliveredToSubnet`, or `ExitsNetwork` by default) is reported
/// with a concrete counterexample `witness_flow` and `traces`. An empty
/// [`AnswerTable`] mathematically proves that no unauthorized flow can reach
/// the target destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationReachabilityQuestion {
    /// Target destination header space to protect (e.g. `dst_prefix = 10.20.0.10/32`).
    pub destination: HeaderConstraint,
    /// Explicitly allowed flow header constraints permitted to reach `destination`.
    pub allowed_flows: Vec<HeaderConstraint>,
    /// Start locations to evaluate (empty evaluates all snapshot VRFs).
    pub start_locations: Vec<StartLocation>,
    /// Dispositions considered as reaching the destination (empty defaults to
    /// `Accepted`, `DeliveredToSubnet`, and `ExitsNetwork`).
    pub success_dispositions: Vec<FlowDisposition>,
    /// Optional maximum hop count per symbolic path.
    pub max_hops: Option<usize>,
    /// Optional BDD node allocation budget.
    pub max_bdd_nodes: Option<usize>,
}

impl_question_builders!(DestinationReachabilityQuestion {
    push allowed_flows: HeaderConstraint => with_allowed_flow,
    set allowed_flows: Vec<HeaderConstraint> => with_allowed_flows,
    push start_locations: StartLocation => with_start_location,
    set start_locations: Vec<StartLocation> => with_start_locations,
    set success_dispositions: Vec<FlowDisposition> => with_success_dispositions,
    const_some max_hops: usize => with_max_hops,
    const_some max_bdd_nodes: usize => with_max_bdd_nodes,
});

impl DestinationReachabilityQuestion {
    /// with an initially empty allowlist (meaning no flow is allowed until added).
    #[must_use]
    pub const fn new(destination: HeaderConstraint) -> Self {
        Self {
            destination,
            allowed_flows: Vec::new(),
            start_locations: Vec::new(),
            success_dispositions: Vec::new(),
            max_hops: None,
            max_bdd_nodes: None,
        }
    }

    /// Sets the list of explicitly allowed flow constraints.
    /// Adds a [`StartLocation`] to inspect.
    /// Sets the list of [`StartLocation`]s to inspect.
    /// Overrides which [`FlowDisposition`]s count as reaching the destination.
    /// Overrides the maximum hop count per symbolic path.
    /// Overrides the BDD node allocation budget.
    /// Returns `true` when zero unauthorized flows can reach [`Self::destination`].
    ///
    /// # Errors
    /// Propagates header encoding or BDD budget errors from [`Self::execute`].
    pub fn is_compliant(&self, dataplane: &Dataplane) -> Result<bool, QuestionError> {
        Ok(self.execute(dataplane)?.is_empty())
    }

    /// Executes the allowlist-complement destination reachability check over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::Header`] on invalid header constraints or
    /// [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        let columns = answer_columns! {
            "start_location": Str, "disposition": Str, "status": Str,
            "witness_flow": Obj, "traces": List, "trace_count": Int,
            "epistemic_verdict": Str,
        };

        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let snapshot = dataplane.snapshot();
        let starts = resolve_start_locations(snapshot, &self.start_locations);
        let success_disps: &[FlowDisposition] = if self.success_dispositions.is_empty() {
            &SUCCESS_DISPOSITIONS
        } else {
            self.success_dispositions.as_slice()
        };

        let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
        let target_bdd = self.destination.encode(&mut arena)?;
        let mut allowed_bdd = BddId::FALSE;
        for allow in &self.allowed_flows {
            let bdd = allow.encode(&mut arena)?;
            allowed_bdd = arena.or(allowed_bdd, bdd)?;
        }
        let not_allowed = arena.not(allowed_bdd)?;
        let disallowed_bdd = arena.and(target_bdd, not_allowed)?;
        if disallowed_bdd.is_false() {
            return Ok(AnswerTable::new("destination_reachability", columns));
        }

        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
        let results = sym_engine.reachability_many(&mut arena, &starts, disallowed_bdd)?;

        let mut rows = Vec::new();
        for (start, result) in starts.iter().zip(results.iter()) {
            let start_label = format_start_location(start);
            for (&disp, &bdd) in result.dispositions() {
                if !success_disps.contains(&disp) {
                    continue;
                }
                if let Some(witness) = HeaderSpace::sat_witness(&arena, bdd) {
                    let traces = trace_engine.trace_with_meta(start, witness.flow, witness.meta);
                    let verdict = UnknownsLedger::for_traces(snapshot, &traces).verdict;
                    let matching_traces: Vec<Trace> = traces
                        .iter()
                        .filter(|t| t.disposition == disp)
                        .cloned()
                        .collect();
                    let reported_traces = if matching_traces.is_empty() {
                        traces
                    } else {
                        matching_traces
                    };
                    rows.push(answer_row! {
                        "start_location" => start_label.clone(),
                        "disposition" => disposition_name(disp),
                        "status" => "UNAUTHORIZED_REACHABLE",
                        "witness_flow" => flow_to_value(witness.flow),
                        "traces" => traces_to_value(&reported_traces),
                        "trace_count" => reported_traces.len(),
                        "epistemic_verdict" => verdict.as_str(),
                    });
                }
            }
        }

        Ok(AnswerTable::new("destination_reachability", columns).with_rows(rows))
    }
}
