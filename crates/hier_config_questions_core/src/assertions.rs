//! Composable [`Assertion`] evaluators and [`AssertionResult`] diagnostics over
//! [`AnswerTable`] outputs.

use std::borrow::Cow;
use std::fmt;

use hier_config_dataplane::FlowDisposition;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::questions::disposition_name;

/// Maximum number of violating [`AnswerRow`] samples retained in
/// [`AssertionResult::failing_rows`].
pub const MAX_FAILING_ROWS: usize = 256;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Outcome of evaluating an [`Assertion`] against an [`AnswerTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    /// `true` if the assertion succeeded.
    pub passed: bool,
    /// Canonical assertion identifier (e.g. `"assert_all_flows_accepted"`).
    pub assertion: String,
    /// Human-readable diagnostic message describing the outcome.
    pub message: String,
    /// Sample of rows from the evaluated [`AnswerTable`] that violated the assertion,
    /// capped at [`MAX_FAILING_ROWS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failing_rows: Vec<AnswerRow>,
    /// Total number of violating rows detected before capping [`Self::failing_rows`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub total_failing_rows: usize,
    /// `true` when [`Self::failing_rows`] was truncated to [`MAX_FAILING_ROWS`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failing_rows_truncated: bool,
}

impl AssertionResult {
    /// Constructs a passing [`AssertionResult`].
    pub fn pass(assertion: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            passed: true,
            assertion: assertion.into(),
            message: message.into(),
            failing_rows: Vec::new(),
            total_failing_rows: 0,
            failing_rows_truncated: false,
        }
    }

    /// Constructs a failing [`AssertionResult`] with optional offending rows
    /// (automatically capped at [`MAX_FAILING_ROWS`]).
    pub fn fail(
        assertion: impl Into<String>,
        message: impl Into<String>,
        failing_rows: Vec<AnswerRow>,
    ) -> Self {
        let total = failing_rows.len();
        Self::fail_bounded(assertion, message, failing_rows, total)
    }

    /// Constructs a failing [`AssertionResult`] from a pre-bounded sample of
    /// violating rows together with the exact `total_failing_rows` count.
    pub fn fail_bounded(
        assertion: impl Into<String>,
        message: impl Into<String>,
        mut failing_rows: Vec<AnswerRow>,
        total_failing_rows: usize,
    ) -> Self {
        let total = total_failing_rows.max(failing_rows.len());
        let failing_rows_truncated =
            total > MAX_FAILING_ROWS || failing_rows.len() > MAX_FAILING_ROWS;
        if failing_rows.len() > MAX_FAILING_ROWS {
            failing_rows.truncate(MAX_FAILING_ROWS);
        }
        Self {
            passed: false,
            assertion: assertion.into(),
            message: message.into(),
            failing_rows,
            total_failing_rows: total,
            failing_rows_truncated,
        }
    }

    /// Returns `true` if the assertion passed.
    pub const fn is_passed(&self) -> bool {
        self.passed
    }

    /// Returns `true` if the assertion failed.
    pub const fn is_failed(&self) -> bool {
        !self.passed
    }

    /// Converts this result into `Ok(())` on pass or `Err(self)` on failure.
    ///
    /// # Errors
    /// Returns `Err(self)` when `self.passed` is `false`.
    pub fn into_result(self) -> Result<(), Self> {
        if self.passed { Ok(()) } else { Err(self) }
    }
}

impl fmt::Display for AssertionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.passed { "PASS" } else { "FAIL" };
        write!(f, "[{status}] {}: {}", self.assertion, self.message)
    }
}

/// Composable declarative assertion over an [`AnswerTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Assertion {
    /// Every flow row in the table has disposition `accepted` (and table is non-empty).
    AllFlowsAccepted,
    /// Zero rows in the table have disposition `accepted`.
    NoFlowsAccepted,
    /// Every flow row in the table has a successful forwarding disposition
    /// (`accepted`, `delivered_to_subnet`, or `exits_network`), and if
    /// `Bidirectional_Success` is present, it is `true` (table must be non-empty).
    AllFlowsSucceeded,
    /// Zero rows in the table have any successful forwarding disposition
    /// (`accepted`, `delivered_to_subnet`, or `exits_network`).
    NoFlowsSucceeded,
    /// Every flow row in the table has the exact given [`FlowDisposition`] (and table is non-empty).
    DispositionEquals {
        /// Expected flow disposition.
        expected: FlowDisposition,
    },
    /// Every flow row in the table has a [`FlowDisposition`] contained in `allowed` (and table is non-empty).
    DispositionIn {
        /// Allowed flow dispositions.
        allowed: Vec<FlowDisposition>,
    },
    /// Zero flow rows in the table have any [`FlowDisposition`] contained in `forbidden`.
    NoDispositionIn {
        /// Forbidden flow dispositions.
        forbidden: Vec<FlowDisposition>,
    },
    /// Every row in a `bidirectional_reachability` table has `Bidirectional_Success == expected`
    /// (and table is non-empty).
    BidirectionalSuccess {
        /// Expected `Bidirectional_Success` boolean (`true` = positive return-path reachability,
        /// `false` = negative asymmetric/stateful return block).
        expected: bool,
    },
    /// Zero shadowed or unreachable ACL lines were reported.
    NoShadowedFilterLines,
    /// Zero undefined structure references were reported.
    ZeroUndefinedReferences,
    /// Table contains zero differential reachability changes.
    NoReachabilityDiff,
    /// Table contains exactly `expected` rows.
    RowCount {
        /// Exact required row count.
        expected: usize,
    },
    /// Table contains at least `min` rows.
    RowCountAtLeast {
        /// Minimum required row count.
        min: usize,
    },
    /// Table contains at most `max` rows.
    RowCountAtMost {
        /// Maximum allowed row count.
        max: usize,
    },
    /// Logical conjunction: every child assertion must pass.
    AllOf {
        /// Child assertions.
        assertions: Vec<Self>,
    },
    /// Logical disjunction: at least one child assertion must pass.
    AnyOf {
        /// Child assertions.
        assertions: Vec<Self>,
    },
    /// Logical negation: passes iff the inner assertion fails.
    Not {
        /// Negated child assertion.
        assertion: Box<Self>,
    },
}

fn collect_bounded_failing_rows(
    table: &AnswerTable,
    mut is_failing: impl FnMut(&AnswerRow) -> bool,
) -> (Vec<AnswerRow>, usize) {
    let mut sample = Vec::new();
    let mut total = 0usize;
    for row in table.iter_cow() {
        if is_failing(&row) {
            total += 1;
            if sample.len() < MAX_FAILING_ROWS {
                sample.push(row.into_owned());
            }
        }
    }
    (sample, total)
}

fn collect_bounded_table_rows(table: &AnswerTable) -> (Vec<AnswerRow>, usize) {
    let sample: Vec<AnswerRow> = table
        .slice_iter(0, MAX_FAILING_ROWS)
        .map(Cow::into_owned)
        .collect();
    (sample, table.len())
}

fn assert_table_cond(
    name: &str,
    table: &AnswerTable,
    ok: bool,
    pass_msg: impl Into<String>,
    fail_msg: impl Into<String>,
) -> AssertionResult {
    if ok {
        AssertionResult::pass(name, pass_msg)
    } else {
        let (sample, total) = collect_bounded_table_rows(table);
        AssertionResult::fail_bounded(name, fail_msg, sample, total)
    }
}

fn assert_every_flow_disposition(
    name: &str,
    table: &AnswerTable,
    expected: FlowDisposition,
    pass_verb: &str,
    fail_verb: &str,
) -> AssertionResult {
    let exp = disposition_name(expected);
    if table.is_empty() {
        return AssertionResult::fail(
            name,
            format!("expected at least one flow row with disposition '{exp}', found 0 rows"),
            Vec::new(),
        );
    }
    let (failing, total_failing) =
        collect_bounded_failing_rows(table, |row| row_disposition(row) != Some(exp));
    if total_failing == 0 {
        AssertionResult::pass(
            name,
            format!("all {} flow row(s) {pass_verb} '{exp}'", table.len()),
        )
    } else {
        AssertionResult::fail_bounded(
            name,
            format!(
                "{total_failing} of {} flow row(s) {fail_verb} '{exp}'",
                table.len()
            ),
            failing,
            total_failing,
        )
    }
}

impl Assertion {
    /// Evaluates this [`Assertion`] against `table`.
    pub fn evaluate(&self, table: &AnswerTable) -> AssertionResult {
        match self {
            Self::AllFlowsAccepted => assert_all_flows_accepted(table),
            Self::NoFlowsAccepted => assert_no_flows_accepted(table),
            Self::AllFlowsSucceeded => assert_all_flows_succeeded(table),
            Self::NoFlowsSucceeded => assert_no_flows_succeeded(table),
            Self::DispositionEquals { expected } => assert_disposition_equals(table, *expected),
            Self::DispositionIn { allowed } => assert_disposition_in(table, allowed),
            Self::NoDispositionIn { forbidden } => assert_no_disposition_in(table, forbidden),
            Self::BidirectionalSuccess { expected } => {
                assert_bidirectional_success(table, *expected)
            }
            Self::NoShadowedFilterLines => assert_no_shadowed_filter_lines(table),
            Self::ZeroUndefinedReferences => assert_zero_undefined_references(table),
            Self::NoReachabilityDiff => assert_table_cond(
                "assert_no_reachability_diff",
                table,
                table.is_empty(),
                "no reachability differences detected",
                format!("expected 0 reachability differences, found {}", table.len()),
            ),
            Self::RowCount { expected } => assert_row_count(table, *expected),
            Self::RowCountAtLeast { min } => assert_table_cond(
                "assert_row_count_at_least",
                table,
                table.len() >= *min,
                format!("row count {} >= {min}", table.len()),
                format!("expected at least {min} rows, found {}", table.len()),
            ),
            Self::RowCountAtMost { max } => assert_table_cond(
                "assert_row_count_at_most",
                table,
                table.len() <= *max,
                format!("row count {} <= {max}", table.len()),
                format!("expected at most {max} rows, found {}", table.len()),
            ),
            Self::AllOf { assertions } => evaluate_all_of(assertions, table),
            Self::AnyOf { assertions } => evaluate_any_of(assertions, table),
            Self::Not { assertion } => {
                let inner = assertion.evaluate(table);
                assert_table_cond(
                    "assert_not",
                    table,
                    !inner.passed,
                    format!("negated assertion failed as expected: {}", inner.message),
                    format!("negated assertion unexpectedly passed: {}", inner.message),
                )
            }
        }
    }

    /// Composes `self` and `other` with logical AND (`AllOf`).
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match self {
            Self::AllOf { mut assertions } => {
                assertions.push(other);
                Self::AllOf { assertions }
            }
            first => Self::AllOf {
                assertions: vec![first, other],
            },
        }
    }

    /// Composes `self` and `other` with logical OR (`AnyOf`).
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        match self {
            Self::AnyOf { mut assertions } => {
                assertions.push(other);
                Self::AnyOf { assertions }
            }
            first => Self::AnyOf {
                assertions: vec![first, other],
            },
        }
    }

    /// Negates this assertion (`Not`).
    #[must_use]
    pub fn negate(self) -> Self {
        Self::Not {
            assertion: Box::new(self),
        }
    }
}

fn evaluate_all_of(assertions: &[Assertion], table: &AnswerTable) -> AssertionResult {
    let mut failures = Vec::new();
    let mut failing_rows = Vec::new();
    let mut total_failing_rows = 0usize;
    for assertion in assertions {
        let res = assertion.evaluate(table);
        if res.is_failed() {
            failures.push(format!("{}: {}", res.assertion, res.message));
            total_failing_rows = total_failing_rows.saturating_add(res.total_failing_rows);
            let remaining = MAX_FAILING_ROWS.saturating_sub(failing_rows.len());
            if remaining > 0 {
                failing_rows.extend(res.failing_rows.into_iter().take(remaining));
            }
        }
    }
    if failures.is_empty() {
        AssertionResult::pass(
            "assert_all_of",
            format!("all {} assertions passed", assertions.len()),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_all_of",
            format!(
                "{} assertion(s) failed: {}",
                failures.len(),
                failures.join("; ")
            ),
            failing_rows,
            total_failing_rows,
        )
    }
}

fn evaluate_any_of(assertions: &[Assertion], table: &AnswerTable) -> AssertionResult {
    if assertions.is_empty() {
        return AssertionResult::fail(
            "assert_any_of",
            "no child assertions supplied to AnyOf",
            Vec::new(),
        );
    }
    let mut messages = Vec::new();
    for assertion in assertions {
        let res = assertion.evaluate(table);
        if res.is_passed() {
            return AssertionResult::pass(
                "assert_any_of",
                format!("matched assertion {}: {}", res.assertion, res.message),
            );
        }
        messages.push(format!("{}: {}", res.assertion, res.message));
    }
    let (sample, total) = collect_bounded_table_rows(table);
    AssertionResult::fail_bounded(
        "assert_any_of",
        format!(
            "all {} assertions failed: {}",
            messages.len(),
            messages.join("; ")
        ),
        sample,
        total,
    )
}

fn row_disposition(row: &AnswerRow) -> Option<&str> {
    row.get("disposition")
        .or_else(|| row.get("forward_disposition"))
        .or_else(|| row.get("Forward_Disposition"))
        .and_then(AnswerValue::as_str)
}

fn is_success_disposition_str(disp: &str) -> bool {
    matches!(disp, "accepted" | "delivered_to_subnet" | "exits_network")
}

fn row_bidirectional_ok(row: &AnswerRow) -> Option<bool> {
    row.get("Bidirectional_Success")
        .or_else(|| row.get("bidirectional_success"))
        .and_then(AnswerValue::as_bool)
}

/// Asserts that `table` is non-empty and every flow row has disposition `accepted`.
pub fn assert_all_flows_accepted(table: &AnswerTable) -> AssertionResult {
    assert_every_flow_disposition(
        "assert_all_flows_accepted",
        table,
        FlowDisposition::Accepted,
        "have disposition",
        "were not",
    )
}

/// Asserts that zero rows in `table` have disposition `accepted`.
pub fn assert_no_flows_accepted(table: &AnswerTable) -> AssertionResult {
    let accepted = disposition_name(FlowDisposition::Accepted);
    let (failing, total_failing) =
        collect_bounded_failing_rows(table, |row| row_disposition(row) == Some(accepted));
    if total_failing == 0 {
        AssertionResult::pass(
            "assert_no_flows_accepted",
            format!("0 of {} flow row(s) were '{accepted}'", table.len()),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_no_flows_accepted",
            format!(
                "expected 0 accepted flows, found {total_failing} row(s) with disposition '{accepted}'"
            ),
            failing,
            total_failing,
        )
    }
}

/// Asserts that `table` is non-empty and every flow row has disposition equal to `expected`.
pub fn assert_disposition_equals(
    table: &AnswerTable,
    expected: FlowDisposition,
) -> AssertionResult {
    assert_every_flow_disposition(
        "assert_disposition_equals",
        table,
        expected,
        "matched disposition",
        "did not match disposition",
    )
}

/// Asserts that `table` is non-empty and every flow row has a successful disposition
/// (`accepted`, `delivered_to_subnet`, or `exits_network`), plus `Bidirectional_Success == true`
/// when evaluating a `bidirectional_reachability` table.
pub fn assert_all_flows_succeeded(table: &AnswerTable) -> AssertionResult {
    if table.is_empty() {
        return AssertionResult::fail(
            "assert_all_flows_succeeded",
            "expected at least one successful flow row, found 0 rows",
            Vec::new(),
        );
    }
    let (failing, total_failing) = collect_bounded_failing_rows(table, |row| {
        let fwd_ok = row_disposition(row).is_some_and(is_success_disposition_str);
        let bidir_ok = row_bidirectional_ok(row).unwrap_or(true);
        !(fwd_ok && bidir_ok)
    });
    if total_failing == 0 {
        AssertionResult::pass(
            "assert_all_flows_succeeded",
            format!("all {} flow row(s) succeeded", table.len()),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_all_flows_succeeded",
            format!(
                "{total_failing} of {} flow row(s) did not succeed",
                table.len()
            ),
            failing,
            total_failing,
        )
    }
}

/// Asserts that zero rows in `table` have any successful forwarding disposition
/// (`accepted`, `delivered_to_subnet`, or `exits_network`).
pub fn assert_no_flows_succeeded(table: &AnswerTable) -> AssertionResult {
    let (failing, total_failing) = collect_bounded_failing_rows(table, |row| {
        row_disposition(row).is_some_and(is_success_disposition_str)
    });
    if total_failing == 0 {
        AssertionResult::pass(
            "assert_no_flows_succeeded",
            format!("0 of {} flow row(s) succeeded", table.len()),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_no_flows_succeeded",
            format!(
                "expected 0 successful flows, found {total_failing} row(s) with successful disposition"
            ),
            failing,
            total_failing,
        )
    }
}

/// Asserts that `table` is non-empty and every flow row's disposition is in `allowed`.
pub fn assert_disposition_in(table: &AnswerTable, allowed: &[FlowDisposition]) -> AssertionResult {
    if allowed.is_empty() {
        return AssertionResult::fail(
            "assert_disposition_in",
            "allowed disposition set cannot be empty",
            Vec::new(),
        );
    }
    let names: Vec<&str> = allowed.iter().map(|&d| disposition_name(d)).collect();
    if table.is_empty() {
        return AssertionResult::fail(
            "assert_disposition_in",
            format!("expected at least one flow row in {names:?}, found 0 rows"),
            Vec::new(),
        );
    }
    let (failing, total_failing) = collect_bounded_failing_rows(table, |row| {
        !row_disposition(row).is_some_and(|d| names.contains(&d))
    });
    if total_failing == 0 {
        AssertionResult::pass(
            "assert_disposition_in",
            format!("all {} flow row(s) matched {names:?}", table.len()),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_disposition_in",
            format!(
                "{total_failing} of {} flow row(s) fell outside {names:?}",
                table.len()
            ),
            failing,
            total_failing,
        )
    }
}

/// Asserts that zero flow rows in `table` have a disposition in `forbidden`.
pub fn assert_no_disposition_in(
    table: &AnswerTable,
    forbidden: &[FlowDisposition],
) -> AssertionResult {
    let names: Vec<&str> = forbidden.iter().map(|&d| disposition_name(d)).collect();
    let (failing, total_failing) = collect_bounded_failing_rows(table, |row| {
        row_disposition(row).is_some_and(|d| names.contains(&d))
    });
    if total_failing == 0 {
        AssertionResult::pass(
            "assert_no_disposition_in",
            format!(
                "0 of {} flow row(s) matched forbidden {names:?}",
                table.len()
            ),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_no_disposition_in",
            format!("found {total_failing} flow row(s) matching forbidden dispositions {names:?}"),
            failing,
            total_failing,
        )
    }
}

/// Asserts that `table` is non-empty and every row has `Bidirectional_Success == expected`.
pub fn assert_bidirectional_success(table: &AnswerTable, expected: bool) -> AssertionResult {
    if table.is_empty() {
        return AssertionResult::fail(
            "assert_bidirectional_success",
            format!(
                "expected at least one bidirectional row with Bidirectional_Success={expected}, found 0 rows"
            ),
            Vec::new(),
        );
    }
    let (failing, total_failing) =
        collect_bounded_failing_rows(table, |row| row_bidirectional_ok(row) != Some(expected));
    if total_failing == 0 {
        AssertionResult::pass(
            "assert_bidirectional_success",
            format!(
                "all {} row(s) have Bidirectional_Success={expected}",
                table.len()
            ),
        )
    } else {
        AssertionResult::fail_bounded(
            "assert_bidirectional_success",
            format!(
                "{total_failing} of {} row(s) did not have Bidirectional_Success={expected}",
                table.len()
            ),
            failing,
            total_failing,
        )
    }
}

/// Asserts that a `FilterLineReachabilityQuestion` answer table contains zero shadowed lines.
pub fn assert_no_shadowed_filter_lines(table: &AnswerTable) -> AssertionResult {
    assert_table_cond(
        "assert_no_shadowed_filter_lines",
        table,
        table.is_empty(),
        "0 shadowed or unreachable ACL lines detected",
        format!("expected 0 shadowed ACL lines, found {}", table.len()),
    )
}

/// Asserts that an `UndefinedReferencesQuestion` answer table contains zero undefined references.
pub fn assert_zero_undefined_references(table: &AnswerTable) -> AssertionResult {
    assert_table_cond(
        "assert_zero_undefined_references",
        table,
        table.is_empty(),
        "0 undefined structure references detected",
        format!(
            "expected 0 undefined structure references, found {}",
            table.len()
        ),
    )
}

/// Asserts that `table` contains exactly `expected` rows.
pub fn assert_row_count(table: &AnswerTable, expected: usize) -> AssertionResult {
    assert_table_cond(
        "assert_row_count",
        table,
        table.len() == expected,
        format!("table contains exactly {expected} row(s)"),
        format!("expected {expected} row(s), found {}", table.len()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_flow_table(dispositions: &[&str]) -> AnswerTable {
        let rows = dispositions
            .iter()
            .map(|&d| answer_row! { "disposition" => d })
            .collect();
        AnswerTable::new("reachability", answer_columns! { "disposition": Str }).with_rows(rows)
    }

    #[test]
    fn assertion_evaluators_pass_and_fail() {
        let accepted = sample_flow_table(&["accepted", "accepted"]);
        assert!(assert_all_flows_accepted(&accepted).is_passed());
        assert!(assert_no_flows_accepted(&accepted).is_failed());
        assert!(assert_disposition_equals(&accepted, FlowDisposition::Accepted).is_passed());
        assert!(assert_row_count(&accepted, 2).is_passed());
        assert!(assert_row_count(&accepted, 1).is_failed());

        let denied = sample_flow_table(&["denied_in"]);
        assert!(assert_all_flows_accepted(&denied).is_failed());
        assert!(assert_no_flows_accepted(&denied).is_passed());
        assert!(assert_disposition_equals(&denied, FlowDisposition::DeniedIn).is_passed());
        assert!(assert_disposition_equals(&denied, FlowDisposition::NoRoute).is_failed());
    }

    #[test]
    fn assertion_empty_tables_and_combinators() {
        let (accepted, denied, empty) = (
            sample_flow_table(&["accepted", "accepted"]),
            sample_flow_table(&["denied_in"]),
            sample_flow_table(&[]),
        );
        for (res, exp) in [
            (assert_all_flows_accepted(&empty), false),
            (assert_no_flows_accepted(&empty), true),
            (
                assert_disposition_equals(&empty, FlowDisposition::Accepted),
                false,
            ),
            (assert_no_shadowed_filter_lines(&empty), true),
            (assert_zero_undefined_references(&empty), true),
            (Assertion::NoReachabilityDiff.evaluate(&empty), true),
        ] {
            assert_eq!(res.is_passed(), exp);
        }

        let res = Assertion::AllFlowsAccepted
            .and(Assertion::RowCount { expected: 2 })
            .evaluate(&accepted);
        assert!(res.is_passed());
        assert!(res.to_string().starts_with("[PASS]"));
        assert!(res.into_result().is_ok());

        let or_assertion = Assertion::AllFlowsAccepted.or(Assertion::DispositionEquals {
            expected: FlowDisposition::DeniedIn,
        });
        assert!(or_assertion.evaluate(&denied).is_passed());

        let not_assertion = Assertion::AllFlowsAccepted.negate();
        assert!(not_assertion.evaluate(&denied).is_passed());
        assert!(not_assertion.evaluate(&accepted).is_failed());
    }

    #[test]
    fn assertion_row_bounds_and_failure_diagnostics() {
        let two_rows = sample_flow_table(&["accepted", "denied_in"]);
        for (assertion, exp_pass) in [
            (Assertion::RowCountAtLeast { min: 3 }, false),
            (Assertion::RowCountAtMost { max: 2 }, true),
            (Assertion::RowCountAtMost { max: 1 }, false),
            (Assertion::NoFlowsAccepted, false),
            (Assertion::NoShadowedFilterLines, false),
            (Assertion::ZeroUndefinedReferences, false),
            (
                Assertion::AnyOf {
                    assertions: Vec::new(),
                },
                false,
            ),
        ] {
            assert_eq!(assertion.evaluate(&two_rows).is_passed(), exp_pass);
        }

        let all_res = Assertion::RowCount { expected: 2 }
            .and(Assertion::RowCountAtLeast { min: 1 })
            .and(Assertion::AllFlowsAccepted)
            .evaluate(&two_rows);
        assert!(all_res.is_failed());
        assert!(all_res.to_string().starts_with("[FAIL]"));
        assert!(all_res.into_result().is_err());

        let chained_any = Assertion::RowCount { expected: 9 }
            .or(Assertion::NoFlowsAccepted)
            .or(Assertion::NoReachabilityDiff);
        assert!(chained_any.evaluate(&two_rows).is_failed());
    }

    #[test]
    fn positive_and_negative_succeeded_disposition_sets_and_bidirectional_assertions() {
        let delivered = sample_flow_table(&["accepted", "delivered_to_subnet", "exits_network"]);
        assert!(
            Assertion::AllFlowsSucceeded
                .evaluate(&delivered)
                .is_passed()
        );
        assert!(Assertion::NoFlowsSucceeded.evaluate(&delivered).is_failed());
        // Note: NoFlowsAccepted passes on purely external exits, whereas NoFlowsSucceeded catches them!
        let external_leak = sample_flow_table(&["exits_network"]);
        assert!(
            Assertion::NoFlowsAccepted
                .evaluate(&external_leak)
                .is_passed()
        );
        assert!(
            Assertion::NoFlowsSucceeded
                .evaluate(&external_leak)
                .is_failed()
        );

        let negative = sample_flow_table(&["denied_in", "no_route"]);
        assert!(Assertion::NoFlowsSucceeded.evaluate(&negative).is_passed());
        assert!(
            Assertion::DispositionIn {
                allowed: vec![FlowDisposition::DeniedIn, FlowDisposition::NoRoute]
            }
            .evaluate(&negative)
            .is_passed()
        );
        assert!(
            Assertion::DispositionIn {
                allowed: vec![FlowDisposition::DeniedIn]
            }
            .evaluate(&negative)
            .is_failed()
        );
        assert!(
            Assertion::NoDispositionIn {
                forbidden: vec![FlowDisposition::Accepted, FlowDisposition::Loop]
            }
            .evaluate(&negative)
            .is_passed()
        );
        assert!(
            Assertion::NoDispositionIn {
                forbidden: vec![FlowDisposition::NoRoute]
            }
            .evaluate(&negative)
            .is_failed()
        );

        let bidir_rows = vec![answer_row! {
            "Forward_Disposition" => "accepted",
            "Reverse_Disposition" => "denied_in",
            "Bidirectional_Success" => false,
        }];
        let bidir_table = AnswerTable::new(
            "bidirectional_reachability",
            answer_columns! {
                "Forward_Disposition": Str,
                "Reverse_Disposition": Str,
                "Bidirectional_Success": Bool,
            },
        )
        .with_rows(bidir_rows);
        assert!(
            Assertion::AllFlowsAccepted
                .evaluate(&bidir_table)
                .is_passed()
        );
        assert!(
            Assertion::AllFlowsSucceeded
                .evaluate(&bidir_table)
                .is_failed()
        );
        assert!(
            Assertion::BidirectionalSuccess { expected: false }
                .evaluate(&bidir_table)
                .is_passed()
        );
        assert!(
            Assertion::BidirectionalSuccess { expected: true }
                .evaluate(&bidir_table)
                .is_failed()
        );
    }

    #[test]
    fn reachability_assertion_boundary_conditions_and_serde_roundtrip() {
        let delivered = sample_flow_table(&["accepted", "delivered_to_subnet", "exits_network"]);
        // Positive bidirectional row (including lowercase `bidirectional_success` from traceroute)
        let pos_bidir_table = AnswerTable::new(
            "bidirectional_traceroute",
            answer_columns! {
                "forward_disposition": Str,
                "reverse_disposition": Str,
                "bidirectional_success": Bool,
            },
        )
        .with_rows(vec![answer_row! {
            "forward_disposition" => "delivered_to_subnet",
            "reverse_disposition" => "accepted",
            "bidirectional_success" => true,
        }]);
        assert!(
            Assertion::AllFlowsSucceeded
                .evaluate(&pos_bidir_table)
                .is_passed()
        );
        assert!(
            Assertion::BidirectionalSuccess { expected: true }
                .evaluate(&pos_bidir_table)
                .is_passed()
        );
        assert!(
            Assertion::BidirectionalSuccess { expected: false }
                .evaluate(&pos_bidir_table)
                .is_failed()
        );

        // Empty-table and empty-set boundary conditions + JSON serde round-trip
        let empty = sample_flow_table(&[]);
        assert!(Assertion::AllFlowsSucceeded.evaluate(&empty).is_failed());
        assert!(Assertion::NoFlowsSucceeded.evaluate(&empty).is_passed());
        assert!(
            Assertion::DispositionIn {
                allowed: vec![FlowDisposition::Accepted]
            }
            .evaluate(&empty)
            .is_failed()
        );
        assert!(
            Assertion::DispositionIn {
                allowed: Vec::new()
            }
            .evaluate(&delivered)
            .is_failed()
        );
        assert!(
            Assertion::NoDispositionIn {
                forbidden: vec![FlowDisposition::Accepted]
            }
            .evaluate(&empty)
            .is_passed()
        );
        assert!(
            Assertion::BidirectionalSuccess { expected: true }
                .evaluate(&empty)
                .is_failed()
        );
        assert!(
            Assertion::BidirectionalSuccess { expected: false }
                .evaluate(&delivered)
                .is_failed()
        );

        for variant in [
            Assertion::AllFlowsSucceeded,
            Assertion::NoFlowsSucceeded,
            Assertion::DispositionIn {
                allowed: vec![
                    FlowDisposition::Accepted,
                    FlowDisposition::DeliveredToSubnet,
                ],
            },
            Assertion::NoDispositionIn {
                forbidden: vec![FlowDisposition::DeniedIn, FlowDisposition::NoRoute],
            },
            Assertion::BidirectionalSuccess { expected: true },
        ] {
            let json = serde_json::to_string(&variant).expect("serialize assertion");
            let back: Assertion = serde_json::from_str(&json).expect("deserialize assertion");
            assert_eq!(variant, back);
        }
    }

    #[test]
    fn assertion_evaluate_keeps_columnar_table_unmaterialized_and_caps_failing_rows() {
        use crate::answer::{ColumnarColumn, ColumnarTable, RowSchema};

        let schema = RowSchema::from_sorted_static(&["Bidirectional_Success", "disposition"]);
        let cols = answer_columns! {
            "disposition": Str,
            "Bidirectional_Success": Bool,
        };
        let row_count = 1_000usize;
        let columnar = ColumnarTable::new(
            schema,
            row_count,
            Box::new([
                ColumnarColumn::constant(AnswerValue::from(false), row_count),
                ColumnarColumn::constant(AnswerValue::from("denied_in"), row_count),
            ]),
        );
        let table = AnswerTable::from_columnar("reachability", cols, columnar);
        assert!(!table.has_materialized_rows());

        let res = Assertion::AllFlowsAccepted.evaluate(&table);
        assert!(res.is_failed());
        assert_eq!(res.failing_rows.len(), MAX_FAILING_ROWS);
        assert_eq!(res.total_failing_rows, row_count);
        assert!(res.failing_rows_truncated);
        assert!(res.message.contains("1000"));
        assert!(!table.has_materialized_rows());

        for assertion in [
            Assertion::NoFlowsAccepted,
            Assertion::AllFlowsSucceeded,
            Assertion::NoFlowsSucceeded,
            Assertion::DispositionEquals {
                expected: FlowDisposition::Accepted,
            },
            Assertion::DispositionIn {
                allowed: vec![FlowDisposition::Accepted],
            },
            Assertion::NoDispositionIn {
                forbidden: vec![FlowDisposition::DeniedIn],
            },
            Assertion::BidirectionalSuccess { expected: true },
            Assertion::NoShadowedFilterLines,
            Assertion::ZeroUndefinedReferences,
            Assertion::NoReachabilityDiff,
            Assertion::RowCount { expected: 0 },
            Assertion::RowCountAtLeast { min: 2_000 },
            Assertion::RowCountAtMost { max: 10 },
            Assertion::AllFlowsAccepted.and(Assertion::RowCount { expected: 0 }),
            Assertion::AllFlowsAccepted.or(Assertion::RowCount { expected: 0 }),
            Assertion::NoFlowsAccepted.negate(),
        ] {
            let outcome = assertion.evaluate(&table);
            if outcome.is_failed() {
                assert!(outcome.failing_rows.len() <= MAX_FAILING_ROWS);
                assert!(outcome.total_failing_rows >= outcome.failing_rows.len());
            }
            assert!(
                !table.has_materialized_rows(),
                "assertion {assertion:?} unexpectedly materialized columnar table"
            );
        }
    }

    #[test]
    fn assertion_result_legacy_json_deserialization_defaults_new_fields() {
        let legacy_json =
            r#"{"passed":false,"assertion":"assert_row_count","message":"expected 0"}"#;
        let parsed: AssertionResult =
            serde_json::from_str(legacy_json).expect("deserialize legacy AssertionResult");
        assert!(parsed.is_failed());
        assert_eq!(parsed.total_failing_rows, 0);
        assert!(!parsed.failing_rows_truncated);
    }
}
