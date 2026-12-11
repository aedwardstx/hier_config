//! Composable [`Assertion`] evaluators and [`AssertionResult`] diagnostics over
//! [`AnswerTable`] outputs.

use std::fmt;

use hier_config_dataplane::FlowDisposition;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::questions::disposition_name;

/// Outcome of evaluating an [`Assertion`] against an [`AnswerTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    /// `true` if the assertion succeeded.
    pub passed: bool,
    /// Canonical assertion identifier (e.g. `"assert_all_flows_accepted"`).
    pub assertion: String,
    /// Human-readable diagnostic message describing the outcome.
    pub message: String,
    /// Rows from the evaluated [`AnswerTable`] that violated the assertion, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failing_rows: Vec<AnswerRow>,
}

impl AssertionResult {
    /// Constructs a passing [`AssertionResult`].
    pub fn pass(assertion: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            passed: true,
            assertion: assertion.into(),
            message: message.into(),
            failing_rows: Vec::new(),
        }
    }

    /// Constructs a failing [`AssertionResult`] with optional offending rows.
    pub fn fail(
        assertion: impl Into<String>,
        message: impl Into<String>,
        failing_rows: Vec<AnswerRow>,
    ) -> Self {
        Self {
            passed: false,
            assertion: assertion.into(),
            message: message.into(),
            failing_rows,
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
    /// Every flow row in the table has the exact given [`FlowDisposition`] (and table is non-empty).
    DispositionEquals {
        /// Expected flow disposition.
        expected: FlowDisposition,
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

impl Assertion {
    /// Evaluates this [`Assertion`] against `table`.
    pub fn evaluate(&self, table: &AnswerTable) -> AssertionResult {
        match self {
            Self::AllFlowsAccepted => assert_all_flows_accepted(table),
            Self::NoFlowsAccepted => assert_no_flows_accepted(table),
            Self::DispositionEquals { expected } => assert_disposition_equals(table, *expected),
            Self::NoShadowedFilterLines => assert_no_shadowed_filter_lines(table),
            Self::ZeroUndefinedReferences => assert_zero_undefined_references(table),
            Self::NoReachabilityDiff => {
                if table.is_empty() {
                    AssertionResult::pass(
                        "assert_no_reachability_diff",
                        "no reachability differences detected",
                    )
                } else {
                    AssertionResult::fail(
                        "assert_no_reachability_diff",
                        format!("expected 0 reachability differences, found {}", table.len()),
                        table.rows().to_vec(),
                    )
                }
            }
            Self::RowCount { expected } => assert_row_count(table, *expected),
            Self::RowCountAtLeast { min } => {
                if table.len() >= *min {
                    AssertionResult::pass(
                        "assert_row_count_at_least",
                        format!("row count {} >= {min}", table.len()),
                    )
                } else {
                    AssertionResult::fail(
                        "assert_row_count_at_least",
                        format!("expected at least {min} rows, found {}", table.len()),
                        table.rows().to_vec(),
                    )
                }
            }
            Self::RowCountAtMost { max } => {
                if table.len() <= *max {
                    AssertionResult::pass(
                        "assert_row_count_at_most",
                        format!("row count {} <= {max}", table.len()),
                    )
                } else {
                    AssertionResult::fail(
                        "assert_row_count_at_most",
                        format!("expected at most {max} rows, found {}", table.len()),
                        table.rows().to_vec(),
                    )
                }
            }
            Self::AllOf { assertions } => evaluate_all_of(assertions, table),
            Self::AnyOf { assertions } => evaluate_any_of(assertions, table),
            Self::Not { assertion } => {
                let inner = assertion.evaluate(table);
                if inner.passed {
                    AssertionResult::fail(
                        "assert_not",
                        format!("negated assertion unexpectedly passed: {}", inner.message),
                        table.rows().to_vec(),
                    )
                } else {
                    AssertionResult::pass(
                        "assert_not",
                        format!("negated assertion failed as expected: {}", inner.message),
                    )
                }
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
    for assertion in assertions {
        let res = assertion.evaluate(table);
        if res.is_failed() {
            failures.push(format!("{}: {}", res.assertion, res.message));
            failing_rows.extend(res.failing_rows);
        }
    }
    if failures.is_empty() {
        AssertionResult::pass(
            "assert_all_of",
            format!("all {} assertions passed", assertions.len()),
        )
    } else {
        AssertionResult::fail(
            "assert_all_of",
            format!(
                "{} assertion(s) failed: {}",
                failures.len(),
                failures.join("; ")
            ),
            failing_rows,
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
    AssertionResult::fail(
        "assert_any_of",
        format!(
            "all {} assertions failed: {}",
            messages.len(),
            messages.join("; ")
        ),
        table.rows().to_vec(),
    )
}

fn row_disposition(row: &AnswerRow) -> Option<&str> {
    row.get("disposition")
        .or_else(|| row.get("forward_disposition"))
        .and_then(AnswerValue::as_str)
}

/// Asserts that `table` is non-empty and every flow row has disposition `accepted`.
pub fn assert_all_flows_accepted(table: &AnswerTable) -> AssertionResult {
    if table.is_empty() {
        return AssertionResult::fail(
            "assert_all_flows_accepted",
            "expected at least one flow row with disposition 'accepted', found 0 rows",
            Vec::new(),
        );
    }
    let accepted = disposition_name(FlowDisposition::Accepted);
    let failing: Vec<AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| row_disposition(row) != Some(accepted))
        .cloned()
        .collect();
    if failing.is_empty() {
        AssertionResult::pass(
            "assert_all_flows_accepted",
            format!(
                "all {} flow row(s) have disposition '{accepted}'",
                table.len()
            ),
        )
    } else {
        AssertionResult::fail(
            "assert_all_flows_accepted",
            format!(
                "{} of {} flow row(s) were not '{accepted}'",
                failing.len(),
                table.len()
            ),
            failing,
        )
    }
}

/// Asserts that zero rows in `table` have disposition `accepted`.
pub fn assert_no_flows_accepted(table: &AnswerTable) -> AssertionResult {
    let accepted = disposition_name(FlowDisposition::Accepted);
    let failing: Vec<AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| row_disposition(row) == Some(accepted))
        .cloned()
        .collect();
    if failing.is_empty() {
        AssertionResult::pass(
            "assert_no_flows_accepted",
            format!("0 of {} flow row(s) were '{accepted}'", table.len()),
        )
    } else {
        AssertionResult::fail(
            "assert_no_flows_accepted",
            format!(
                "expected 0 accepted flows, found {} row(s) with disposition '{accepted}'",
                failing.len()
            ),
            failing,
        )
    }
}

/// Asserts that `table` is non-empty and every flow row has disposition equal to `expected`.
pub fn assert_disposition_equals(
    table: &AnswerTable,
    expected: FlowDisposition,
) -> AssertionResult {
    let expected_str = disposition_name(expected);
    if table.is_empty() {
        return AssertionResult::fail(
            "assert_disposition_equals",
            format!(
                "expected at least one flow row with disposition '{expected_str}', found 0 rows"
            ),
            Vec::new(),
        );
    }
    let failing: Vec<AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| row_disposition(row) != Some(expected_str))
        .cloned()
        .collect();
    if failing.is_empty() {
        AssertionResult::pass(
            "assert_disposition_equals",
            format!(
                "all {} flow row(s) matched disposition '{expected_str}'",
                table.len()
            ),
        )
    } else {
        AssertionResult::fail(
            "assert_disposition_equals",
            format!(
                "{} of {} flow row(s) did not match disposition '{expected_str}'",
                failing.len(),
                table.len()
            ),
            failing,
        )
    }
}

/// Asserts that a `FilterLineReachabilityQuestion` answer table contains zero shadowed lines.
pub fn assert_no_shadowed_filter_lines(table: &AnswerTable) -> AssertionResult {
    if table.is_empty() {
        AssertionResult::pass(
            "assert_no_shadowed_filter_lines",
            "0 shadowed or unreachable ACL lines detected",
        )
    } else {
        AssertionResult::fail(
            "assert_no_shadowed_filter_lines",
            format!("expected 0 shadowed ACL lines, found {}", table.len()),
            table.rows().to_vec(),
        )
    }
}

/// Asserts that an `UndefinedReferencesQuestion` answer table contains zero undefined references.
pub fn assert_zero_undefined_references(table: &AnswerTable) -> AssertionResult {
    if table.is_empty() {
        AssertionResult::pass(
            "assert_zero_undefined_references",
            "0 undefined structure references detected",
        )
    } else {
        AssertionResult::fail(
            "assert_zero_undefined_references",
            format!(
                "expected 0 undefined structure references, found {}",
                table.len()
            ),
            table.rows().to_vec(),
        )
    }
}

/// Asserts that `table` contains exactly `expected` rows.
pub fn assert_row_count(table: &AnswerTable, expected: usize) -> AssertionResult {
    if table.len() == expected {
        AssertionResult::pass(
            "assert_row_count",
            format!("table contains exactly {expected} row(s)"),
        )
    } else {
        AssertionResult::fail(
            "assert_row_count",
            format!("expected {expected} row(s), found {}", table.len()),
            table.rows().to_vec(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answer::{AnswerColumn, AnswerColumnType};

    fn sample_flow_table(dispositions: &[&str]) -> AnswerTable {
        let cols = vec![AnswerColumn::new("disposition", AnswerColumnType::String)];
        let rows = dispositions
            .iter()
            .map(|&d| AnswerRow::new().with_value("disposition", d))
            .collect();
        AnswerTable::new("reachability", cols).with_rows(rows)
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
        let accepted = sample_flow_table(&["accepted", "accepted"]);
        let denied = sample_flow_table(&["denied_in"]);
        let empty = sample_flow_table(&[]);

        assert!(assert_all_flows_accepted(&empty).is_failed());
        assert!(assert_no_flows_accepted(&empty).is_passed());
        assert!(assert_disposition_equals(&empty, FlowDisposition::Accepted).is_failed());
        assert!(assert_no_shadowed_filter_lines(&empty).is_passed());
        assert!(assert_zero_undefined_references(&empty).is_passed());
        assert!(Assertion::NoReachabilityDiff.evaluate(&empty).is_passed());

        let combo = Assertion::AllFlowsAccepted.and(Assertion::RowCount { expected: 2 });
        let res = combo.evaluate(&accepted);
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

        assert!(
            Assertion::RowCountAtLeast { min: 3 }
                .evaluate(&two_rows)
                .is_failed()
        );
        assert!(
            Assertion::RowCountAtMost { max: 2 }
                .evaluate(&two_rows)
                .is_passed()
        );
        assert!(
            Assertion::RowCountAtMost { max: 1 }
                .evaluate(&two_rows)
                .is_failed()
        );
        assert!(Assertion::NoFlowsAccepted.evaluate(&two_rows).is_failed());
        assert!(
            Assertion::NoShadowedFilterLines
                .evaluate(&two_rows)
                .is_failed()
        );
        assert!(
            Assertion::ZeroUndefinedReferences
                .evaluate(&two_rows)
                .is_failed()
        );

        let chained_all = Assertion::RowCount { expected: 2 }
            .and(Assertion::RowCountAtLeast { min: 1 })
            .and(Assertion::AllFlowsAccepted);
        let all_res = chained_all.evaluate(&two_rows);
        assert!(all_res.is_failed());
        assert!(all_res.to_string().starts_with("[FAIL]"));
        assert!(all_res.into_result().is_err());

        let chained_any = Assertion::RowCount { expected: 9 }
            .or(Assertion::NoFlowsAccepted)
            .or(Assertion::NoReachabilityDiff);
        assert!(chained_any.evaluate(&two_rows).is_failed());
        assert!(
            Assertion::AnyOf {
                assertions: Vec::new()
            }
            .evaluate(&two_rows)
            .is_failed()
        );
    }
}
