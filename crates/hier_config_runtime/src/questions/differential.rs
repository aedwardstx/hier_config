//! Two-snapshot ("differential") question dispatch.
//!
//! Runs a question against a reference and a candidate dataset and compares
//! the two answers with [`diff_tables`]. Row exclusions from the `exclusions`
//! parameter apply after the comparison.

use hier_config_questions_core::answer::{RowMatcher, exclude_rows};
use hier_config_questions_core::{AnswerTable, TableDiffOptions, diff_tables};
use serde_json::Value;

use super::dispatch::dispatch_question;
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
    let reference_table = dispatch_question(reference, question, req_nodes, params)?;
    let candidate_table = dispatch_question(candidate, question, req_nodes, params)?;
    let diff = diff_tables(&reference_table, &candidate_table, options);
    Ok(exclude_rows(&diff, &exclusions))
}
