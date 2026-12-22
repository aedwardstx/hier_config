//! Deterministic CLI error types and CI exit codes.

use std::fmt;
use std::process::ExitCode;

/// Deterministic CLI exit codes per the Pure-Rust CLI contract:
/// - `0` — Success
/// - `1` — Operational, CLI usage, parse, or I/O error
/// - `2` — Verification failure or drift detected (`--check`, failed `audit`, dirty `scan-secrets`)
/// - `3` — Epistemic gate failure (`--require-proven` violated)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    /// Operation succeeded cleanly.
    Success = 0,
    /// Operational, CLI usage, parse, or I/O error.
    OperationalError = 1,
    /// Verification failure or configuration drift detected.
    VerificationFailure = 2,
    /// Epistemic gate failed under `--require-proven`.
    EpistemicGateFailure = 3,
}

impl CliExitCode {
    /// Converts to [`ExitCode`].
    pub fn into_exit_code(self) -> ExitCode {
        ExitCode::from(self as u8)
    }
}

/// Unified error type for all CLI subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Exit code to return to the shell.
    pub exit_code: CliExitCode,
    /// Optional diagnostic message printed to `stderr` when non-empty.
    pub message: String,
}

impl CliError {
    /// Constructs an operational error (exit code `1`).
    pub fn operational(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::OperationalError,
            message: message.into(),
        }
    }

    /// Constructs a verification failure (exit code `2`).
    pub fn verification(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::VerificationFailure,
            message: message.into(),
        }
    }

    /// Constructs an epistemic gate failure (exit code `3`).
    pub fn epistemic(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::EpistemicGateFailure,
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(err: std::io::Error) -> Self {
        Self::operational(format!("I/O error: {err}"))
    }
}

impl From<serde_json::Error> for CliError {
    fn from(err: serde_json::Error) -> Self {
        Self::operational(format!("JSON error: {err}"))
    }
}

impl From<hier_config_core::TreeError> for CliError {
    fn from(err: hier_config_core::TreeError) -> Self {
        Self::operational(format!("parse/tree error: {err}"))
    }
}

impl From<hier_config_core::WorkflowError> for CliError {
    fn from(err: hier_config_core::WorkflowError) -> Self {
        Self::operational(format!("workflow error: {err}"))
    }
}

impl From<hier_config_core::FormatError> for CliError {
    fn from(err: hier_config_core::FormatError) -> Self {
        Self::operational(format!("format error: {err}"))
    }
}

impl From<hier_config_ir::LowerError> for CliError {
    fn from(err: hier_config_ir::LowerError) -> Self {
        Self::operational(format!("lowering error: {err}"))
    }
}

impl From<hier_config_ir::RenderError> for CliError {
    fn from(err: hier_config_ir::RenderError) -> Self {
        Self::operational(format!("render error: {err}"))
    }
}

impl From<hier_config_codecs::TranslationError> for CliError {
    fn from(err: hier_config_codecs::TranslationError) -> Self {
        Self::operational(format!("translation error: {err}"))
    }
}

impl From<hier_config_credentials::CryptoError> for CliError {
    fn from(err: hier_config_credentials::CryptoError) -> Self {
        Self::operational(format!("credential crypto error: {err}"))
    }
}

impl From<hier_config_questions_core::QuestionError> for CliError {
    fn from(err: hier_config_questions_core::QuestionError) -> Self {
        Self::operational(format!("question error: {err}"))
    }
}

impl From<hier_config_runtime::error::ServerError> for CliError {
    fn from(err: hier_config_runtime::error::ServerError) -> Self {
        Self::operational(format!("{err}"))
    }
}

/// Result alias for CLI command handlers.
pub type CliResult<T> = Result<T, CliError>;
