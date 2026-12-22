//! Canonicalized path sandboxing for snapshot, example, and scenario directories.
//!
//! Delegates directly to [`hier_config_questions_core::sandbox`] and maps
//! [`SandboxError`] into HTTP-facing [`ServerError`] variants.

use std::path::{Path, PathBuf};

use hier_config_questions_core::{sandbox as q_sandbox, sandbox::SandboxError};

use crate::error::ServerError;

fn map_sandbox_err(err: SandboxError) -> ServerError {
    match err {
        SandboxError::PathSandboxViolation(msg) => ServerError::PathSandboxViolation(msg),
        SandboxError::NotFound(msg) => ServerError::NotFound(msg),
        SandboxError::BadRequest(msg) | SandboxError::Io(msg) => ServerError::BadRequest(msg),
        other @ SandboxError::FileTooLarge { .. } => ServerError::BadRequest(other.to_string()),
    }
}

/// Resolves `relative` strictly inside `root`, rejecting absolute paths,
/// parent-directory (`..`) components, and symlink escapes outside canonical `root`.
///
/// # Errors
///
/// Returns [`ServerError::PathSandboxViolation`] if `relative` escapes `root`,
/// or [`ServerError::NotFound`] if the target path does not exist.
pub fn resolve_sandboxed_path(root: &Path, relative: &Path) -> Result<PathBuf, ServerError> {
    q_sandbox::resolve_sandboxed_path(root, relative).map_err(map_sandbox_err)
}

/// Resolves a user-requested directory path against an explicit allowlist of root directories.
///
/// Rejects parent-directory (`..`) components in the raw path and ensures the canonicalized
/// target directory lies within at least one canonicalized root in `allowed_roots`.
///
/// # Errors
///
/// Returns [`ServerError::PathSandboxViolation`] if no roots are configured, `..` is present,
/// or the canonical target escapes all allowed roots; or [`ServerError::NotFound`] if the
/// target directory does not exist.
pub fn resolve_allowed_directory(
    allowed_roots: &[PathBuf],
    requested: &str,
) -> Result<PathBuf, ServerError> {
    q_sandbox::resolve_allowed_directory(allowed_roots, requested).map_err(map_sandbox_err)
}
