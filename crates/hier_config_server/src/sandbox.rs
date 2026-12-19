//! Canonicalized path sandboxing for snapshot, example, and scenario directories.

use std::path::{Component, Path, PathBuf};

use crate::error::ServerError;

/// Resolves `relative` strictly inside `root`, rejecting absolute paths,
/// parent-directory (`..`) components, and symlink escapes outside canonical `root`.
///
/// # Errors
///
/// Returns [`ServerError::PathSandboxViolation`] if `relative` escapes `root`,
/// or [`ServerError::NotFound`] if the target path does not exist.
pub fn resolve_sandboxed_path(root: &Path, relative: &Path) -> Result<PathBuf, ServerError> {
    if relative.is_absolute() {
        return Err(ServerError::PathSandboxViolation(format!(
            "absolute path '{}' is not permitted inside sandbox",
            relative.display()
        )));
    }
    for component in relative.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ServerError::PathSandboxViolation(format!(
                "path traversal component in '{}' is not permitted",
                relative.display()
            )));
        }
    }

    let canon_root = std::fs::canonicalize(root).map_err(|err| {
        ServerError::NotFound(format!(
            "sandbox root '{}' cannot be resolved: {err}",
            root.display()
        ))
    })?;
    let joined = canon_root.join(relative);
    let canon_target = std::fs::canonicalize(&joined).map_err(|err| {
        ServerError::NotFound(format!(
            "path '{}' not found under sandbox: {err}",
            relative.display()
        ))
    })?;

    if !canon_target.starts_with(&canon_root) {
        return Err(ServerError::PathSandboxViolation(format!(
            "resolved path '{}' escapes sandbox root '{}'",
            canon_target.display(),
            canon_root.display()
        )));
    }

    Ok(canon_target)
}
