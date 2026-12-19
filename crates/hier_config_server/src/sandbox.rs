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
    let trimmed = requested.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest(
            "directory path must not be empty".to_string(),
        ));
    }
    if allowed_roots.is_empty() {
        return Err(ServerError::PathSandboxViolation(
            "no allowed directory roots configured (--allow-root, --repos-dir, or --config-dir)"
                .to_string(),
        ));
    }

    let req_path = Path::new(trimmed);
    for component in req_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(ServerError::PathSandboxViolation(format!(
                "path traversal component '..' in '{}' is not permitted",
                req_path.display()
            )));
        }
    }

    let canon_roots: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return Err(ServerError::PathSandboxViolation(
            "no configured allowed directory roots exist on disk".to_string(),
        ));
    }

    if req_path.is_absolute() {
        let canon_target = std::fs::canonicalize(req_path).map_err(|err| {
            ServerError::NotFound(format!(
                "directory '{}' not found: {err}",
                req_path.display()
            ))
        })?;
        if !canon_target.is_dir() {
            return Err(ServerError::BadRequest(format!(
                "path '{}' is not a directory",
                req_path.display()
            )));
        }
        if canon_roots
            .iter()
            .any(|root| canon_target.starts_with(root))
        {
            return Ok(canon_target);
        }
        return Err(ServerError::PathSandboxViolation(format!(
            "resolved directory '{}' is outside all configured allowed roots",
            canon_target.display()
        )));
    }

    let mut last_err = None;
    for root in &canon_roots {
        match resolve_sandboxed_path(root, req_path) {
            Ok(canon_target) => {
                if !canon_target.is_dir() {
                    return Err(ServerError::BadRequest(format!(
                        "path '{}' is not a directory",
                        req_path.display()
                    )));
                }
                return Ok(canon_target);
            }
            Err(ServerError::PathSandboxViolation(msg)) => {
                return Err(ServerError::PathSandboxViolation(msg));
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        ServerError::NotFound(format!(
            "directory '{}' not found under any allowed root",
            req_path.display()
        ))
    }))
}
