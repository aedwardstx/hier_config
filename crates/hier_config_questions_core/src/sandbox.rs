//! Canonicalized path sandboxing, symlink-escape containment, cycle tracking,
//! and config file size limits (`I-10`).
//!
//! All directory discovery, file-backed hydration, and `.hier_index` path
//! resolution flows pass through this module so intra-repo symlinks can never
//! escape the configured root, cyclic symlinks (`ln -s .. loop`) terminate
//! deterministically, and oversized files are rejected before reading into RAM.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::questions::QuestionError;

/// Maximum permitted size in bytes for any single device configuration file (`16 MiB`).
pub const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum directory recursion depth permitted during config discovery.
pub const MAX_SCAN_DEPTH: usize = 12;

/// Error returned when a path violates sandbox boundaries, exceeds size limits,
/// or cannot be resolved on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// Path attempted traversal (`..`), absolute escape, NUL byte injection, or
    /// symlink escape outside the canonical sandbox root.
    PathSandboxViolation(String),
    /// Target path or sandbox root does not exist on disk.
    NotFound(String),
    /// Caller supplied an invalid or non-directory path argument.
    BadRequest(String),
    /// File exceeded [`MAX_CONFIG_FILE_BYTES`] or a caller-supplied size cap.
    FileTooLarge {
        /// Path of the oversized file.
        path: PathBuf,
        /// Observed size on disk in bytes.
        size: u64,
        /// Configured maximum size in bytes.
        limit: u64,
    },
    /// Underlying filesystem or parse failure.
    Io(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathSandboxViolation(msg) => write!(f, "path sandbox violation: {msg}"),
            Self::NotFound(msg) => write!(f, "path not found: {msg}"),
            Self::BadRequest(msg) => write!(f, "invalid path request: {msg}"),
            Self::FileTooLarge { path, size, limit } => write!(
                f,
                "file '{}' ({size} bytes) exceeds maximum permitted size ({limit} bytes)",
                path.display()
            ),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl Error for SandboxError {}

impl From<SandboxError> for QuestionError {
    fn from(err: SandboxError) -> Self {
        Self::InvalidParameter(err.to_string())
    }
}

/// Returns `true` if `path` contains an embedded NUL byte.
#[must_use]
fn path_contains_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

/// Validates that `relative` is a safe, non-empty relative path without `..`,
/// root/prefix components, or embedded NUL bytes.
///
/// # Errors
///
/// Returns [`SandboxError::PathSandboxViolation`] if any forbidden component
/// or NUL byte is present, or [`SandboxError::BadRequest`] if `relative` is empty.
pub fn validate_relative_path(relative: &Path) -> Result<(), SandboxError> {
    if relative.as_os_str().is_empty() {
        return Err(SandboxError::BadRequest(
            "relative path must not be empty".to_string(),
        ));
    }
    if path_contains_nul(relative) {
        return Err(SandboxError::PathSandboxViolation(
            "NUL byte in path is not permitted".to_string(),
        ));
    }
    if relative.is_absolute() {
        return Err(SandboxError::PathSandboxViolation(format!(
            "absolute path '{}' is not permitted inside sandbox",
            relative.display()
        )));
    }
    for component in relative.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(SandboxError::PathSandboxViolation(format!(
                "path traversal component in '{}' is not permitted",
                relative.display()
            )));
        }
    }
    Ok(())
}

/// Resolves `relative` strictly inside `root`, rejecting absolute paths,
/// parent-directory (`..`) components, NUL bytes, and symlink escapes outside
/// canonical `root`.
///
/// # Errors
///
/// Returns [`SandboxError::PathSandboxViolation`] if `relative` escapes `root`,
/// [`SandboxError::BadRequest`] if `relative` is empty, or
/// [`SandboxError::NotFound`] if `root` or the target path does not exist.
pub fn resolve_sandboxed_path(root: &Path, relative: &Path) -> Result<PathBuf, SandboxError> {
    validate_relative_path(relative)?;

    let canon_root = fs::canonicalize(root).map_err(|err| {
        SandboxError::NotFound(format!(
            "sandbox root '{}' cannot be resolved: {err}",
            root.display()
        ))
    })?;
    let joined = canon_root.join(relative);
    let canon_target = fs::canonicalize(&joined).map_err(|err| {
        SandboxError::NotFound(format!(
            "path '{}' not found under sandbox: {err}",
            relative.display()
        ))
    })?;

    if !canon_target.starts_with(&canon_root) {
        return Err(SandboxError::PathSandboxViolation(format!(
            "resolved path '{}' escapes sandbox root '{}'",
            canon_target.display(),
            canon_root.display()
        )));
    }

    Ok(canon_target)
}

/// Resolves a user-requested directory path against an explicit allowlist of root directories.
///
/// Rejects parent-directory (`..`) components and NUL bytes in the raw path and
/// ensures the canonicalized target directory lies within at least one
/// canonicalized root in `allowed_roots`.
///
/// # Errors
///
/// Returns [`SandboxError::PathSandboxViolation`] if no roots are configured,
/// `..`/NUL is present, or the canonical target escapes all allowed roots;
/// [`SandboxError::BadRequest`] if the path is empty or not a directory; or
/// [`SandboxError::NotFound`] if the target directory does not exist.
pub fn resolve_allowed_directory(
    allowed_roots: &[PathBuf],
    requested: &str,
) -> Result<PathBuf, SandboxError> {
    if requested.contains('\0') {
        return Err(SandboxError::PathSandboxViolation(
            "NUL byte in directory path is not permitted".to_string(),
        ));
    }
    let trimmed = requested.trim();
    if trimmed.is_empty() {
        return Err(SandboxError::BadRequest(
            "directory path must not be empty".to_string(),
        ));
    }
    if allowed_roots.is_empty() {
        return Err(SandboxError::PathSandboxViolation(
            "no allowed directory roots configured (--allow-root, --repos-dir, or --config-dir)"
                .to_string(),
        ));
    }

    let req_path = Path::new(trimmed);
    for component in req_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SandboxError::PathSandboxViolation(format!(
                "path traversal component '..' in '{}' is not permitted",
                req_path.display()
            )));
        }
    }

    let canon_roots: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return Err(SandboxError::PathSandboxViolation(
            "no configured allowed directory roots exist on disk".to_string(),
        ));
    }

    let ensure_dir = |canon_target: PathBuf| -> Result<PathBuf, SandboxError> {
        if !canon_target.is_dir() {
            return Err(SandboxError::BadRequest(format!(
                "path '{}' is not a directory",
                req_path.display()
            )));
        }
        Ok(canon_target)
    };

    if req_path.is_absolute() {
        let canon_target = ensure_dir(fs::canonicalize(req_path).map_err(|err| {
            SandboxError::NotFound(format!(
                "directory '{}' not found: {err}",
                req_path.display()
            ))
        })?)?;
        if canon_roots
            .iter()
            .any(|root| canon_target.starts_with(root))
        {
            return Ok(canon_target);
        }
        return Err(SandboxError::PathSandboxViolation(format!(
            "resolved directory '{}' is outside all configured allowed roots",
            canon_target.display()
        )));
    }

    let mut last_err = None;
    for root in &canon_roots {
        match resolve_sandboxed_path(root, req_path) {
            Ok(canon_target) => return ensure_dir(canon_target),
            Err(SandboxError::PathSandboxViolation(msg)) => {
                return Err(SandboxError::PathSandboxViolation(msg));
            }
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        SandboxError::NotFound(format!(
            "directory '{}' not found under any allowed root",
            req_path.display()
        ))
    }))
}

/// Verifies that `entry_path` remains inside `canon_root`.
///
/// When `is_symlink` is `true`, `entry_path` is canonicalized and checked with
/// `canon_target.starts_with(canon_root)`. Regular entries inside an already
/// canonicalized `canon_root` still verify lexical prefix membership without
/// incurring redundant `realpath` syscalls.
///
/// # Errors
///
/// Returns [`SandboxError::PathSandboxViolation`] if the target escapes
/// `canon_root` or [`SandboxError::NotFound`] if the symlink target is dangling.
pub fn resolve_sandboxed_entry(
    canon_root: &Path,
    entry_path: &Path,
    is_symlink: bool,
) -> Result<PathBuf, SandboxError> {
    if path_contains_nul(entry_path) {
        return Err(SandboxError::PathSandboxViolation(
            "NUL byte in entry path is not permitted".to_string(),
        ));
    }
    if is_symlink {
        let canon_target = fs::canonicalize(entry_path).map_err(|err| {
            SandboxError::NotFound(format!(
                "symlink target '{}' cannot be resolved: {err}",
                entry_path.display()
            ))
        })?;
        if !canon_target.starts_with(canon_root) {
            return Err(SandboxError::PathSandboxViolation(format!(
                "symlink '{}' resolves to '{}' outside sandbox root '{}'",
                entry_path.display(),
                canon_target.display(),
                canon_root.display()
            )));
        }
        Ok(canon_target)
    } else if entry_path.starts_with(canon_root) {
        Ok(entry_path.to_path_buf())
    } else {
        let canon_target = fs::canonicalize(entry_path).map_err(|err| {
            SandboxError::NotFound(format!(
                "path '{}' cannot be resolved: {err}",
                entry_path.display()
            ))
        })?;
        if !canon_target.starts_with(canon_root) {
            return Err(SandboxError::PathSandboxViolation(format!(
                "resolved path '{}' escapes sandbox root '{}'",
                canon_target.display(),
                canon_root.display()
            )));
        }
        Ok(canon_target)
    }
}

/// Checks that `path` is a regular file whose byte length does not exceed `max_bytes`.
///
/// # Errors
///
/// Returns [`SandboxError::FileTooLarge`] when `meta.len() > max_bytes`,
/// [`SandboxError::BadRequest`] when `path` is not a file, or
/// [`SandboxError::NotFound`] when metadata cannot be read.
pub fn check_file_size_limit(path: &Path, max_bytes: u64) -> Result<u64, SandboxError> {
    let meta = fs::metadata(path).map_err(|err| {
        SandboxError::NotFound(format!("cannot stat file '{}': {err}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(SandboxError::BadRequest(format!(
            "path '{}' is not a regular file",
            path.display()
        )));
    }
    let size = meta.len();
    if size > max_bytes {
        return Err(SandboxError::FileTooLarge {
            path: path.to_path_buf(),
            size,
            limit: max_bytes,
        });
    }
    Ok(size)
}

/// Reads a file into a UTF-8 `String` after verifying that its canonical path
/// remains inside `canon_root` and its size does not exceed `max_bytes`.
///
/// # Errors
///
/// Returns [`SandboxError::PathSandboxViolation`] on symlink escape,
/// [`SandboxError::FileTooLarge`] if the file exceeds `max_bytes`,
/// [`SandboxError::NotFound`] if the file does not exist, or
/// [`SandboxError::Io`] if reading fails.
pub fn read_sandboxed_file_to_string(
    canon_root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<String, SandboxError> {
    let canon_target = fs::canonicalize(path).map_err(|err| {
        SandboxError::NotFound(format!("cannot resolve file '{}': {err}", path.display()))
    })?;
    if !canon_target.starts_with(canon_root) {
        return Err(SandboxError::PathSandboxViolation(format!(
            "file '{}' resolves to '{}' outside sandbox root '{}'",
            path.display(),
            canon_target.display(),
            canon_root.display()
        )));
    }
    check_file_size_limit(&canon_target, max_bytes)?;
    fs::read_to_string(&canon_target).map_err(|err| {
        SandboxError::Io(format!(
            "failed to read '{}': {err}",
            canon_target.display()
        ))
    })
}

/// Cycle-tracking visited directory set used during recursive directory walks.
///
/// Records both canonical [`PathBuf`]s and, on Unix, `(st_dev, st_ino)` device/inode
/// pairs so cyclic symlinks (`ln -s .. loop`) and duplicate directory aliases are
/// detected in `O(log n)` without infinite traversal.
#[derive(Debug, Default, Clone)]
pub struct DirCycleTracker {
    visited_paths: BTreeSet<PathBuf>,
    #[cfg(unix)]
    visited_inodes: BTreeSet<(u64, u64)>,
}

impl DirCycleTracker {
    /// Creates an empty [`DirCycleTracker`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            visited_paths: BTreeSet::new(),
            #[cfg(unix)]
            visited_inodes: BTreeSet::new(),
        }
    }

    /// Attempts to mark `canon_dir` as visited.
    ///
    /// Returns `true` if `canon_dir` has not been visited yet (safe to recurse),
    /// or `false` if this canonical directory or `(dev, ino)` has already been
    /// entered (cycle or duplicate alias detected).
    pub fn try_visit(&mut self, canon_dir: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = fs::metadata(canon_dir) {
                let key = (meta.dev(), meta.ino());
                if !self.visited_inodes.insert(key) {
                    return false;
                }
            }
        }
        self.visited_paths.insert(canon_dir.to_path_buf())
    }

    /// Returns the number of unique directories visited so far.
    #[must_use]
    pub fn visited_count(&self) -> usize {
        self.visited_paths.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct SandboxTempDir {
        path: PathBuf,
    }

    impl SandboxTempDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("hc_sandbox_test_{tag}_{}_{id}", std::process::id()));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for SandboxTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn resolve_sandboxed_path_accepts_nested_and_rejects_traversal() {
        let root = SandboxTempDir::new("basic");
        let sub = root.path.join("configs");
        fs::create_dir_all(&sub).expect("create configs");
        let cfg = sub.join("r1.cfg");
        fs::write(&cfg, "hostname r1\n").expect("write r1");

        let resolved =
            resolve_sandboxed_path(&root.path, Path::new("configs/r1.cfg")).expect("valid");
        assert_eq!(resolved, fs::canonicalize(&cfg).expect("canon"));

        assert!(matches!(
            resolve_sandboxed_path(&root.path, Path::new("../outside.cfg")),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_sandboxed_path(&root.path, Path::new("/etc/hosts")),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_sandboxed_path(&root.path, Path::new("configs/r1\0.cfg")),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_sandboxed_path(&root.path, Path::new("")),
            Err(SandboxError::BadRequest(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_sandboxed_path_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = SandboxTempDir::new("escape_root");
        let outside = SandboxTempDir::new("escape_outside");
        let secret = outside.path.join("secret.cfg");
        fs::write(&secret, "secret\n").expect("write secret");

        let configs = root.path.join("configs");
        fs::create_dir_all(&configs).expect("create configs");
        let evil = configs.join("evil.cfg");
        symlink(&secret, &evil).expect("create escape symlink");

        let err = resolve_sandboxed_path(&root.path, Path::new("configs/evil.cfg"))
            .expect_err("escape symlink must fail");
        assert!(matches!(err, SandboxError::PathSandboxViolation(_)));

        let canon_root = fs::canonicalize(&root.path).expect("canon root");
        let entry_err = resolve_sandboxed_entry(&canon_root, &evil, true)
            .expect_err("resolve_sandboxed_entry must reject escape symlink");
        assert!(matches!(entry_err, SandboxError::PathSandboxViolation(_)));

        let read_err = read_sandboxed_file_to_string(&canon_root, &evil, MAX_CONFIG_FILE_BYTES)
            .expect_err("read_sandboxed_file_to_string must reject escape symlink");
        assert!(matches!(read_err, SandboxError::PathSandboxViolation(_)));
    }

    #[cfg(unix)]
    #[test]
    fn dir_cycle_tracker_detects_cyclic_symlink_loop() {
        use std::os::unix::fs::symlink;

        let root = SandboxTempDir::new("cycle");
        let sub = root.path.join("site_a");
        fs::create_dir_all(&sub).expect("create site_a");
        let loop_link = sub.join("loop");
        symlink(&root.path, &loop_link).expect("create cyclic symlink");

        let canon_root = fs::canonicalize(&root.path).expect("canon root");
        let canon_sub = fs::canonicalize(&sub).expect("canon sub");
        let canon_loop = fs::canonicalize(&loop_link).expect("canon loop");

        let mut tracker = DirCycleTracker::new();
        assert!(tracker.try_visit(&canon_root));
        assert!(tracker.try_visit(&canon_sub));
        assert!(
            !tracker.try_visit(&canon_loop),
            "cyclic symlink back to root must be rejected"
        );
        assert_eq!(tracker.visited_count(), 2);
    }

    #[test]
    fn file_size_limit_rejects_oversized_config() {
        let root = SandboxTempDir::new("oversized");
        let big = root.path.join("huge.cfg");
        let file = fs::File::create(&big).expect("create huge");
        file.set_len(MAX_CONFIG_FILE_BYTES + 1)
            .expect("set sparse length");
        drop(file);

        let err = check_file_size_limit(&big, MAX_CONFIG_FILE_BYTES)
            .expect_err("file > 16 MiB must be rejected");
        assert!(matches!(
            err,
            SandboxError::FileTooLarge {
                size,
                limit,
                ..
            } if size == MAX_CONFIG_FILE_BYTES + 1 && limit == MAX_CONFIG_FILE_BYTES
        ));

        let canon_root = fs::canonicalize(&root.path).expect("canon root");
        let read_err = read_sandboxed_file_to_string(&canon_root, &big, MAX_CONFIG_FILE_BYTES)
            .expect_err("read must reject oversized file");
        assert!(matches!(read_err, SandboxError::FileTooLarge { .. }));
    }

    #[test]
    fn resolve_allowed_directory_enforces_allowlist_and_relative_lookup() {
        let root = SandboxTempDir::new("allow_root");
        let outside = SandboxTempDir::new("allow_outside");
        let repo = root.path.join("dc1");
        fs::create_dir_all(&repo).expect("create dc1");

        let allowed = vec![root.path.clone()];
        let canon_repo = fs::canonicalize(&repo).expect("canon repo");

        assert_eq!(
            resolve_allowed_directory(&allowed, "dc1").expect("relative match"),
            canon_repo
        );
        assert_eq!(
            resolve_allowed_directory(&allowed, &repo.to_string_lossy()).expect("abs match"),
            canon_repo
        );
        assert!(matches!(
            resolve_allowed_directory(&allowed, &outside.path.to_string_lossy()),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_allowed_directory(&allowed, "../escape"),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_allowed_directory(&[], "dc1"),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_allowed_directory(&allowed, "   "),
            Err(SandboxError::BadRequest(_))
        ));
    }
}
