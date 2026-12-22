//! Persistent `.hier_index` sidecar management (`index build`, `index verify`, `index inspect`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, UNIX_EPOCH};

use clap::{Args, Subcommand};
use hier_config_questions::LazySnapshot;
use hier_config_questions_core::discovery::InventorySpec;
use hier_config_questions_core::{
    DEFAULT_INDEX_FILENAME, HierIndexSidecar, IndexWritePolicy, blake3_file, cache_index_path,
    inventory_blake3_prefix,
};
use serde_json::json;

use crate::error::{CliError, CliResult};

/// Subcommands under `hier-config index`.
#[derive(Debug, Clone, Subcommand)]
pub enum IndexCommand {
    /// Build and atomically write an `HCIDX001` `.hier_index` sidecar for a snapshot directory.
    Build(IndexBuildArgs),
    /// Verify `.hier_index` integrity (`BLAKE3` trailer MAC, fingerprint, freshness, and optional full file hashes).
    Verify(IndexVerifyArgs),
    /// Inspect header metadata, CSR graph stats, and platform breakdown of a `.hier_index` file.
    Inspect(IndexInspectArgs),
}

/// Arguments for `hier-config index build`.
#[derive(Debug, Clone, Args)]
pub struct IndexBuildArgs {
    /// Snapshot or config directory to index.
    pub dir: PathBuf,
    /// Optional explicit output file path (defaults to `<scan_root>/.hier_index` or `--cache-dir`).
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,
    /// Optional external index cache directory (writes `<cache-dir>/<blake3>.hier_index`, keeping repo clean).
    #[arg(long = "cache-dir")]
    pub cache_dir: Option<PathBuf>,
    /// Optional `inventory.json` override file.
    #[arg(long = "inventory")]
    pub inventory: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Arguments for `hier-config index verify`.
#[derive(Debug, Clone, Args)]
pub struct IndexVerifyArgs {
    /// Snapshot or config directory to verify against.
    pub dir: PathBuf,
    /// Optional explicit `.hier_index` path (defaults to `<scan_root>/.hier_index`).
    #[arg(long = "index")]
    pub index: Option<PathBuf>,
    /// Re-hash every indexed config file with `BLAKE3` instead of trusting `(size, mtime)`.
    #[arg(long = "verify-hashes")]
    pub verify_hashes: bool,
    /// Optional `inventory.json` override file.
    #[arg(long = "inventory")]
    pub inventory: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Arguments for `hier-config index inspect`.
#[derive(Debug, Clone, Args)]
pub struct IndexInspectArgs {
    /// Path to a `.hier_index` file (or snapshot directory containing one).
    pub path: PathBuf,
    /// Emit machine-readable JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Dispatches `hier-config index <subcommand>`.
///
/// # Errors
/// Returns [`CliError`] on I/O, decode, or verification failure.
pub fn run_index(cmd: &IndexCommand) -> CliResult<()> {
    match cmd {
        IndexCommand::Build(args) => run_index_build(args),
        IndexCommand::Verify(args) => run_index_verify(args),
        IndexCommand::Inspect(args) => run_index_inspect(args),
    }
}

fn resolve_scan_dir(dir: &std::path::Path) -> CliResult<PathBuf> {
    let sub = dir.join("configs");
    let target = if sub.is_dir() { sub } else { dir.to_path_buf() };
    fs::canonicalize(&target).map_err(|err| {
        CliError::operational(format!(
            "failed to resolve directory '{}': {err}",
            target.display()
        ))
    })
}

fn load_effective_inventory(
    dir: &std::path::Path,
    scan_dir: &std::path::Path,
    explicit_path: Option<&std::path::Path>,
) -> CliResult<Option<InventorySpec>> {
    let explicit = match explicit_path {
        Some(p) => Some(
            InventorySpec::from_file(p).map_err(|err| CliError::operational(err.to_string()))?,
        ),
        None => None,
    };
    let parent_sidecar = if dir == scan_dir {
        None
    } else {
        InventorySpec::load_sidecar(dir)
    };
    let scan_sidecar = InventorySpec::load_sidecar(scan_dir);
    let merged = match (explicit, parent_sidecar) {
        (Some(e), Some(p)) => Some(e.with_fallback(p)),
        (Some(e), None) => Some(e),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };
    Ok(match (merged, scan_sidecar) {
        (Some(m), Some(s)) => Some(m.with_fallback(s)),
        (Some(m), None) => Some(m),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    })
}

fn run_index_build(args: &IndexBuildArgs) -> CliResult<()> {
    let start = Instant::now();
    let scan_dir = resolve_scan_dir(&args.dir)?;
    let inv = load_effective_inventory(&args.dir, &scan_dir, args.inventory.as_deref())?;
    let snap =
        LazySnapshot::from_dir_with_options(&args.dir, inv.as_ref(), IndexWritePolicy::ReadOnly)?;

    let out_path = if let Some(explicit) = &args.output {
        explicit.clone()
    } else if let Some(cache_dir) = &args.cache_dir {
        cache_index_path(cache_dir, &scan_dir)
    } else {
        scan_dir.join(DEFAULT_INDEX_FILENAME)
    };

    let sidecar = snap.write_index_sidecar(&out_path)?;
    let bytes_len = fs::metadata(&out_path).map_or(0, |m| m.len());
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "path": out_path.display().to_string(),
                "schema_version": sidecar.schema_version,
                "devices": sidecar.devices.len(),
                "underlay_edges": sidecar.underlay_csr_neighbors.len() / 2,
                "full_edges": sidecar.full_csr_neighbors.len() / 2,
                "cohort_edges": sidecar.cohort_edges.len(),
                "bytes": bytes_len,
                "elapsed_ms": elapsed_ms,
            }))?
        );
    } else {
        println!(
            "Built {} ({} devices, {} bytes, {:.2} ms)",
            out_path.display(),
            sidecar.devices.len(),
            bytes_len,
            elapsed_ms
        );
    }
    Ok(())
}

fn run_index_verify(args: &IndexVerifyArgs) -> CliResult<()> {
    let start = Instant::now();
    let scan_dir = resolve_scan_dir(&args.dir)?;
    let inv = load_effective_inventory(&args.dir, &scan_dir, args.inventory.as_deref())?;
    let index_path = args
        .index
        .clone()
        .unwrap_or_else(|| scan_dir.join(DEFAULT_INDEX_FILENAME));

    let expected_inv_prefix = inventory_blake3_prefix(inv.as_ref());
    let sidecar = HierIndexSidecar::read_from_file(&index_path, expected_inv_prefix)
        .map_err(|err| CliError::verification(format!("index verification failed: {err}")))?;

    let mut stale_files = Vec::new();
    let mut missing_files = Vec::new();
    for rec in &sidecar.devices {
        let abs = scan_dir.join(&rec.rel_path);
        let Ok(meta) = fs::metadata(&abs) else {
            missing_files.push(rec.rel_path.clone());
            continue;
        };
        let (secs, nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        let stat_changed =
            meta.len() != rec.byte_len || secs != rec.mtime_secs || nanos != rec.mtime_nanos;
        if args.verify_hashes || stat_changed {
            match blake3_file(&abs) {
                Ok(digest) if digest == rec.raw_blake3 => {}
                _ => stale_files.push(rec.rel_path.clone()),
            }
        }
    }

    let ok = missing_files.is_empty() && stale_files.is_empty();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": ok,
                "path": index_path.display().to_string(),
                "devices": sidecar.devices.len(),
                "missing_files": missing_files,
                "stale_files": stale_files,
                "verified_hashes": args.verify_hashes,
                "elapsed_ms": elapsed_ms,
            }))?
        );
    } else if ok {
        println!(
            "OK: {} ({} devices verified in {:.2} ms)",
            index_path.display(),
            sidecar.devices.len(),
            elapsed_ms
        );
    } else {
        println!(
            "STALE: {} ({} missing, {} modified)",
            index_path.display(),
            missing_files.len(),
            stale_files.len()
        );
    }

    if !ok {
        return Err(CliError::verification(format!(
            "index '{}' is stale ({} missing, {} modified)",
            index_path.display(),
            missing_files.len(),
            stale_files.len()
        )));
    }
    Ok(())
}

fn run_index_inspect(args: &IndexInspectArgs) -> CliResult<()> {
    let path = if args.path.is_dir() {
        let configs = args.path.join("configs").join(DEFAULT_INDEX_FILENAME);
        if configs.is_file() {
            configs
        } else {
            args.path.join(DEFAULT_INDEX_FILENAME)
        }
    } else {
        args.path.clone()
    };

    let bytes = fs::read(&path).map_err(|err| {
        CliError::operational(format!("failed to read '{}': {err}", path.display()))
    })?;
    let sidecar = HierIndexSidecar::from_bytes(&bytes).map_err(|err| {
        CliError::operational(format!("failed to decode '{}': {err}", path.display()))
    })?;

    let mut by_platform: BTreeMap<String, usize> = BTreeMap::new();
    for rec in &sidecar.devices {
        *by_platform
            .entry(rec.kind.platform_label().to_string())
            .or_insert(0) += 1;
    }

    let git_head = if sidecar.git_head_oid == [0_u8; 20] {
        None
    } else {
        let mut hex = String::with_capacity(40);
        for b in sidecar.git_head_oid {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Some(hex)
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "path": path.display().to_string(),
                "magic": "HCIDX001",
                "schema_version": sidecar.schema_version,
                "devices": sidecar.devices.len(),
                "git_head_oid": git_head,
                "underlay_edges": sidecar.underlay_csr_neighbors.len() / 2,
                "full_edges": sidecar.full_csr_neighbors.len() / 2,
                "cohort_edges": sidecar.cohort_edges.len(),
                "bytes": bytes.len(),
                "platforms": by_platform,
            }))?
        );
    } else {
        println!("Index:          {}", path.display());
        println!("Schema Version: HCIDX001 (v{})", sidecar.schema_version);
        println!("Devices:        {}", sidecar.devices.len());
        println!("Size:           {} bytes", bytes.len());
        if let Some(oid) = git_head {
            println!("Git HEAD:       {oid}");
        }
        println!(
            "CSR Edges:      underlay={}, full={}, cohorts={}",
            sidecar.underlay_csr_neighbors.len() / 2,
            sidecar.full_csr_neighbors.len() / 2,
            sidecar.cohort_edges.len()
        );
        for (plat, count) in by_platform {
            println!("  {plat}: {count}");
        }
    }
    Ok(())
}
