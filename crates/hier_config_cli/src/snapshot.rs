//! Unified snapshot loader supporting snapshot directories (`configs/`),
//! flat config directories, and declarative scenario JSON files.

use std::fs;
use std::path::Path;
use std::time::Instant;

use hier_config_runtime::datasets::{
    LoadedDataset, load_config_dir, load_scenario_file, load_snapshot_dir,
};
use hier_config_topology::SnapshotFork;

use crate::error::{CliError, CliResult};

/// Loads a [`LoadedDataset`] from `path` (directory or scenario JSON file).
///
/// When `stats` is `true`, emits hydration and timing metrics to `stderr`.
///
/// # Errors
/// Returns [`CliError`] if `path` does not exist or fails to load.
pub fn load_dataset(path: &Path, eager: bool, stats: bool) -> CliResult<LoadedDataset> {
    if !path.exists() {
        return Err(CliError::operational(format!(
            "snapshot path does not exist: {}",
            path.display()
        )));
    }

    let start = Instant::now();
    let id = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot")
        .to_string();

    let dataset = if path.is_file() {
        load_scenario_file(path)?
    } else if path.join("configs").is_dir() {
        load_snapshot_dir(id, path)?
    } else {
        load_config_dir(id, path, None)?
    };

    if eager {
        let snap = dataset.snapshot()?;
        if stats {
            let mut ifaces = 0usize;
            let mut vrfs = 0usize;
            let mut vlans = 0usize;
            let mut vext_devices = 0usize;
            let mut residual_nodes = 0usize;
            let mut zone_rules = 0usize;
            let mut nat_rules = 0usize;
            for dev in snap.devices().values() {
                ifaces += dev.neutral.interfaces.len();
                vrfs += dev.neutral.vrfs.len();
                if let Some(sw) = dev.neutral.switching.as_deref() {
                    vlans += sw.vlans.len();
                }
                if let Some(sec) = dev.neutral.security.as_deref() {
                    zone_rules += sec.zone_policies.len();
                    nat_rules += sec.nat_rules.len();
                }
                if dev.vendor_ext.is_some() {
                    vext_devices += 1;
                }
                residual_nodes += dev.residual.len();
            }
            let pstats = snap.policy_memory_stats();
            let astats = snap.acl_memory_stats();
            eprintln!(
                "[mem-profile] devices={} ifaces={} vrfs={} vlans={} zone_rules={} nat_rules={} vext_devices={} residual_lines={} unique_acls={} unique_objgrps={} unique_svcgrps={} policy_mb={:.1}",
                snap.devices().len(),
                ifaces,
                vrfs,
                vlans,
                zone_rules,
                nat_rules,
                vext_devices,
                residual_nodes,
                astats.unique_acls,
                pstats.unique_object_groups,
                pstats.unique_service_groups,
                {
                    #[allow(clippy::cast_precision_loss)]
                    let mib = pstats.interned_policy_bytes as f64 / (1024.0 * 1024.0);
                    mib
                },
            );
        }
    }

    if stats {
        emit_stats(&dataset, start);
    }

    Ok(dataset)
}

/// Parses a [`SnapshotFork`] from either an inline JSON object (`{...}`) or a JSON file path.
///
/// # Errors
/// Returns [`CliError`] if the file cannot be read or JSON parsing fails.
pub fn load_fork_spec(spec: &str) -> CliResult<SnapshotFork> {
    let trimmed = spec.trim();
    let raw = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        fs::read_to_string(trimmed)?
    };
    let parsed: SnapshotFork = serde_json::from_str(&raw)?;
    Ok(parsed)
}

/// Emits unified hydration telemetry (`devices`, `hydrated`, `skipped`, `elapsed_ms`)
/// to `stderr` so callers can observe post-query demand-driven savings.
pub fn emit_stats(dataset: &LoadedDataset, start: Instant) {
    let lazy = dataset.lazy_stats();
    let net = dataset.network.stats();
    let total = dataset
        .device_count()
        .max(lazy.total_devices)
        .max(net.total_devices);
    let hydrated = lazy.hydrated_devices.max(net.hydrated_devices);
    let skipped = total.saturating_sub(hydrated);
    let sidecar = lazy.index_loaded_from_sidecar || net.index_loaded_from_sidecar;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[stats] devices={total} hydrated={hydrated} skipped={skipped} sidecar={sidecar} elapsed_ms={elapsed_ms:.2}",
    );
}
