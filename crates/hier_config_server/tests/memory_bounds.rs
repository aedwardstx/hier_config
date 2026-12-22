//! Synthetic memory-bound regression tests for `hier_config_server`.
//!
//! Verifies:
//! 1. `LoadedDataset::device_graph_summaries` is strictly LRU-bounded at
//!    `MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET` (512) and cleared by `trim_caches()`.
//! 2. `SnapshotRegistry::scoped_topology_cache` is tightened to
//!    `MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES` (2) and reports exact device/byte telemetry.
//! 3. Switching datasets automatically trims heavy derived caches on inactive datasets
//!    while keeping them registered and queryable on demand.
//! 4. Directory-backed datasets do not duplicate a 256 MiB `Network` cache alongside
//!    their primary `LazySnapshot` cache, and honor `with_hydrated_cache_max_bytes`.
//! 5. Ephemeral streaming scans leave zero residual `snapshot_cache` / `live_dataplanes`
//!    and do not bloat `device_graph_summaries`.

#![forbid(unsafe_code)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use hier_config_server::datasets::{
    MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET, SECONDARY_NETWORK_CACHE_MAX_BYTES,
};
use hier_config_server::{
    ApplicationService, MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES, Principal, SnapshotRegistry,
    load_config_dir_with_inventory,
};
use hier_config_viz::{GraphOptions, Lens};

fn write_synthetic_fleet(root: &std::path::Path, prefix: &str, count: usize) {
    fs::create_dir_all(root).expect("mkdir fleet root");
    for i in 0..count {
        let pod = i / 25;
        let name = format!("{prefix}-pod{pod:02}-dev-{i:04}");
        let oct2 = (i / 256) % 250 + 1;
        let oct3 = i % 254 + 1;
        let cfg = format!(
            "hostname {name}\n\
             interface Loopback0\n\
              ip address 10.{oct2}.{oct3}.1 255.255.255.255\n\
             interface Ethernet1\n\
              ip address 172.16.{oct2}.{oct3} 255.255.255.252\n"
        );
        fs::write(root.join(format!("{name}.cfg")), cfg).expect("write synthetic cfg");
    }
}

#[test]
fn device_graph_summaries_bounded_lru_and_cleared_by_trim() {
    assert_eq!(MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET, 512);
    let tmp = tempfile::tempdir().expect("tempdir");
    let count = MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET + 88;
    write_synthetic_fleet(tmp.path(), "syn", count);

    let ds = load_config_dir_with_inventory("syn600", tmp.path(), None, None)
        .expect("load synthetic 600-device fleet");
    assert_eq!(ds.device_count(), count);
    assert_eq!(ds.cached_summary_count(), 0);

    // Hydrate all 600 devices sequentially: summary cache must never exceed 512!
    for name in ds.device_names() {
        let _ = ds
            .hydrate_single_device_arc(&name)
            .expect("hydrate synthetic device");
        assert!(
            ds.cached_summary_count() <= MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET,
            "device_graph_summaries exceeded bound {}: got {}",
            MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET,
            ds.cached_summary_count()
        );
    }
    assert_eq!(
        ds.cached_summary_count(),
        MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET
    );
    // Secondary Network cache must remain 0 bytes when primary LazySnapshot handles hydration.
    assert_eq!(ds.network_hydrated_cache_bytes(), 0);

    // trim_caches() must clear device_graph_summaries as well as hydrated devices and skeleton.
    let _ = ds.routing_skeleton();
    assert!(ds.has_routing_skeleton());
    let dropped = ds.trim_caches();
    assert!(dropped >= MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET);
    assert_eq!(ds.cached_summary_count(), 0);
    assert_eq!(ds.hydrated_device_cache_len(), 0);
    assert!(!ds.has_routing_skeleton());
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn scoped_topology_cache_tightened_and_dataset_switch_trims_inactive_caches() {
    assert_eq!(MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES, 2);
    let tmp_a = tempfile::tempdir().expect("tempdir A");
    let tmp_b = tempfile::tempdir().expect("tempdir B");
    write_synthetic_fleet(tmp_a.path(), "sitea", 150);
    write_synthetic_fleet(tmp_b.path(), "siteb", 150);

    let custom_budget = 16 * 1024 * 1024;
    let reg = Arc::new(
        SnapshotRegistry::new(None, None)
            .with_allowed_roots(vec![tmp_a.path().to_path_buf(), tmp_b.path().to_path_buf()])
            .with_hydrated_cache_max_bytes(custom_budget),
    );
    let svc = ApplicationService::new(Arc::clone(&reg));
    let admin = Principal::local_default(false);

    // 1. Load dataset A via load_directory (must honor registry's custom hydrated cache budget).
    let ds_a = reg
        .load_directory(
            &tmp_a.path().display().to_string(),
            Some("ds-a".to_string()),
            Some("Dataset A".to_string()),
        )
        .expect("load ds-a");
    assert_eq!(ds_a.lazy_stats().hydrated_cache_max_bytes, custom_budget);

    // Populate > MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES unique scopes + routing skeleton on ds-a.
    let _ = ds_a.routing_skeleton();
    for pod in 0..4_usize {
        let opts = GraphOptions {
            lens: Lens::L3Routing,
            node_regex: Some(format!("^sitea-pod{pod:02}-dev-")),
            ..GraphOptions::default()
        };
        let _ = svc
            .get_graph(&admin, "ds-a", &opts)
            .expect("graph ds-a pod");
    }

    let diag_a = reg.memory_diagnostics();
    assert_eq!(
        diag_a.caches.scoped_topology_cache,
        MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES
    );
    assert!(diag_a.caches.scoped_topology_devices > 0);
    assert!(diag_a.caches.scoped_topology_cache_bytes > 0);
    assert_eq!(diag_a.caches.routing_skeletons, 1);
    assert_eq!(diag_a.caches.network_hydrated_cache_bytes, 0);
    assert_eq!(
        diag_a.limits.device_graph_summaries_per_dataset,
        MAX_DEVICE_GRAPH_SUMMARIES_PER_DATASET
    );
    assert_eq!(
        diag_a.limits.secondary_network_cache_max_bytes,
        custom_budget.min(SECONDARY_NETWORK_CACHE_MAX_BYTES)
    );
    assert!(diag_a.caches.hydrated_devices > 0);

    // 2. Switch to dataset B via load_directory: ds-a's heavy caches must be trimmed automatically!
    let _ds_b = reg
        .load_directory(
            &tmp_b.path().display().to_string(),
            Some("ds-b".to_string()),
            Some("Dataset B".to_string()),
        )
        .expect("load ds-b");

    let diag_after_switch = reg.memory_diagnostics();
    assert_eq!(diag_after_switch.caches.snapshots, 2);
    assert_eq!(
        ds_a.hydrated_device_cache_len(),
        0,
        "inactive dataset A hydrated cache must be trimmed on switch"
    );
    assert_eq!(
        ds_a.cached_summary_count(),
        0,
        "inactive dataset A summary cache must be trimmed on switch"
    );
    assert!(
        !ds_a.has_routing_skeleton(),
        "inactive dataset A routing skeleton must be dropped on switch"
    );
    assert_eq!(
        diag_after_switch.caches.scoped_topology_cache, 0,
        "inactive dataset A scoped_topology_cache entries must be evicted on switch"
    );

    // Dataset A remains registered and queryable on demand after trimming.
    let dev = ds_a
        .hydrate_single_device_arc("sitea-pod00-dev-0000")
        .expect("inactive dataset A still queryable on demand");
    assert!(!dev.neutral.interfaces.is_empty());
}

#[test]
fn ephemeral_streaming_scan_leaves_zero_cache_growth() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_synthetic_fleet(tmp.path(), "stream", 160);

    let ds = load_config_dir_with_inventory("stream160", tmp.path(), None, None)
        .expect("load stream160");
    assert!(ds.is_large_lazy_fleet());

    let names = ds.device_names();
    let cancel = AtomicBool::new(false);
    let mut seen = 0usize;
    ds.stream_ephemeral_batches(&names, 32, &cancel, |snap, count| {
        seen += count;
        assert!(!snap.devices().is_empty());
    });
    assert_eq!(seen, 160);
    assert_eq!(ds.hydrated_device_cache_len(), 0);
    assert_eq!(ds.cached_summary_count(), 0);
    assert!(!ds.has_cached_snapshot());
    assert!(!ds.has_live_dataplane());
}
