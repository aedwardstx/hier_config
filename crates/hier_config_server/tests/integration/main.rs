//! Consolidated integration test harness for `hier_config_server`.

#![forbid(unsafe_code)]
#![allow(clippy::assert_is_empty)]

mod common;
mod credentials_api;
mod diagnostics_capture;
mod differential_api;
mod graph_cache_and_etag;
mod inventory_and_detection;
mod memory_bounds;
mod phase2_dispatch_and_streaming;
mod reachability_and_scale;
mod residual_bundle_api;
mod server_integration;
mod streaming_fleet_scan_perf;
