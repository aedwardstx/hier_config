//! Consolidated integration test harness for `hier_config_topology`.

#![forbid(unsafe_code)]

mod advanced_topology;
mod bf_w2_l2_topo_issues;
mod common;
mod fact_bundle_and_l2_scoping;
mod incremental_topology_delta;
mod l2_boundaries;
mod l2_qinq_stp_mlag_soundness;
mod l3_fhrp_link_local_soundness;
mod snapshot_fork;
mod stp_pruning;
mod topology;
