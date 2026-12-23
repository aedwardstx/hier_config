//! Vendor-neutral behavioral tests: IR domains, topology synthesis, cloud
//! modeling, and topology gap coverage.

#![forbid(unsafe_code)]
#![allow(dead_code, clippy::assert_is_empty)]

#[path = "behavioral_mods/ir_topo_cloud.rs"]
mod ir_topo_cloud;
#[path = "behavioral_mods/topology_gaps_cov.rs"]
mod topology_gaps_cov;
