//! Vendor-neutral behavioral tests: control-plane convergence, residual
//! bundles, and provenance citations.

#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "behavioral_mods/citations_cov.rs"]
mod citations_cov;
#[path = "behavioral_mods/cp_conv/mod.rs"]
mod cp_conv;
#[path = "behavioral_mods/residual_bundle_cov.rs"]
mod residual_bundle_cov;
