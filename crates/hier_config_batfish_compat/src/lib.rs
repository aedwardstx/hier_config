//! Batfish snapshot loader, declarative ref-test runner, and parity scoreboard
//! for `hier_config`.
//!
//! This crate ingests standard Batfish testrig directories (`configs/`,
//! `hosts/*.json`, `batfish/layer1_topology.json`), lowers device
//! configurations through [`hier_config_ir`], builds a
//! [`hier_config_topology::NetworkSnapshot`], and executes declarative Batfish
//! `questions/*.json` + `.ref` expected answers as well as canonical JSON spec
//! bundles exported by `scripts/extract_batfish_specs.py`.

#![forbid(unsafe_code)]

pub mod loader;
pub mod runner;

pub use loader::{
    BatfishSnapshotLoader, DEFAULT_MAX_SNAPSHOT_BYTES, DEFAULT_MAX_SNAPSHOT_FILES, LoadedSnapshot,
    SnapshotLoadConfig, SnapshotLoadError, detect_platform, parse_iptables_filter_table,
};
pub use runner::{
    BatfishRefTestRunner, BatfishSnapshotCache, CanonicalSpec, CanonicalSpecBundle, CaseResult,
    CaseStatus, ParityReport, ParitySummary, RefTestError, SpecAssertion,
};
