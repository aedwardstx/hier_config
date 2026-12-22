//! Entrypoint for the `hier-config` (and `hcfg`) Pure-Rust CLI binaries.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    hier_config_cli::run_from_env()
}
