//! Short `hcfg` alias binary delegating to `hier_config_cli::run_from_env`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    hier_config_cli::run_from_env()
}
