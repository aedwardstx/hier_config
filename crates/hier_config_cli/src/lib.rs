//! Pure-Rust standalone CLI crate for `hier_config` v4 (`hier-config` / `hcfg`).

#![forbid(unsafe_code)]

pub mod cli;
pub mod cmd_audit;
pub mod cmd_completions;
pub mod cmd_core;
pub mod cmd_credentials;
pub mod cmd_dataplane;
pub mod cmd_index;
pub mod cmd_model;
pub mod cmd_query;
pub mod cmd_residuals;
pub mod cmd_scenario;
#[cfg(feature = "server")]
pub mod cmd_server;
pub mod commands;
pub mod error;
pub mod output;
pub mod snapshot;
pub mod table_ops;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, dispatch};
use crate::error::CliExitCode;

/// Parses process arguments from `std::env::args_os`, dispatches the selected
/// subcommand, and returns the deterministic CI [`ExitCode`].
pub fn run_from_env() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let code = if err.use_stderr() {
                CliExitCode::OperationalError.into_exit_code()
            } else {
                CliExitCode::Success.into_exit_code()
            };
            let _ = err.print();
            return code;
        }
    };

    match dispatch(&cli) {
        Ok(()) => CliExitCode::Success.into_exit_code(),
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("error: {}", err.message);
            }
            err.exit_code.into_exit_code()
        }
    }
}
