//! `hier-config-ui` single-port Axum + Leptos SSR + REST + MCP binary entrypoint.

#![forbid(unsafe_code)]

use clap::Parser;
use hier_config_server::{Principal, ServerCli, ServerCommand, run_mcp_stdio, validate_bind_addr};
use hier_config_ui::build_app_router;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = ServerCli::parse();
    if let Some(out_path) = &cli.build_inventory {
        match cli.run_build_inventory(out_path) {
            Ok(summary) => {
                tracing::info!(
                    out = %out_path.display(),
                    total_devices = summary.total_devices,
                    trial_load_count = summary.trial_load_count,
                    platforms = ?summary.platform_counts,
                    "built device inventory"
                );
                return;
            }
            Err(err) => {
                tracing::error!("--build-inventory failed: {err}");
                std::process::exit(1);
            }
        }
    }
    let state = match cli.build_app_state() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!("startup failed: {err}");
            std::process::exit(1);
        }
    };

    match cli.command.unwrap_or(ServerCommand::Serve) {
        ServerCommand::McpStdio => {
            let principal = Principal::local_default(state.auth.read_only);
            if let Err(err) = run_mcp_stdio(&state, &principal) {
                tracing::error!("mcp-stdio failed: {err}");
                std::process::exit(1);
            }
        }
        ServerCommand::Serve => {
            if let Err(err) = validate_bind_addr(cli.bind, &state.auth) {
                tracing::error!("{err}");
                std::process::exit(1);
            }
            if state.diagnostics.is_enabled() {
                if let Some(path) = state.diagnostics.log_path() {
                    tracing::info!(
                        diag_log = %path.display(),
                        slow_request_ms = state.diagnostics.slow_request_ms(),
                        "diagnostics capture enabled — sanitized JSONL log: {}",
                        path.display()
                    );
                    eprintln!(
                        "[diag-mode] Capturing sanitized diagnostics JSONL -> {}",
                        path.display()
                    );
                } else {
                    tracing::info!(
                        slow_request_ms = state.diagnostics.slow_request_ms(),
                        "diagnostics capture enabled (in-memory ring buffer)"
                    );
                }
            }
            let app = build_app_router(state);
            let listener = match tokio::net::TcpListener::bind(cli.bind).await {
                Ok(l) => l,
                Err(err) => {
                    tracing::error!("failed to bind {}: {err}", cli.bind);
                    std::process::exit(1);
                }
            };
            tracing::info!("hier-config-ui listening on http://{}", cli.bind);
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!("server error: {err}");
                std::process::exit(1);
            }
        }
    }
}
