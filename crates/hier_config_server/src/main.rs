//! `hier-config-server` single-port REST/OpenAPI/SSE/SARIF/MCP binary entrypoint.

#![forbid(unsafe_code)]

use hier_config_server::{build_router, run_cli_binary};

#[tokio::main]
async fn main() {
    run_cli_binary("hier-config-server", build_router).await;
}
