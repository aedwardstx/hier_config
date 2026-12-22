//! `hier-config-ui` single-port Axum + Leptos SSR + REST + MCP binary entrypoint.

#![forbid(unsafe_code)]

use hier_config_server::run_cli_binary;
use hier_config_ui::build_app_router;

#[tokio::main]
async fn main() {
    run_cli_binary("hier-config-ui", build_app_router).await;
}
