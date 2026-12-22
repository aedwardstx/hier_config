//! Embedded Studio HTTP server (`serve`) and stdio MCP server (`mcp`)
//! delegating directly to `hier_config_server`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use hier_config_server::{AuthModeArg, ServerCli, ServerCommand};

use crate::error::CliResult;

/// Arguments for `serve` (local HTTP REST/OpenAPI/Studio/MCP server).
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServeArgs {
    /// Declarative JSON server configuration file (`--config server.json`).
    #[arg(long = "config", env = "HIER_CONFIG_SERVER_CONFIG")]
    pub config: Option<PathBuf>,
    /// Listening address (`host:port`). Refuses non-loopback unless auth or `--allow-insecure-bind` is set.
    #[arg(
        long = "listen",
        visible_alias = "bind",
        default_value = "127.0.0.1:8080",
        env = "HIER_CONFIG_BIND"
    )]
    pub listen: SocketAddr,
    /// Preload one or more snapshot directories (`path` or `id=path`).
    #[arg(short = 's', long = "snapshot")]
    pub snapshots: Vec<String>,
    /// Preload one or more flat config directories.
    #[arg(long = "config-dir")]
    pub config_dirs: Vec<PathBuf>,
    /// Preload one or more declarative JSON scenario files.
    #[arg(long = "scenario")]
    pub scenario_files: Vec<PathBuf>,
    /// Directory containing self-contained example subdirectories.
    #[arg(long = "examples-dir", env = "HIER_CONFIG_EXAMPLES_DIR")]
    pub examples_dir: Option<PathBuf>,
    /// Directory containing declarative JSON scenarios.
    #[arg(long = "scenarios-dir", env = "HIER_CONFIG_SCENARIOS_DIR")]
    pub scenarios_dir: Option<PathBuf>,
    /// Repository root directories discovered lazily as `repo:<name>` snapshots.
    #[arg(long = "repos-dir", env = "HIER_CONFIG_REPOS_DIR")]
    pub repos_dirs: Vec<PathBuf>,
    /// Optional device inventory JSON file.
    #[arg(long = "inventory", env = "HIER_CONFIG_INVENTORY")]
    pub inventory: Option<PathBuf>,
    /// Authentication mode (`none`, `proxy-headers`, `bearer-token`).
    #[arg(long = "auth", value_enum, default_value_t = AuthModeArg::None, env = "HIER_CONFIG_AUTH")]
    pub auth: AuthModeArg,
    /// Bearer token entries formatted as `subject:capability:token` (repeatable).
    #[arg(long = "bearer-token")]
    pub bearer_tokens: Vec<String>,
    /// Global read-only mode (disables mutating REST routes and MCP write tools).
    #[arg(
        long = "read-only",
        default_value_t = false,
        env = "HIER_CONFIG_READ_ONLY"
    )]
    pub read_only: bool,
    /// Mount `POST /mcp` Streamable HTTP on the same router.
    #[arg(
        long = "enable-mcp",
        default_value_t = false,
        env = "HIER_CONFIG_ENABLE_MCP"
    )]
    pub enable_mcp: bool,
    /// Explicitly allow binding to non-loopback addresses when `auth=none`.
    #[arg(long = "allow-insecure-bind", default_value_t = false)]
    pub allow_insecure_bind: bool,
    /// Optional CORS `Access-Control-Allow-Origin` header value.
    #[arg(long = "cors-allow-origin")]
    pub cors_allow_origin: Option<String>,
    /// Enable structured diagnostics capture mode.
    #[arg(
        long = "diag-mode",
        default_value_t = false,
        env = "HIER_CONFIG_DIAG_MODE"
    )]
    pub diag_mode: bool,
    /// Custom append-only JSONL file path for diagnostics capture.
    #[arg(long = "diag-log", env = "HIER_CONFIG_DIAG_LOG")]
    pub diag_log: Option<PathBuf>,
}

impl ServeArgs {
    /// Converts [`ServeArgs`] into a [`hier_config_server::ServerCli`].
    #[must_use]
    pub fn to_server_cli(&self) -> ServerCli {
        ServerCli {
            command: Some(ServerCommand::Serve),
            config: self.config.clone(),
            bind: self.listen,
            snapshots: self.snapshots.clone(),
            examples_dir: self.examples_dir.clone(),
            scenarios_dir: self.scenarios_dir.clone(),
            scenario_files: self.scenario_files.clone(),
            config_dirs: self.config_dirs.clone(),
            repos_dirs: self.repos_dirs.clone(),
            allow_roots: Vec::new(),
            inventory: self.inventory.clone(),
            build_inventory: None,
            auth: self.auth,
            trust_proxy_headers: false,
            proxy_user_header: "X-Forwarded-User".to_string(),
            proxy_groups_header: "X-Forwarded-Groups".to_string(),
            bearer_tokens: self.bearer_tokens.clone(),
            read_only: self.read_only,
            enable_mcp: self.enable_mcp,
            allow_insecure_bind: self.allow_insecure_bind,
            cors_allow_origin: self.cors_allow_origin.clone(),
            diag_mode: self.diag_mode,
            diag_log: self.diag_log.clone(),
            index_cache_dir: None,
            hydrated_cache_mb: None,
            diag_slow_ms: hier_config_server::DEFAULT_SLOW_REQUEST_MS,
        }
    }
}

/// Arguments for `mcp` (Model Context Protocol server over `stdin`/`stdout`).
#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    /// Declarative JSON server configuration file (`--config server.json`).
    #[arg(long = "config", env = "HIER_CONFIG_SERVER_CONFIG")]
    pub config: Option<PathBuf>,
    /// Preload one or more snapshot directories (`path` or `id=path`).
    #[arg(short = 's', long = "snapshot")]
    pub snapshots: Vec<String>,
    /// Preload one or more flat config directories.
    #[arg(long = "config-dir")]
    pub config_dirs: Vec<PathBuf>,
    /// Preload one or more declarative JSON scenario files.
    #[arg(long = "scenario")]
    pub scenario_files: Vec<PathBuf>,
    /// Directory containing self-contained example subdirectories.
    #[arg(long = "examples-dir", env = "HIER_CONFIG_EXAMPLES_DIR")]
    pub examples_dir: Option<PathBuf>,
    /// Directory containing declarative JSON scenarios.
    #[arg(long = "scenarios-dir", env = "HIER_CONFIG_SCENARIOS_DIR")]
    pub scenarios_dir: Option<PathBuf>,
    /// Repository root directories discovered lazily as `repo:<name>` snapshots.
    #[arg(long = "repos-dir", env = "HIER_CONFIG_REPOS_DIR")]
    pub repos_dirs: Vec<PathBuf>,
    /// Optional device inventory JSON file.
    #[arg(long = "inventory", env = "HIER_CONFIG_INVENTORY")]
    pub inventory: Option<PathBuf>,
    /// Global read-only mode (disables MCP write tools).
    #[arg(
        long = "read-only",
        default_value_t = false,
        env = "HIER_CONFIG_READ_ONLY"
    )]
    pub read_only: bool,
}

impl McpArgs {
    /// Converts [`McpArgs`] into a [`hier_config_server::ServerCli`].
    #[must_use]
    pub fn to_server_cli(&self) -> ServerCli {
        ServerCli {
            command: Some(ServerCommand::McpStdio),
            config: self.config.clone(),
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            snapshots: self.snapshots.clone(),
            examples_dir: self.examples_dir.clone(),
            scenarios_dir: self.scenarios_dir.clone(),
            scenario_files: self.scenario_files.clone(),
            config_dirs: self.config_dirs.clone(),
            repos_dirs: self.repos_dirs.clone(),
            allow_roots: Vec::new(),
            inventory: self.inventory.clone(),
            build_inventory: None,
            auth: AuthModeArg::None,
            trust_proxy_headers: false,
            proxy_user_header: "X-Forwarded-User".to_string(),
            proxy_groups_header: "X-Forwarded-Groups".to_string(),
            bearer_tokens: Vec::new(),
            read_only: self.read_only,
            enable_mcp: true,
            allow_insecure_bind: false,
            cors_allow_origin: None,
            diag_mode: false,
            diag_log: None,
            index_cache_dir: None,
            hydrated_cache_mb: None,
            diag_slow_ms: hier_config_server::DEFAULT_SLOW_REQUEST_MS,
        }
    }
}

/// Runs `serve`, delegating directly to `hier_config_server`.
///
/// # Errors
/// Returns [`crate::error::CliError`] if config/snapshot loading, bind validation,
/// or the HTTP server fails.
pub fn run_serve(args: &ServeArgs) -> CliResult<()> {
    let server_cli = args.to_server_cli();
    server_cli.run_serve_blocking("hier-config")?;
    Ok(())
}

/// Runs `mcp`, delegating directly to `hier_config_server::run_mcp_stdio`.
///
/// # Errors
/// Returns [`crate::error::CliError`] if config/snapshot loading or stdio I/O fails.
pub fn run_mcp(args: &McpArgs) -> CliResult<()> {
    let server_cli = args.to_server_cli();
    server_cli.run_mcp_blocking()?;
    Ok(())
}
