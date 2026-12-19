//! Shared `clap` CLI configuration for `hier-config-server` and `hier-config-ui`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};

use crate::auth::{AuthConfig, AuthMode, Capability, hash_bearer_token};
use crate::datasets::{
    build_inventory_for_dir, load_config_dir_with_inventory, load_scenario_file, load_snapshot_dir,
};
use crate::diagnostics::{DEFAULT_SLOW_REQUEST_MS, DiagnosticsConfig, DiagnosticsSink};
use crate::error::ServerError;
use crate::inventory::{DeviceInventory, InventoryBuildResponse};
use crate::registry::{AppState, SnapshotRegistry};

/// Built-in authentication mode selector for CLI flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum AuthModeArg {
    /// Localhost-only unauthenticated mode.
    #[default]
    None,
    /// Trust reverse-proxy identity headers (`X-Forwarded-User`, `X-Forwarded-Groups`).
    ProxyHeaders,
    /// Static bearer tokens supplied via `--bearer-token` (`subject:capability:secret`).
    BearerToken,
}

/// Subcommands supported by `hier-config-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum ServerCommand {
    /// Run the single-port HTTP server (`/`, `/api/v1/*`, optional `/mcp`).
    Serve,
    /// Run the Model Context Protocol (MCP) server over stdin/stdout for local IDEs.
    McpStdio,
}

/// CLI options for `hier-config-server` (and reused by `hier-config-ui`).
#[derive(Debug, Parser)]
#[allow(clippy::struct_excessive_bools)]
#[command(
    name = "hier-config-server",
    version,
    about = "Pure-Rust hier_config verification server & MCP"
)]
pub struct ServerCli {
    /// Subcommand (defaults to `serve`).
    #[command(subcommand)]
    pub command: Option<ServerCommand>,

    /// Listening address (`host:port`). Refuses non-loopback unless auth or `--allow-insecure-bind` is set.
    #[arg(long, default_value = "127.0.0.1:8080", env = "HIER_CONFIG_BIND")]
    pub bind: SocketAddr,

    /// One or more standard snapshot directories to preload (`--snapshot path` or `id=path`).
    #[arg(long = "snapshot")]
    pub snapshots: Vec<String>,

    /// Directory containing self-contained example subdirectories (e.g. `examples/`).
    #[arg(long, env = "HIER_CONFIG_EXAMPLES_DIR")]
    pub examples_dir: Option<PathBuf>,

    /// Directory containing declarative `schema_version: 1` JSON scenarios (e.g. `testdata/scenarios/native/`).
    #[arg(long, env = "HIER_CONFIG_SCENARIOS_DIR")]
    pub scenarios_dir: Option<PathBuf>,

    /// One or more individual declarative JSON scenario files to preload at startup.
    #[arg(long = "scenario")]
    pub scenario_files: Vec<PathBuf>,

    /// One or more generic local config directories to preload at startup (`--config-dir <path>`).
    #[arg(long = "config-dir")]
    pub config_dirs: Vec<PathBuf>,

    /// One or more repository root directories discovered lazily as single giant `repo:<dir_name>`
    /// snapshots (e.g. `--repos-dir /path/to/ntb_artifacts/snapshots`).
    #[arg(long = "repos-dir", env = "HIER_CONFIG_REPOS_DIR")]
    pub repos_dirs: Vec<PathBuf>,

    /// Explicit directory allowlist roots for `POST /api/v1/datasets/load-directory`.
    #[arg(long = "allow-root", env = "HIER_CONFIG_ALLOW_ROOT")]
    pub allow_roots: Vec<PathBuf>,

    /// Optional user device inventory JSON file (`--inventory <PATH>`) giving highest-precedence
    /// platform, site, and role overrides across loaded config directories and repositories.
    #[arg(long = "inventory", env = "HIER_CONFIG_INVENTORY")]
    pub inventory: Option<PathBuf>,

    /// Run parallel signature + best-fit trial-load detection across configured `--config-dir` /
    /// `--repos-dir` / `--snapshot` roots, write the resulting `inventory.json` to `<OUT_PATH>`,
    /// and exit without starting the HTTP server.
    #[arg(long = "build-inventory")]
    pub build_inventory: Option<PathBuf>,

    /// Authentication mode (`none`, `proxy-headers`, `bearer-token`).
    #[arg(long, value_enum, default_value_t = AuthModeArg::None, env = "HIER_CONFIG_AUTH")]
    pub auth: AuthModeArg,

    /// Shorthand to enable `proxy-headers` authentication mode.
    #[arg(long, default_value_t = false)]
    pub trust_proxy_headers: bool,

    /// Header name carrying the authenticated username in `proxy-headers` mode.
    #[arg(long, default_value = "X-Forwarded-User")]
    pub proxy_user_header: String,

    /// Header name carrying comma-separated groups in `proxy-headers` mode.
    #[arg(long, default_value = "X-Forwarded-Groups")]
    pub proxy_groups_header: String,

    /// Bearer token entries formatted as `subject:capability:token` (repeatable).
    #[arg(long = "bearer-token")]
    pub bearer_tokens: Vec<String>,

    /// Global read-only mode: disables all mutating REST routes, MCP write tools, and UI staging controls.
    #[arg(long, default_value_t = false, env = "HIER_CONFIG_READ_ONLY")]
    pub read_only: bool,

    /// Mount `POST /mcp` Streamable HTTP on the same Axum router.
    #[arg(long, default_value_t = false, env = "HIER_CONFIG_ENABLE_MCP")]
    pub enable_mcp: bool,

    /// Explicitly allow binding to non-loopback addresses when `auth=none`.
    #[arg(long, default_value_t = false)]
    pub allow_insecure_bind: bool,

    /// Optional CORS `Access-Control-Allow-Origin` header value (CORS disabled by default).
    #[arg(long)]
    pub cors_allow_origin: Option<String>,

    /// Enable structured diagnostics & warning capture mode (auto-creates `/tmp/hier_config_ui_diag_<pid>.jsonl`).
    #[arg(long, default_value_t = false, env = "HIER_CONFIG_DIAG_MODE")]
    pub diag_mode: bool,

    /// Custom append-only JSONL file path for diagnostics capture (implies `--diag-mode`).
    #[arg(long, env = "HIER_CONFIG_DIAG_LOG")]
    pub diag_log: Option<PathBuf>,

    /// Latency threshold in milliseconds above which HTTP requests emit `slow_request` warnings.
    #[arg(long, default_value_t = DEFAULT_SLOW_REQUEST_MS, env = "HIER_CONFIG_DIAG_SLOW_MS")]
    pub diag_slow_ms: u64,
}

impl ServerCli {
    /// Builds [`AppState`] and preloads any `--snapshot` and `--scenario` arguments.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if any token spec or preloaded dataset is invalid.
    pub fn build_app_state(&self) -> Result<Arc<AppState>, ServerError> {
        let mode = if self.trust_proxy_headers || self.auth == AuthModeArg::ProxyHeaders {
            AuthMode::ProxyHeaders {
                user_header: self.proxy_user_header.clone(),
                groups_header: self.proxy_groups_header.clone(),
                admin_groups: vec!["admin".to_string(), "netops-admin".to_string()],
                mutate_groups: vec!["mutate".to_string(), "netops".to_string()],
            }
        } else if self.auth == AuthModeArg::BearerToken || !self.bearer_tokens.is_empty() {
            let mut tokens = BTreeMap::new();
            for spec in &self.bearer_tokens {
                let mut parts = spec.splitn(3, ':');
                let subject = parts.next().unwrap_or("").trim();
                let cap_str = parts.next().unwrap_or("").trim();
                let raw = parts.next().unwrap_or("").trim();
                if subject.is_empty() || raw.is_empty() {
                    return Err(ServerError::BadRequest(format!(
                        "invalid --bearer-token '{spec}' (expected subject:capability:secret)"
                    )));
                }
                let cap = match cap_str.to_ascii_lowercase().as_str() {
                    "admin" => Capability::Admin,
                    "mutate" => Capability::Mutate,
                    "read_only" | "readonly" | "read" => Capability::ReadOnly,
                    other => {
                        return Err(ServerError::BadRequest(format!(
                            "unknown capability '{other}' in --bearer-token"
                        )));
                    }
                };
                tokens.insert(hash_bearer_token(raw), (subject.to_string(), cap));
            }
            AuthMode::BearerToken { tokens }
        } else {
            AuthMode::None
        };

        let auth = AuthConfig {
            mode,
            read_only: self.read_only,
            allow_insecure_bind: self.allow_insecure_bind,
            cors_allow_origin: self.cors_allow_origin.clone(),
        };

        let user_inventory = match &self.inventory {
            Some(path) => Some(DeviceInventory::from_file(path)?),
            None => None,
        };

        let mut allowed_roots = self.allow_roots.clone();
        allowed_roots.extend(self.config_dirs.iter().cloned());

        let registry = Arc::new(
            SnapshotRegistry::new(self.examples_dir.clone(), self.scenarios_dir.clone())
                .with_repos_dirs(self.repos_dirs.clone())
                .with_allowed_roots(allowed_roots)
                .with_inventory(user_inventory.clone()),
        );

        for (idx, spec) in self.snapshots.iter().enumerate() {
            let (id, path_str) = spec.split_once('=').map_or_else(
                || (format!("snapshot-{}", idx + 1), spec.as_str()),
                |(k, v)| (k.to_string(), v),
            );
            let ds = load_snapshot_dir(id, PathBuf::from(path_str).as_path())?;
            registry.insert(ds);
        }

        for (idx, cfg_dir) in self.config_dirs.iter().enumerate() {
            let label = cfg_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map_or_else(|| format!("config-dir-{}", idx + 1), ToString::to_string);
            let ds = load_config_dir_with_inventory(
                format!("dir:{label}"),
                cfg_dir,
                Some(label),
                user_inventory.as_ref(),
            )?;
            registry.insert(ds);
        }

        for scenario_path in &self.scenario_files {
            let ds = load_scenario_file(scenario_path)?;
            registry.insert(ds);
        }

        let diag_config =
            DiagnosticsConfig::from_cli(self.diag_mode, self.diag_log.clone(), self.diag_slow_ms);
        let diagnostics = Arc::new(DiagnosticsSink::new(diag_config));

        Ok(Arc::new(
            AppState::new(registry, auth, self.enable_mcp).with_diagnostics(diagnostics),
        ))
    }

    /// Executes `--build-inventory <out_path>` across all configured `--config-dir`,
    /// `--repos-dir`, and `--snapshot` directories, writing the combined `inventory.json`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if no directories were specified or scanning/writing fails.
    pub fn run_build_inventory(
        &self,
        out_path: &Path,
    ) -> Result<InventoryBuildResponse, ServerError> {
        let existing = match &self.inventory {
            Some(path) => Some(DeviceInventory::from_file(path)?),
            None => None,
        };

        let mut roots: Vec<PathBuf> = Vec::new();
        roots.extend(self.config_dirs.iter().cloned());
        roots.extend(self.repos_dirs.iter().cloned());
        for spec in &self.snapshots {
            let path_str = spec.split_once('=').map_or(spec.as_str(), |(_, v)| v);
            roots.push(PathBuf::from(path_str));
        }

        if roots.is_empty() {
            return Err(ServerError::BadRequest(
                "--build-inventory requires at least one --config-dir, --repos-dir, or --snapshot"
                    .to_string(),
            ));
        }

        let mut combined = DeviceInventory::default();
        let mut platform_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut trial_load_count = 0_usize;

        for root in &roots {
            let built = build_inventory_for_dir(root, existing.as_ref(), false)?;
            trial_load_count += built.trial_load_count;
            for (plat, count) in built.platform_counts {
                *platform_counts.entry(plat).or_insert(0) += count;
            }
            for (name, entry) in built.inventory.devices {
                combined.devices.insert(name, entry);
            }
        }
        if let Some(ex) = existing {
            combined.rules = ex.rules;
            combined.default_platform = ex.default_platform;
        }

        combined.write_to_file(out_path)?;
        Ok(InventoryBuildResponse {
            total_devices: combined.devices.len(),
            trial_load_count,
            platform_counts,
            written_path: Some(out_path.display().to_string()),
            inventory: combined,
        })
    }
}
