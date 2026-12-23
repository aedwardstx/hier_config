//! Top-level `clap` CLI definition and subcommand dispatch.

use clap::{Parser, Subcommand};

use crate::cmd_audit::{AuditArgs, TopologyArgs, run_audit, run_topology};
use crate::cmd_completions::{CompletionsArgs, run_completions};
use crate::cmd_core::{
    FutureArgs, ParseArgs, PlatformsArgs, RemediateArgs, ViewArgs, run_future, run_parse,
    run_platforms, run_remediate, run_view,
};
use crate::cmd_credentials::{
    DecryptArgs, EncryptArgs, RedactArgs, ScanSecretsArgs, run_decrypt, run_encrypt, run_redact,
    run_scan_secrets,
};
use crate::cmd_dataplane::{
    AclCommand, DiffArgs, MulticastCommand, PolicyCommand, ReachArgs, TraceArgs, run_acl, run_diff,
    run_multicast, run_policy, run_reach, run_trace,
};
use crate::cmd_index::{IndexCommand, run_index};
use crate::cmd_model::{ModelCommand, run_model};
use crate::cmd_query::{QueryArgs, run_query};
use crate::cmd_residuals::{ResidualsArgs, run_residuals};
use crate::cmd_scenario::{ScenarioArgs, run_scenario};
#[cfg(feature = "server")]
use crate::cmd_server::{McpArgs, ServeArgs, run_mcp, run_serve};
use crate::commands::compliance::{ComplianceArgs, run_compliance};
use crate::commands::prune::{PruneArgs, run_prune};
use crate::commands::segmentation::{SegmentationArgs, run_segmentation};
use crate::error::CliResult;

/// Pure-Rust standalone CLI for `hier_config` v4.
#[derive(Debug, Parser)]
#[command(
    name = "hier-config",
    version,
    about = "Pure-Rust CLI for hier_config remediation, Three-Ring IR, credential hygiene, dataplane verification, and Policy-as-Code auditing"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Compute minimal remediation or rollback configuration between running and intended configs.
    Remediate(RemediateArgs),
    /// Run Semantic Compliance Diamond, tag confinement, stepwise trajectory, and safe reordering.
    Compliance(ComplianceArgs),
    /// Predict future device configuration after applying a remediation.
    Future(FutureArgs),
    /// Parse and normalize a vendor configuration into hierarchical, set, or JSON form.
    Parse(ParseArgs),
    /// Inspect structured device view sections (summary, interfaces, VLANs).
    View(ViewArgs),
    /// List all supported core drivers and extended bidirectional codecs.
    Platforms(PlatformsArgs),
    /// Redact secrets using keyed HMAC (`$HC_HMAC$`) or plain (`<REDACTED>`) mode.
    Redact(RedactArgs),
    /// Encrypt secrets into authenticated `$HC_ENC$` tokens.
    Encrypt(EncryptArgs),
    /// Decrypt `$HC_ENC$` tokens back to cleartext.
    Decrypt(DecryptArgs),
    /// Scan configs for unredacted raw secrets and/or placeholder tokens.
    ScanSecrets(ScanSecretsArgs),
    /// Three-Ring IR workflows (`lower`, `render`, `merge`, `diff`, `translate`, `schema`, `validate`).
    Model {
        /// Model subcommand.
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Audit unmodeled residual commands and epistemic unknowns (single file or fleet).
    Residuals(ResidualsArgs),
    /// Automated Dead-Config & Technical-Debt Decommissioner (`Safe Prune`).
    Prune(PruneArgs),
    /// PCI DSS v4.0.1 / Purdue zone-conduit segmentation proofs, scope, and evidence.
    Segmentation(SegmentationArgs),
    /// Concrete or bidirectional dataplane traceroute.
    Trace(TraceArgs),
    /// Symbolic all-packets reachability analysis.
    Reach(ReachArgs),
    /// Differential reachability or routing diff between base and candidate snapshots.
    Diff(DiffArgs),
    /// Multicast forwarding tree, RPF audit, and MVPN PMSI analysis.
    Multicast {
        /// Multicast subcommand.
        #[command(subcommand)]
        command: MulticastCommand,
    },
    /// ACL/filter packet testing and shadowed-line detection.
    Acl {
        /// ACL subcommand.
        #[command(subcommand)]
        command: AclCommand,
    },
    /// Symbolic route-policy search (Minesweeper).
    Policy {
        /// Policy subcommand.
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Universal Question Catalog dispatch across 120+ verification questions.
    #[command(alias = "q")]
    Query(QueryArgs),
    /// Policy-as-Code `NetworkAuditSuite` evaluation (table, JSON, SARIF, `JUnit`).
    Audit(AuditArgs),
    /// Manage content-addressed `HCIDX001` `.hier_index` sidecars (`build`, `verify`, `inspect`).
    Index {
        /// Index subcommand.
        #[command(subcommand)]
        command: IndexCommand,
    },
    /// Topology summary and Mermaid/DOT/JSON diagram export.
    Topology(TopologyArgs),
    /// Run declarative JSON scenarios with optional `LazySnapshot` parity verification.
    Scenario(ScenarioArgs),
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `elvish`, `powershell`).
    Completions(CompletionsArgs),
    /// Start the local HTTP REST/OpenAPI/Studio server (`hier_config_server`).
    #[cfg(feature = "server")]
    Serve(ServeArgs),
    /// Start the local stdio Model Context Protocol (MCP) server (`hier_config_server`).
    #[cfg(feature = "server")]
    Mcp(McpArgs),
}

/// Dispatches a parsed [`Cli`] command.
///
/// # Errors
/// Returns [`crate::error::CliError`] carrying the deterministic CI exit code.
pub fn dispatch(cli: &Cli) -> CliResult<()> {
    match &cli.command {
        Command::Remediate(args) => run_remediate(args),
        Command::Compliance(args) => run_compliance(args),
        Command::Future(args) => run_future(args),
        Command::Parse(args) => run_parse(args),
        Command::View(args) => run_view(args),
        Command::Platforms(args) => run_platforms(args),
        Command::Redact(args) => run_redact(args),
        Command::Encrypt(args) => run_encrypt(args),
        Command::Decrypt(args) => run_decrypt(args),
        Command::ScanSecrets(args) => run_scan_secrets(args),
        Command::Model { command } => run_model(command),
        Command::Residuals(args) => run_residuals(args),
        Command::Prune(args) => run_prune(args),
        Command::Segmentation(args) => run_segmentation(args),
        Command::Trace(args) => run_trace(args),
        Command::Reach(args) => run_reach(args),
        Command::Diff(args) => run_diff(args),
        Command::Multicast { command } => run_multicast(command),
        Command::Acl { command } => run_acl(command),
        Command::Policy { command } => run_policy(command),
        Command::Query(args) => run_query(args),
        Command::Audit(args) => run_audit(args),
        Command::Index { command } => run_index(command),
        Command::Topology(args) => run_topology(args),
        Command::Scenario(args) => run_scenario(args),
        Command::Completions(args) => run_completions(args),
        #[cfg(feature = "server")]
        Command::Serve(args) => run_serve(args),
        #[cfg(feature = "server")]
        Command::Mcp(args) => run_mcp(args),
    }
}
