//! PCI DSS v4.0.1 / Purdue segmentation verification (`hcfg segmentation`).

use std::fs;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use hier_config_compliance::segmentation::{
    EvidenceBundle, SegmentationRequest, Severity, assert_segmentation_compliant,
    build_evidence_bundle, build_prune_pack, candidates_to_answer_table, findings_to_answer_table,
    proofs_to_answer_table, prune_pack_to_answer_table, run_pci_scope, run_segmentation_audit,
    scope_to_answer_table, verify_evidence_bundle,
};
use hier_config_credentials::KeyMaterial;
use serde_json::Value;

use crate::commands::prune::load_target_snapshot;
use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table};

/// Default environment variable holding the evidence signing key (64 hex chars or passphrase).
pub const DEFAULT_SIGNING_KEY_ENV: &str = "HC_SEGMENTATION_KEY";

/// Report view for `hcfg segmentation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum SegmentationView {
    /// Findings with counterexamples (exit 2 when any finding ≥ `--fail-on`).
    #[default]
    Audit,
    /// Pairwise isolation proofs per address family.
    Proofs,
    /// PCI three-tier scope classification.
    Scope,
    /// Ranked Scope-Reduction Optimizer candidates.
    Reduction,
    /// Prune pack for expired / withdrawn conduits.
    Prune,
    /// Evidence bundle JSON (signed when `--sign`).
    Evidence,
}

/// Arguments for `hcfg segmentation`.
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct SegmentationArgs {
    /// Snapshot directory, flat config directory, single config file, or scenario JSON file.
    pub target: PathBuf,
    /// Zone/conduit policy JSON file.
    #[arg(long = "policy")]
    pub policy: Option<PathBuf>,
    /// Report view.
    #[arg(long = "view", value_enum, default_value_t = SegmentationView::Audit)]
    pub view: SegmentationView,
    /// Evaluation date (`YYYY-MM-DD`) for review / expiry checks.
    #[arg(long = "as-of")]
    pub as_of: Option<String>,
    /// Restrict to these check ids (comma-separated).
    #[arg(long = "checks", value_delimiter = ',')]
    pub checks: Vec<String>,
    /// Run `N-1` failover isolation proofs.
    #[arg(long = "failover")]
    pub failover: bool,
    /// Cap on `N-1` failure scenarios.
    #[arg(long = "max-failure-scenarios")]
    pub max_failure_scenarios: Option<usize>,
    /// Drop findings below this severity (`info`, `low`, `medium`, `high`, `critical`).
    #[arg(long = "min-severity")]
    pub min_severity: Option<String>,
    /// Exit 2 when any finding is at or above this severity (audit view).
    #[arg(long = "fail-on", default_value = "high")]
    pub fail_on: String,
    /// Sign the evidence bundle with the key in `--signing-key-env`.
    #[arg(long = "sign")]
    pub sign: bool,
    /// Environment variable holding the signing key.
    #[arg(long = "signing-key-env", default_value = DEFAULT_SIGNING_KEY_ENV)]
    pub signing_key_env: String,
    /// Key identifier recorded in the signature.
    #[arg(long = "key-id", default_value = "default")]
    pub key_id: String,
    /// Verify an existing evidence bundle JSON instead of running an audit (`target` is ignored).
    #[arg(long = "verify")]
    pub verify: Option<PathBuf>,
    /// Output format.
    #[arg(long = "format", alias = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub format: OutputFormat,
    /// Force eager full-fleet hydration.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
}

fn op(err: impl std::fmt::Display) -> CliError {
    CliError::operational(err.to_string())
}

fn signing_key(env: &str) -> CliResult<KeyMaterial> {
    let raw = std::env::var(env)
        .map_err(|_| op(format!("missing signing key environment variable '{env}'")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(op(format!(
            "signing key environment variable '{env}' is empty"
        )));
    }
    Ok(KeyMaterial::from_hex(trimmed).unwrap_or_else(|_| {
        KeyMaterial::derive_from_passphrase(trimmed.as_bytes(), b"hier_config_segmentation")
    }))
}

fn request(args: &SegmentationArgs) -> CliResult<SegmentationRequest> {
    let path = args
        .policy
        .as_ref()
        .ok_or_else(|| op("--policy <zones.json> is required"))?;
    let policy: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
    let mut params = serde_json::json!({
        "policy": policy,
        "checks": args.checks,
        "failover": args.failover,
    });
    if let Some(as_of) = &args.as_of {
        params["as_of"] = Value::from(as_of.as_str());
    }
    if let Some(sev) = &args.min_severity {
        params["min_severity"] = Value::from(sev.as_str());
    }
    if let Some(cap) = args.max_failure_scenarios {
        params["max_failure_scenarios"] = Value::from(cap);
    }
    SegmentationRequest::from_params(&params).map_err(op)
}

fn verify(path: &PathBuf, args: &SegmentationArgs) -> CliResult<String> {
    let bundle: EvidenceBundle = serde_json::from_str(&fs::read_to_string(path)?)?;
    let key = if bundle.signature.is_some() && std::env::var_os(&args.signing_key_env).is_some() {
        Some(signing_key(&args.signing_key_env)?)
    } else {
        None
    };
    let result = verify_evidence_bundle(&bundle, key.as_ref()).map_err(op)?;
    let rendered = serde_json::to_string_pretty(&result)?;
    if result.is_valid() {
        Ok(rendered)
    } else {
        Err(CliError::verification(format!(
            "evidence bundle verification failed: {rendered}"
        )))
    }
}

/// Executes `hcfg segmentation` and returns the rendered output.
///
/// # Errors
/// Returns [`CliError`] on I/O, policy, or analysis failures, and a verification
/// error (exit 2) when the audit view finds violations at or above `--fail-on`.
pub fn execute_segmentation(args: &SegmentationArgs) -> CliResult<String> {
    if let Some(path) = &args.verify {
        return verify(path, args);
    }
    let req = request(args)?;
    let fail_on: Severity = args
        .fail_on
        .parse()
        .map_err(|_| op(format!("unknown --fail-on severity '{}'", args.fail_on)))?;
    let snapshot = load_target_snapshot(&args.target, args.eager, args.stats)?;
    let format = args.format;
    match args.view {
        SegmentationView::Audit | SegmentationView::Proofs => {
            let report =
                run_segmentation_audit(&snapshot, &req.policy, &req.options).map_err(op)?;
            if args.view == SegmentationView::Proofs {
                return render_answer_table(
                    &proofs_to_answer_table(&report),
                    format,
                    "segmentation",
                );
            }
            let out =
                render_answer_table(&findings_to_answer_table(&report), format, "segmentation")?;
            let verdict = assert_segmentation_compliant(&report, fail_on);
            if verdict.passed {
                Ok(out)
            } else {
                println!("{out}");
                Err(CliError::verification(verdict.message))
            }
        }
        SegmentationView::Scope | SegmentationView::Reduction => {
            let scope = run_pci_scope(&snapshot, &req.policy, &req.options).map_err(op)?;
            let table = if args.view == SegmentationView::Scope {
                scope_to_answer_table(&scope)
            } else {
                candidates_to_answer_table(&scope)
            };
            render_answer_table(&table, format, "segmentation")
        }
        SegmentationView::Prune => {
            let pack = build_prune_pack(&snapshot, &req.policy, req.options.as_of.as_deref())
                .map_err(op)?;
            render_answer_table(&prune_pack_to_answer_table(&pack), format, "segmentation")
        }
        SegmentationView::Evidence => {
            let report =
                run_segmentation_audit(&snapshot, &req.policy, &req.options).map_err(op)?;
            let scope = run_pci_scope(&snapshot, &req.policy, &req.options).map_err(op)?;
            let key = if args.sign {
                Some(signing_key(&args.signing_key_env)?)
            } else {
                None
            };
            let bundle = build_evidence_bundle(
                &snapshot,
                &req.policy,
                report,
                scope,
                key.as_ref().map(|k| (args.key_id.as_str(), k)),
            )
            .map_err(op)?;
            Ok(serde_json::to_string_pretty(&bundle)?)
        }
    }
}

/// Runs `hcfg segmentation` and prints to stdout.
///
/// # Errors
/// See [`execute_segmentation`].
pub fn run_segmentation(args: &SegmentationArgs) -> CliResult<()> {
    let out = execute_segmentation(args)?;
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Command};

    const STORE: &str = "hostname store-rtr\ninterface GigabitEthernet0/0\n ip address 10.10.50.1 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/1\n ip address 10.10.10.1 255.255.255.0\n no shutdown\n";
    const POLICY: &str = r#"{"zones": [
        {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24"]},
        {"id": "CORP", "selectors": ["prefix=10.10.10.0/24"]}]}"#;

    fn args(dir: &std::path::Path, extra: &[&str]) -> SegmentationArgs {
        let cfg = dir.join("store-rtr.cfg");
        let pol = dir.join("zones.json");
        fs::write(&cfg, STORE).expect("cfg");
        fs::write(&pol, POLICY).expect("policy");
        let mut argv = vec![
            "hcfg".to_string(),
            "segmentation".to_string(),
            cfg.display().to_string(),
            "--policy".to_string(),
            pol.display().to_string(),
            "--as-of".to_string(),
            "2026-06-01".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ];
        argv.extend(extra.iter().map(ToString::to_string));
        match Cli::try_parse_from(argv).expect("parse").command {
            Command::Segmentation(a) => a,
            other => panic!("unexpected command {other:?}"),
        }
    }

    #[test]
    fn audit_view_fails_ci_gate_on_leak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = execute_segmentation(&args(dir.path(), &[])).expect_err("leak fails gate");
        assert!(err.to_string().contains("segmentation finding"), "{err}");
        let scope = execute_segmentation(&args(dir.path(), &["--view", "scope"])).expect("scope");
        assert!(scope.contains("connected_to"), "{scope}");
    }

    #[test]
    fn evidence_bundle_round_trips_through_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle =
            execute_segmentation(&args(dir.path(), &["--view", "evidence"])).expect("bundle");
        let path = dir.path().join("bundle.json");
        fs::write(&path, &bundle).expect("write bundle");
        let verify_args = args(dir.path(), &["--verify", path.to_str().expect("utf8")]);
        let ok = execute_segmentation(&verify_args).expect("verify");
        assert!(ok.contains("\"digest_valid\": true"), "{ok}");

        let tampered = bundle.replacen("\"as_of\": \"2026-06-01\"", "\"as_of\": \"2020-01-01\"", 1);
        fs::write(&path, tampered).expect("write tampered");
        assert!(execute_segmentation(&verify_args).is_err());
    }
}
