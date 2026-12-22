//! Credential hygiene commands (`redact`, `encrypt`, `decrypt`, `scan-secrets`)
//! backed by `hier_config_credentials::CredentialService`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, ValueEnum};
use hier_config_codecs::detect_platform_from_text;
use hier_config_core::Platform;
use hier_config_credentials::{
    CredentialService, KeyMaterial, Keyring, LocalKeyedProvider, validate_deployable,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, parse_platform, render_answer_table};

/// Redaction mode for `redact`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum RedactMode {
    /// Equality-preserving keyed HMAC-SHA256 (`$HC_HMAC$v<N>:<hex>`).
    #[default]
    Hmac,
    /// Irreversible `<REDACTED>` placeholder.
    Plain,
}

/// Arguments for `redact`.
#[derive(Debug, Clone, Args)]
pub struct RedactArgs {
    /// Input config file or directory.
    pub input: PathBuf,
    /// Output file or directory (prints to stdout when omitted for single files).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
    /// Platform override (auto-detected if omitted).
    #[arg(short = 'p', long = "platform")]
    pub platform: Option<String>,
    /// Redaction mode (`hmac` or `plain`).
    #[arg(long = "mode", value_enum, default_value_t = RedactMode::Hmac)]
    pub mode: RedactMode,
    /// Environment variable containing a 64-hex key or passphrase for HMAC mode.
    #[arg(long = "key-env", default_value = "HCFG_REDACT_KEY")]
    pub key_env: String,
    /// Verify the redacted output contains zero raw secrets (exits 2 if dirty).
    #[arg(long = "verify-clean")]
    pub verify_clean: bool,
}

/// Arguments for `encrypt`.
#[derive(Debug, Clone, Args)]
pub struct EncryptArgs {
    /// Input config file.
    pub input: PathBuf,
    /// Output file (prints to stdout when omitted).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
    /// Platform override (auto-detected if omitted).
    #[arg(short = 'p', long = "platform")]
    pub platform: Option<String>,
    /// Environment variable containing a 64-hex key or passphrase.
    #[arg(long = "key-env", default_value = "HCFG_REDACT_KEY")]
    pub key_env: String,
}

/// Arguments for `decrypt`.
#[derive(Debug, Clone, Args)]
pub struct DecryptArgs {
    /// Input encrypted config file.
    pub input: PathBuf,
    /// Output file (prints to stdout when omitted).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
    /// Environment variable containing a 64-hex key or passphrase.
    #[arg(long = "key-env", default_value = "HCFG_REDACT_KEY")]
    pub key_env: String,
}

/// Arguments for `scan-secrets`.
#[derive(Debug, Clone, Args)]
pub struct ScanSecretsArgs {
    /// Input config file or directory.
    pub input: PathBuf,
    /// Platform override (auto-detected if omitted).
    #[arg(short = 'p', long = "platform")]
    pub platform: Option<String>,
    /// Fail with exit code 2 if any unredacted raw secrets are found.
    #[arg(long = "verify-clean")]
    pub verify_clean: bool,
    /// Fail with exit code 2 if any placeholder tokens are present (deploy guard).
    #[arg(long = "check-deployable")]
    pub check_deployable: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

fn build_keyed_service(key_env: &str) -> CliResult<CredentialService> {
    let raw = std::env::var(key_env).map_err(|_| {
        CliError::operational(format!(
            "missing credential key environment variable '{key_env}'"
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::operational(format!(
            "credential key environment variable '{key_env}' is empty"
        )));
    }
    let key = KeyMaterial::from_hex(trimmed).unwrap_or_else(|_| {
        KeyMaterial::derive_from_passphrase(trimmed.as_bytes(), b"hier_config_cli")
    });
    let keyring = Keyring::new(1, key)?;
    let provider = Arc::new(LocalKeyedProvider::new(keyring));
    Ok(CredentialService::with_provider(provider))
}

fn resolve_platform(explicit: Option<&str>, text: &str) -> CliResult<Platform> {
    if let Some(p) = explicit {
        return parse_platform(p);
    }
    Ok(detect_platform_from_text(text))
}

fn collect_config_files(path: &Path) -> CliResult<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        return Err(CliError::operational(format!(
            "path does not exist: {}",
            path.display()
        )));
    }
    let mut files = Vec::new();
    collect_files_recursive(path, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> CliResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Runs the `redact` subcommand.
///
/// # Errors
/// Returns [`CliError`] on I/O, missing key, or `--verify-clean` failure.
pub fn run_redact(args: &RedactArgs) -> CliResult<()> {
    let service = match args.mode {
        RedactMode::Hmac => build_keyed_service(&args.key_env)?,
        RedactMode::Plain => CredentialService::new_plain(),
    };

    if args.input.is_file() {
        let text = fs::read_to_string(&args.input)?;
        let platform = resolve_platform(args.platform.as_deref(), &text)?;
        let result = match args.mode {
            RedactMode::Hmac => service.redact_hmac(platform, &text)?,
            RedactMode::Plain => service.redact_plain(platform, &text),
        };
        if args.verify_clean {
            let scan = service.scan_raw_secrets(platform, &result.redacted_text);
            if !scan.clean {
                return Err(CliError::verification(format!(
                    "redacted output still contains {} raw secret(s)",
                    scan.raw_secret_count
                )));
            }
        }
        if let Some(out_path) = &args.out {
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(out_path, &result.redacted_text)?;
        } else {
            print!("{}", result.redacted_text);
        }
        return Ok(());
    }

    let out_dir = args.out.as_ref().ok_or_else(|| {
        CliError::operational("--out <DIR> is required when redacting a directory")
    })?;
    let files = collect_config_files(&args.input)?;
    let mut dirty_files = 0usize;
    for file in &files {
        let rel = file.strip_prefix(&args.input).unwrap_or(file);
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = fs::read_to_string(file)?;
        let platform = resolve_platform(args.platform.as_deref(), &text)?;
        let result = match args.mode {
            RedactMode::Hmac => service.redact_hmac(platform, &text)?,
            RedactMode::Plain => service.redact_plain(platform, &text),
        };
        if args.verify_clean
            && !service
                .scan_raw_secrets(platform, &result.redacted_text)
                .clean
        {
            dirty_files += 1;
        }
        fs::write(&dest, &result.redacted_text)?;
    }

    if dirty_files > 0 {
        return Err(CliError::verification(format!(
            "{dirty_files} redacted file(s) still contain raw secrets"
        )));
    }
    Ok(())
}

/// Runs the `encrypt` subcommand.
///
/// # Errors
/// Returns [`CliError`] on I/O, missing key, or encryption failure.
pub fn run_encrypt(args: &EncryptArgs) -> CliResult<()> {
    let service = build_keyed_service(&args.key_env)?;
    let text = fs::read_to_string(&args.input)?;
    let platform = resolve_platform(args.platform.as_deref(), &text)?;
    let res = service.encrypt(platform, &text)?;
    if let Some(out_path) = &args.out {
        fs::write(out_path, &res.encrypted_text)?;
    } else {
        print!("{}", res.encrypted_text);
    }
    Ok(())
}

/// Runs the `decrypt` subcommand.
///
/// # Errors
/// Returns [`CliError`] on I/O, missing key, or decryption/MAC failure.
pub fn run_decrypt(args: &DecryptArgs) -> CliResult<()> {
    let service = build_keyed_service(&args.key_env)?;
    let text = fs::read_to_string(&args.input)?;
    let res = service.decrypt(&text)?;
    if let Some(out_path) = &args.out {
        fs::write(out_path, &res.decrypted_text)?;
    } else {
        print!("{}", res.decrypted_text);
    }
    Ok(())
}

/// Runs the `scan-secrets` subcommand.
///
/// # Errors
/// Returns [`CliError`] on I/O error or exit code `2` when `--verify-clean` or
/// `--check-deployable` fails.
pub fn run_scan_secrets(args: &ScanSecretsArgs) -> CliResult<()> {
    let service = CredentialService::new_plain();
    let files = collect_config_files(&args.input)?;

    let columns = vec![
        AnswerColumn::new("file", AnswerColumnType::String),
        AnswerColumn::new("clean", AnswerColumnType::Boolean),
        AnswerColumn::new("deployable", AnswerColumnType::Boolean),
        AnswerColumn::new("raw_secrets", AnswerColumnType::Integer),
        AnswerColumn::new("placeholders", AnswerColumnType::Integer),
    ];
    let mut table = AnswerTable::new("scan_secrets", columns);
    let mut total_raw = 0usize;
    let mut total_placeholders = 0usize;

    for file in &files {
        let text = fs::read_to_string(file)?;
        let platform = resolve_platform(args.platform.as_deref(), &text)?;
        let report = service.scan_raw_secrets(platform, &text);
        let deployable = validate_deployable(&text).is_ok();
        total_raw += report.raw_secret_count;
        total_placeholders += report.placeholder_count;

        let mut row = AnswerRow::new();
        row.insert("file", AnswerValue::String(file.display().to_string()));
        row.insert("clean", AnswerValue::Bool(report.clean));
        row.insert("deployable", AnswerValue::Bool(deployable));
        row.insert(
            "raw_secrets",
            AnswerValue::UInt(u64::try_from(report.raw_secret_count).unwrap_or(u64::MAX)),
        );
        row.insert(
            "placeholders",
            AnswerValue::UInt(u64::try_from(report.placeholder_count).unwrap_or(u64::MAX)),
        );
        table.push_row(row);
    }

    let rendered = render_answer_table(&table, args.output, &args.input.display().to_string())?;
    print!("{rendered}");

    if args.verify_clean && total_raw > 0 {
        return Err(CliError::verification(format!(
            "secret scan failed: detected {total_raw} unredacted raw secret(s)"
        )));
    }
    if args.check_deployable && total_placeholders > 0 {
        return Err(CliError::verification(format!(
            "deploy guard failed: detected {total_placeholders} placeholder token(s)"
        )));
    }
    Ok(())
}
