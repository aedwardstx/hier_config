//! Three-Ring IR commands (`model lower`, `render`, `merge`, `diff`, `translate`, `schema`, `validate`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use hier_config_codecs::{
    InterfaceNamingPolicy, MigrationSpec, lower_tree, lower_tree_model_only, render_tree,
    translate_device,
};
use hier_config_core::Tree;
use hier_config_ir::{
    DiagnosticSeverity, NEUTRAL_CONFIG_SCHEMA_V1, NeutralConfig, NeutralDeviceConfig, RenderMode,
    serialize_with_secrets,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};
use serde::Deserialize;

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, parse_platform, render_answer_table};

/// Subcommands under `model`.
#[derive(Debug, Clone, Subcommand)]
pub enum ModelCommand {
    /// Lower vendor CLI config into Three-Ring `NeutralDeviceConfig` JSON.
    Lower(ModelLowerArgs),
    /// Render `NeutralDeviceConfig` or `NeutralConfig` JSON into vendor CLI text.
    Render(ModelRenderArgs),
    /// Deep-merge multiple `NeutralConfig` JSON layers in order.
    Merge(ModelMergeArgs),
    /// Compute semantic IR diff between two configs or IR JSON files.
    Diff(ModelDiffArgs),
    /// Cross-vendor translate a config from `--from` platform to `--to` platform.
    Translate(ModelTranslateArgs),
    /// Export the Draft 2020-12 JSON Schema for `NeutralConfig`.
    Schema,
    /// Validate one or more `NeutralConfig` or `NeutralDeviceConfig` JSON files.
    Validate(ModelValidateArgs),
}

/// Lowering mode for `model lower`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum LowerCliMode {
    /// Full Three-Ring IR (Ring 1 + Ring 2 + Ring 3 residual).
    #[default]
    Full,
    /// Model-only (omit Ring 3 residual tree).
    ModelOnly,
}

/// Render mode for `model render`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum RenderCliMode {
    /// Fail closed on cross-vendor residuals.
    #[default]
    Strict,
    /// Render Ring 1 model only (ignore residuals).
    ModelOnly,
}

/// Arguments for `model lower`.
#[derive(Debug, Clone, Args)]
pub struct ModelLowerArgs {
    /// Target platform (e.g. `cisco_ios`, `arista_eos`, `juniper_junos`).
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Input vendor configuration file.
    pub input: PathBuf,
    /// Output JSON file (prints to stdout when omitted).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
    /// Lowering mode (`full` or `model-only`).
    #[arg(long = "mode", value_enum, default_value_t = LowerCliMode::Full)]
    pub mode: LowerCliMode,
    /// Reveal `SecretValue` fields in serialized JSON (redacted by default).
    #[arg(long = "reveal-secrets")]
    pub reveal_secrets: bool,
}

/// Arguments for `model render`.
#[derive(Debug, Clone, Args)]
pub struct ModelRenderArgs {
    /// Target platform.
    #[arg(short = 'p', long = "platform")]
    pub platform: String,
    /// Input `NeutralDeviceConfig` or `NeutralConfig` JSON file.
    pub input: PathBuf,
    /// Render mode (`strict` or `model-only`).
    #[arg(long = "mode", value_enum, default_value_t = RenderCliMode::Strict)]
    pub mode: RenderCliMode,
    /// Output CLI file (prints to stdout when omitted).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
}

/// Arguments for `model merge`.
#[derive(Debug, Clone, Args)]
pub struct ModelMergeArgs {
    /// Ordered `NeutralConfig` JSON layer files (later layers override earlier ones).
    #[arg(required = true)]
    pub layers: Vec<PathBuf>,
    /// Output merged JSON file (prints to stdout when omitted).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
    /// Run IR validation after merging (exits 2 on error diagnostics).
    #[arg(long = "validate")]
    pub validate: bool,
    /// Reveal `SecretValue` fields in serialized JSON (redacted by default).
    #[arg(long = "reveal-secrets")]
    pub reveal_secrets: bool,
}

/// Arguments for `model diff`.
#[derive(Debug, Clone, Args)]
pub struct ModelDiffArgs {
    /// Baseline config or IR JSON file.
    pub base: PathBuf,
    /// Target config or IR JSON file.
    pub target: PathBuf,
    /// Platform for raw CLI config inputs (optional if inputs are IR JSON).
    #[arg(short = 'p', long = "platform")]
    pub platform: Option<String>,
    /// Include secret fields in diff output (redacted by default).
    #[arg(long = "reveal-secrets")]
    pub reveal_secrets: bool,
    /// Fail with exit code 2 if any semantic differences exist.
    #[arg(long = "check")]
    pub check: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for `model translate`.
#[derive(Debug, Clone, Args)]
pub struct ModelTranslateArgs {
    /// Input source configuration file.
    pub input: PathBuf,
    /// Source platform.
    #[arg(long = "from")]
    pub from: String,
    /// Target platform.
    #[arg(long = "to")]
    pub to: String,
    /// Optional JSON migration spec (`interface_map`, `vrf_map`, `naming_policy`).
    #[arg(long = "spec")]
    pub spec: Option<PathBuf>,
    /// Render mode (`strict` or `model-only`).
    #[arg(long = "mode", value_enum, default_value_t = RenderCliMode::ModelOnly)]
    pub mode: RenderCliMode,
    /// Output translated CLI file (prints to stdout when omitted).
    #[arg(short = 'o', long = "out")]
    pub out: Option<PathBuf>,
}

/// Arguments for `model validate`.
#[derive(Debug, Clone, Args)]
pub struct ModelValidateArgs {
    /// One or more `NeutralConfig` or `NeutralDeviceConfig` JSON files.
    #[arg(required = true)]
    pub files: Vec<PathBuf>,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

#[derive(Debug, Deserialize)]
struct MigrationSpecFile {
    #[serde(default)]
    interface_map: BTreeMap<String, String>,
    #[serde(default)]
    vrf_map: BTreeMap<String, String>,
    #[serde(default)]
    naming_policy: Option<String>,
}

fn serialize_json_safe<T: serde::Serialize>(value: &T, reveal_secrets: bool) -> CliResult<String> {
    Ok(serialize_with_secrets(reveal_secrets, || {
        serde_json::to_string_pretty(value)
    })?)
}

fn load_neutral_or_device_config(path: &Path) -> CliResult<NeutralDeviceConfig> {
    let raw = fs::read_to_string(path)?;
    if let Ok(dev) = serde_json::from_str::<NeutralDeviceConfig>(&raw) {
        return Ok(dev);
    }
    let neutral: NeutralConfig = serde_json::from_str(&raw).map_err(|err| {
        CliError::operational(format!(
            "failed to parse '{}' as NeutralDeviceConfig or NeutralConfig JSON: {err}",
            path.display()
        ))
    })?;
    Ok(NeutralDeviceConfig::from_neutral(neutral))
}

fn load_neutral_from_path(path: &Path, platform: Option<&str>) -> CliResult<NeutralConfig> {
    let raw = fs::read_to_string(path)?;
    if let Ok(dev) = serde_json::from_str::<NeutralDeviceConfig>(&raw) {
        return Ok(dev.neutral);
    }
    if let Ok(neutral) = serde_json::from_str::<NeutralConfig>(&raw) {
        return Ok(neutral);
    }
    let plat_str = platform.ok_or_else(|| {
        CliError::operational(format!(
            "'{}' is not IR JSON; pass --platform <PLATFORM> to parse CLI config",
            path.display()
        ))
    })?;
    let plat = parse_platform(plat_str)?;
    let tree = Tree::from_str(plat, &raw)?;
    let dev = lower_tree(&tree)?;
    Ok(dev.neutral)
}

/// Dispatches `model` subcommands.
///
/// # Errors
/// Returns [`CliError`] on parse, validation, render, or I/O failure.
pub fn run_model(cmd: &ModelCommand) -> CliResult<()> {
    match cmd {
        ModelCommand::Lower(args) => run_lower(args),
        ModelCommand::Render(args) => run_render(args),
        ModelCommand::Merge(args) => run_merge(args),
        ModelCommand::Diff(args) => run_diff(args),
        ModelCommand::Translate(args) => run_translate(args),
        ModelCommand::Schema => {
            println!("{NEUTRAL_CONFIG_SCHEMA_V1}");
            Ok(())
        }
        ModelCommand::Validate(args) => run_validate(args),
    }
}

fn run_lower(args: &ModelLowerArgs) -> CliResult<()> {
    let platform = parse_platform(&args.platform)?;
    let raw = fs::read_to_string(&args.input)?;
    let tree = Tree::from_str(platform, &raw)?;
    let dev = match args.mode {
        LowerCliMode::Full => lower_tree(&tree)?,
        LowerCliMode::ModelOnly => lower_tree_model_only(tree)?,
    };
    let json = serialize_json_safe(&dev, args.reveal_secrets)?;
    if let Some(out) = &args.out {
        fs::write(out, format!("{json}\n"))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

fn run_render(args: &ModelRenderArgs) -> CliResult<()> {
    let platform = parse_platform(&args.platform)?;
    let dev = load_neutral_or_device_config(&args.input)?;
    let mode = match args.mode {
        RenderCliMode::Strict => RenderMode::Strict,
        RenderCliMode::ModelOnly => RenderMode::AuditDropResidual,
    };
    let rendered = render_tree(&dev, platform, mode)?;
    let lines = rendered.tree.lines(rendered.tree.root, false);
    let text = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    if let Some(out) = &args.out {
        fs::write(out, &text)?;
    } else {
        print!("{text}");
    }
    Ok(())
}

fn run_merge(args: &ModelMergeArgs) -> CliResult<()> {
    let mut merged = NeutralConfig::default();
    for layer_path in &args.layers {
        let dev = load_neutral_or_device_config(layer_path)?;
        merged = merged.merge(&dev.neutral);
    }
    if args.validate {
        let diags = merged.validate();
        let errors = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .count();
        if errors > 0 {
            return Err(CliError::verification(format!(
                "merged NeutralConfig failed validation with {errors} error(s)"
            )));
        }
    }
    let json = serialize_json_safe(&merged, args.reveal_secrets)?;
    if let Some(out) = &args.out {
        fs::write(out, format!("{json}\n"))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

fn run_diff(args: &ModelDiffArgs) -> CliResult<()> {
    let base = load_neutral_from_path(&args.base, args.platform.as_deref())?;
    let target = load_neutral_from_path(&args.target, args.platform.as_deref())?;
    let diff = base.semantic_diff_with_options(&target, args.reveal_secrets);

    let columns = vec![
        AnswerColumn::new("domain", AnswerColumnType::String),
        AnswerColumn::new("path", AnswerColumnType::String),
        AnswerColumn::new("kind", AnswerColumnType::String),
        AnswerColumn::new("before", AnswerColumnType::String),
        AnswerColumn::new("after", AnswerColumnType::String),
    ];
    let mut table = AnswerTable::new("model_diff", columns);
    for entry in &diff.entries {
        let mut row = AnswerRow::new();
        row.insert("domain", AnswerValue::String(entry.domain.clone()));
        row.insert("path", AnswerValue::String(entry.path.clone()));
        row.insert(
            "kind",
            AnswerValue::String(format!("{:?}", entry.change_kind)),
        );
        row.insert(
            "before",
            entry
                .before
                .as_ref()
                .map_or(AnswerValue::Null, |v| AnswerValue::String(v.to_string())),
        );
        row.insert(
            "after",
            entry
                .after
                .as_ref()
                .map_or(AnswerValue::Null, |v| AnswerValue::String(v.to_string())),
        );
        table.push_row(row);
    }

    let rendered = render_answer_table(&table, args.output, &args.target.display().to_string())?;
    print!("{rendered}");

    if args.check && !diff.is_empty() {
        return Err(CliError::verification(format!(
            "semantic diff detected {} change(s)",
            diff.entries.len()
        )));
    }
    Ok(())
}

fn run_translate(args: &ModelTranslateArgs) -> CliResult<()> {
    let from = parse_platform(&args.from)?;
    let to = parse_platform(&args.to)?;
    let raw = fs::read_to_string(&args.input)?;
    let tree = Tree::from_str(from, &raw)?;
    let source = lower_tree(&tree)?;

    let mut spec = MigrationSpec::new(to);
    if let Some(spec_path) = &args.spec {
        let spec_raw = fs::read_to_string(spec_path)?;
        let parsed: MigrationSpecFile = serde_json::from_str(&spec_raw)?;
        spec.interface_map = parsed.interface_map;
        spec.vrf_map = parsed.vrf_map;
        if let Some(policy) = parsed.naming_policy {
            spec.naming_policy = if policy.eq_ignore_ascii_case("preserve")
                || policy.eq_ignore_ascii_case("preserve_names")
            {
                InterfaceNamingPolicy::PreserveNames
            } else {
                InterfaceNamingPolicy::CanonicalSequential
            };
        }
    }

    let mode = match args.mode {
        RenderCliMode::Strict => RenderMode::Strict,
        RenderCliMode::ModelOnly => RenderMode::AuditDropResidual,
    };
    let translated = translate_device(&source, &spec, mode)?;
    let lines = translated.rendered.lines(translated.rendered.root, false);
    let text = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    if let Some(out) = &args.out {
        fs::write(out, &text)?;
    } else {
        print!("{text}");
    }
    Ok(())
}

fn run_validate(args: &ModelValidateArgs) -> CliResult<()> {
    let columns = vec![
        AnswerColumn::new("file", AnswerColumnType::String),
        AnswerColumn::new("severity", AnswerColumnType::String),
        AnswerColumn::new("code", AnswerColumnType::String),
        AnswerColumn::new("path", AnswerColumnType::String),
        AnswerColumn::new("message", AnswerColumnType::String),
    ];
    let mut table = AnswerTable::new("model_validate", columns);
    let mut error_count = 0usize;

    for file in &args.files {
        let dev = load_neutral_or_device_config(file)?;
        for diag in dev.neutral.validate() {
            if diag.severity == DiagnosticSeverity::Error {
                error_count += 1;
            }
            let mut row = AnswerRow::new();
            row.insert("file", AnswerValue::String(file.display().to_string()));
            row.insert(
                "severity",
                AnswerValue::String(format!("{:?}", diag.severity)),
            );
            row.insert("code", AnswerValue::String(diag.code.to_string()));
            row.insert("path", AnswerValue::String(diag.path));
            row.insert("message", AnswerValue::String(diag.message));
            table.push_row(row);
        }
    }

    let rendered = render_answer_table(&table, args.output, "model_validate")?;
    print!("{rendered}");

    if error_count > 0 {
        return Err(CliError::verification(format!(
            "IR validation failed with {error_count} error(s)"
        )));
    }
    Ok(())
}
