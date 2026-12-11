//! Bidirectional platform codec trait, render modes, and lowering/rendering entrypoints.

use crate::residual::{ConsumedNodes, ResidualConfig};
use crate::schema::{NeutralConfig, NeutralDeviceConfig};
use hier_config_core::{Platform, Tree, TreeError};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum number of residual command lineages included in [`RenderError::UnmodeledVendorResiduals`].
pub const MAX_ERROR_SAMPLE_LINEAGES: usize = 20;

/// Controls how [`render_tree`] handles non-empty residuals during cross-vendor rendering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderMode {
    /// Fail closed (default): reject cross-vendor rendering with
    /// [`RenderError::UnmodeledVendorResiduals`] whenever unmodeled vendor
    /// commands remain in [`ResidualConfig`].
    #[default]
    Strict,
    /// Explicitly drop cross-vendor residuals and return the dropped residual
    /// [`Tree`] in [`RenderOutput::dropped_residual`] for migration gap analysis.
    AuditDropResidual,
}

/// Result of rendering a [`NeutralDeviceConfig`] into a target platform [`Tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderOutput {
    /// Rendered vendor configuration tree for the target platform.
    pub tree: Tree,
    /// Cross-vendor residual tree dropped under [`RenderMode::AuditDropResidual`],
    /// or `None` when no residuals were dropped.
    pub dropped_residual: Option<Tree>,
}

/// Errors returned while lowering a vendor [`Tree`] into [`NeutralDeviceConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LowerError {
    /// No [`PlatformCodec`] is registered for the tree's platform.
    UnsupportedPlatform(Platform),
    /// Underlying [`hier_config_core::Tree`] manipulation error.
    TreeError(TreeError),
    /// Vendor configuration contained a malformed modeled construct.
    InvalidConfig {
        /// Diagnostic description (must not contain cleartext secrets).
        message: String,
    },
}

impl From<TreeError> for LowerError {
    fn from(value: TreeError) -> Self {
        Self::TreeError(value)
    }
}

impl fmt::Display for LowerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform(platform) => {
                write!(
                    f,
                    "no IR platform codec registered for platform '{}'",
                    platform.as_str()
                )
            }
            Self::TreeError(err) => write!(f, "tree error during lowering: {err}"),
            Self::InvalidConfig { message } => write!(f, "invalid configuration: {message}"),
        }
    }
}

impl std::error::Error for LowerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TreeError(err) => Some(err),
            Self::UnsupportedPlatform(_) | Self::InvalidConfig { .. } => None,
        }
    }
}

/// Errors returned while rendering a [`NeutralDeviceConfig`] to a target [`Platform`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderError {
    /// No [`PlatformCodec`] is registered for the requested target platform.
    UnsupportedPlatform(Platform),
    /// Cross-vendor rendering was rejected under [`RenderMode::Strict`] because
    /// unmodeled vendor-specific commands remain in [`ResidualConfig`].
    UnmodeledVendorResiduals {
        /// Platform from which the unmodeled residuals originated, if known.
        source_platform: Option<Platform>,
        /// Target platform requested for rendering.
        target_platform: Platform,
        /// Total count of unmodeled leaf commands in the residual tree.
        residual_count: usize,
        /// Secret-redacted sample lineages of unmodeled residual commands.
        sample_lineages: Vec<Vec<String>>,
    },
    /// Underlying [`hier_config_core::Tree`] merge or emission error.
    TreeError(TreeError),
    /// Target platform cannot represent a modeled neutral construct.
    UnsupportedFeature {
        /// Target platform.
        platform: Platform,
        /// Name of the unsupported neutral feature.
        feature: String,
    },
}

impl From<TreeError> for RenderError {
    fn from(value: TreeError) -> Self {
        Self::TreeError(value)
    }
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform(platform) => {
                write!(
                    f,
                    "no IR platform codec registered for target platform '{}'",
                    platform.as_str()
                )
            }
            Self::UnmodeledVendorResiduals {
                source_platform,
                target_platform,
                residual_count,
                sample_lineages,
            } => {
                let source_label = source_platform.map_or("unknown", |p| p.as_str());
                write!(
                    f,
                    "refusing cross-vendor render from '{source_label}' to '{}': \
                     {residual_count} unmodeled residual command(s) remain",
                    target_platform.as_str()
                )?;
                if !sample_lineages.is_empty() {
                    write!(f, " (examples: ")?;
                    for (idx, lineage) in sample_lineages.iter().enumerate() {
                        if idx > 0 {
                            write!(f, "; ")?;
                        }
                        write!(f, "{}", lineage.join(" > "))?;
                    }
                    write!(f, ")")?;
                }
                Ok(())
            }
            Self::TreeError(err) => write!(f, "tree error during rendering: {err}"),
            Self::UnsupportedFeature { platform, feature } => {
                write!(
                    f,
                    "target platform '{}' does not support feature '{feature}'",
                    platform.as_str()
                )
            }
        }
    }
}

impl std::error::Error for RenderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TreeError(err) => Some(err),
            Self::UnsupportedPlatform(_)
            | Self::UnmodeledVendorResiduals { .. }
            | Self::UnsupportedFeature { .. } => None,
        }
    }
}

/// Bidirectional vendor codec translating between [`Tree`] and [`NeutralConfig`].
pub trait PlatformCodec: Send + Sync {
    /// Returns the [`Platform`] handled by this codec.
    fn platform(&self) -> Platform;

    /// Normalizes abbreviated vendor section headers and tokens on a cloned
    /// [`Tree`] before lowering so [`Self::emit`] and [`ResidualConfig::tree`]
    /// share identical canonical parent headers.
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if canonicalization fails.
    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        Ok(tree.clone())
    }

    /// Lowers a canonicalized [`Tree`] into a [`NeutralConfig`], marking every
    /// consumed [`hier_config_core::NodeId`] in `consumed`.
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if a modeled construct cannot be parsed.
    fn lower(
        &self,
        canonical_tree: &Tree,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError>;

    /// Emits a canonical vendor [`Tree`] representing `model`.
    ///
    /// # Errors
    ///
    /// Returns [`RenderError`] if the model cannot be emitted for this platform.
    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError>;
}

/// Looks up the built-in [`PlatformCodec`] for `platform`, if one is implemented.
pub const fn codec_for_platform(platform: Platform) -> Option<&'static dyn PlatformCodec> {
    match platform {
        Platform::CiscoIos => Some(&crate::platforms::CISCO_IOS_CODEC),
        // Remaining Tier-1 and other codecs are registered in subsequent phases
        // (Phases 3 and 12 of docs/plans/batfish-vendor-neutral-stack.md).
        Platform::AristaEos
        | Platform::ArubaAoscx
        | Platform::CiscoNxos
        | Platform::CiscoXr
        | Platform::FortinetFortios
        | Platform::Generic
        | Platform::HpComware5
        | Platform::HpProcurve
        | Platform::HuaweiVrp
        | Platform::JuniperJunos
        | Platform::NokiaSrl
        | Platform::RuckusFastiron
        | Platform::Vyos => None,
    }
}

/// Lowers `tree` using an explicit [`PlatformCodec`], returning a
/// [`NeutralDeviceConfig`] pairing the typed model with all unconsumed residuals.
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization, lowering, or residual projection fails.
pub fn lower_tree_with_codec(
    tree: &Tree,
    codec: &dyn PlatformCodec,
) -> Result<NeutralDeviceConfig, LowerError> {
    let canonical = codec.canonicalize_tree(tree)?;
    let mut consumed = ConsumedNodes::for_tree(&canonical);
    let model = codec.lower(&canonical, &mut consumed)?;
    let residual = ResidualConfig::from_unconsumed(&canonical, &consumed)?;
    Ok(NeutralDeviceConfig { model, residual })
}

/// Lowers `tree` into a [`NeutralDeviceConfig`] using the built-in codec for
/// `tree.driver.platform`.
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from [`lower_tree_with_codec`].
pub fn lower_tree(tree: &Tree) -> Result<NeutralDeviceConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_with_codec(tree, codec)
}

/// Renders `config` using an explicit [`PlatformCodec`] and [`RenderMode`].
///
/// - When `config.residual` is empty, renders cleanly to any target platform.
/// - When `config.residual.source_platform == Some(codec.platform())`, merges
///   `config.residual.tree` into the emitted tree and applies driver ordering weights.
/// - When non-empty residuals originate from a different (or unknown) platform:
///   - [`RenderMode::Strict`] fails closed with [`RenderError::UnmodeledVendorResiduals`]
///     (with secret-bearing tokens redacted in `sample_lineages`).
///   - [`RenderMode::AuditDropResidual`] returns the emitted tree alongside
///     `dropped_residual: Some(config.residual.tree.clone())`.
///
/// # Errors
///
/// Returns [`RenderError`] if emission, same-vendor merge, or strict cross-vendor
/// residual checks fail.
pub fn render_tree_with_codec(
    config: &NeutralDeviceConfig,
    codec: &dyn PlatformCodec,
    mode: RenderMode,
) -> Result<RenderOutput, RenderError> {
    let target = codec.platform();
    let mut emitted = codec.emit(&config.model)?;

    if config.residual.is_empty() {
        emitted.set_order_weight();
        return Ok(RenderOutput {
            tree: emitted,
            dropped_residual: None,
        });
    }

    if config.residual.source_platform == Some(target) {
        emitted.merge(&config.residual.tree)?;
        emitted.set_order_weight();
        return Ok(RenderOutput {
            tree: emitted,
            dropped_residual: None,
        });
    }

    match mode {
        RenderMode::Strict => {
            let residual_count = config.residual.leaf_lineages().len();
            let sample_lineages = config
                .residual
                .redacted_sample_lineages(MAX_ERROR_SAMPLE_LINEAGES);
            Err(RenderError::UnmodeledVendorResiduals {
                source_platform: config.residual.source_platform,
                target_platform: target,
                residual_count,
                sample_lineages,
            })
        }
        RenderMode::AuditDropResidual => {
            emitted.set_order_weight();
            Ok(RenderOutput {
                tree: emitted,
                dropped_residual: Some(config.residual.tree.clone()),
            })
        }
    }
}

/// Renders `config` to `target` using the built-in codec for `target`.
///
/// # Errors
///
/// Returns [`RenderError::UnsupportedPlatform`] if no codec is registered for
/// `target`, or propagates errors from [`render_tree_with_codec`].
pub fn render_tree(
    config: &NeutralDeviceConfig,
    target: Platform,
    mode: RenderMode,
) -> Result<RenderOutput, RenderError> {
    let codec = codec_for_platform(target).ok_or(RenderError::UnsupportedPlatform(target))?;
    render_tree_with_codec(config, codec, mode)
}
