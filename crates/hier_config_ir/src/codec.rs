//! Bidirectional platform codec trait, render modes, and lowering/rendering entrypoints.

use crate::device::DeviceConfig;
use crate::residual::{ConsumedNodes, ResidualConfig};
use crate::schema::NeutralConfig;
use crate::vendor_ext::VendorExtension;
use hier_config_core::{DriverRules, NodeId, Platform, Tree, TreeError};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

/// Maximum number of residual command lineages included in [`RenderError::UnmodeledVendorResiduals`].
pub const MAX_ERROR_SAMPLE_LINEAGES: usize = 20;

/// Controls whether unreferenced or disabled policy/object definitions are
/// eagerly retained in [`NeutralConfig`] or left dormant in [`ResidualConfig`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoweringMode {
    /// Lower and retain all defined structures in [`NeutralConfig`] (default).
    #[default]
    Full,
    /// Retain only structures reachable from active configuration roots in
    /// [`NeutralConfig`]; unreachable and disabled definitions are recorded in
    /// [`NeutralConfig::dormant_structures`], unmarked in [`ConsumedNodes`],
    /// and tagged in [`ResidualConfig::dormant_roots`].
    ActiveOnly,
    /// Skip Ring 1b management-plane and Ring 2 vendor-extension lowering for
    /// maximum speed and zero management memory overhead on forwarding-only queries.
    ForwardingOnly,
}

const fn default_true() -> bool {
    true
}

/// Options controlling vendor tree lowering behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LoweringOptions {
    /// Policy/object lowering mode (defaults to [`LoweringMode::Full`]).
    #[serde(default)]
    pub mode: LoweringMode,
    /// Whether to retain per-structure CLI line-text provenance in [`DeviceConfig::provenance`].
    /// Defaults to `false` on dataplane and fleet model-only loads.
    #[serde(default)]
    pub retain_provenance: bool,
    /// Whether to project unconsumed vendor commands into [`DeviceConfig::residual`].
    /// Defaults to `true`; set to `false` on dataplane/fleet loads to skip residual projection.
    #[serde(default = "default_true")]
    pub retain_residual: bool,
}

impl Default for LoweringOptions {
    fn default() -> Self {
        Self::full()
    }
}

impl LoweringOptions {
    /// Creates [`LoweringOptions`] with [`LoweringMode::Full`].
    #[must_use]
    pub const fn full() -> Self {
        Self {
            mode: LoweringMode::Full,
            retain_provenance: false,
            retain_residual: true,
        }
    }

    /// Creates [`LoweringOptions`] with [`LoweringMode::ActiveOnly`].
    #[must_use]
    pub const fn active_only() -> Self {
        Self {
            mode: LoweringMode::ActiveOnly,
            retain_provenance: false,
            retain_residual: true,
        }
    }

    /// Creates [`LoweringOptions`] with [`LoweringMode::ForwardingOnly`].
    #[must_use]
    pub const fn forwarding_only() -> Self {
        Self {
            mode: LoweringMode::ForwardingOnly,
            retain_provenance: false,
            retain_residual: true,
        }
    }

    /// Enables or disables [`Self::retain_provenance`].
    #[must_use]
    pub const fn with_retain_provenance(mut self, retain: bool) -> Self {
        self.retain_provenance = retain;
        self
    }

    /// Enables or disables [`Self::retain_residual`].
    #[must_use]
    pub const fn with_retain_residual(mut self, retain: bool) -> Self {
        self.retain_residual = retain;
        self
    }
}

/// Controls how [`render_tree_with_codec`] handles non-empty residuals during cross-vendor rendering.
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

    /// Returns `true` if [`Self::canonicalize_tree`] transforms the input tree.
    ///
    /// Codecs whose canonicalization is a no-op can override this to return
    /// `false` so [`Self::canonicalize_tree_cow`] and
    /// [`Self::canonicalize_owned_tree`] skip cloning entirely.
    fn needs_canonicalize(&self) -> bool {
        true
    }

    /// Redacts platform-specific secret-bearing tokens from a single raw
    /// configuration line.
    ///
    /// Defaults to the vendor-neutral fallback [`crate::secret::redact_secret_line`].
    fn redact_secret_line(&self, line: &str) -> String {
        crate::secret::redact_secret_line(line)
    }

    /// Redacts every line in a configuration lineage using [`Self::redact_secret_line`].
    fn redact_lineage(&self, lineage: &[String]) -> Vec<String> {
        lineage
            .iter()
            .map(|line| self.redact_secret_line(line))
            .collect()
    }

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

    /// Normalizes a borrowed [`Tree`] before lowering, returning
    /// [`Cow::Borrowed`] when [`Self::needs_canonicalize`] is `false` or
    /// [`Cow::Owned`] when canonicalization produces a transformed tree.
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if canonicalization fails.
    fn canonicalize_tree_cow<'a>(&self, tree: &'a Tree) -> Result<Cow<'a, Tree>, LowerError> {
        if !self.needs_canonicalize() {
            return Ok(Cow::Borrowed(tree));
        }
        Ok(Cow::Owned(self.canonicalize_tree(tree)?))
    }

    /// Normalizes an owned [`Tree`] before lowering, avoiding a full clone when
    /// the codec can canonicalize in place or does not need canonicalization.
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if canonicalization fails.
    fn canonicalize_owned_tree(&self, tree: Tree) -> Result<Tree, LowerError> {
        if !self.needs_canonicalize() {
            return Ok(tree);
        }
        self.canonicalize_tree(&tree)
    }

    /// Lowers a canonicalized [`Tree`] into a [`NeutralConfig`] (Ring 1) and optional
    /// [`VendorExtension`] (Ring 2), marking every consumed [`hier_config_core::NodeId`]
    /// in `consumed`.
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if a modeled construct cannot be parsed.
    fn lower(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError>;

    /// Mode-aware variant of [`Self::lower`].
    ///
    /// Built-in codecs override this to skip inline Ring 1b (`ManagementConfig`,
    /// `MulticastConfig`) and Ring 2 (`VendorExtension`) allocations when
    /// `mode == LoweringMode::ForwardingOnly`, recording skipped nodes via
    /// [`ConsumedNodes::mark_skipped_by_mode`]. Defaults to calling [`Self::lower`].
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if a modeled construct cannot be parsed.
    fn lower_with_mode(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<VendorExtension>>,
        consumed: &mut ConsumedNodes,
        mode: LoweringMode,
    ) -> Result<NeutralConfig, LowerError> {
        let _ = mode;
        self.lower(canonical_tree, vendor_ext, consumed)
    }

    /// Emits a canonical vendor [`Tree`] representing `model` (Ring 1) and optional
    /// `vendor_ext` (Ring 2).
    ///
    /// # Errors
    ///
    /// Returns [`RenderError`] if the model cannot be emitted for this platform.
    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&VendorExtension>,
    ) -> Result<Tree, RenderError>;

    /// Lowers Ring 1b [`crate::ManagementConfig`] and Ring 2 [`crate::VendorExtension`]
    /// stanzas from `canonical_tree` into `model` / `vendor_ext`, marking consumed nodes in `consumed`.
    ///
    /// Skipped automatically when [`LoweringMode::ForwardingOnly`] is active.
    ///
    /// # Errors
    ///
    /// Returns [`LowerError`] if a management or extension construct cannot be parsed.
    fn lower_management_and_extensions(
        &self,
        _canonical_tree: &Tree,
        _model: &mut NeutralConfig,
        _vendor_ext: &mut Option<Box<VendorExtension>>,
        _consumed: &mut ConsumedNodes,
    ) -> Result<(), LowerError> {
        Ok(())
    }
}

/// Lowers `tree` using an explicit [`PlatformCodec`], returning a
/// [`DeviceConfig`] pairing the typed model, vendor extensions, and all unconsumed residuals.
///
/// Defaults to [`LoweringMode::Full`].
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization, lowering, or residual projection fails.
pub fn lower_tree_with_codec(
    tree: &Tree,
    codec: &dyn PlatformCodec,
) -> Result<DeviceConfig, LowerError> {
    lower_tree_with_codec_opts(tree, codec, LoweringOptions::full())
}

fn build_provenance(
    canonical: &Tree,
    consumed: &mut ConsumedNodes,
    retain: bool,
) -> Option<std::sync::Arc<crate::device::SourceProvenance>> {
    if !retain {
        return None;
    }
    let mut prov = consumed.provenance.take().unwrap_or_default();
    for (sid, node_ids) in &consumed.definition_spans {
        let entry = prov.definition_lines.entry(sid.clone()).or_default();
        for &nid in node_ids {
            if let Some(node) = canonical.arena.get(nid) {
                let line = node.text.to_string();
                if !entry.contains(&line) {
                    entry.push(line);
                }
            }
        }
    }
    Some(std::sync::Arc::new(prov))
}

fn lower_canonical_tree_with_codec_opts(
    canonical: &Tree,
    codec: &dyn PlatformCodec,
    opts: LoweringOptions,
    project_residual: bool,
) -> Result<DeviceConfig, LowerError> {
    let mut consumed = ConsumedNodes::for_tree_with_provenance(canonical, opts.retain_provenance);
    let mut vendor_ext: Option<Box<VendorExtension>> = None;
    let mut neutral =
        codec.lower_with_mode(canonical, &mut vendor_ext, &mut consumed, opts.mode)?;
    if opts.mode != LoweringMode::ForwardingOnly {
        codec.lower_management_and_extensions(
            canonical,
            &mut neutral,
            &mut vendor_ext,
            &mut consumed,
        )?;
    }
    let mut dormant_source_roots: BTreeSet<NodeId> = BTreeSet::new();
    if opts.mode == LoweringMode::ForwardingOnly && project_residual {
        dormant_source_roots.extend(consumed.skipped_by_mode_roots.iter().copied());
        let mut probe_neutral = NeutralConfig::new();
        let mut probe_ext: Option<Box<VendorExtension>> = None;
        let mut probe_consumed = consumed.clone();
        let _ = codec.lower_management_and_extensions(
            canonical,
            &mut probe_neutral,
            &mut probe_ext,
            &mut probe_consumed,
        );
        for (nid, node) in canonical.arena.iter() {
            if nid == canonical.root
                || consumed.is_consumed(nid)
                || !probe_consumed.is_consumed(nid)
            {
                continue;
            }
            if node.is_leaf() {
                dormant_source_roots.insert(nid);
            } else {
                let all_leaves_consumed = canonical.descendants(nid).all(|desc| {
                    canonical
                        .get(desc)
                        .is_none_or(|d| !d.is_leaf() || probe_consumed.is_consumed(desc))
                });
                if all_leaves_consumed {
                    dormant_source_roots.insert(nid);
                }
            }
        }
    }
    if opts.mode == LoweringMode::ActiveOnly {
        let active = neutral.compute_active_structure_closure_with_ext(vendor_ext.as_deref());
        let pruned = neutral.prune_unreachable_structures(&active);
        if project_residual {
            for id in &pruned {
                let roots: Vec<NodeId> = consumed.definition_nodes(id).to_vec();
                for root_id in roots {
                    consumed.unmark_subtree(canonical, root_id);
                    dormant_source_roots.insert(root_id);
                }
            }
        }
    }
    if vendor_ext.as_deref().is_some_and(|ve| ve.data().is_empty()) {
        vendor_ext = None;
    }
    let provenance = build_provenance(canonical, &mut consumed, opts.retain_provenance);
    neutral.shrink_to_fit();
    let residual = if project_residual {
        ResidualConfig::from_unconsumed_with_dormant(canonical, &consumed, &dormant_source_roots)?
    } else {
        ResidualConfig::empty_for_platform(codec.platform())
    };
    Ok(DeviceConfig {
        neutral,
        vendor_ext: vendor_ext.map(|b| std::sync::Arc::new(*b)),
        residual,
        provenance,
    })
}

/// Lowers `tree` using an explicit [`PlatformCodec`] and [`LoweringOptions`],
/// returning a [`DeviceConfig`] pairing the typed model with vendor extensions and
/// all unconsumed residuals.
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization, lowering, or residual projection fails.
pub fn lower_tree_with_codec_opts(
    tree: &Tree,
    codec: &dyn PlatformCodec,
    opts: LoweringOptions,
) -> Result<DeviceConfig, LowerError> {
    let canonical = codec.canonicalize_tree_cow(tree)?;
    lower_canonical_tree_with_codec_opts(&canonical, codec, opts, opts.retain_residual)
}

/// Lowers a borrowed `tree` into a [`DeviceConfig`] without projecting an unmodeled
/// [`ResidualConfig`] tree (retaining Ring 1 `neutral` and Ring 2 `vendor_ext`).
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization or lowering fails.
pub fn lower_tree_model_only_ref_with_codec(
    tree: &Tree,
    codec: &dyn PlatformCodec,
) -> Result<DeviceConfig, LowerError> {
    lower_tree_model_only_ref_with_codec_opts(tree, codec, LoweringOptions::full())
}

/// Lowers a borrowed `tree` into a [`DeviceConfig`] using explicit [`LoweringOptions`]
/// without projecting an unmodeled [`ResidualConfig`] tree.
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization or lowering fails.
pub fn lower_tree_model_only_ref_with_codec_opts(
    tree: &Tree,
    codec: &dyn PlatformCodec,
    opts: LoweringOptions,
) -> Result<DeviceConfig, LowerError> {
    let canonical = codec.canonicalize_tree_cow(tree)?;
    lower_canonical_tree_with_codec_opts(&canonical, codec, opts, false)
}

/// Lowers an owned `tree` into a [`DeviceConfig`] without projecting an unmodeled
/// [`ResidualConfig`] tree.
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization or lowering fails.
pub fn lower_tree_model_only_with_codec(
    tree: Tree,
    codec: &dyn PlatformCodec,
) -> Result<DeviceConfig, LowerError> {
    lower_tree_model_only_with_codec_opts(tree, codec, LoweringOptions::full())
}

/// Lowers an owned `tree` into a [`DeviceConfig`] using explicit [`LoweringOptions`]
/// without projecting an unmodeled [`ResidualConfig`] tree.
///
/// # Errors
///
/// Returns [`LowerError`] if canonicalization or lowering fails.
pub fn lower_tree_model_only_with_codec_opts(
    mut tree: Tree,
    codec: &dyn PlatformCodec,
    opts: LoweringOptions,
) -> Result<DeviceConfig, LowerError> {
    let parent_dup = std::mem::take(&mut tree.driver.rules.parent_allows_duplicate_child);
    let indentation = tree.driver.rules.indentation;
    tree.driver.rules = DriverRules {
        indentation,
        parent_allows_duplicate_child: parent_dup,
        ..DriverRules::default()
    };
    let canonical = codec.canonicalize_owned_tree(tree)?;
    lower_canonical_tree_with_codec_opts(&canonical, codec, opts, false)
}

/// Renders `config` using an explicit [`PlatformCodec`] and [`RenderMode`].
///
/// # Errors
///
/// Returns [`RenderError`] if emission, same-vendor merge, or strict cross-vendor
/// residual checks fail.
pub fn render_tree_with_codec(
    config: &DeviceConfig,
    codec: &dyn PlatformCodec,
    mode: RenderMode,
) -> Result<RenderOutput, RenderError> {
    let target = codec.platform();
    let matching_ext = config
        .vendor_ext
        .as_deref()
        .filter(|ve| ve.platform_name() == target.as_str());
    let mut emitted = codec.emit(&config.neutral, matching_ext)?;

    if config.residual.is_empty() {
        emitted.set_order_weight();
        return Ok(RenderOutput {
            tree: emitted,
            dropped_residual: None,
        });
    }

    if config.residual.source_platform == Some(target) {
        merge_residual_tree(&mut emitted, &config.residual.tree)?;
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
                dropped_residual: Some((*config.residual.tree).clone()),
            })
        }
    }
}

/// Merges `residual` into `dest`, coalescing matching parent stanza headers
/// even on platforms whose driver sets `parent_allows_duplicate_child` (such
/// as Fortinet `FortiOS` `config` blocks).
fn merge_residual_tree(dest: &mut Tree, residual: &Tree) -> Result<(), TreeError> {
    merge_residual_children(dest, dest.root, residual, residual.root)
}

fn merge_residual_children(
    dest: &mut Tree,
    dst_parent: NodeId,
    residual: &Tree,
    src_parent: NodeId,
) -> Result<(), TreeError> {
    let src_children: Vec<_> = residual.arena[src_parent].children.iter().collect();
    for src_id in src_children {
        let Some(src_node) = residual.get(src_id) else {
            continue;
        };
        let dst_id = if let Some(existing) = dest.get_child_by_text(dst_parent, &src_node.text) {
            existing
        } else {
            dest.add_child(dst_parent, &src_node.text, false, false)?
        };
        if src_node.is_branch() {
            merge_residual_children(dest, dst_id, residual, src_id)?;
        }
    }
    Ok(())
}
