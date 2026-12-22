//! 3-Ring device configuration envelope (`DeviceConfig`) and optional CLI provenance (`SourceProvenance`).

use crate::residual::ResidualConfig;
use crate::schema::{NeutralConfig, StructureId};
use crate::secret::serialize_with_secrets;
use crate::vendor_ext::VendorExtension;
use hier_config_core::Platform;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Structured source-configuration provenance citation identifying the exact
/// device, optional source file, 1-based line range, and verbatim vendor CLI
/// stanza responsible for a verification finding, route, ACL action, NAT
/// translation, or PBR redirect.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConfigCitation {
    /// Canonical device hostname owning the cited stanza.
    pub device: String,
    /// Optional source file path or logical filename for the device configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// 1-based inclusive starting line number in the raw configuration text.
    pub line_start: usize,
    /// 1-based inclusive ending line number in the raw configuration text.
    pub line_end: usize,
    /// Verbatim vendor configuration stanza extracted from `line_start..=line_end`.
    pub stanza: String,
}

impl ConfigCitation {
    /// Creates a new [`ConfigCitation`].
    #[must_use]
    pub fn new(
        device: impl Into<String>,
        source_file: Option<String>,
        line_start: usize,
        line_end: usize,
        stanza: impl Into<String>,
    ) -> Self {
        Self {
            device: device.into(),
            source_file,
            line_start,
            line_end: line_end.max(line_start),
            stanza: stanza.into(),
        }
    }

    /// Formats a compact human-readable citation badge such as `r1.cfg:L12-L15`
    /// or `r1.cfg:L12` (falling back to the device name when `source_file` is `None`).
    #[must_use]
    pub fn format_location(&self) -> String {
        let label = self
            .source_file
            .as_deref()
            .and_then(|p| p.rsplit(['/', '\\']).next())
            .filter(|s| !s.is_empty())
            .unwrap_or(self.device.as_str());
        if self.line_start == self.line_end {
            format!("{label}:L{}", self.line_start)
        } else {
            format!("{label}:L{}-L{}", self.line_start, self.line_end)
        }
    }
}

/// Optional CLI line-number / source-text provenance retained during diagnostic lowering
/// (`LoweringOptions::retain_provenance == true`).
///
/// Elided (`None`) on dataplane and fleet model-only loads to eliminate per-device
/// source-line `String` allocations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceProvenance {
    /// Source CLI line text(s) where each [`StructureId`] was defined.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub definition_lines: BTreeMap<StructureId, Vec<String>>,
    /// Source CLI line text for `(StructureId, context)` reference sites.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reference_lines: BTreeMap<(StructureId, String), String>,
    /// Optional source file path or logical filename for the device configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Optional verbatim raw configuration text for exact 1-based line citation resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_config: Option<String>,
}

impl SourceProvenance {
    /// Returns `true` when no provenance records are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.definition_lines.is_empty()
            && self.reference_lines.is_empty()
            && self.source_file.is_none()
            && self.raw_config.is_none()
    }

    /// Creates a [`SourceProvenance`] carrying optional `source_file` and verbatim `raw_config`.
    #[must_use]
    pub fn with_raw_source(source_file: Option<String>, raw_config: impl Into<String>) -> Self {
        Self {
            definition_lines: BTreeMap::new(),
            reference_lines: BTreeMap::new(),
            source_file,
            raw_config: Some(raw_config.into()),
        }
    }
}

/// Complete 3-Ring device configuration state (`<= 336 B` stack footprint).
///
/// - **Ring 1 (`neutral`)**: Pure vendor-neutral declarative intent ([`NeutralConfig`]).
/// - **Ring 2 (`vendor_ext`)**: Typed platform/hardware extensions ([`VendorExtension`]).
/// - **Ring 3 (`residual`)**: Lossless unmodeled vendor CLI tree ([`ResidualConfig`]).
/// - **Provenance (`provenance`)**: Optional CLI source spans ([`SourceProvenance`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceConfig {
    /// Ring 1 vendor-neutral configuration intent.
    pub neutral: NeutralConfig,
    /// Ring 2 typed vendor hardware/OS extension config (`8 B` when absent, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_ext: Option<Arc<VendorExtension>>,
    /// Ring 3 unmodeled vendor-specific commands preserved as a first-class `Tree`.
    #[serde(default)]
    pub residual: ResidualConfig,
    /// Optional CLI line-number / source-text provenance (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Arc<SourceProvenance>>,
}

/// Compatibility alias for [`DeviceConfig`].
pub type NeutralDeviceConfig = DeviceConfig;

impl DeviceConfig {
    /// Creates a [`DeviceConfig`] from a Ring 1 [`NeutralConfig`] and Ring 3 [`ResidualConfig`].
    #[must_use]
    pub const fn new(neutral: NeutralConfig, residual: ResidualConfig) -> Self {
        Self {
            neutral,
            vendor_ext: None,
            residual,
            provenance: None,
        }
    }

    /// Creates a residual-free [`DeviceConfig`] from a programmatic [`NeutralConfig`].
    #[must_use]
    pub fn from_neutral(neutral: NeutralConfig) -> Self {
        Self {
            neutral,
            vendor_ext: None,
            residual: ResidualConfig::empty(),
            provenance: None,
        }
    }

    /// Alias for [`Self::from_neutral`].
    #[must_use]
    pub fn from_model(neutral: NeutralConfig) -> Self {
        Self::from_neutral(neutral)
    }

    /// Returns a mutable reference to this device's Ring 2 [`VendorExtension`],
    /// initializing it for `platform` (or copy-on-write cloning the `Arc`) on demand.
    pub fn vendor_ext_mut(&mut self, platform: Platform) -> &mut VendorExtension {
        let arc = self
            .vendor_ext
            .get_or_insert_with(|| Arc::new(VendorExtension::for_platform(platform)));
        Arc::make_mut(arc)
    }

    /// Attaches raw configuration text and optional source filename to this device's
    /// [`SourceProvenance`] for exact 1-based line citation resolution.
    #[must_use]
    pub fn with_raw_source(
        mut self,
        source_file: Option<String>,
        raw_config: impl Into<String>,
    ) -> Self {
        let mut prov = self.provenance.as_deref().cloned().unwrap_or_default();
        prov.source_file = source_file.or(prov.source_file);
        prov.raw_config = Some(raw_config.into());
        self.provenance = Some(Arc::new(prov));
        self
    }

    /// Serializes this device envelope to JSON, redacting [`crate::SecretValue`] fields
    /// unless `include_secrets` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self, include_secrets: bool) -> Result<String, serde_json::Error> {
        serialize_with_secrets(include_secrets, || serde_json::to_string_pretty(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::InterfaceConfig;

    #[test]
    fn ir_struct_size_budgets() {
        let iface_bytes = size_of::<InterfaceConfig>();
        let neutral_bytes = size_of::<NeutralConfig>();
        let device_bytes = size_of::<DeviceConfig>();
        let zpr_bytes = size_of::<crate::firewall::ZonePolicyRule>();
        let nog_bytes = size_of::<crate::policy_fwd::NetworkObjectGroup>();
        assert!(
            iface_bytes <= 128,
            "InterfaceConfig exceeded budget: {iface_bytes} B > 128 B"
        );
        assert!(
            neutral_bytes <= 256,
            "NeutralConfig exceeded budget: {neutral_bytes} B > 256 B"
        );
        assert!(
            device_bytes <= 336,
            "DeviceConfig exceeded budget: {device_bytes} B > 336 B"
        );
        assert!(
            zpr_bytes <= 112,
            "ZonePolicyRule exceeded budget: {zpr_bytes} B > 112 B"
        );
        assert!(
            nog_bytes <= 32,
            "NetworkObjectGroup exceeded budget: {nog_bytes} B > 32 B"
        );
    }

    #[test]
    fn empty_neutral_config_serializes_cleanly() {
        let cfg = NeutralConfig::new();
        let json = cfg.to_json(false).expect("serialize empty NeutralConfig");
        assert_eq!(json, "{}");
    }
}
