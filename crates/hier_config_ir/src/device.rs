//! 3-Ring device configuration envelope (`DeviceConfig`) and optional CLI provenance (`SourceProvenance`).

use crate::residual::ResidualConfig;
use crate::schema::{NeutralConfig, StructureId};
use crate::secret::serialize_with_secrets;
use crate::vendor_ext::VendorExtension;
use hier_config_core::Platform;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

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
}

impl SourceProvenance {
    /// Returns `true` when no provenance records are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.definition_lines.is_empty() && self.reference_lines.is_empty()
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
    /// Ring 2 typed vendor hardware/OS extension config (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_ext: Option<Box<VendorExtension>>,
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
    /// initializing it for `platform` on demand.
    pub fn vendor_ext_mut(&mut self, platform: Platform) -> &mut VendorExtension {
        self.vendor_ext
            .get_or_insert_with(|| Box::new(VendorExtension::for_platform(platform)))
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
    }

    #[test]
    fn empty_neutral_config_serializes_cleanly() {
        let cfg = NeutralConfig::new();
        let json = cfg.to_json(false).expect("serialize empty NeutralConfig");
        assert_eq!(json, "{}");
    }
}
