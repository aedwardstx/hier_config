//! Optional user device inventory (`inventory.json`) and parallel best-fit
//! auto-inventory builder.
//!
//! Gives operators explicit highest-precedence control over device platform,
//! site, and role assignments (via `--inventory <PATH>` or an auto-detected
//! `inventory.json` sidecar inside a config/repo directory), and lets users
//! pre-compute an accurate inventory cache once via `--build-inventory` or
//! `POST /api/v1/snapshots/{id}/inventory/build` so subsequent 4,600-device
//! loads are both instant and 100% accurate.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use hier_config_codecs::{
    BestFitDetection, DetectionConfidence, detect_platform_best_fit,
    detect_platform_with_confidence,
};
use hier_config_core::Platform;
pub use hier_config_questions_core::{
    discovery::DEFAULT_INVENTORY_FILENAME, discovery::InventoryDeviceSpec,
    discovery::InventoryRuleSpec, discovery::InventorySpec, discovery::ResolvedInventoryMatch,
    discovery::glob_matches_ci, discovery::parse_inventory_platform,
    discovery::platform_canonical_name,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::ServerError;

const fn default_schema_version() -> u32 {
    1
}

/// Optional user-supplied or auto-constructed device inventory (`inventory.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DeviceInventory {
    /// Schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional fallback platform when no explicit device entry or rule matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_platform: Option<String>,
    /// Explicit per-device metadata keyed by device name.
    #[serde(default)]
    pub devices: BTreeMap<String, InventoryDeviceEntry>,
    /// Ordered glob pattern rules (`*`, `?`, case-insensitive) applied when no
    /// explicit `devices` entry matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<InventoryRule>,
}

impl Default for DeviceInventory {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            default_platform: None,
            devices: BTreeMap::new(),
            rules: Vec::new(),
        }
    }
}

/// Per-device entry inside [`DeviceInventory::devices`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct InventoryDeviceEntry {
    /// Canonical platform name (e.g. `"HP_PROCURVE"`, `"ARISTA_EOS"`, `"CISCO_IOS"`).
    pub platform: String,
    /// Optional site override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Optional device role override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Detection confidence (`"high"`, `"medium"`, `"low"`, `"user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    /// Strict residual ratio (`0.0..=1.0`) measured during best-fit inventory build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_ratio: Option<f64>,
    /// Short machine-readable detection reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Glob-based override rule inside [`DeviceInventory::rules`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct InventoryRule {
    /// Case-insensitive glob pattern supporting `*` (any sequence) and `?` (any char).
    pub pattern: String,
    /// Platform name assigned when `pattern` matches the device name.
    pub platform: String,
    /// Optional site override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Optional role override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Summary statistics returned alongside a built [`DeviceInventory`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct InventoryBuildResponse {
    /// Number of devices classified.
    pub total_devices: usize,
    /// Number of devices where multi-platform trial-load was executed.
    pub trial_load_count: usize,
    /// Platform distribution (`platform_name -> device_count`).
    pub platform_counts: BTreeMap<String, usize>,
    /// Path written if persisted to disk (`write_sidecar: true` or `--build-inventory`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_path: Option<String>,
    /// The resulting [`DeviceInventory`].
    pub inventory: DeviceInventory,
}

/// Request body for `POST /api/v1/snapshots/{id}/inventory/build`.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct BuildInventoryRequest {
    /// When `true`, also write `inventory.json` into the snapshot's source directory
    /// (requires write capability and non-read-only mode).
    #[serde(default)]
    pub write_sidecar: bool,
    /// When `true`, force best-fit trial-load evaluation even for high-confidence
    /// signature matches.
    #[serde(default)]
    pub force_trial_load: bool,
}

impl From<InventoryDeviceEntry> for InventoryDeviceSpec {
    fn from(entry: InventoryDeviceEntry) -> Self {
        Self {
            platform: entry.platform,
            site: entry.site,
            role: entry.role,
            confidence: entry.confidence,
            residual_ratio: entry.residual_ratio,
            reason: entry.reason,
        }
    }
}

impl From<InventoryDeviceSpec> for InventoryDeviceEntry {
    fn from(spec: InventoryDeviceSpec) -> Self {
        Self {
            platform: spec.platform,
            site: spec.site,
            role: spec.role,
            confidence: spec.confidence,
            residual_ratio: spec.residual_ratio,
            reason: spec.reason,
        }
    }
}

impl From<InventoryRule> for InventoryRuleSpec {
    fn from(rule: InventoryRule) -> Self {
        Self {
            pattern: rule.pattern,
            platform: rule.platform,
            site: rule.site,
            role: rule.role,
        }
    }
}

impl From<InventoryRuleSpec> for InventoryRule {
    fn from(spec: InventoryRuleSpec) -> Self {
        Self {
            pattern: spec.pattern,
            platform: spec.platform,
            site: spec.site,
            role: spec.role,
        }
    }
}

impl From<DeviceInventory> for InventorySpec {
    fn from(inv: DeviceInventory) -> Self {
        Self {
            schema_version: inv.schema_version,
            default_platform: inv.default_platform,
            devices: inv
                .devices
                .into_iter()
                .map(|(k, v)| (k, InventoryDeviceSpec::from(v)))
                .collect(),
            rules: inv.rules.into_iter().map(InventoryRuleSpec::from).collect(),
        }
    }
}

impl From<&DeviceInventory> for InventorySpec {
    fn from(inv: &DeviceInventory) -> Self {
        Self::from(inv.clone())
    }
}

impl From<InventorySpec> for DeviceInventory {
    fn from(spec: InventorySpec) -> Self {
        Self {
            schema_version: spec.schema_version,
            default_platform: spec.default_platform,
            devices: spec
                .devices
                .into_iter()
                .map(|(k, v)| (k, InventoryDeviceEntry::from(v)))
                .collect(),
            rules: spec.rules.into_iter().map(InventoryRule::from).collect(),
        }
    }
}

impl DeviceInventory {
    /// Loads a [`DeviceInventory`] from a JSON file.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if the file cannot be read or parsed.
    pub fn from_file(path: &Path) -> Result<Self, ServerError> {
        let raw = fs::read_to_string(path).map_err(|err| {
            ServerError::BadRequest(format!(
                "failed to read inventory file '{}': {err}",
                path.display()
            ))
        })?;
        serde_json::from_str::<Self>(&raw).map_err(|err| {
            ServerError::BadRequest(format!(
                "invalid inventory JSON in '{}': {err}",
                path.display()
            ))
        })
    }

    /// Writes this [`DeviceInventory`] as pretty-printed JSON to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if serialization or file writing fails.
    pub fn write_to_file(&self, path: &Path) -> Result<(), ServerError> {
        let json = serde_json::to_string_pretty(self).map_err(|err| {
            ServerError::Internal(format!("failed to serialize inventory JSON: {err}"))
        })?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                ServerError::Internal(format!(
                    "failed to create inventory parent directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        fs::write(path, format!("{json}\n")).map_err(|err| {
            ServerError::Internal(format!(
                "failed to write inventory file '{}': {err}",
                path.display()
            ))
        })
    }

    /// Auto-loads `<dir>/inventory.json` if present and valid.
    #[must_use]
    pub fn load_sidecar(dir: &Path) -> Option<Self> {
        let candidate = dir.join(DEFAULT_INVENTORY_FILENAME);
        if !candidate.is_file() {
            return None;
        }
        match Self::from_file(&candidate) {
            Ok(inv) => Some(inv),
            Err(err) => {
                tracing::warn!(
                    path = %candidate.display(),
                    error = %err,
                    "ignoring invalid sidecar inventory.json"
                );
                None
            }
        }
    }

    /// Resolves platform/site/role for `device_name` with precedence:
    /// 1. Exact key in `devices`
    /// 2. Case-insensitive key in `devices`
    /// 3. First matching glob rule in `rules`
    /// 4. `default_platform`
    #[must_use]
    pub fn resolve(&self, device_name: &str) -> Option<ResolvedInventoryMatch> {
        if let Some(entry) = self.devices.get(device_name)
            && let Some(platform) = parse_inventory_platform(&entry.platform)
        {
            return Some(ResolvedInventoryMatch {
                platform,
                site: entry.site.clone(),
                role: entry.role.clone(),
            });
        }
        if let Some((_, entry)) = self
            .devices
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(device_name))
            && let Some(platform) = parse_inventory_platform(&entry.platform)
        {
            return Some(ResolvedInventoryMatch {
                platform,
                site: entry.site.clone(),
                role: entry.role.clone(),
            });
        }
        for rule in &self.rules {
            if glob_matches_ci(&rule.pattern, device_name)
                && let Some(platform) = parse_inventory_platform(&rule.platform)
            {
                return Some(ResolvedInventoryMatch {
                    platform,
                    site: rule.site.clone(),
                    role: rule.role.clone(),
                });
            }
        }
        if let Some(def) = &self.default_platform
            && let Some(platform) = parse_inventory_platform(def)
        {
            return Some(ResolvedInventoryMatch {
                platform,
                site: None,
                role: None,
            });
        }
        None
    }

    /// Merges another inventory as a lower-precedence base (entries in `self` win).
    #[must_use]
    pub fn with_fallback(mut self, fallback: Self) -> Self {
        for (k, v) in fallback.devices {
            self.devices.entry(k).or_insert(v);
        }
        self.rules.extend(fallback.rules);
        if self.default_platform.is_none() {
            self.default_platform = fallback.default_platform;
        }
        self
    }
}

/// Evaluates a single device's raw config text into an [`InventoryDeviceEntry`]
/// using fast signatures + best-fit trial-load fallback.
#[must_use]
pub fn classify_device_for_inventory(
    text: &str,
    hint: Option<Platform>,
    site: Option<String>,
    role: Option<String>,
    force_trial_load: bool,
) -> (InventoryDeviceEntry, bool) {
    let fast = detect_platform_with_confidence(text);
    let det: BestFitDetection = if force_trial_load || fast.confidence != DetectionConfidence::High
    {
        detect_platform_best_fit(text, hint)
    } else {
        // Still run `detect_platform_best_fit` so residual_ratio is measured and
        // any high-residual (>25%) high-confidence match gets rescued.
        detect_platform_best_fit(text, Some(hint.unwrap_or(fast.platform)))
    };

    let entry = InventoryDeviceEntry {
        platform: platform_canonical_name(det.platform).to_string(),
        site,
        role,
        confidence: Some(det.confidence.as_str().to_string()),
        residual_ratio: Some((det.residual_ratio * 10_000.0).round() / 10_000.0),
        reason: Some(det.reason.to_string()),
    };
    (entry, det.used_trial_load)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matcher_supports_wildcards_case_insensitively() {
        assert!(glob_matches_ci("branch-*-sw*", "BRANCH-01-MDF-SW01"));
        assert!(glob_matches_ci("dc-leaf-???-04", "dc-leaf-pod-04"));
        assert!(!glob_matches_ci("dc-spine-*", "dc-leaf-pod-04"));
        assert!(glob_matches_ci("*", "anything"));
    }

    #[test]
    fn inventory_resolution_precedence_and_roundtrip() {
        let mut inv = DeviceInventory {
            schema_version: 1,
            default_platform: Some("CISCO_IOS".to_string()),
            devices: BTreeMap::new(),
            rules: vec![InventoryRule {
                pattern: "branch-*-sw*".to_string(),
                platform: "HP_PROCURVE".to_string(),
                site: Some("branch".to_string()),
                role: Some("switch".to_string()),
            }],
        };
        inv.devices.insert(
            "dc-leaf-pod-04".to_string(),
            InventoryDeviceEntry {
                platform: "ARISTA_EOS".to_string(),
                site: Some("pod".to_string()),
                role: Some("leaf".to_string()),
                confidence: Some("high".to_string()),
                residual_ratio: Some(0.01),
                reason: Some("arista_eos_command_header".to_string()),
            },
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("inventory.json");
        inv.write_to_file(&path).expect("write");
        let loaded = DeviceInventory::from_file(&path).expect("read");
        assert_eq!(loaded, inv);

        let leaf = loaded.resolve("DC-LEAF-POD-04").expect("case-insensitive");
        assert_eq!(leaf.platform, Platform::AristaEos);
        assert_eq!(leaf.site.as_deref(), Some("pod"));

        let sw = loaded.resolve("branch-01-mdf-sw01").expect("rule match");
        assert_eq!(sw.platform, Platform::HpProcurve);
        assert_eq!(sw.role.as_deref(), Some("switch"));

        let other = loaded.resolve("unknown-rtr-01").expect("default");
        assert_eq!(other.platform, Platform::CiscoIos);
    }
}
