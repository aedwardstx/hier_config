//! Vendor-neutral IS-IS (ISO 10589 / RFC 1195) routing protocol models.
//!
//! Models IS-IS processes ([`IsisProcess`]), ISO NET addresses with parsed
//! `area_id` and `system_id` ([`IsisNetAddress`]), per-interface IS-IS settings
//! ([`IsisInterfaceConfig`]), levels ([`IsisLevel`]), and circuit network types
//! ([`IsisNetworkType`]).

use crate::schema::DEFAULT_VRF;
use crate::secret::SecretValue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Default IS-IS interface metric per ISO 10589 / RFC 1195.
pub const DEFAULT_ISIS_METRIC: u32 = 10;

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

/// IS-IS routing level (router `is-type` or interface `circuit-type`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsisLevel {
    /// Level 1 (intra-area) only.
    Level1,
    /// Level 2 (inter-area backbone) only.
    Level2,
    /// Both Level 1 and Level 2 (default).
    #[default]
    #[allow(non_camel_case_types)]
    Level1_2,
}

impl IsisLevel {
    /// Returns `true` if this level participates in Level 1 routing.
    #[must_use]
    pub const fn supports_l1(self) -> bool {
        matches!(self, Self::Level1 | Self::Level1_2)
    }

    /// Returns `true` if this level participates in Level 2 routing.
    #[must_use]
    pub const fn supports_l2(self) -> bool {
        matches!(self, Self::Level2 | Self::Level1_2)
    }

    /// Returns the intersection of two IS-IS levels, or `None` if disjoint.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Option<Self> {
        match (
            self.supports_l1() && other.supports_l1(),
            self.supports_l2() && other.supports_l2(),
        ) {
            (true, true) => Some(Self::Level1_2),
            (true, false) => Some(Self::Level1),
            (false, true) => Some(Self::Level2),
            (false, false) => None,
        }
    }

    /// Returns the canonical snake-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Level1 => "level_1",
            Self::Level2 => "level_2",
            Self::Level1_2 => "level_1_2",
        }
    }
}

/// IS-IS circuit network type.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsisNetworkType {
    /// Multi-access broadcast network (DIS election; default on Ethernet).
    #[default]
    Broadcast,
    /// Point-to-point circuit (no DIS election).
    PointToPoint,
}

impl IsisNetworkType {
    /// Returns the canonical snake-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Broadcast => "broadcast",
            Self::PointToPoint => "point_to_point",
        }
    }
}

/// Parsed ISO Network Entity Title (NET / NSAP address) for an IS-IS router.
///
/// An ISO NET is 8 to 20 bytes (16 to 40 hex characters):
/// - `area_id`: 1 to 13 bytes (AFI + area identifier, e.g. `49.0001`)
/// - `system_id`: 6 bytes formatted as `xxxx.xxxx.xxxx` (e.g. `1921.6800.1001`)
/// - `nsel`: 1 byte selector, typically `00`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IsisNetAddress {
    /// Canonical dotted ISO NET string (e.g. `49.0001.1921.6800.1001.00`).
    pub raw: String,
    /// Parsed area ID (AFI + area bytes, e.g. `49.0001`).
    pub area_id: String,
    /// Parsed 6-byte system ID (e.g. `1921.6800.1001`).
    pub system_id: String,
    /// Parsed 1-byte NSEL selector (e.g. `00`).
    pub nsel: String,
}

impl IsisNetAddress {
    /// Parses a dotted or undotted ISO NET string into an [`IsisNetAddress`].
    ///
    /// Returns `None` if the input does not contain an even number of 16..=40
    /// hexadecimal digits.
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut hex = String::with_capacity(trimmed.len());
        for ch in trimmed.chars() {
            if ch == '.' {
                continue;
            }
            if !ch.is_ascii_hexdigit() {
                return None;
            }
            hex.push(ch.to_ascii_lowercase());
        }

        // ISO NET must be 8..=20 bytes (16..=40 hex digits), even length.
        if hex.len() < 16 || hex.len() > 40 || !hex.len().is_multiple_of(2) {
            return None;
        }

        let nsel_start = hex.len() - 2;
        let sys_start = nsel_start - 12;
        let area_hex = &hex[..sys_start];
        let sys_hex = &hex[sys_start..nsel_start];
        let nsel = hex[nsel_start..].to_string();

        let area_id = format_area_hex(area_hex);
        let system_id = format!("{}.{}.{}", &sys_hex[0..4], &sys_hex[4..8], &sys_hex[8..12]);
        let raw = format!("{area_id}.{system_id}.{nsel}");

        Some(Self {
            raw,
            area_id,
            system_id,
            nsel,
        })
    }
}

impl fmt::Display for IsisNetAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn format_area_hex(area_hex: &str) -> String {
    // First byte (2 hex chars) is AFI, followed by groups of 4 hex chars
    // (with a trailing 2-char group if odd number of remaining bytes).
    if area_hex.len() <= 2 {
        return area_hex.to_string();
    }
    let mut parts = Vec::new();
    parts.push(&area_hex[..2]);
    let mut idx = 2;
    while idx < area_hex.len() {
        let end = (idx + 4).min(area_hex.len());
        parts.push(&area_hex[idx..end]);
        idx = end;
    }
    parts.join(".")
}

/// Vendor-neutral IS-IS per-interface configuration attached to [`crate::NeutralInterface`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisInterfaceConfig {
    /// IS-IS process tag this interface belongs to (`None` or `Some("")` for unnamed default process).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_tag: Option<String>,
    /// Optional per-interface circuit-type override (`None` inherits process [`IsisLevel`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<IsisLevel>,
    /// Optional Level 1 interface metric override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_l1: Option<u32>,
    /// Optional Level 2 interface metric override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_l2: Option<u32>,
    /// Whether IS-IS is passive on this interface (advertise prefix, do not form adjacencies).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
    /// Optional circuit network type (`None` defaults to [`IsisNetworkType::Broadcast`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_type: Option<IsisNetworkType>,
    /// Optional IS-IS interface authentication key / password, redacted by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_key: Option<SecretValue>,
}

impl IsisInterfaceConfig {
    /// Creates a default active [`IsisInterfaceConfig`] bound to `process_tag`.
    pub fn new(process_tag: Option<String>) -> Self {
        Self {
            process_tag,
            ..Self::default()
        }
    }

    /// Returns the effective [`IsisNetworkType`] (defaulting to [`IsisNetworkType::Broadcast`]).
    #[must_use]
    pub fn effective_network_type(&self) -> IsisNetworkType {
        self.network_type.unwrap_or(IsisNetworkType::Broadcast)
    }

    /// Returns the configured metric for the specified single level (`Level1` or `Level2`),
    /// or `None` if unset.
    #[must_use]
    pub const fn metric_for_level(&self, level: IsisLevel) -> Option<u32> {
        match level {
            IsisLevel::Level1 => self.metric_l1,
            IsisLevel::Level2 => self.metric_l2,
            IsisLevel::Level1_2 => match (self.metric_l1, self.metric_l2) {
                (Some(m), _) | (None, Some(m)) => Some(m),
                (None, None) => None,
            },
        }
    }
}

/// Vendor-neutral IS-IS routing process configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsisProcess {
    /// Process tag (e.g. `""` for unnamed IOS `router isis`, `"CORE"` for named IOS/EOS, `"default"` for Junos).
    pub tag: String,
    /// VRF owning this IS-IS process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// ISO NET address with parsed `area_id` and `system_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_address: Option<IsisNetAddress>,
    /// Router-wide IS-IS level (`is-type`, defaults to [`IsisLevel::Level1_2`]).
    #[serde(default)]
    pub level: IsisLevel,
    /// Interfaces explicitly marked passive under the IS-IS process.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub passive_interfaces: BTreeSet<String>,
    /// Whether `passive-interface default` is enabled on this process.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_interface_default: bool,
    /// Interfaces explicitly marked active (`no passive-interface <iface>`) when default is passive.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub active_interfaces: BTreeSet<String>,
    /// Whether directly connected routes are redistributed into IS-IS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed into IS-IS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
}

impl IsisProcess {
    /// Creates a new [`IsisProcess`] in the default VRF with [`IsisLevel::Level1_2`].
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            vrf: DEFAULT_VRF.to_string(),
            net_address: None,
            level: IsisLevel::Level1_2,
            passive_interfaces: BTreeSet::new(),
            passive_interface_default: false,
            active_interfaces: BTreeSet::new(),
            redistribute_connected: false,
            redistribute_static: false,
        }
    }

    /// Returns the parsed ISO area ID, if a NET address is configured.
    #[must_use]
    pub fn area_id(&self) -> Option<&str> {
        self.net_address.as_ref().map(|n| n.area_id.as_str())
    }

    /// Returns the parsed 6-byte ISO system ID, if a NET address is configured.
    #[must_use]
    pub fn system_id(&self) -> Option<&str> {
        self.net_address.as_ref().map(|n| n.system_id.as_str())
    }

    /// Returns `true` if `iface_name` is passive in this IS-IS process (considering
    /// both process-level passive settings and optional per-interface `passive` flag).
    #[must_use]
    pub fn is_interface_passive(
        &self,
        iface_name: &str,
        iface_cfg: Option<&IsisInterfaceConfig>,
    ) -> bool {
        if iface_cfg.is_some_and(|c| c.passive) {
            return true;
        }
        if self.passive_interface_default {
            !self.active_interfaces.contains(iface_name)
        } else {
            self.passive_interfaces.contains(iface_name)
        }
    }

    /// Computes the effective [`IsisLevel`] for an interface bound to this process.
    #[must_use]
    pub const fn effective_interface_level(
        &self,
        iface_cfg: &IsisInterfaceConfig,
    ) -> Option<IsisLevel> {
        match iface_cfg.level {
            Some(iface_level) => self.level.intersect(iface_level),
            None => Some(self.level),
        }
    }

    /// Returns `true` if an interface's `process_tag` binds to this process.
    #[must_use]
    pub fn matches_interface_tag(&self, iface_tag: Option<&str>) -> bool {
        match iface_tag {
            Some(t) if !t.is_empty() => self.tag == t,
            _ => self.tag.is_empty() || self.tag == DEFAULT_VRF,
        }
    }
}
