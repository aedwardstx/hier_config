//! Vendor-neutral IS-IS (ISO 10589 / RFC 1195) routing protocol models.
//!
//! Models IS-IS processes ([`IsisProcess`]), ISO NET addresses with parsed
//! `area_id` and `system_id` ([`IsisNetAddress`]), per-interface IS-IS settings
//! ([`IsisInterfaceConfig`]), levels ([`IsisLevel`]), and circuit network types
//! ([`IsisNetworkType`]).

use crate::bfd::InterfaceBfdConfig;
use crate::mpls::{LabelBlock, TiLfaConfig};
use crate::primitives::IpPrefix;
use crate::schema::DEFAULT_VRF;
use crate::secret::SecretValue;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Default IS-IS interface metric per ISO 10589 / RFC 1195.
pub const DEFAULT_ISIS_METRIC: u32 = 10;

/// Maximum per-interface metric under RFC 1195 narrow metrics (6-bit field).
pub const NARROW_MAX_INTERFACE_METRIC: u32 = 63;

/// Maximum cumulative path metric under RFC 1195 narrow metrics (10-bit field).
pub const NARROW_MAX_PATH_METRIC: u32 = 1023;

/// Maximum per-interface metric under RFC 5305 wide metrics (24-bit field minus unreachable).
pub const WIDE_MAX_INTERFACE_METRIC: u32 = 0x00FF_FFFE;

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

const fn default_level2() -> IsisLevel {
    IsisLevel::Level2
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_metric_style(style: &IsisMetricStyle) -> bool {
    matches!(style, IsisMetricStyle::Wide)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_address_family(af: &IsisAddressFamily) -> bool {
    matches!(af, IsisAddressFamily::Both)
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
#[serde(deny_unknown_fields)]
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

/// Segment Routing (SR-MPLS) Prefix-SID attached to an IS-IS or OSPF interface address-family (#10136).
#[allow(clippy::struct_excessive_bools)]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct SrPrefixSid {
    /// Optional Flex-Algo / SR algorithm ID (`None` = default SPF algorithm 0, `Some(1)` = Strict-SPF, `Some(128..=255)` = Flex-Algo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<u8>,
    /// SID index (`prefix-sid ... index <val>`) or absolute MPLS label (`is_absolute = true`).
    pub value: u32,
    /// `true` when configured as `absolute <label>`, `false` for `index <idx>`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_absolute: bool,
    /// `true` when `explicit-null` (`E-flag`) requests Explicit Null (`0`/`2`) instead of Implicit Null (`3`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub explicit_null: bool,
    /// `true` when `no-php-flag` / `php-disable` (`P-flag`) suppresses penultimate-hop popping.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_php: bool,
    /// `true` when `n-flag-clear` marks this Prefix-SID as non-Node-SID (e.g. anycast SID).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub n_flag_clear: bool,
    /// `true` when configured as `strict-spf` (`algorithm 1`, RFC 8660 / RFC 9350).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_spf: bool,
}

/// IS-IS Flexible Algorithm (`flex-algo <128..=255>`) definition (#10136).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsisFlexAlgo {
    /// Flex-Algo numeric identifier (`128..=255`).
    pub id: u8,
    /// Metric type (`"delay"`, `"te"`, `"igp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_type: Option<String>,
    /// Definition election priority (`0..=255`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    /// Whether `advertise-definition` is enabled on this node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub advertise_definition: bool,
    /// Administrative link affinities excluded by this Flex-Algo (`affinity exclude-any ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affinity_exclude_any: Vec<String>,
    /// Administrative link affinities matched via include-any (`affinity include-any ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affinity_include_any: Vec<String>,
    /// Administrative link affinities matched via include-all (`affinity include-all ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affinity_include_all: Vec<String>,
}

/// Vendor-neutral IS-IS per-interface configuration attached to [`crate::NeutralInterface`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Optional per-interface IS-IS BFD liveness detection settings (#1607, #9736).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfd: Option<InterfaceBfdConfig>,
    /// Explicit Level 1 hello interval in seconds (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_interval_l1_secs: Option<u32>,
    /// Explicit Level 2 hello interval in seconds (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_interval_l2_secs: Option<u32>,
    /// Explicit Level 1 hold-time in seconds (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_time_l1_secs: Option<u32>,
    /// Explicit Level 2 hold-time in seconds (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_time_l2_secs: Option<u32>,
    /// Explicit Level 1 DIS election priority (`0..=127`, default `64`) (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_l1: Option<u8>,
    /// Explicit Level 2 DIS election priority (`0..=127`, default `64`) (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_l2: Option<u8>,
    /// Vendor default DIS hold-time in seconds on broadcast LANs (e.g. `9` on Junos, `10` ISO default) (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dis_hold_time_secs: Option<u32>,
    /// Vendor default non-DIS / point-to-point hold-time in seconds (e.g. `27` on Junos, `30` ISO default) (#1606).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_non_dis_hold_time_secs: Option<u32>,
    /// Whether `hello-padding disable` is configured on this interface (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hello_padding_disable: bool,
    /// Configured SR-MPLS Prefix-SIDs on this interface (#10136).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix_sids: Vec<SrPrefixSid>,
    /// Whether `fast-reroute per-prefix` is enabled (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub frr_per_prefix: bool,
    /// Whether `fast-reroute per-prefix ti-lfa` is enabled (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub frr_ti_lfa: bool,
    /// Optional `fast-reroute per-prefix tiebreaker node-protecting index <n>` (#10136).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frr_tiebreaker_node_protecting: Option<u32>,
    /// Optional full `TI-LFA` configuration override on this interface (`RFC 9855`, `#10136`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ti_lfa: Option<TiLfaConfig>,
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

/// IS-IS metric style controlling interface and path metric encoding/caps.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsisMetricStyle {
    /// RFC 1195 narrow metrics: 6-bit interface metric (max 63), 10-bit path metric (max 1023).
    Narrow,
    /// RFC 5305 wide metrics: 24-bit interface metric (max 16,777,214), 32-bit path metric.
    #[default]
    Wide,
    /// Transition mode: advertises and accepts both narrow and wide metrics using wide precision.
    Transition,
}

impl IsisMetricStyle {
    /// Clamps a configured per-interface metric according to this metric style.
    #[must_use]
    pub const fn clamp_interface_metric(self, metric: u32) -> u32 {
        match self {
            Self::Narrow => {
                if metric > NARROW_MAX_INTERFACE_METRIC {
                    NARROW_MAX_INTERFACE_METRIC
                } else {
                    metric
                }
            }
            Self::Wide | Self::Transition => {
                if metric > WIDE_MAX_INTERFACE_METRIC {
                    WIDE_MAX_INTERFACE_METRIC
                } else {
                    metric
                }
            }
        }
    }

    /// Adds a hop metric to an accumulated path metric, clamping to style limits.
    #[must_use]
    pub const fn add_path_metric(self, base: u32, delta: u32) -> u32 {
        let sum = base.saturating_add(delta);
        match self {
            Self::Narrow => {
                if sum > NARROW_MAX_PATH_METRIC {
                    NARROW_MAX_PATH_METRIC
                } else {
                    sum
                }
            }
            Self::Wide | Self::Transition => sum,
        }
    }

    /// Returns the canonical snake-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Narrow => "narrow",
            Self::Wide => "wide",
            Self::Transition => "transition",
        }
    }
}

/// Address family scope for IS-IS redistribution and leaking rules.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsisAddressFamily {
    /// IPv4 unicast prefixes only.
    Ipv4,
    /// IPv6 unicast prefixes only.
    Ipv6,
    /// Both IPv4 and IPv6 unicast prefixes.
    #[default]
    Both,
}

impl IsisAddressFamily {
    /// Returns `true` if `prefix` belongs to this address family.
    #[must_use]
    pub const fn matches_prefix(self, prefix: IpPrefix) -> bool {
        match (self, prefix) {
            (Self::Both, _) | (Self::Ipv4, IpPrefix::V4(_)) | (Self::Ipv6, IpPrefix::V6(_)) => true,
            (Self::Ipv4, IpPrefix::V6(_)) | (Self::Ipv6, IpPrefix::V4(_)) => false,
        }
    }
}

/// Source routing protocol for IS-IS external or inter-process redistribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsisRedistributeProtocol {
    /// Directly connected interface subnets.
    Connected,
    /// Static routes.
    Static,
    /// BGP routes (eBGP and iBGP).
    Bgp,
    /// OSPF / `OSPFv3` routes.
    Ospf,
    /// Routes from another IS-IS process (inter-process redistribution).
    Isis,
}

/// Structured IS-IS route redistribution rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsisRedistributeRule {
    /// Source protocol to redistribute into IS-IS.
    pub protocol: IsisRedistributeProtocol,
    /// Optional source process identifier (BGP ASN, OSPF PID, or source IS-IS tag).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_process: Option<String>,
    /// Target IS-IS level(s) for redistributed routes (Cisco IOS defaults to Level 2).
    #[serde(default = "default_level2")]
    pub level: IsisLevel,
    /// Optional seed metric override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// Optional route-policy (`route-map`) filter/mutation name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_map: Option<String>,
    /// Address family scope for this redistribution rule.
    #[serde(default, skip_serializing_if = "is_default_address_family")]
    pub address_family: IsisAddressFamily,
}

/// IS-IS Level-2-to-Level-1 route leaking policy (RFC 5302 / RFC 2966).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsisL2ToL1LeakPolicy {
    /// Optional route-policy (`route-map`) filtering/mutating leaked L2 routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_map: Option<String>,
    /// Optional prefix-list name filtering leaked L2 routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_list: Option<String>,
    /// Optional ACL (`distribute-list`) name filtering leaked L2 routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
    /// Address family scope for this L2-to-L1 leak policy.
    #[serde(default, skip_serializing_if = "is_default_address_family")]
    pub address_family: IsisAddressFamily,
}

/// IS-IS route summarization entry (`summary-address` / `summary-prefix`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsisSummaryAddress {
    /// Aggregate prefix to advertise when at least one contributing route exists.
    pub prefix: IpPrefix,
    /// IS-IS level(s) at which to originate the summary and suppress specifics.
    #[serde(default = "default_level2")]
    pub level: IsisLevel,
}

/// Vendor-neutral IS-IS routing process configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Metric encoding style (`narrow`, `wide`, or `transition`; defaults to [`IsisMetricStyle::Wide`]).
    #[serde(default, skip_serializing_if = "is_default_metric_style")]
    pub metric_style: IsisMetricStyle,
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
    /// Whether BGP routes are redistributed into IS-IS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_bgp: bool,
    /// Whether OSPF routes are redistributed into IS-IS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_ospf: bool,
    /// Structured external and inter-process redistribution rules (with level, metric, and route-map).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistributions: Vec<IsisRedistributeRule>,
    /// Level-2-to-Level-1 route leaking policies (RFC 5302 UP/DOWN bit enforced in dataplane).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l2_to_l1_leaks: Vec<IsisL2ToL1LeakPolicy>,
    /// Configured route summarization prefixes (`summary-address` / `summary-prefix`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summary_addresses: Vec<IsisSummaryAddress>,
    /// Whether `address-family ipv6` is explicitly enabled on this IS-IS process.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6_enabled: bool,
    /// Whether IPv6 `multi-topology` (RFC 5120) is enabled under `address-family ipv6`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6_multi_topology: bool,
    /// Whether BGP-LS `distribute link-state` is enabled (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub distribute_link_state: bool,
    /// Optional Non-Stop Forwarding mode (e.g. `"ietf"`, `"cisco"`) (#10136).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsf_mode: Option<String>,
    /// Whether `log adjacency changes` is enabled (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_adjacency_changes: bool,
    /// Administrative affinity-map bit positions (`affinity-map -> name <NAME> bit-position <N>`) (#10136).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub affinity_map: BTreeMap<String, u8>,
    /// Configured Flexible Algorithms (`flex-algo <128..=255>`) (#10136).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub flex_algos: BTreeMap<u8, IsisFlexAlgo>,
    /// Explicit address-family metric-style override when configured in source text (#10136).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_metric_style: Option<IsisMetricStyle>,
    /// Whether `microloop avoidance segment-routing` is enabled (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub microloop_avoidance_sr: bool,
    /// Whether `segment-routing mpls` is enabled under IPv4 unicast (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sr_mpls_enabled: bool,
    /// Whether `segment-routing mpls sr-prefer` is enabled under IPv4 unicast (#10136).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sr_mpls_prefer: bool,
    /// Optional process-scoped `SRGB` override (`segment-routing global-block <low> <high>`, `#10136`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb: Option<LabelBlock>,
    /// Optional process-level `TI-LFA` defaults inherited by interfaces (`RFC 9855`, `#10136`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ti_lfa: Option<TiLfaConfig>,
    /// `SRv6` locator names advertised by this IS-IS process (`segment-routing srv6 locator <NAME>`, RFC 9352).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv6_locators: Vec<String>,
}

impl IsisProcess {
    /// Creates a new [`IsisProcess`] in the default VRF with [`IsisLevel::Level1_2`].
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            vrf: DEFAULT_VRF.to_string(),
            net_address: None,
            level: IsisLevel::Level1_2,
            metric_style: IsisMetricStyle::Wide,
            passive_interfaces: BTreeSet::new(),
            passive_interface_default: false,
            active_interfaces: BTreeSet::new(),
            redistribute_connected: false,
            redistribute_static: false,
            redistribute_bgp: false,
            redistribute_ospf: false,
            redistributions: Vec::new(),
            l2_to_l1_leaks: Vec::new(),
            summary_addresses: Vec::new(),
            ipv6_enabled: false,
            ipv6_multi_topology: false,
            distribute_link_state: false,
            nsf_mode: None,
            log_adjacency_changes: false,
            affinity_map: BTreeMap::new(),
            flex_algos: BTreeMap::new(),
            explicit_metric_style: None,
            microloop_avoidance_sr: false,
            sr_mpls_enabled: false,
            sr_mpls_prefer: false,
            srgb: None,
            ti_lfa: None,
            srv6_locators: Vec::new(),
        }
    }

    /// Returns `true` if any external or inter-process redistribution is configured.
    #[must_use]
    pub const fn has_redistribution(&self) -> bool {
        self.redistribute_connected
            || self.redistribute_static
            || self.redistribute_bgp
            || self.redistribute_ospf
            || !self.redistributions.is_empty()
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
