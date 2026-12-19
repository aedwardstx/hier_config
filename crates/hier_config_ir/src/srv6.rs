#![allow(clippy::doc_markdown)]
//! Vendor-neutral SRv6 (RFC 8986 / RFC 8754 / RFC 9800 uSID `NEXT-C-SID` / RFC 9252 / RFC 9352)
//! configuration IR models.
//!
//! Stored behind `Option<Box<Srv6Config>>` on [`crate::NeutralConfig`] so non-SRv6 devices
//! pay only 8 bytes (`None`) with zero impact on hot-struct size budgets.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::mpls::TeMetricType;
use crate::primitives::Ipv6Prefix;

/// SRv6 SID structure / compression format (RFC 8986 / RFC 9800 `NEXT-C-SID`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Srv6SidFormat {
    /// Standard uncompressed 128-bit SRv6 SID.
    Full128,
    /// RFC 9800 `NEXT-C-SID` `F3216` micro-SID (`32`-bit block, `16`-bit node uSID, `16`-bit function).
    #[default]
    UsidF3216,
    /// RFC 9800 `NEXT-C-SID` `F3232` micro-SID (`32`-bit block, `32`-bit node uSID, `16`-bit function).
    UsidF3232,
    /// Custom locator-block / node-ID / function bit lengths.
    Custom {
        /// Locator block bit length (e.g., `32` or `40`).
        block_len: u8,
        /// Locator node-ID (uSID) bit length (e.g., `16` or `32`).
        node_len: u8,
        /// Local function bit length (e.g., `16`).
        func_len: u8,
    },
}

impl Srv6SidFormat {
    /// Returns `(block_len, node_len, func_len)` in bits.
    #[must_use]
    pub const fn bit_lengths(self) -> (u8, u8, u8) {
        match self {
            Self::Full128 => (48, 16, 16),
            Self::UsidF3216 => (32, 16, 16),
            Self::UsidF3232 => (32, 32, 16),
            Self::Custom {
                block_len,
                node_len,
                func_len,
            } => (block_len, node_len, func_len),
        }
    }

    /// Returns `true` if this format uses RFC 9800 `NEXT-C-SID` uSID compression.
    #[must_use]
    pub const fn is_usid(self) -> bool {
        !matches!(self, Self::Full128)
    }

    /// Maximum number of uSIDs that fit into a single 128-bit IPv6 carrier address.
    #[must_use]
    pub const fn max_usids_per_carrier(self) -> usize {
        if !self.is_usid() {
            return 1;
        }
        let (block_len, node_len, _) = self.bit_lengths();
        if node_len == 0 || block_len >= 128 {
            return 1;
        }
        ((128 - block_len) / node_len) as usize
    }

    /// Canonical IOS-XR format token (e.g., `"usid-f3216"`).
    #[must_use]
    pub const fn as_xr_str(self) -> &'static str {
        match self {
            Self::Full128 => "full-128",
            Self::UsidF3216 => "usid-f3216",
            Self::UsidF3232 => "usid-f3232",
            Self::Custom { .. } => "custom",
        }
    }

    /// Parses a vendor SRv6 format token into [`Srv6SidFormat`].
    #[must_use]
    pub fn parse_token(tok: &str) -> Option<Self> {
        match tok.to_ascii_lowercase().as_str() {
            "usid-f3216" | "f3216" | "micro-segment" | "usid" => Some(Self::UsidF3216),
            "usid-f3232" | "f3232" => Some(Self::UsidF3232),
            "full-128" | "full" | "uncompressed" => Some(Self::Full128),
            _ => None,
        }
    }
}

/// RFC 8986 / RFC 9800 SRv6 Endpoint behavior bound to a Local SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Srv6Behavior {
    /// Standard Endpoint (`End`).
    End,
    /// Compressed Shift-and-Forward Node uSID (`uN` / `End` with `NEXT-C-SID`).
    UN,
    /// L3 Cross-Connect to specific adjacency (`End.X`).
    EndX,
    /// Compressed L3 Cross-Connect Adjacency uSID (`uA` / `End.X` with `NEXT-C-SID`).
    UA,
    /// Decapsulate & IPv4 table lookup in VRF (`End.DT4`).
    EndDt4,
    /// Compressed Decapsulate & IPv4 table lookup in VRF (`uDT4`).
    UDt4,
    /// Decapsulate & IPv6 table lookup in VRF (`End.DT6`).
    EndDt6,
    /// Compressed Decapsulate & IPv6 table lookup in VRF (`uDT6`).
    UDt6,
    /// Decapsulate & dual-stack IPv4/IPv6 table lookup in VRF (`End.DT46`).
    EndDt46,
    /// Compressed Decapsulate & dual-stack lookup in VRF (`uDT46`).
    UDt46,
    /// Decapsulate & IPv4 cross-connect to specific CE interface (`End.DX4`).
    EndDx4,
    /// Decapsulate & IPv6 cross-connect to specific CE interface (`End.DX6`).
    EndDx6,
    /// SRv6 Binding-SID with `H.Encaps` (`End.B6.Encaps`).
    EndB6Encaps,
    /// Compressed SRv6 Binding-SID with `H.Encaps.Red` (`uB6.Encaps.Red`).
    UB6Encaps,
}

impl Srv6Behavior {
    /// Concise RFC 8986 / RFC 9800 mnemonic for reporting and tabular questions.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::End => "End",
            Self::UN => "uN",
            Self::EndX => "End.X",
            Self::UA => "uA",
            Self::EndDt4 => "End.DT4",
            Self::UDt4 => "uDT4",
            Self::EndDt6 => "End.DT6",
            Self::UDt6 => "uDT6",
            Self::EndDt46 => "End.DT46",
            Self::UDt46 => "uDT46",
            Self::EndDx4 => "End.DX4",
            Self::EndDx6 => "End.DX6",
            Self::EndB6Encaps => "End.B6.Encaps",
            Self::UB6Encaps => "uB6.Encaps",
        }
    }
}

/// Configured SRv6 Locator (`segment-routing srv6 locators locator <NAME>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6Locator {
    /// Locator name (e.g., `"MAIN"`, `"LOW-LATENCY"`).
    pub name: String,
    /// IPv6 locator prefix (e.g., `fc00:0:1::/48`).
    pub prefix: Ipv6Prefix,
    /// Algorithm ID (`0` = default IGP, `1` = Strict-SPF, `128..=255` = RFC 9350 Flex-Algo).
    #[serde(default)]
    pub algorithm: u8,
    /// SID structure / uSID compression format (`F3216` default when `micro-segment` enabled).
    #[serde(default)]
    pub format: Srv6SidFormat,
    /// Whether this locator is advertised as an anycast locator.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub anycast: bool,
    /// Whether `psp-usd` (Penultimate Segment Pop + Ultimate Segment Decapsulation) is enabled.
    #[serde(default = "default_true")]
    pub psp_usd: bool,
}

const fn default_true() -> bool {
    true
}

/// Statically configured SRv6 Local SID entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6StaticSid {
    /// Local SID prefix (typically `/128` or `/64`).
    pub sid: Ipv6Prefix,
    /// Bound RFC 8986 / RFC 9800 endpoint behavior.
    pub behavior: Srv6Behavior,
    /// Target VRF name (for `End.DT4` / `End.DT6` / `End.DT46`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Target egress interface (for `End.X` / `End.DX4` / `End.DX6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_iface: Option<String>,
    /// Next-hop IPv6 address (for `End.X` / `uA`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<Ipv6Addr>,
}

/// BGP SRv6 service SID allocation mode (RFC 9252).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Srv6BgpAllocMode {
    /// One `End.DT4` / `End.DT6` / `End.DT46` SID per VRF (`alloc-mode per-vrf`).
    #[default]
    PerVrf,
    /// One `End.DX4` / `End.DX6` SID per CE adjacency (`alloc-mode per-ce`).
    PerCe,
}

/// Candidate path kind for an SRv6 SR-TE policy (RFC 9256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Srv6CandidatePathKind {
    /// Explicit IPv6 segment-list reference.
    Explicit {
        /// Referenced SRv6 segment-list name.
        segment_list: String,
        /// Optional ECMP/UCMP weight.
        #[serde(default = "default_weight")]
        weight: u32,
    },
    /// Dynamic CSPF-computed SRv6 path.
    Dynamic {
        /// Optimization metric (`igp`, `te`, `delay`, `hop_count`).
        #[serde(default)]
        metric_type: TeMetricType,
        /// Optional upper bound on cumulative metric.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_metric: Option<u64>,
        /// Exclude links carrying any of these affinities.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affinity_exclude_any: BTreeSet<String>,
        /// Include links carrying at least one of these affinities.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affinity_include_any: BTreeSet<String>,
        /// Include links carrying all of these affinities.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affinity_include_all: BTreeSet<String>,
    },
}

const fn default_weight() -> u32 {
    1
}

/// Candidate path inside an [`Srv6TePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6CandidatePath {
    /// RFC 9256 preference (higher wins).
    pub preference: u32,
    /// Explicit or dynamic candidate path definition.
    pub kind: Srv6CandidatePathKind,
}

/// SRv6 Traffic Engineering Policy (`segment-routing traffic-eng policy <NAME> srv6 ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6TePolicy {
    /// Policy name.
    pub name: String,
    /// BGP Color community (`color:0:<color>`).
    pub color: u32,
    /// Tailend endpoint IP address (IPv6 or IPv4 loopback).
    pub endpoint: IpAddr,
    /// Locator name from which this policy allocates its SRv6 Binding-SID (`uB6.Encaps`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    /// Explicit Binding-SID IPv6 address (if statically assigned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_sid: Option<Ipv6Addr>,
    /// Ordered candidate paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_paths: Vec<Srv6CandidatePath>,
    /// Whether `autoroute announce` steers IGP traffic into this policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub autoroute_announce: bool,
}

/// SRv6 On-Demand Next-Hop (ODN) color template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6OdnTemplate {
    /// BGP Color community (`on-demand color <C>`).
    pub color: u32,
    /// Locator name used for SRv6 steering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    /// Dynamic CSPF optimization metric.
    #[serde(default)]
    pub metric_type: TeMetricType,
    /// Optional upper bound on cumulative metric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_metric: Option<u64>,
    /// Exclude links carrying any of these affinities.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_exclude_any: BTreeSet<String>,
    /// Include links carrying at least one of these affinities.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_include_any: BTreeSet<String>,
    /// Include links carrying all of these affinities.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_include_all: BTreeSet<String>,
}

/// Device-level SRv6 configuration (RFC 8986 / RFC 9800 / RFC 9252 / RFC 9352).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Srv6Config {
    /// Whether SRv6 is globally enabled on this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Outer IPv6 encapsulation source address (`encapsulation source-address <v6>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encap_source_address: Option<Ipv6Addr>,
    /// Named SRv6 SID formats (`formats -> format <NAME>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub formats: BTreeMap<String, Srv6SidFormat>,
    /// Configured SRv6 locators keyed by locator name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub locators: BTreeMap<String, Srv6Locator>,
    /// Statically configured SRv6 Local SIDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_sids: Vec<Srv6StaticSid>,
    /// Named explicit SRv6 segment-lists (`segment-list <NAME> -> index <N> srv6 sid <v6>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub te_segment_lists: BTreeMap<String, Vec<Ipv6Addr>>,
    /// Configured SRv6 SR-TE policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub te_policies: Vec<Srv6TePolicy>,
    /// Configured SRv6 ODN templates keyed by BGP color.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub odn_colors: BTreeMap<u32, Srv6OdnTemplate>,
    /// Maximum SRv6 H.Encaps SID depth (MSD) supported by this router's data plane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_srh_sids: Option<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv6_format_bit_lengths_and_json_roundtrip() {
        assert_eq!(Srv6SidFormat::UsidF3216.bit_lengths(), (32, 16, 16));
        assert_eq!(Srv6SidFormat::UsidF3216.max_usids_per_carrier(), 6);
        assert_eq!(Srv6SidFormat::UsidF3232.max_usids_per_carrier(), 3);
        assert_eq!(Srv6SidFormat::Full128.max_usids_per_carrier(), 1);
        assert!(Srv6SidFormat::UsidF3216.is_usid());
        assert!(!Srv6SidFormat::Full128.is_usid());

        let mut cfg = Srv6Config {
            enabled: true,
            encap_source_address: Some("fc00:0:1::1".parse().expect("v6")),
            ..Srv6Config::default()
        };
        cfg.locators.insert(
            "MAIN".to_string(),
            Srv6Locator {
                name: "MAIN".to_string(),
                prefix: "fc00:0:1::/48".parse().expect("v6 pfx"),
                algorithm: 0,
                format: Srv6SidFormat::UsidF3216,
                anycast: false,
                psp_usd: true,
            },
        );
        let json = serde_json::to_string(&cfg).expect("serialize");
        let back: Srv6Config = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(cfg, back);
    }
}
