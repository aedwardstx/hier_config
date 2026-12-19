//! Vendor-neutral MPLS, Segment Routing (`SR-MPLS`), `LDP`, `RSVP-TE`, `SR-TE` (`RFC 9256`),
//! Flexible Algorithm (`RFC 9350`), and `TI-LFA` (`RFC 9855`) intermediate representation (`#10136`, `#9991`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::isis::{IsisAddressFamily, IsisFlexAlgo, SrPrefixSid};
use crate::primitives::IpPrefix;

/// Reserved MPLS IPv4 Explicit Null label (`RFC 3032`).
pub const MPLS_LABEL_IPV4_EXPLICIT_NULL: u32 = 0;

/// Reserved MPLS IPv6 Explicit Null label (`RFC 3032`).
pub const MPLS_LABEL_IPV6_EXPLICIT_NULL: u32 = 2;

/// Reserved MPLS Implicit Null signaling label (`RFC 3032`; triggers PHP, never on wire).
pub const MPLS_LABEL_IMPLICIT_NULL: u32 = 3;

/// Default Segment Routing Global Block (`SRGB`) start label (`RFC 8660` / Cisco IOS-XR default).
pub const DEFAULT_SRGB_START: u32 = 16_000;

/// Default Segment Routing Global Block (`SRGB`) end label (inclusive).
pub const DEFAULT_SRGB_END: u32 = 23_999;

/// Default Segment Routing Local Block (`SRLB`) start label.
pub const DEFAULT_SRLB_START: u32 = 15_000;

/// Default Segment Routing Local Block (`SRLB`) end label (inclusive).
pub const DEFAULT_SRLB_END: u32 = 15_999;

/// Default dynamic local MPLS label pool start (`LDP` / dynamic `Adj-SID` / `RSVP-TE`).
pub const DEFAULT_DYNAMIC_LABEL_START: u32 = 24_000;

/// Default dynamic local MPLS label pool end (20-bit max `1_048_575`).
pub const DEFAULT_DYNAMIC_LABEL_END: u32 = 1_048_575;

/// Default Maximum SID Depth (`MSD`) when not explicitly configured.
pub const DEFAULT_MAXIMUM_SID_DEPTH: u8 = 10;

/// Contiguous inclusive 20-bit MPLS label range (`[start, end]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelBlock {
    /// First label in the block (inclusive).
    pub start: u32,
    /// Last label in the block (inclusive).
    pub end: u32,
}

impl LabelBlock {
    /// Creates a new inclusive label block `[start, end]`.
    #[must_use]
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    /// Standard default `SRGB` (`16_000..=23_999`).
    #[must_use]
    pub const fn default_srgb() -> Self {
        Self {
            start: DEFAULT_SRGB_START,
            end: DEFAULT_SRGB_END,
        }
    }

    /// Standard default `SRLB` (`15_000..=15_999`).
    #[must_use]
    pub const fn default_srlb() -> Self {
        Self {
            start: DEFAULT_SRLB_START,
            end: DEFAULT_SRLB_END,
        }
    }

    /// Standard default dynamic label range (`24_000..=1_048_575`).
    #[must_use]
    pub const fn default_dynamic() -> Self {
        Self {
            start: DEFAULT_DYNAMIC_LABEL_START,
            end: DEFAULT_DYNAMIC_LABEL_END,
        }
    }

    /// Number of labels in this block (`0` if `end < start`).
    #[must_use]
    pub const fn size(self) -> u32 {
        if self.end < self.start {
            0
        } else {
            self.end - self.start + 1
        }
    }

    /// Returns `true` if `label` falls inside `[start, end]`.
    #[must_use]
    pub const fn contains(self, label: u32) -> bool {
        label >= self.start && label <= self.end
    }

    /// Resolves a zero-based SID `index` into an MPLS label inside this block, or `None` on overflow.
    #[must_use]
    pub const fn resolve_index(self, index: u32) -> Option<u32> {
        if index < self.size() {
            Some(self.start + index)
        } else {
            None
        }
    }
}

/// Optimization metric used by `CSPF` (`RSVP-TE`, `SR-TE`, `ODN`, and `Flex-Algo`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TeMetricType {
    /// Native IGP link metric (IS-IS / OSPF cost).
    #[default]
    Igp,
    /// Traffic-engineering administrative weight (`te-metric` / `admin-weight`).
    Te,
    /// Unidirectional link latency in microseconds (`performance-measurement` delay).
    Delay,
    /// Minimum hop count (`1` per link).
    HopCount,
}

impl TeMetricType {
    /// Parses a vendor CLI metric-type keyword (`"igp"`, `"te"`, `"delay"`, `"hopcount"`).
    #[must_use]
    pub fn parse_token(tok: &str) -> Option<Self> {
        match tok.to_ascii_lowercase().as_str() {
            "igp" | "igp-metric" => Some(Self::Igp),
            "te" | "te-metric" => Some(Self::Te),
            "delay" | "latency" | "min-delay" => Some(Self::Delay),
            "hopcount" | "hop-count" | "hops" => Some(Self::HopCount),
            _ => None,
        }
    }

    /// Returns the canonical snake-case string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Igp => "igp",
            Self::Te => "te",
            Self::Delay => "delay",
            Self::HopCount => "hop_count",
        }
    }
}

/// Manual or static Segment Routing Adjacency-SID (`Adj-SID`) bound to an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrAdjSid {
    /// Index into `SRLB` (when `is_absolute == false`) or absolute local MPLS label (`is_absolute == true`).
    pub value: u32,
    /// `true` when configured as an absolute label rather than an `SRLB` index.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_absolute: bool,
    /// `true` when the `Adj-SID` is eligible for FRR backup protection (`B-flag`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub protected: bool,
    /// Address family (`Ipv4`, `Ipv6`, or `Both`).
    #[serde(default, skip_serializing_if = "is_default_af")]
    pub address_family: IsisAddressFamily,
    /// Optional explicit neighbor IP on multi-access / LAN interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_ip: Option<IpAddr>,
}

/// Tiebreaker category for `TI-LFA` backup path selection (`RFC 9855` / IOS-XR / Junos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TiLfaTiebreakerKind {
    /// Prefer backup paths that protect against failure of the primary next-hop router.
    NodeProtecting,
    /// Prefer backup paths that avoid all links sharing an SRLG with the primary link.
    SrlgDisjoint,
    /// Prefer backup paths with the lowest total post-convergence metric.
    LowestBackupMetric,
    /// Prefer backup paths exiting a different linecard/slot than the primary interface.
    LinecardDisjoint,
}

impl TiLfaTiebreakerKind {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NodeProtecting => "node_protecting",
            Self::SrlgDisjoint => "srlg_disjoint",
            Self::LowestBackupMetric => "lowest_backup_metric",
            Self::LinecardDisjoint => "linecard_disjoint",
        }
    }
}

/// Weighted `TI-LFA` tiebreaker preference (`lower index = higher priority` on IOS-XR).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TiLfaTiebreaker {
    /// Tiebreaker criterion.
    pub kind: TiLfaTiebreakerKind,
    /// Priority index (`0..=255`; lower index is evaluated first).
    pub index: u32,
}

/// Structured `TI-LFA` (`RFC 9855`) configuration at process or interface scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TiLfaConfig {
    /// Whether `TI-LFA` fast-reroute is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Whether node protection is explicitly requested (falls back to link protection when impossible).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_protection: bool,
    /// Whether SRLG-disjoint protection is explicitly requested (falls back when impossible).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub srlg_protection: bool,
    /// Optional per-interface or per-process maximum repair SID stack depth override (`MSD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sr_labels: Option<u8>,
    /// Ordered `TI-LFA` tiebreakers (`node-protecting`, `srlg-disjoint`, `lowest-backup-metric`, `linecard-disjoint`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tiebreakers: Vec<TiLfaTiebreaker>,
}

/// Per-interface MPLS, `LDP`, `RSVP-TE`, `TE`, `PM`, `SRLG`, and `Adj-SID` configuration.
///
/// Attached to [`crate::NeutralInterface`] via `Option<Box<MplsInterfaceConfig>>` (`8 B` when absent).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MplsInterfaceConfig {
    /// Whether MPLS label switching (`mpls ip` / `family mpls`) is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mpls_enabled: bool,
    /// Explicit per-interface `LDP` activation override (`Some(true)` = enabled, `Some(false)` = disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldp_enabled: Option<bool>,
    /// Whether `LDP-IGP` synchronization (`mpls ldp sync` / `isis mpls ldp sync`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ldp_igp_sync: bool,
    /// Whether `RSVP` signaling is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rsvp_enabled: bool,
    /// Maximum reservable `RSVP-TE` bandwidth on this link in kilobits per second (`kbps`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsvp_bandwidth_kbps: Option<u64>,
    /// Whether `MPLS Traffic Engineering` (`mpls traffic-eng` / `mpls te`) is enabled on this link.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub te_enabled: bool,
    /// Administrative TE link metric (`admin-weight` / `te-metric`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub te_metric: Option<u32>,
    /// Advertised unidirectional link delay in microseconds (`performance-measurement` `advertise-delay`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_us: Option<u32>,
    /// Administrative link color / affinity names assigned to this interface.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinities: BTreeSet<String>,
    /// Shared Risk Link Group (`SRLG`) names or numeric IDs assigned to this interface.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub srlgs: BTreeSet<String>,
    /// Manual static `Adj-SID` entries configured on this interface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adj_sids: Vec<SrAdjSid>,
    /// Optional OSPF `Prefix-SID`s attached to this interface (loopbacks / prefixes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ospf_prefix_sids: Vec<SrPrefixSid>,
    /// Optional per-interface `TI-LFA` configuration override (OSPF / IS-IS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ti_lfa: Option<TiLfaConfig>,
}

/// Device-level `LDP` (`RFC 5036`) control-plane configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdpConfig {
    /// Whether `LDP` is enabled on this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Optional explicit `LDP` router/transport ID (`mpls ldp router-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Whether egress LSRs advertise Explicit Null (`0`/`2`) instead of Implicit Null (`3`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub explicit_null: bool,
    /// Optional local `LDP` label allocation range override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_range: Option<LabelBlock>,
    /// Interfaces explicitly bound under the `mpls ldp` stanza.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<String>,
    /// Targeted `LDP` remote peer router-IDs (`neighbor <ip> targeted`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub targeted_peers: BTreeSet<IpAddr>,
    /// Optional `igp sync delay` hold-down in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igp_sync_delay_secs: Option<u32>,
}

/// Single hop in a named `explicit-path` (`ERO`) for `RSVP-TE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplicitPathHop {
    /// Hop sequence number.
    pub index: u32,
    /// Next-hop router or link IP address.
    pub target: IpAddr,
    /// `true` for a `strict` directly-adjacent hop; `false` for a `loose` routed hop.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub strict: bool,
}

/// Named `explicit-path` definition referenced by `RSVP-TE` tunnels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplicitPath {
    /// Path name.
    pub name: String,
    /// Ordered hops (`strict` or `loose`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hops: Vec<ExplicitPathHop>,
}

/// Path selection option on an `RSVP-TE` tunnel (`path-option <priority> explicit|dynamic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsvpPathOption {
    /// Option priority (lower value = higher preference).
    pub priority: u32,
    /// Named [`ExplicitPath`] (`None` means `dynamic` CSPF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_path: Option<String>,
}

/// Configured `RSVP-TE` MPLS tunnel / LSP (`RFC 3209`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsvpTeTunnel {
    /// Tunnel / LSP name (e.g. `"tunnel-te10"`, `"TO-PE2"`).
    pub name: String,
    /// Tail-end destination IP address.
    pub destination: IpAddr,
    /// Optional source loopback / interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_interface: Option<String>,
    /// Requested bandwidth reservation in `kbps` (`0` / `None` = zero-bandwidth LSP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_kbps: Option<u64>,
    /// Setup priority (`0..=7`, default `7`; `0` = highest).
    #[serde(default = "default_rsvp_priority")]
    pub setup_priority: u8,
    /// Holding priority (`0..=7`, default `7`; `0` = highest).
    #[serde(default = "default_rsvp_priority")]
    pub holding_priority: u8,
    /// Metric type optimized by CSPF (`Te` or `Igp` or `Delay`).
    #[serde(default)]
    pub metric_type: TeMetricType,
    /// Link affinities that must be excluded.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_exclude_any: BTreeSet<String>,
    /// Link affinities of which at least one must be present.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_include_any: BTreeSet<String>,
    /// Link affinities of which all must be present.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_include_all: BTreeSet<String>,
    /// Whether `CSPF` is enabled (defaults to `true`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub cspf: bool,
    /// Whether `RSVP-TE` fast-reroute (`fast-reroute`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fast_reroute: bool,
    /// Whether `autoroute announce` installs this tunnel as an IGP shortcut.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub autoroute_announce: bool,
    /// Whether the tunnel is administratively enabled.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Ordered path options (`explicit` or `dynamic`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_options: Vec<RsvpPathOption>,
}

/// Segment element inside an explicit `SR-TE` `segment-list` (`RFC 9256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SrExplicitSegment {
    /// Explicit 20-bit MPLS label (`index <n> mpls label <label>`).
    MplsLabel {
        /// Sequence index.
        index: u32,
        /// Explicit 20-bit MPLS label value.
        label: u32,
    },
    /// Node-SID resolved by target router IPv4/IPv6 loopback address.
    NodeAddress {
        /// Sequence index.
        index: u32,
        /// Target router IP address.
        address: IpAddr,
    },
    /// Adjacency-SID resolved by link endpoint IP address (`mpls adjacency <ip>`).
    AdjacencyAddress {
        /// Sequence index.
        index: u32,
        /// Remote or link IP address identifying the adjacency.
        address: IpAddr,
    },
}

/// Candidate path computation mode for an `SR-TE` Policy (`RFC 9256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SrCandidatePathKind {
    /// Explicitly configured segment list (`explicit segment-list <name>`).
    Explicit {
        /// Name of the referenced segment list in [`MplsConfig::sr_segment_lists`].
        segment_list: String,
        /// Optional ECMP weight (default `1`).
        #[serde(default = "default_weight")]
        weight: u32,
    },
    /// Dynamic `CSPF`-computed path (`dynamic -> metric type ...`).
    Dynamic {
        /// Metric type optimized by CSPF.
        #[serde(default)]
        metric_type: TeMetricType,
        /// Optional maximum cumulative metric bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_metric: Option<u64>,
        /// Link affinities excluded by CSPF.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affinity_exclude_any: BTreeSet<String>,
        /// Link affinities included via `include-any`.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affinity_include_any: BTreeSet<String>,
        /// Link affinities included via `include-all`.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        affinity_include_all: BTreeSet<String>,
        /// Whether SRLG-disjointness is requested relative to higher-preference paths.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disjoint_srlg: bool,
    },
}

/// Candidate path inside an `SR-TE` Policy (`RFC 9256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrCandidatePath {
    /// RFC 9256 preference (higher value wins; default `100`).
    pub preference: u32,
    /// Explicit segment-list or dynamic CSPF specification.
    pub kind: SrCandidatePathKind,
}

/// Configured `SR-TE` Policy (`<headend, color, endpoint>`, `RFC 9256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrTePolicy {
    /// Policy name.
    pub name: String,
    /// 32-bit SR Policy color (`color <C>`).
    pub color: u32,
    /// Tail-end endpoint IP address (`end-point ipv4|ipv6 <IP>`).
    pub endpoint: IpAddr,
    /// Optional explicit Binding-SID (`BSID`) MPLS label (`binding-sid mpls <label>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_sid: Option<u32>,
    /// Whether `autoroute announce` steers matching IGP routes into this policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub autoroute_announce: bool,
    /// Candidate paths ranked by descending `preference`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_paths: Vec<SrCandidatePath>,
}

/// On-Demand Next-Hop (`ODN`) color template (`segment-routing traffic-eng on-demand color <C>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrOdnTemplate {
    /// 32-bit BGP color matched by this ODN template.
    pub color: u32,
    /// Optimization metric for dynamically instantiated CSPF policies.
    #[serde(default)]
    pub metric_type: TeMetricType,
    /// Optional maximum cumulative metric bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_metric: Option<u64>,
    /// Link affinities excluded by CSPF.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_exclude_any: BTreeSet<String>,
    /// Link affinities included via `include-any`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_include_any: BTreeSet<String>,
    /// Link affinities included via `include-all`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub affinity_include_all: BTreeSet<String>,
    /// Optional `MSD` override for policies created from this template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_sid_depth: Option<u8>,
}

/// Static MPLS LSP / LFIB cross-connect binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticMplsLsp {
    /// Optional destination IP prefix FEC (when installing an FTN push entry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec: Option<IpPrefix>,
    /// Optional incoming 20-bit MPLS label (when installing a transit LFIB entry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_label: Option<u32>,
    /// Outgoing label stack to push/swap (empty = pop).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub out_labels: Vec<u32>,
    /// Egress interface name.
    pub egress_interface: String,
    /// Optional next-hop IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop_ip: Option<IpAddr>,
}

/// Device-level MPLS, `SR-MPLS`, `LDP`, `RSVP-TE`, and `SR-TE` configuration container.
///
/// Attached to [`crate::NeutralConfig`] via `Option<Box<MplsConfig>>` (`8 B` when absent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MplsConfig {
    /// Global Segment Routing Global Block (`SRGB`); defaults to `16_000..=23_999` when SR is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srgb: Option<LabelBlock>,
    /// Global Segment Routing Local Block (`SRLB`); defaults to `15_000..=15_999` when SR is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srlb: Option<LabelBlock>,
    /// Optional hardware Maximum SID Depth (`MSD`); defaults to [`DEFAULT_MAXIMUM_SID_DEPTH`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_sid_depth: Option<u8>,
    /// Global `affinity-map` bit-position definitions shared by `SR-TE`, `RSVP-TE`, and `Flex-Algo`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub affinity_map: BTreeMap<String, u8>,
    /// Device-level `Flex-Algo` definitions (e.g. Junos `routing-options flex-algorithm`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub flex_algos: BTreeMap<u8, IsisFlexAlgo>,
    /// Optional `LDP` control-plane configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldp: Option<LdpConfig>,
    /// Named `explicit-path` definitions for `RSVP-TE`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub explicit_paths: BTreeMap<String, ExplicitPath>,
    /// Configured `RSVP-TE` tunnels / LSPs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rsvp_tunnels: Vec<RsvpTeTunnel>,
    /// Named `SR-TE` explicit segment lists.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sr_segment_lists: BTreeMap<String, Vec<SrExplicitSegment>>,
    /// Configured `SR-TE` policies (`<headend, color, endpoint>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sr_policies: Vec<SrTePolicy>,
    /// On-Demand Next-Hop (`ODN`) color templates keyed by 32-bit color.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sr_odn_colors: BTreeMap<u32, SrOdnTemplate>,
    /// Static MPLS LSP / LFIB bindings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_lsps: Vec<StaticMplsLsp>,
}

impl MplsConfig {
    /// Returns the effective `SRGB` (`configured` or `16_000..=23_999`).
    #[must_use]
    pub const fn effective_srgb(&self) -> LabelBlock {
        match self.srgb {
            Some(block) => block,
            None => LabelBlock::default_srgb(),
        }
    }

    /// Returns the effective `SRLB` (`configured` or `15_000..=15_999`).
    #[must_use]
    pub const fn effective_srlb(&self) -> LabelBlock {
        match self.srlb {
            Some(block) => block,
            None => LabelBlock::default_srlb(),
        }
    }

    /// Returns the effective Maximum SID Depth (`MSD`).
    #[must_use]
    pub const fn effective_msd(&self) -> u8 {
        match self.maximum_sid_depth {
            Some(msd) => msd,
            None => DEFAULT_MAXIMUM_SID_DEPTH,
        }
    }
}

const fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_true(val: &bool) -> bool {
    *val
}

const fn default_rsvp_priority() -> u8 {
    7
}

const fn default_weight() -> u32 {
    1
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_af(af: &IsisAddressFamily) -> bool {
    *af == IsisAddressFamily::Both
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_block_bounds_and_index_resolution() {
        let srgb = LabelBlock::default_srgb();
        assert_eq!(srgb.size(), 8_000);
        assert!(srgb.contains(16_000));
        assert!(srgb.contains(23_999));
        assert!(!srgb.contains(24_000));
        assert_eq!(srgb.resolve_index(0), Some(16_000));
        assert_eq!(srgb.resolve_index(101), Some(16_101));
        assert_eq!(srgb.resolve_index(7_999), Some(23_999));
        assert_eq!(srgb.resolve_index(8_000), None);
        assert_eq!(LabelBlock::new(20_000, 19_999).size(), 0);
    }

    #[test]
    fn mpls_config_json_roundtrip_and_metric_parsing() {
        assert_eq!(
            TeMetricType::parse_token("delay"),
            Some(TeMetricType::Delay)
        );
        assert_eq!(TeMetricType::parse_token("TE"), Some(TeMetricType::Te));
        assert_eq!(TeMetricType::parse_token("igp"), Some(TeMetricType::Igp));
        assert_eq!(
            TeMetricType::parse_token("hopcount"),
            Some(TeMetricType::HopCount)
        );
        assert_eq!(TeMetricType::parse_token("unknown"), None);

        let mut cfg = MplsConfig {
            srgb: Some(LabelBlock::new(16_000, 23_999)),
            srlb: Some(LabelBlock::new(15_000, 15_999)),
            maximum_sid_depth: Some(6),
            ..MplsConfig::default()
        };
        cfg.sr_odn_colors.insert(
            100,
            SrOdnTemplate {
                color: 100,
                metric_type: TeMetricType::Delay,
                max_metric: Some(50_000),
                affinity_exclude_any: BTreeSet::from(["RED".to_string()]),
                affinity_include_any: BTreeSet::new(),
                affinity_include_all: BTreeSet::new(),
                maximum_sid_depth: Some(4),
            },
        );
        let json = serde_json::to_string(&cfg).expect("serialize");
        let parsed: MplsConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.effective_srgb(), LabelBlock::new(16_000, 23_999));
        assert_eq!(parsed.effective_srlb(), LabelBlock::new(15_000, 15_999));
        assert_eq!(parsed.effective_msd(), 6);
    }
}
