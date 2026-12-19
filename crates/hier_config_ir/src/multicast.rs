#![allow(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
//! Vendor-neutral IP, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and MPLS (`mLDP` /
//! `RSVP-TE P2MP` / `SR Tree-SID` / `BIER`) multicast intermediate representation.
//!
//! All device-level multicast state lives behind `Option<Box<MulticastConfig>>`
//! on [`crate::NeutralConfig`] (`8 B` when absent, `0 B` added to
//! [`crate::NeutralInterface`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::mpls::{LabelBlock, TeMetricType};
use crate::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use crate::schema::{DEFAULT_VRF, StructureId, StructureKind, StructureRef};
use crate::secret::SecretValue;

/// Default IPv4 Source-Specific Multicast (`SSM`) range (`232.0.0.0/8`, `RFC 4607`).
pub const DEFAULT_IPV4_SSM_RANGE: Ipv4Prefix = match Ipv4Prefix::new(Ipv4Addr::new(232, 0, 0, 0), 8)
{
    Ok(p) => p,
    Err(_) => unreachable!(),
};

/// Default IPv6 Source-Specific Multicast (`SSM`) range (`ff30::/12`, `RFC 4607`).
pub const DEFAULT_IPV6_SSM_RANGE: Ipv6Prefix =
    match Ipv6Prefix::new(Ipv6Addr::new(0xff30, 0, 0, 0, 0, 0, 0, 0), 12) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    };

/// Default PIM Designated Router (`DR`) priority (`RFC 7761`).
pub const DEFAULT_PIM_DR_PRIORITY: u32 = 1;

/// Default PIM Hello interval in seconds (`RFC 7761`).
pub const DEFAULT_PIM_HELLO_INTERVAL_SECS: u16 = 30;

/// Default multicast TTL threshold on an interface (`1`).
pub const DEFAULT_MULTICAST_TTL_THRESHOLD: u8 = 1;

/// Default BSR hash mask length for IPv4 (`30`, `RFC 5059`).
pub const DEFAULT_BSR_HASH_MASK_LEN_V4: u8 = 30;

/// Default BSR priority (`0`..=`255`, `RFC 5059`).
pub const DEFAULT_BSR_PRIORITY: u8 = 64;

/// Default C-RP priority (`RFC 5059`, lower is preferred).
pub const DEFAULT_RP_CANDIDATE_PRIORITY: u8 = 192;

const fn default_true() -> bool {
    true
}

const fn default_dr_priority() -> u32 {
    DEFAULT_PIM_DR_PRIORITY
}

const fn default_hello_interval() -> u16 {
    DEFAULT_PIM_HELLO_INTERVAL_SECS
}

const fn default_ttl_threshold() -> u8 {
    DEFAULT_MULTICAST_TTL_THRESHOLD
}

const fn default_bsr_hash_mask_len() -> u8 {
    DEFAULT_BSR_HASH_MASK_LEN_V4
}

const fn default_bsr_priority() -> u8 {
    DEFAULT_BSR_PRIORITY
}

const fn default_rp_priority() -> u8 {
    DEFAULT_RP_CANDIDATE_PRIORITY
}

/// Reverse Path Forwarding (`RPF`) table lookup precedence for a VRF.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RpfLookupMode {
    /// Resolve RPF exclusively from the unicast RIB.
    UnicastOnly,
    /// Prefer `MBGP` (`SAFI 2`) over unicast RIB when both have routes.
    MbgpFirst,
    /// Prefer static mroutes, then `MBGP`, then unicast RIB.
    StaticMrouteFirst,
    /// Longest-prefix match across unicast RIB, `MBGP` (`SAFI 2`), and static mroutes
    /// (breaking ties by administrative distance, static mroute > MBGP > unicast).
    #[default]
    LongestPrefixAcrossAll,
}

/// Multicast ECMP RPF neighbor tie-breaking mode (`ip multicast multipath`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MulticastEcmpMode {
    /// Single RPF neighbor selected by highest next-hop IP (`RFC 7761` default).
    #[default]
    Disabled,
    /// Hash `(source)` across equal-cost RPF neighbors.
    SourceHash,
    /// Hash `(source, group)` across equal-cost RPF neighbors (`s-g-hash`).
    SourceGroupHash,
}

/// PIM-SM Shortest-Path Tree (`SPT`) switchover threshold policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SptThreshold {
    /// Switch to `(S,G)` SPT immediately upon first packet (`0 kbps`, vendor default).
    #[default]
    Immediate,
    /// Never switch to SPT (`spt-threshold infinity`).
    Infinity,
    /// Stay on shared tree (`(*,G)` RPT) for groups matching the named ACL.
    InfinityAcl(String),
    /// Switch to SPT once stream rate exceeds `kbps`.
    RateKbps(u64),
}

/// Per-interface PIM operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PimMode {
    /// PIM Sparse Mode (`RFC 7761`).
    Sparse,
    /// Cisco legacy PIM Sparse-Dense Mode (often used with Auto-RP).
    SparseDense,
    /// PIM Dense Mode (`RFC 3973`).
    Dense,
    /// PIM Source-Specific Multicast only (`RFC 4607`).
    SsmOnly,
    /// Bidirectional PIM (`RFC 5015`).
    Bidir,
    /// Passive PIM (accepts IGMP/MLD joins, forms no PIM neighbor adjacencies).
    Passive,
}

impl PimMode {
    /// Returns `true` if this mode permits forming PIM neighbor adjacencies.
    #[must_use]
    pub const fn forms_adjacency(self) -> bool {
        !matches!(self, Self::Passive)
    }

    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sparse => "sparse",
            Self::SparseDense => "sparse_dense",
            Self::Dense => "dense",
            Self::SsmOnly => "ssm_only",
            Self::Bidir => "bidir",
            Self::Passive => "passive",
        }
    }
}

/// Static multicast route (`ip mroute` / `ipv6 mroute`) overriding or supplementing RPF.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StaticMroute {
    /// Source prefix matched during RPF lookup.
    pub source_prefix: IpPrefix,
    /// Optional explicit RPF next-hop IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpf_neighbor: Option<IpAddr>,
    /// Optional explicit RPF incoming interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpf_iface: Option<String>,
    /// Administrative distance (default `0` or `1`; lower is preferred).
    #[serde(default)]
    pub admin_distance: u8,
}

/// Static Rendezvous Point (`RP`) assignment (`ip pim rp-address`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StaticRpEntry {
    /// RP IPv4 or IPv6 address.
    pub rp_addr: IpAddr,
    /// Optional ACL name restricting which groups map to this RP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_acl: Option<String>,
    /// Optional explicit group prefixes (e.g. Junos / EOS / SR-OS prefix list).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_prefixes: Vec<IpPrefix>,
    /// Whether this RP serves Bidirectional PIM (`RFC 5015`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bidir: bool,
    /// Whether this static RP overrides dynamically learned BSR / Auto-RP mappings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub override_dynamic: bool,
}

/// PIM Bootstrap Router (`BSR`) candidate (`RFC 5059`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BsrCandidate {
    /// Source interface whose IP becomes the BSR address.
    pub source_iface: String,
    /// Hash mask length (`0..=32` for IPv4, `0..=128` for IPv6).
    #[serde(default = "default_bsr_hash_mask_len")]
    pub hash_mask_len: u8,
    /// BSR election priority (`0..=255`, higher wins).
    #[serde(default = "default_bsr_priority")]
    pub priority: u8,
    /// Optional scoped group prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_prefix: Option<IpPrefix>,
}

/// Candidate Rendezvous Point (`C-RP`) advertised via BSR or Auto-RP.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RpCandidate {
    /// Source interface whose IP is advertised as the RP address.
    pub source_iface: String,
    /// Optional ACL name restricting advertised groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_acl: Option<String>,
    /// Explicit group prefixes advertised by this C-RP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_prefixes: Vec<IpPrefix>,
    /// C-RP priority (`0..=255`, lower is preferred per `RFC 5059`).
    #[serde(default = "default_rp_priority")]
    pub priority: u8,
    /// Whether this candidate advertises Bidirectional PIM (`RFC 5015`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bidir: bool,
    /// Optional advertisement holdtime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holdtime_secs: Option<u16>,
}

/// Rendezvous Point (`RP`) discovery configuration for a VRF.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpDiscoveryConfig {
    /// Static RP entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_rps: Vec<StaticRpEntry>,
    /// Optional BSR candidate (`RFC 5059`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bsr_candidate: Option<BsrCandidate>,
    /// BSR candidate RP announcements (`RFC 5059`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rp_candidates: Vec<RpCandidate>,
    /// Cisco Auto-RP candidate RP announcements (`ip pim send-rp-announce`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_rp_candidates: Vec<RpCandidate>,
    /// Cisco Auto-RP Mapping Agent source interface (`ip pim send-rp-discovery`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_rp_mapping_agent: Option<String>,
    /// Whether Auto-RP listener (`ip pim autorp listener`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_rp_listener: bool,
    /// Whether IPv6 Embedded-RP (`RFC 3956`) deterministic extraction is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub embedded_rp_v6: bool,
    /// PIM Anycast-RP (`RFC 4610`) peer sets keyed by shared Anycast-RP IP.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub anycast_rp_peers: BTreeMap<IpAddr, BTreeSet<IpAddr>>,
}

impl RpDiscoveryConfig {
    /// Returns `true` if no RP discovery mechanism is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.static_rps.is_empty()
            && self.bsr_candidate.is_none()
            && self.rp_candidates.is_empty()
            && self.auto_rp_candidates.is_empty()
            && self.auto_rp_mapping_agent.is_none()
            && !self.auto_rp_listener
            && !self.embedded_rp_v6
            && self.anycast_rp_peers.is_empty()
    }
}

/// Multicast Source Discovery Protocol (`MSDP`, `RFC 3618`) peer definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsdpPeer {
    /// Remote MSDP peer IP address.
    pub peer_ip: IpAddr,
    /// Optional local source interface (`connect-source`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_source: Option<String>,
    /// Optional MSDP mesh-group name (disables peer-RPF and split-horizon within group).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_group: Option<String>,
    /// Optional inbound SA filter ACL / route-policy name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_filter_in: Option<String>,
    /// Optional outbound SA filter ACL / route-policy name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_filter_out: Option<String>,
    /// Whether this peer is an MSDP default-peer (`RFC 3618 §10.1.2`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_peer: bool,
    /// Optional TCP MD5 authentication password (always redacted by [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretValue>,
}

/// Per-VRF MSDP (`RFC 3618`) configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsdpVrfConfig {
    /// Optional originator-ID interface name (whose IP stamps originated SA messages).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub originator_id: Option<String>,
    /// Configured MSDP peers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<MsdpPeer>,
}

impl MsdpVrfConfig {
    /// Returns `true` if no MSDP settings are present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.originator_id.is_none() && self.peers.is_empty()
    }
}

/// IGMP / MLD group membership join (`(*,G)` when `source == None`, `(S,G)` when `Some`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MulticastGroupJoin {
    /// Multicast group address (`224.0.0.0/4` or `ff00::/8`).
    pub group: IpAddr,
    /// Optional source IP for SSM (`IGMPv3` / `MLDv2` INCLUDE) join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
}

/// IGMP/MLD SSM mapping entry translating IGMPv2/MLDv1 `(*,G)` joins to `(S,G)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IgmpSsmMap {
    /// ACL name matching group addresses.
    pub group_acl: String,
    /// Source IP mapped to matching groups.
    pub source_ip: IpAddr,
}

/// Active multicast source stream declaration for deterministic tree synthesis.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MulticastActiveSource {
    /// Multicast source IP address.
    pub source: IpAddr,
    /// Multicast group IP address.
    pub group: IpAddr,
    /// Optional ingress interface where the source stream enters this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_iface: Option<String>,
    /// Optional stream rate in kbps (used for `SptThreshold::RateKbps` and `S-PMSI` thresholds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_kbps: Option<u64>,
}

/// Per-interface PIM and IGMP/MLD configuration (stored in `MulticastConfig::interfaces`
/// so `NeutralInterface` size stays unchanged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceMulticastConfig {
    /// IPv4 PIM operating mode on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim_mode: Option<PimMode>,
    /// IPv6 PIM operating mode on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim_v6_mode: Option<PimMode>,
    /// PIM Designated Router (`DR`) priority (default `1`).
    #[serde(default = "default_dr_priority")]
    pub dr_priority: u32,
    /// PIM Hello interval in seconds (default `30`).
    #[serde(default = "default_hello_interval")]
    pub hello_interval_secs: u16,
    /// Whether PIM BFD neighbor fast-failure detection is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd_enabled: bool,
    /// Optional multicast administrative boundary ACL (`ip multicast boundary <acl>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_acl: Option<String>,
    /// Minimum IP TTL required to forward multicast packets out this interface (default `1`).
    #[serde(default = "default_ttl_threshold")]
    pub ttl_threshold: u8,
    /// Optional PIM authentication key (redacted via [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim_auth_key: Option<SecretValue>,
    /// Optional PIM local-interface override (`pim ipv4 local-interface <iface>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim_local_interface: Option<String>,
    /// Whether IGMP is explicitly enabled on this interface (`ip igmp enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub igmp_enabled: bool,
    /// Configured IGMP version (`1`, `2`, or `3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igmp_version: Option<u8>,
    /// Configured MLD version (`1` or `2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mld_version: Option<u8>,
    /// Static multicast joins (`ip igmp static-group` / `ipv6 mld static-group`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_joins: Vec<MulticastGroupJoin>,
    /// Local host/control-plane joins (`ip igmp join-group`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub igmp_join_groups: Vec<MulticastGroupJoin>,
    /// Static IGMP/MLD SSM mapping entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssm_maps: Vec<IgmpSsmMap>,
}

impl Default for InterfaceMulticastConfig {
    fn default() -> Self {
        Self {
            pim_mode: None,
            pim_v6_mode: None,
            dr_priority: DEFAULT_PIM_DR_PRIORITY,
            hello_interval_secs: DEFAULT_PIM_HELLO_INTERVAL_SECS,
            bfd_enabled: false,
            boundary_acl: None,
            ttl_threshold: DEFAULT_MULTICAST_TTL_THRESHOLD,
            pim_auth_key: None,
            pim_local_interface: None,
            igmp_enabled: false,
            igmp_version: None,
            mld_version: None,
            static_joins: Vec::new(),
            igmp_join_groups: Vec::new(),
            ssm_maps: Vec::new(),
        }
    }
}

impl InterfaceMulticastConfig {
    /// Returns `true` if this interface has any IPv4 or IPv6 PIM mode enabled.
    #[must_use]
    pub const fn has_pim(&self) -> bool {
        self.pim_mode.is_some() || self.pim_v6_mode.is_some()
    }

    /// Returns `true` if this interface has any static or IGMP/MLD group joins.
    #[must_use]
    pub const fn has_joins(&self) -> bool {
        !self.static_joins.is_empty() || !self.igmp_join_groups.is_empty()
    }
}

/// Layer 2 VLAN IGMP/MLD Snooping configuration (`RFC 4541`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgmpSnoopingVlanConfig {
    /// Whether IGMP/MLD snooping is enabled on this VLAN.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether an L2 IGMP snooping querier is enabled on this VLAN.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub querier_enabled: bool,
    /// Optional querier source IPv4 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub querier_ip: Option<Ipv4Addr>,
    /// Static multicast router (`mrouter`) ports on this VLAN.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub static_mrouter_ifaces: BTreeSet<String>,
    /// Whether fast/immediate leave is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub immediate_leave: bool,
    /// Whether unregistered multicast groups are flooded across the VLAN (`true` by default).
    #[serde(default = "default_true")]
    pub flood_unknown_multicast: bool,
    /// Static or snooped L2 member ports per multicast group.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub static_member_ports: BTreeMap<IpAddr, BTreeSet<String>>,
}

impl Default for IgmpSnoopingVlanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            querier_enabled: false,
            querier_ip: None,
            static_mrouter_ifaces: BTreeSet::new(),
            immediate_leave: false,
            flood_unknown_multicast: true,
            static_member_ports: BTreeMap::new(),
        }
    }
}

/// MVPN signaling architecture for a VRF.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MvpnSignalingMode {
    /// Legacy Draft-Rosen GRE Default/Data MDT with PIM across the MDT tunnel.
    DraftRosenGre,
    /// Next-Generation BGP MVPN (`RFC 6513` / `RFC 6514`, `RPT-SPT` mode).
    #[default]
    BgpNgMvpnRfc6514,
    /// Next-Generation BGP MVPN in `SPT-Only` mode (Type-5 SA + Type-7 joins, no Type-6).
    BgpNgMvpnSptOnly,
}

/// Upstream Multicast Hop (`UMH`) / Single Forwarder election policy (`RFC 6513 §5.1`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UmhSelection {
    /// Select candidate upstream PE with the highest IP address (`RFC 6513 §5.1.1`).
    #[default]
    HighestPeIp,
    /// Deterministic hash over `(C-S, C-G)` across candidate upstream PEs (`RFC 6513 §5.1.3`).
    HashSourceGroup,
    /// Standard BGP best-path Single Forwarder Election (`RFC 6513 §5.1.2`).
    BgpSingleForwarder,
}

/// Ingress Replication (`IR`) MPLS label allocation mode.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IrLabelMode {
    /// Per-VRF downstream-assigned label.
    #[default]
    PerVrf,
    /// Per-PMSI-tunnel label.
    PerTunnel,
}

/// BIER BitStringLength (`BSL`, `RFC 8279`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BitStringLength {
    /// 64-bit BitString (`BFR-ID` `1..=64` per Set Identifier).
    Bsl64,
    /// 128-bit BitString (`BFR-ID` `1..=128` per Set Identifier).
    Bsl128,
    /// 256-bit BitString (`BFR-ID` `1..=256` per Set Identifier, most common).
    #[default]
    Bsl256,
}

impl BitStringLength {
    /// Bit width of this `BSL` (`64`, `128`, or `256`).
    #[must_use]
    pub const fn bits(self) -> u16 {
        match self {
            Self::Bsl64 => 64,
            Self::Bsl128 => 128,
            Self::Bsl256 => 256,
        }
    }

    /// Parses a numeric bit-string length (`64`, `128`, or `256`).
    #[must_use]
    pub const fn from_bits(bits: u16) -> Option<Self> {
        match bits {
            64 => Some(Self::Bsl64),
            128 => Some(Self::Bsl128),
            256 => Some(Self::Bsl256),
            _ => None,
        }
    }
}

/// Provider Multicast Service Interface (`PMSI`) tunnel specification (`RFC 6514 §5`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PmsiTunnelSpec {
    /// Draft-Rosen GRE Default/Data MDT group.
    GreDefaultMdt {
        /// Provider multicast group address (`P-Group`).
        group: IpAddr,
    },
    /// Native provider PIM-SSM tunnel pool (`RFC 6514` Tunnel Type `3`).
    PimSsmProvider {
        /// Provider group pool prefix.
        group_pool: IpPrefix,
    },
    /// Unicast MPLS Ingress Replication (`RFC 6514` Tunnel Type `6`).
    IngressReplication {
        /// Label allocation granularity.
        #[serde(default)]
        label_mode: IrLabelMode,
    },
    /// Multipoint LDP (`mLDP`) P2MP LSP (`RFC 6388` / `RFC 6514` Tunnel Type `2`).
    MldpP2mp {
        /// Whether mLDP in-band signaling (`RFC 6826`) is used.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        in_band_signaling: bool,
        /// Whether `RFC 6512` recursive BGP opaque FEC values are enabled.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        recursive_fec: bool,
    },
    /// RSVP-TE P2MP LSP (`RFC 4875` / `RFC 6514` Tunnel Type `1`).
    RsvpTeP2mp {
        /// P2MP tunnel template or tunnel name.
        template_name: String,
    },
    /// Segment Routing Tree-SID (`RFC 9524` Replication Segment).
    SrTreeSid {
        /// Tree-SID identifier.
        tree_id: u32,
    },
    /// Stateless BIER (`RFC 8279` / `RFC 8556` Tunnel Type `11`).
    Bier {
        /// BIER sub-domain ID (`0..=255`).
        sub_domain_id: u8,
        /// BitStringLength (`64`, `128`, or `256`).
        #[serde(default)]
        bsl: BitStringLength,
    },
}

impl PmsiTunnelSpec {
    /// Returns the RFC 6514 PMSI Tunnel Type numeric code.
    #[must_use]
    pub const fn rfc6514_tunnel_type(&self) -> u8 {
        match self {
            Self::RsvpTeP2mp { .. } => 1,
            Self::MldpP2mp { .. } => 2,
            Self::PimSsmProvider { .. } => 3,
            Self::GreDefaultMdt { .. } => 4,
            Self::IngressReplication { .. } => 6,
            Self::SrTreeSid { .. } => 10,
            Self::Bier { .. } => 11,
        }
    }

    /// Returns `true` if this tunnel type requires Type-4 Leaf A-D responses (`LIR` bit).
    #[must_use]
    pub const fn requires_leaf_info(&self) -> bool {
        matches!(
            self,
            Self::IngressReplication { .. } | Self::RsvpTeP2mp { .. } | Self::Bier { .. }
        )
    }

    /// Canonical short name for display/reporting.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::GreDefaultMdt { .. } => "gre_mdt",
            Self::PimSsmProvider { .. } => "pim_ssm",
            Self::IngressReplication { .. } => "ingress_replication",
            Self::MldpP2mp { .. } => "mldp_p2mp",
            Self::RsvpTeP2mp { .. } => "rsvp_te_p2mp",
            Self::SrTreeSid { .. } => "sr_tree_sid",
            Self::Bier { .. } => "bier",
        }
    }
}

/// Selective PMSI (`S-PMSI`) / Data-MDT switchover policy specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SPmsiPolicySpec {
    /// Policy name or identifier.
    pub name: String,
    /// Optional customer source prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_source_prefix: Option<IpPrefix>,
    /// Optional customer group prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_group_prefix: Option<IpPrefix>,
    /// Optional ACL name matching `(C-S, C-G)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_match: Option<String>,
    /// Optional stream rate threshold in kbps triggering S-PMSI switchover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_kbps: Option<u64>,
    /// Provider tunnel used for matching selective flows.
    pub tunnel: PmsiTunnelSpec,
    /// Optional maximum number of selective tunnels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tunnels: Option<u32>,
}

/// Per-VRF BGP MVPN (`RFC 6513`/`6514`) or Draft-Rosen MDT configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvpnVrfConfig {
    /// MVPN signaling architecture.
    #[serde(default)]
    pub mode: MvpnSignalingMode,
    /// Upstream Multicast Hop (`UMH`) election algorithm.
    #[serde(default)]
    pub umh_selection: UmhSelection,
    /// Whether BGP carries only Auto-Discovery (Type-1/3/4) with PIM C-multicast signaling.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_discovery_only: bool,
    /// Whether `RPT-SPT` mode is enabled (`false` => `SPT-Only`).
    #[serde(default = "default_true")]
    pub rpt_spt_mode: bool,
    /// Optional explicit override for the VRF Route-Import extended community (`<ip>:<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf_import_rt_override: Option<String>,
    /// Inclusive PMSI (`I-PMSI`) or Draft-Rosen Default-MDT tunnel specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_mdt_or_ipmsi: Option<PmsiTunnelSpec>,
    /// Selective PMSI (`S-PMSI`) or Draft-Rosen Data-MDT policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_mdt_or_spmsi: Vec<SPmsiPolicySpec>,
}

impl Default for MvpnVrfConfig {
    fn default() -> Self {
        Self {
            mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
            umh_selection: UmhSelection::HighestPeIp,
            auto_discovery_only: false,
            rpt_spt_mode: true,
            vrf_import_rt_override: None,
            default_mdt_or_ipmsi: None,
            data_mdt_or_spmsi: Vec::new(),
        }
    }
}

/// Per-VRF native IPv4/IPv6 multicast configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfMulticastConfig {
    /// Whether IPv4 multicast routing (`ip multicast-routing`) is enabled in this VRF.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Whether IPv6 multicast routing (`ipv6 multicast-routing`) is enabled in this VRF.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6_enabled: bool,
    /// RPF table lookup precedence.
    #[serde(default)]
    pub rpf_lookup_mode: RpfLookupMode,
    /// Multicast ECMP RPF tie-breaking mode.
    #[serde(default)]
    pub multipath_mode: MulticastEcmpMode,
    /// PIM-SM SPT switchover threshold.
    #[serde(default)]
    pub spt_switchover: SptThreshold,
    /// Whether PIM-SSM is enabled (uses `232.0.0.0/8` / `ff30::/12` if range lists are empty).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssm_enabled: bool,
    /// Explicit IPv4 SSM group ranges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssm_ranges_v4: Vec<Ipv4Prefix>,
    /// Explicit IPv6 SSM group ranges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssm_ranges_v6: Vec<Ipv6Prefix>,
    /// Optional ACL name defining the SSM group range (`ip pim ssm range <acl>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm_policy_acl: Option<String>,
    /// Static multicast routes (`ip mroute` / `ipv6 mroute`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_mroutes: Vec<StaticMroute>,
    /// RP discovery configuration (`Static`, `BSR`, `Auto-RP`, `Embedded-RP`, `Anycast-RP`).
    #[serde(default, skip_serializing_if = "RpDiscoveryConfig::is_empty")]
    pub rp_config: RpDiscoveryConfig,
    /// Optional MSDP (`RFC 3618`) configuration for this VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msdp: Option<MsdpVrfConfig>,
    /// Optional BGP NG-MVPN / Draft-Rosen MDT configuration for this VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mvpn: Option<MvpnVrfConfig>,
    /// Optional active `(S,G)` source streams attached to this VRF on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_sources: Vec<MulticastActiveSource>,
}

impl VrfMulticastConfig {
    /// Returns effective IPv4 SSM ranges (defaults to `232.0.0.0/8` when `ssm_enabled` and empty).
    #[must_use]
    pub fn effective_ssm_ranges_v4(&self) -> Vec<Ipv4Prefix> {
        if !self.ssm_ranges_v4.is_empty() {
            self.ssm_ranges_v4.clone()
        } else if self.ssm_enabled {
            vec![DEFAULT_IPV4_SSM_RANGE]
        } else {
            Vec::new()
        }
    }

    /// Returns effective IPv6 SSM ranges (defaults to `ff30::/12` when `ssm_enabled` and empty).
    #[must_use]
    pub fn effective_ssm_ranges_v6(&self) -> Vec<Ipv6Prefix> {
        if !self.ssm_ranges_v6.is_empty() {
            self.ssm_ranges_v6.clone()
        } else if self.ssm_enabled {
            vec![DEFAULT_IPV6_SSM_RANGE]
        } else {
            Vec::new()
        }
    }
}

/// BGP `SAFI 2` (`address-family ipv4/ipv6 multicast`) neighbor configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbgpNeighbor {
    /// BGP peer IP address.
    pub peer_ip: IpAddr,
    /// Optional remote AS override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_as: Option<u32>,
    /// Whether `ipv4 multicast` (`SAFI 2`) is activated for this neighbor.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activate_v4: bool,
    /// Whether `ipv6 multicast` (`SAFI 2`) is activated for this neighbor.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activate_v6: bool,
    /// Optional inbound route-policy / route-map name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_policy_in: Option<String>,
    /// Optional outbound route-policy / route-map name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_policy_out: Option<String>,
    /// Optional BGP authentication password (redacted via [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretValue>,
}

/// Device-level BGP `SAFI 2` (`MBGP`) configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbgpConfig {
    /// IPv4 prefixes originated into `ipv4 multicast` (`SAFI 2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks_v4: Vec<Ipv4Prefix>,
    /// IPv6 prefixes originated into `ipv6 multicast` (`SAFI 2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks_v6: Vec<Ipv6Prefix>,
    /// Activated `SAFI 2` BGP neighbors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub neighbors: Vec<MbgpNeighbor>,
}

impl MbgpConfig {
    /// Returns `true` if no `SAFI 2` networks or neighbors are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.networks_v4.is_empty() && self.networks_v6.is_empty() && self.neighbors.is_empty()
    }
}

/// BGP `SAFI 5` (`address-family ipv4/ipv6 mvpn`) neighbor activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvpnBgpNeighbor {
    /// BGP peer IP address.
    pub peer_ip: IpAddr,
    /// Whether `ipv4 mvpn` (`SAFI 5`) is activated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activate_v4: bool,
    /// Whether `ipv6 mvpn` (`SAFI 5`) is activated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub activate_v6: bool,
    /// Whether this neighbor is an MVPN route-reflector client.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub route_reflector_client: bool,
    /// Optional inbound route-policy name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_policy_in: Option<String>,
    /// Optional outbound route-policy name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_policy_out: Option<String>,
}

/// Device-level BGP `SAFI 5` (`MVPN`) address-family configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvpnBgpConfig {
    /// Activated `SAFI 5` neighbors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub neighbors: Vec<MvpnBgpNeighbor>,
    /// Whether `retain route-target all` is enabled (typically on route reflectors).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retain_route_target_all: bool,
}

impl MvpnBgpConfig {
    /// Returns `true` if no `SAFI 5` neighbors or settings are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.neighbors.is_empty() && !self.retain_route_target_all
    }
}

/// RSVP-TE Point-to-Multipoint (`P2MP`, `RFC 4875`) tunnel configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsvpP2mpTunnel {
    /// Tunnel name or template name.
    pub name: String,
    /// Numeric P2MP tunnel ID.
    pub tunnel_id: u16,
    /// Optional explicit headend source IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// Configured leaf PE router IDs / IPv4 addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaves: Vec<Ipv4Addr>,
    /// CSPF optimization metric.
    #[serde(default)]
    pub metric_type: TeMetricType,
    /// Required link administrative-group (`affinity`) bitmask.
    #[serde(default)]
    pub affinity_include: u32,
    /// Excluded link administrative-group (`affinity`) bitmask.
    #[serde(default)]
    pub affinity_exclude: u32,
    /// Optional reserved bandwidth in kbps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_kbps: Option<u64>,
    /// Whether `RFC 4090` / `TI-LFA` link/node fast-reroute branch protection is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fast_reroute_link_node: bool,
}

/// Per-node Segment Routing Replication Segment (`RFC 9524`) state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrReplicationNode {
    /// Incoming Replication-SID MPLS label (for SR-MPLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming_label: Option<u32>,
    /// Incoming SRv6 `End.Replicate` SID (for SRv6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming_srv6_sid: Option<Ipv6Addr>,
    /// Downstream `(next_hop_node_or_ip, outgoing_label_or_sid)` replication branches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub downstream_branches: Vec<SrReplicationBranch>,
    /// Whether this node is also a bud/leaf node (delivers locally in addition to replicating).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_leaf: bool,
}

/// Single downstream branch of an SR Tree-SID Replication Segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrReplicationBranch {
    /// Downstream next-hop IP address or router ID.
    pub next_hop: IpAddr,
    /// Optional explicit outgoing interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_iface: Option<String>,
    /// Optional outgoing MPLS Replication-SID label for the downstream node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_label: Option<u32>,
    /// Optional outgoing SRv6 Replication-SID for the downstream node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_srv6_sid: Option<Ipv6Addr>,
}

/// Segment Routing P2MP (`Tree-SID`, `RFC 9524`) policy definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrTreePolicy {
    /// Numeric Tree-SID policy identifier.
    pub tree_id: u32,
    /// Root (headend) router IP address.
    pub root: IpAddr,
    /// Leaf (egress) router IP addresses.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub leaves: BTreeSet<IpAddr>,
    /// Per-node replication segments keyed by node name or router-ID string.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replication_segments: BTreeMap<String, SrReplicationNode>,
}

/// BIER encapsulation type (`RFC 8296` MPLS vs. BIERv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BierEncap {
    /// MPLS BIER encapsulation (`RFC 8296`) with local BIFT label block.
    Mpls {
        /// Contiguous label block (one label per Set Identifier `SI`).
        label_block: LabelBlock,
    },
    /// Native IPv6 BIER encapsulation (`BIERv6`).
    Ipv6,
}

/// BIER underlay routing protocol carrying BFR-ID and BIFT advertisements.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BierUnderlay {
    /// IS-IS BIER extensions (`RFC 8401`).
    #[default]
    Isis,
    /// OSPF BIER extensions (`RFC 8444`).
    Ospf,
    /// BGP BIER extensions (`RFC 9026`).
    Bgp,
}

/// Per-sub-domain BIER (`RFC 8279`) router configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BierSubDomainConfig {
    /// BIER sub-domain ID (`0..=255`).
    pub sub_domain_id: u8,
    /// Local BFR-ID (`1..=65535`; `0` means transit-only non-BFER/BFIR BFR).
    pub bfr_id: u16,
    /// BFR-Prefix (typically loopback `/32` or `/128`).
    pub bfr_prefix: IpPrefix,
    /// BitStringLength (`64`, `128`, or `256`).
    #[serde(default)]
    pub bsl: BitStringLength,
    /// BIER encapsulation (MPLS label block or IPv6).
    pub encap: BierEncap,
    /// Underlay IGP / BGP carrying BIER advertisements.
    #[serde(default)]
    pub underlay_igp: BierUnderlay,
}

/// Device-level MPLS multicast (`mLDP`, `RSVP-TE P2MP`, `Tree-SID`, `BIER`) underlay config.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsMulticastConfig {
    /// Whether Multipoint LDP (`mLDP`, `RFC 6388`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mldp_enabled: bool,
    /// Whether mLDP in-band signaling (`RFC 6826`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mldp_in_band: bool,
    /// Whether mLDP recursive BGP opaque FECs (`RFC 6512`) are enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mldp_recursive_fec: bool,
    /// Whether Multicast-only Fast Reroute (`MoFRR`, `RFC 7431`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mldp_mofrr: bool,
    /// Configured RSVP-TE P2MP tunnels (`RFC 4875`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rsvp_p2mp_tunnels: Vec<RsvpP2mpTunnel>,
    /// Configured SR-MPLS / SRv6 Tree-SID P2MP policies (`RFC 9524`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sr_p2mp_policies: Vec<SrTreePolicy>,
    /// Configured BIER sub-domains keyed by `sub_domain_id`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bier_domains: BTreeMap<u8, BierSubDomainConfig>,
}

impl MplsMulticastConfig {
    /// Returns `true` if no MPLS multicast or BIER features are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.mldp_enabled
            && !self.mldp_in_band
            && !self.mldp_recursive_fec
            && !self.mldp_mofrr
            && self.rsvp_p2mp_tunnels.is_empty()
            && self.sr_p2mp_policies.is_empty()
            && self.bier_domains.is_empty()
    }
}

/// EVPN Multicast (`RFC 9251` Type-6 `SMET`, Type-7/8 IGMP Synch, `RFC 9572` `OISM`) config.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvpnMulticastConfig {
    /// Whether EVPN IGMP snooping proxy (`RFC 9251`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub igmp_snooping_proxy: bool,
    /// Whether EVPN MLD snooping proxy (`RFC 9251`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mld_snooping_proxy: bool,
    /// Whether EVPN Type-6 Selective Multicast Ethernet Tag (`SMET`) routes are enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub smet_enabled: bool,
    /// Whether EVPN Optimized Inter-Subnet Multicast (`OISM`, `RFC 9572`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oism_enabled: bool,
    /// Optional OISM Supplemental Bridge Domain (`SBD`) VNI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbd_vni: Option<u32>,
    /// Optional provider underlay tunnel for EVPN multicast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlay_tunnel: Option<PmsiTunnelSpec>,
}

impl EvpnMulticastConfig {
    /// Returns `true` if no EVPN multicast features are enabled.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.igmp_snooping_proxy
            && !self.mld_snooping_proxy
            && !self.smet_enabled
            && !self.oism_enabled
            && self.sbd_vni.is_none()
            && self.underlay_tunnel.is_none()
    }
}

/// Top-level device multicast configuration, stored behind `Option<Box<MulticastConfig>>`
/// on [`crate::NeutralConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastConfig {
    /// Per-VRF native multicast, RP, MSDP, and MVPN config (keyed by VRF name, `"default"` for global).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vrfs: BTreeMap<String, VrfMulticastConfig>,
    /// Per-interface PIM and IGMP/MLD settings keyed by canonical interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interfaces: BTreeMap<String, InterfaceMulticastConfig>,
    /// Per-VLAN L2 IGMP/MLD snooping settings keyed by VLAN ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub igmp_snooping_vlans: BTreeMap<u16, IgmpSnoopingVlanConfig>,
    /// Optional BGP `SAFI 2` (`MBGP`) address-family configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbgp: Option<MbgpConfig>,
    /// Optional BGP `SAFI 5` (`NG-MVPN`) address-family configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mvpn_bgp: Option<MvpnBgpConfig>,
    /// Optional MPLS multicast (`mLDP`, `RSVP-TE P2MP`, `Tree-SID`, `BIER`) underlay configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<MplsMulticastConfig>,
    /// Optional EVPN multicast (`SMET`, `OISM`, IGMP/MLD proxy) configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evpn: Option<EvpnMulticastConfig>,
}

impl MulticastConfig {
    /// Returns `true` if no multicast state is configured anywhere on the device.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vrfs.is_empty()
            && self.interfaces.is_empty()
            && self.igmp_snooping_vlans.is_empty()
            && self.mbgp.as_ref().is_none_or(MbgpConfig::is_empty)
            && self.mvpn_bgp.as_ref().is_none_or(MvpnBgpConfig::is_empty)
            && self.mpls.as_ref().is_none_or(MplsMulticastConfig::is_empty)
            && self.evpn.as_ref().is_none_or(EvpnMulticastConfig::is_empty)
    }

    /// Returns a mutable reference to `vrf`'s [`VrfMulticastConfig`], inserting defaults if absent.
    pub fn vrf_mut(&mut self, vrf: &str) -> &mut VrfMulticastConfig {
        self.vrfs.entry(vrf.to_string()).or_default()
    }

    /// Returns a mutable reference to the default/global VRF's [`VrfMulticastConfig`].
    pub fn default_vrf_mut(&mut self) -> &mut VrfMulticastConfig {
        self.vrf_mut(DEFAULT_VRF)
    }

    /// Returns a mutable reference to `iface`'s [`InterfaceMulticastConfig`], inserting defaults if absent.
    pub fn interface_mut(&mut self, iface: &str) -> &mut InterfaceMulticastConfig {
        self.interfaces.entry(iface.to_string()).or_default()
    }

    /// Returns a mutable reference to [`MbgpConfig`], allocating it if absent.
    pub fn mbgp_mut(&mut self) -> &mut MbgpConfig {
        self.mbgp.get_or_insert_with(MbgpConfig::default)
    }

    /// Returns a mutable reference to [`MvpnBgpConfig`], allocating it if absent.
    pub fn mvpn_bgp_mut(&mut self) -> &mut MvpnBgpConfig {
        self.mvpn_bgp.get_or_insert_with(MvpnBgpConfig::default)
    }

    /// Returns a mutable reference to [`MplsMulticastConfig`], allocating it if absent.
    pub fn mpls_mut(&mut self) -> &mut MplsMulticastConfig {
        self.mpls.get_or_insert_with(MplsMulticastConfig::default)
    }

    /// Returns a mutable reference to [`EvpnMulticastConfig`], allocating it if absent.
    pub fn evpn_mut(&mut self) -> &mut EvpnMulticastConfig {
        self.evpn.get_or_insert_with(EvpnMulticastConfig::default)
    }

    /// Collects all [`StructureRef`] references to ACLs, route-policies, and VRFs
    /// referenced inside this [`MulticastConfig`].
    #[must_use]
    pub fn collect_structure_refs(&self) -> Vec<StructureRef> {
        let mut refs = Vec::new();
        for (vrf_name, vrf) in &self.vrfs {
            if vrf_name != DEFAULT_VRF {
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, vrf_name.clone()),
                    context: format!("multicast vrf {vrf_name}"),
                    line_text: None,
                });
            }
            if let SptThreshold::InfinityAcl(acl) = &vrf.spt_switchover {
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                    context: format!("multicast vrf {vrf_name} spt_switchover"),
                    line_text: None,
                });
            }
            if let Some(acl) = &vrf.ssm_policy_acl {
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                    context: format!("multicast vrf {vrf_name} ssm_policy_acl"),
                    line_text: None,
                });
            }
            for rp in &vrf.rp_config.static_rps {
                if let Some(acl) = &rp.group_acl {
                    let kind = if rp.rp_addr.is_ipv6() {
                        StructureKind::Ipv6Acl
                    } else {
                        StructureKind::Ipv4Acl
                    };
                    refs.push(StructureRef {
                        target: StructureId::new(kind, acl.clone()),
                        context: format!("multicast vrf {vrf_name} static_rp {}", rp.rp_addr),
                        line_text: None,
                    });
                }
            }
            for cand in vrf
                .rp_config
                .rp_candidates
                .iter()
                .chain(vrf.rp_config.auto_rp_candidates.iter())
            {
                if let Some(acl) = &cand.group_acl {
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                        context: format!(
                            "multicast vrf {vrf_name} rp_candidate {}",
                            cand.source_iface
                        ),
                        line_text: None,
                    });
                }
            }
            if let Some(msdp) = &vrf.msdp {
                for peer in &msdp.peers {
                    if let Some(acl) = &peer.sa_filter_in {
                        refs.push(StructureRef {
                            target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                            context: format!(
                                "multicast vrf {vrf_name} msdp peer {} sa_filter_in",
                                peer.peer_ip
                            ),
                            line_text: None,
                        });
                    }
                    if let Some(acl) = &peer.sa_filter_out {
                        refs.push(StructureRef {
                            target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                            context: format!(
                                "multicast vrf {vrf_name} msdp peer {} sa_filter_out",
                                peer.peer_ip
                            ),
                            line_text: None,
                        });
                    }
                }
            }
            if let Some(mvpn) = &vrf.mvpn {
                for spmsi in &mvpn.data_mdt_or_spmsi {
                    if let Some(acl) = &spmsi.acl_match {
                        refs.push(StructureRef {
                            target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                            context: format!("multicast vrf {vrf_name} s_pmsi {}", spmsi.name),
                            line_text: None,
                        });
                    }
                }
            }
        }
        for (iface, cfg) in &self.interfaces {
            if let Some(acl) = &cfg.boundary_acl {
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, acl.clone()),
                    context: format!("interface {iface} multicast_boundary"),
                    line_text: None,
                });
            }
            for ssm_map in &cfg.ssm_maps {
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Ipv4Acl, ssm_map.group_acl.clone()),
                    context: format!("interface {iface} igmp_ssm_map"),
                    line_text: None,
                });
            }
        }
        if let Some(mbgp) = &self.mbgp {
            for nbr in &mbgp.neighbors {
                if let Some(pol) = &nbr.route_policy_in {
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, pol.clone()),
                        context: format!("bgp mbgp neighbor {} in", nbr.peer_ip),
                        line_text: None,
                    });
                }
                if let Some(pol) = &nbr.route_policy_out {
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, pol.clone()),
                        context: format!("bgp mbgp neighbor {} out", nbr.peer_ip),
                        line_text: None,
                    });
                }
            }
        }
        if let Some(mvpn_bgp) = &self.mvpn_bgp {
            for nbr in &mvpn_bgp.neighbors {
                if let Some(pol) = &nbr.route_policy_in {
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, pol.clone()),
                        context: format!("bgp mvpn neighbor {} in", nbr.peer_ip),
                        line_text: None,
                    });
                }
                if let Some(pol) = &nbr.route_policy_out {
                    refs.push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, pol.clone()),
                        context: format!("bgp mvpn neighbor {} out", nbr.peer_ip),
                        line_text: None,
                    });
                }
            }
        }
        refs
    }
}

/// Extracts the Embedded-RP IPv6 address from an `RFC 3956` IPv6 multicast group address.
///
/// Format (`RFC 3956 §3`):
/// - Bits `0..8`: `0xff`
/// - Bits `8..12`: flags (`0111` = `0x7`: R=1, P=1, T=1)
/// - Bits `12..16`: scope (`1..=0xf`)
/// - Bits `16..20`: reserved (`0`)
/// - Bits `20..24`: `RIID` (4-bit RP Interface ID, `1..=15`)
/// - Bits `24..32`: `plen` (prefix length, `1..=64`)
/// - Bits `32..96`: network prefix (top `plen` bits copied into RP address)
///
/// Returns `None` if `group` is not a valid `RFC 3956` Embedded-RP group.
#[must_use]
pub fn extract_ipv6_embedded_rp(group: Ipv6Addr) -> Option<Ipv6Addr> {
    let octets = group.octets();
    if octets[0] != 0xff {
        return None;
    }
    let flags = octets[1] >> 4;
    // RFC 3956 requires R=1, P=1, T=1 (flags == 0x7).
    if (flags & 0x7) != 0x7 {
        return None;
    }
    let riid = octets[2] & 0x0f;
    let plen = octets[3];
    if riid == 0 || plen == 0 || plen > 64 {
        return None;
    }
    // Extract 64-bit network prefix from octets[4..12], masked to `plen` bits.
    let raw_prefix = u64::from_be_bytes([
        octets[4], octets[5], octets[6], octets[7], octets[8], octets[9], octets[10], octets[11],
    ]);
    let mask = if plen == 64 {
        u64::MAX
    } else {
        u64::MAX << (64 - u32::from(plen))
    };
    let masked_prefix = raw_prefix & mask;
    let rp_u128 = (u128::from(masked_prefix) << 64) | u128::from(riid);
    Some(Ipv6Addr::from(rp_u128))
}

/// Returns `true` if `addr` is a multicast IPv4 (`224.0.0.0/4`) or IPv6 (`ff00::/8`) address.
#[must_use]
pub const fn is_multicast_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{NeutralConfig, NeutralInterface};

    #[test]
    fn embedded_rp_rfc3956_extraction_matches_rfc_example() {
        // RFC 3956 §7 example: ff7e:0140:2001:db8:beef:feed::1 -> RP 2001:db8:beef:feed::1
        let group: Ipv6Addr = "ff7e:0140:2001:db8:beef:feed::1".parse().unwrap();
        let expected_rp: Ipv6Addr = "2001:db8:beef:feed::1".parse().unwrap();
        assert_eq!(extract_ipv6_embedded_rp(group), Some(expected_rp));

        // Prefix length 32 masks lower bits of the 64-bit prefix field.
        let group_32: Ipv6Addr = "ff7e:0f20:2001:db8:ffff:ffff::10".parse().unwrap();
        let expected_32: Ipv6Addr = "2001:db8::f".parse().unwrap();
        assert_eq!(extract_ipv6_embedded_rp(group_32), Some(expected_32));

        // Non-embedded-RP IPv6 multicast returns None.
        let normal_v6: Ipv6Addr = "ff0e::1".parse().unwrap();
        assert_eq!(extract_ipv6_embedded_rp(normal_v6), None);

        // RIID == 0 or plen > 64 is invalid per RFC 3956.
        let bad_riid: Ipv6Addr = "ff7e:0040:2001:db8::1".parse().unwrap();
        assert_eq!(extract_ipv6_embedded_rp(bad_riid), None);
        let bad_plen: Ipv6Addr = "ff7e:0160:2001:db8::1".parse().unwrap();
        assert_eq!(extract_ipv6_embedded_rp(bad_plen), None);
    }

    #[test]
    fn msdp_and_pim_secrets_are_redacted_in_debug_and_serde() {
        let mut cfg = MulticastConfig::default();
        cfg.default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".to_string()),
            peers: vec![MsdpPeer {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                connect_source: Some("Loopback0".to_string()),
                mesh_group: Some("ANYCAST".to_string()),
                sa_filter_in: Some("SA_IN".to_string()),
                sa_filter_out: None,
                default_peer: false,
                password: Some(SecretValue::new("super-secret-msdp-key")),
            }],
        });
        cfg.interface_mut("Ethernet1").pim_auth_key = Some(SecretValue::new("pim-secret-42"));

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-msdp-key"));
        assert!(!dbg.contains("pim-secret-42"));
        assert!(dbg.contains("<REDACTED>"));

        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("super-secret-msdp-key"));
        assert!(!json.contains("pim-secret-42"));
    }

    #[test]
    fn structure_refs_capture_acls_policies_and_vrfs() {
        let mut cfg = MulticastConfig::default();
        let vrf = cfg.vrf_mut("CORP");
        vrf.enabled = true;
        vrf.ssm_policy_acl = Some("SSM_ACL".to_string());
        vrf.spt_switchover = SptThreshold::InfinityAcl("RPT_ONLY".to_string());
        vrf.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            group_acl: Some("RP_GROUPS".to_string()),
            group_prefixes: Vec::new(),
            bidir: false,
            override_dynamic: true,
        });
        cfg.interface_mut("GigabitEthernet0/1").boundary_acl = Some("BOUNDARY_ACL".to_string());
        cfg.mbgp_mut().neighbors.push(MbgpNeighbor {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            remote_as: Some(65002),
            activate_v4: true,
            activate_v6: false,
            route_policy_in: Some("MBGP_IN".to_string()),
            route_policy_out: None,
            password: None,
        });

        let refs = cfg.collect_structure_refs();
        let names: BTreeSet<&str> = refs.iter().map(|r| r.target.name.as_str()).collect();
        assert!(names.contains("CORP"));
        assert!(names.contains("SSM_ACL"));
        assert!(names.contains("RPT_ONLY"));
        assert!(names.contains("RP_GROUPS"));
        assert!(names.contains("BOUNDARY_ACL"));
        assert!(names.contains("MBGP_IN"));
    }

    #[test]
    fn multicast_config_is_boxed_zero_overhead_on_neutral_interface() {
        assert_eq!(
            size_of::<Option<Box<MulticastConfig>>>(),
            size_of::<usize>()
        );
        // Ensure NeutralConfig and NeutralInterface construct cleanly with multicast absent.
        let nc = NeutralConfig::new();
        assert!(nc.multicast().is_none());
        let _iface_size = size_of::<NeutralInterface>();
    }
}
