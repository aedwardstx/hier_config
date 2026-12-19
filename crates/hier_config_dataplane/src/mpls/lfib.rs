//! Unified MPLS Label Forwarding Information Base (LFIB), FEC-to-NHLFE (FTN),
//! and Traffic Engineering tunnel state shared by LDP, SR-MPLS, RSVP-TE, SR-TE, and TI-LFA.

use std::collections::BTreeMap;
use std::net::IpAddr;

use hier_config_ir::{IpPrefix, LabelBlock};
use serde::{Deserialize, Serialize};

use super::cspf::TrafficEngineeringDb;
use super::flex_algo::FlexAlgoTables;

/// RFC 3032 IPv4 Explicit NULL label.
pub const MPLS_EXPLICIT_NULL_V4: u32 = 0;
/// RFC 3032 IPv6 Explicit NULL label.
pub const MPLS_EXPLICIT_NULL_V6: u32 = 2;
/// RFC 3032 Implicit NULL (Penultimate Hop Popping) label.
pub const MPLS_IMPLICIT_NULL: u32 = 3;

/// MPLS control-plane protocol that programmed an LFIB / FTN entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MplsProtocol {
    /// Segment Routing over MPLS (IS-IS / OSPF Prefix-SID & Adj-SID).
    SrMpls,
    /// Label Distribution Protocol (RFC 5036).
    Ldp,
    /// RSVP-TE signaled LSP (RFC 3209).
    RsvpTe,
    /// SR-TE Policy / On-Demand Next-Hop (RFC 9256).
    SrTe,
    /// MP-BGP VPNv4/VPNv6 service label.
    BgpVpn,
    /// Static MPLS cross-connect / LSP.
    Static,
}

impl MplsProtocol {
    /// Returns a concise protocol name for reporting and tabular questions.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SrMpls => "sr_mpls",
            Self::Ldp => "ldp",
            Self::RsvpTe => "rsvp_te",
            Self::SrTe => "sr_te",
            Self::BgpVpn => "bgp_vpn",
            Self::Static => "static",
        }
    }
}

/// Single 32-bit MPLS shim header entry on a packet's label stack (RFC 3032).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MplsLabelEntry {
    /// 20-bit MPLS label value.
    pub label: u32,
    /// 3-bit Traffic Class (EXP/CoS).
    pub tc: u8,
    /// Bottom-of-Stack bit (`true` for the innermost label).
    pub bos: bool,
    /// 8-bit MPLS TTL.
    pub ttl: u8,
}

impl MplsLabelEntry {
    /// Creates a new MPLS label entry with default `tc = 0`, `ttl = 64`.
    #[must_use]
    pub const fn new(label: u32, bos: bool) -> Self {
        Self {
            label,
            tc: 0,
            bos,
            ttl: 64,
        }
    }
}

/// Next Hop Label Forwarding Entry (NHLFE) action executed during MPLS switching or imposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NhlfeAction {
    /// Push one or more MPLS labels (outermost first) onto the stack and forward out `egress_iface`.
    Push {
        /// Ordered MPLS labels to push (outermost first).
        labels: Vec<u32>,
        /// Egress interface name.
        egress_iface: String,
        /// Next-hop IP address (if known).
        next_hop_ip: Option<IpAddr>,
        /// Next-hop router hostname (if known).
        next_hop_node: Option<String>,
    },
    /// Swap the top MPLS label with `out_label` and forward out `egress_iface`.
    Swap {
        /// Replacement top label.
        out_label: u32,
        /// Egress interface name.
        egress_iface: String,
        /// Next-hop IP address (if known).
        next_hop_ip: Option<IpAddr>,
        /// Next-hop router hostname (if known).
        next_hop_node: Option<String>,
    },
    /// Swap the top label with `swap_label`, then push `push_labels` (outermost first) on top.
    /// Used by TI-LFA backup paths that must preserve the post-repair destination label underneath.
    SwapAndPush {
        /// Replacement for the existing top label.
        swap_label: u32,
        /// Additional repair labels pushed above `swap_label` (outermost first).
        push_labels: Vec<u32>,
        /// Egress interface name.
        egress_iface: String,
        /// Next-hop IP address (if known).
        next_hop_ip: Option<IpAddr>,
        /// Next-hop router hostname (if known).
        next_hop_node: Option<String>,
    },
    /// Pop the top MPLS label (PHP or Adj-SID) and forward the remaining packet out `egress_iface`.
    PopForward {
        /// Egress interface name.
        egress_iface: String,
        /// Next-hop IP address (if known).
        next_hop_ip: Option<IpAddr>,
        /// Next-hop router hostname (if known).
        next_hop_node: Option<String>,
    },
    /// Pop the top MPLS label and perform an IP FIB lookup in `vrf` (ultimate-hop / VPN disposition).
    PopAndLookup {
        /// Target VRF name.
        vrf: String,
    },
}

impl NhlfeAction {
    /// Returns the egress interface name, if this action forwards out a link.
    #[must_use]
    pub const fn egress_iface(&self) -> Option<&str> {
        match self {
            Self::Push { egress_iface, .. }
            | Self::Swap { egress_iface, .. }
            | Self::SwapAndPush { egress_iface, .. }
            | Self::PopForward { egress_iface, .. } => Some(egress_iface.as_str()),
            Self::PopAndLookup { .. } => None,
        }
    }

    /// Returns the next-hop router hostname, if known.
    #[must_use]
    pub fn next_hop_node(&self) -> Option<&str> {
        match self {
            Self::Push { next_hop_node, .. }
            | Self::Swap { next_hop_node, .. }
            | Self::SwapAndPush { next_hop_node, .. }
            | Self::PopForward { next_hop_node, .. } => next_hop_node.as_deref(),
            Self::PopAndLookup { .. } => None,
        }
    }

    pub(crate) fn swap_to(out_label: u32, target: &impl NhlfeTarget) -> Self {
        let (egress_iface, next_hop_ip, next_hop_node) = target.nhlfe_target();
        Self::Swap {
            out_label,
            egress_iface: egress_iface.to_string(),
            next_hop_ip,
            next_hop_node: Some(next_hop_node.to_string()),
        }
    }

    pub(crate) fn push_to(labels: Vec<u32>, target: &impl NhlfeTarget) -> Self {
        let (egress_iface, next_hop_ip, next_hop_node) = target.nhlfe_target();
        Self::Push {
            labels,
            egress_iface: egress_iface.to_string(),
            next_hop_ip,
            next_hop_node: Some(next_hop_node.to_string()),
        }
    }

    pub(crate) fn pop_to(target: &impl NhlfeTarget) -> Self {
        let (egress_iface, next_hop_ip, next_hop_node) = target.nhlfe_target();
        Self::PopForward {
            egress_iface: egress_iface.to_string(),
            next_hop_ip,
            next_hop_node: Some(next_hop_node.to_string()),
        }
    }
}

pub(crate) trait NhlfeTarget {
    fn nhlfe_target(&self) -> (&str, Option<IpAddr>, &str);
}

impl NhlfeTarget for super::flex_algo::FlexAlgoNextHop {
    fn nhlfe_target(&self) -> (&str, Option<IpAddr>, &str) {
        (&self.egress_iface, self.next_hop_ip, &self.next_hop_node)
    }
}

impl NhlfeTarget for super::cspf::CspfHop {
    fn nhlfe_target(&self) -> (&str, Option<IpAddr>, &str) {
        (&self.from_iface, self.next_hop_ip, &self.to)
    }
}

/// TI-LFA protection level achieved for a backup path (RFC 9855).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TiLfaProtectionType {
    /// Protects against primary link failure only.
    LinkProtecting,
    /// Protects against primary next-hop node failure (and link failure).
    NodeProtecting,
    /// Protects against all links sharing any SRLG with the primary link (and node failure).
    SrlgDisjoint,
}

impl TiLfaProtectionType {
    /// Concise string representation for tabular reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinkProtecting => "link_protecting",
            Self::NodeProtecting => "node_protecting",
            Self::SrlgDisjoint => "srlg_disjoint",
        }
    }
}

/// Pre-computed Fast Reroute (TI-LFA) backup entry installed alongside a primary NHLFE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrRerouteEntry {
    /// Primary egress interface protected by this backup.
    pub protected_iface: String,
    /// Primary next-hop router hostname.
    pub protected_neighbor: String,
    /// Backup egress interface on the PLR.
    pub backup_iface: String,
    /// Backup next-hop router hostname (`v_1` on the post-convergence path).
    pub backup_neighbor: String,
    /// Backup next-hop IP address (if known).
    pub backup_next_hop_ip: Option<IpAddr>,
    /// Achieved protection class (`SrlgDisjoint`, `NodeProtecting`, or `LinkProtecting`).
    pub protection: TiLfaProtectionType,
    /// Concrete repair MPLS label stack (outermost first) materialized with anchor-aware SRGBs.
    pub repair_labels: Vec<u32>,
    /// Executable NHLFE backup action when `protected_iface` fails.
    pub action: NhlfeAction,
    /// Whether the repair path was verified loop-free against frozen pre-convergence remote FIBs.
    pub verified_loop_free: bool,
    /// Whether the repair label stack exceeded the PLR's configured `maximum_sid_depth` (MSD).
    pub exceeds_msd: bool,
}

/// Single entry in a router's MPLS Label Forwarding Information Base (LFIB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfibEntry {
    /// Incoming local MPLS label.
    pub in_label: u32,
    /// Human-readable Forwarding Equivalence Class (e.g., `"10.0.0.4/32 (algo 0)"` or `"Adj->P2"`).
    pub fec: String,
    /// Control-plane protocol that programmed this entry.
    pub protocol: MplsProtocol,
    /// Algorithm ID (`0` = IGP, `1` = Strict-SPF, `128..=255` = Flex-Algo).
    pub algorithm: u8,
    /// Primary ECMP NHLFE actions.
    pub primary: Vec<NhlfeAction>,
    /// Pre-computed TI-LFA / FRR backup actions keyed by protected primary interface.
    pub backup_frr: Vec<FrRerouteEntry>,
}

impl LfibEntry {
    pub(crate) fn new(
        in_label: u32,
        fec: impl Into<String>,
        protocol: MplsProtocol,
        algorithm: u8,
        primary: Vec<NhlfeAction>,
    ) -> Self {
        Self {
            in_label,
            fec: fec.into(),
            protocol,
            algorithm,
            primary,
            backup_frr: Vec::new(),
        }
    }
}

/// Single entry in a router's FEC-to-NHLFE (FTN) table for IP-to-MPLS label imposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtnEntry {
    /// Destination IP prefix (e.g., egress PE loopback `/32`).
    pub prefix: IpPrefix,
    /// VRF in which this FTN applies (`"default"` for global routing table).
    pub vrf: String,
    /// Control-plane protocol providing this transport tunnel.
    pub protocol: MplsProtocol,
    /// Algorithm ID (`0`, `1`, or `128..=255`).
    pub algorithm: u8,
    /// Optional BGP Color (`color:0:<C>`) steered into this SR-TE / ODN tunnel.
    pub color: Option<u32>,
    /// Primary ECMP imposition actions.
    pub primary: Vec<NhlfeAction>,
    /// Pre-computed TI-LFA / FRR backup actions.
    pub backup_frr: Vec<FrRerouteEntry>,
}

impl FtnEntry {
    pub(crate) fn default_vrf(
        prefix: IpPrefix,
        protocol: MplsProtocol,
        color: Option<u32>,
        primary: Vec<NhlfeAction>,
    ) -> Self {
        Self {
            prefix,
            vrf: "default".to_string(),
            protocol,
            algorithm: 0,
            color,
            primary,
            backup_frr: Vec::new(),
        }
    }
}

/// Per-device MPLS Label Forwarding Information Base (LFIB).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsLfib {
    /// Map from incoming MPLS label to [`LfibEntry`].
    pub entries: BTreeMap<u32, LfibEntry>,
}

impl MplsLfib {
    /// Looks up an incoming MPLS label in this device's LFIB.
    #[must_use]
    pub fn lookup(&self, in_label: u32) -> Option<&LfibEntry> {
        self.entries.get(&in_label)
    }

    /// Inserts or replaces an LFIB entry for `entry.in_label`.
    pub fn insert(&mut self, entry: LfibEntry) {
        self.entries.insert(entry.in_label, entry);
    }
}

/// Per-device FEC-to-NHLFE (FTN) table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsFtn {
    /// FTN entries ordered by `(vrf, prefix, color)`.
    pub entries: Vec<FtnEntry>,
}

impl MplsFtn {
    /// Finds the best FTN entry matching `(vrf, ip)` and optional BGP `color`.
    /// Prefers an exact color match when `color.is_some()`, then falls back to uncolored transport.
    #[must_use]
    pub fn lookup(&self, vrf: &str, ip: IpAddr, color: Option<u32>) -> Option<&FtnEntry> {
        lookup_colored_prefix(&self.entries, vrf, ip, color, |e| {
            (&e.vrf, e.prefix, e.color)
        })
    }

    /// Inserts or replaces an FTN entry for `(vrf, prefix, color)`.
    pub fn upsert(&mut self, entry: FtnEntry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.vrf == entry.vrf && e.prefix == entry.prefix && e.color == entry.color)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }
}

pub(crate) fn lookup_colored_prefix<'a, T>(
    entries: &'a [T],
    vrf: &str,
    ip: IpAddr,
    color: Option<u32>,
    fields: impl Fn(&T) -> (&str, IpPrefix, Option<u32>),
) -> Option<&'a T> {
    let mut best: Option<(&T, u8, bool)> = None;
    for entry in entries {
        let (entry_vrf, prefix, entry_color) = fields(entry);
        if entry_vrf != vrf || !prefix_matches_ip(&prefix, ip) {
            continue;
        }
        let color_match = match (color, entry_color) {
            (Some(req_c), Some(ent_c)) if req_c == ent_c => true,
            (_, None) => false,
            _ => continue,
        };
        let plen = prefix.prefix_len();
        if best
            .is_none_or(|(_, best_plen, best_color)| (color_match, plen) > (best_color, best_plen))
        {
            best = Some((entry, plen, color_match));
        }
    }
    best.map(|(e, _, _)| e)
}

const fn prefix_matches_ip(prefix: &IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(p), IpAddr::V4(a)) => p.contains(a),
        (IpPrefix::V6(p), IpAddr::V6(a)) => p.contains(a),
        _ => false,
    }
}

/// Operational status of a computed RSVP-TE or SR-TE tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeTunnelStatus {
    /// Tunnel path resolved and installed in FTN / LFIB.
    Up,
    /// Tunnel could not find a feasible path or was administratively shut down.
    Down,
}

/// Resolved RSVP-TE or SR-TE / ODN tunnel state for inspection and questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTeTunnel {
    /// Headend router hostname.
    pub headend: String,
    /// Tunnel or SR-TE policy name.
    pub name: String,
    /// Protocol (`RsvpTe` or `SrTe`).
    pub kind: MplsProtocol,
    /// Tailend endpoint IP address.
    pub destination: IpAddr,
    /// Resolved tailend router hostname (if in snapshot).
    pub destination_node: Option<String>,
    /// Optional SR-TE / ODN color.
    pub color: Option<u32>,
    /// Optional Binding-SID label.
    pub binding_sid: Option<u32>,
    /// Active candidate-path preference or RSVP path-option priority.
    pub active_preference: Option<u32>,
    /// Ordered list of routers along the active path.
    pub path_nodes: Vec<String>,
    /// Imposed MPLS label stack (outermost first).
    pub sid_stack: Vec<u32>,
    /// Cumulative path metric under the active constraint.
    pub total_cost: u64,
    /// Operational status (`Up` or `Down`).
    pub status: TeTunnelStatus,
    /// Diagnostic reason when `status == Down` (e.g., `"no_feasible_path"`, `"msd_exceeded"`).
    pub failure_reason: Option<String>,
    /// Whether `autoroute announce` injects this tunnel as an IGP shortcut.
    pub autoroute_announce: bool,
}

/// Recorded LDP blackhole where the IGP best path traverses a non-LDP link without `ldp_igp_sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdpBlackhole {
    /// Router experiencing the LDP blackhole.
    pub device: String,
    /// Destination FEC prefix.
    pub prefix: IpPrefix,
    /// IGP egress interface missing an active LDP session.
    pub missing_ldp_iface: String,
    /// Next-hop router along the IGP shortest path.
    pub next_hop_node: String,
}

/// Complete converged MPLS dataplane attached to `ConvergedState`.
#[derive(Debug, Clone, Default)]
pub struct MplsDataplane {
    /// Whether any device in the snapshot has MPLS / SR / LDP / RSVP-TE configured.
    /// When `false`, MPLS lookup overhead in non-MPLS snapshots is `O(1)`.
    pub is_active: bool,
    /// Traffic Engineering Database.
    pub ted: TrafficEngineeringDb,
    /// Converged RFC 9350 Flex-Algorithm tables.
    pub flex_algo: FlexAlgoTables,
    /// Per-device MPLS LFIBs (`hostname -> MplsLfib`).
    pub lfibs: BTreeMap<String, MplsLfib>,
    /// Per-device MPLS FTN tables (`hostname -> MplsFtn`).
    pub ftns: BTreeMap<String, MplsFtn>,
    /// Resolved RSVP-TE, SR-TE, and ODN tunnels across all headends.
    pub te_tunnels: Vec<ResolvedTeTunnel>,
    /// Detected LDP-without-IGP-sync blackholes.
    pub ldp_blackholes: Vec<LdpBlackhole>,
    /// Effective SRGB per router hostname.
    pub node_srgbs: BTreeMap<String, LabelBlock>,
}

impl MplsDataplane {
    /// Returns an empty inactive [`MplsDataplane`] for non-MPLS snapshots.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Looks up an incoming MPLS label on `device`.
    #[must_use]
    pub fn lookup_lfib(&self, device: &str, in_label: u32) -> Option<&LfibEntry> {
        if !self.is_active {
            return None;
        }
        self.lfibs.get(device).and_then(|t| t.lookup(in_label))
    }

    /// Looks up an FTN transport imposition entry on `device` for `(vrf, ip, color)`.
    #[must_use]
    pub fn lookup_ftn(
        &self,
        device: &str,
        vrf: &str,
        ip: IpAddr,
        color: Option<u32>,
    ) -> Option<&FtnEntry> {
        if !self.is_active {
            return None;
        }
        self.ftns.get(device).and_then(|t| t.lookup(vrf, ip, color))
    }
}
