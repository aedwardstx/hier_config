#![allow(clippy::doc_markdown)]
//! Converged SRv6 Local SID Table (MySID), Headend steering (`H.Encaps.Red`),
//! SRv6 TE policies, and RFC 9855 SRv6 TI-LFA backup structures.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use hier_config_ir::{IpPrefix, Ipv6Prefix, Srv6Behavior, Srv6SidFormat};
use serde::{Deserialize, Serialize};

use crate::mpls::{TeTunnelStatus, TiLfaProtectionType};

/// Single ECMP next-hop for an SRv6 locator route or headend steering entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Srv6NextHop {
    /// Egress interface name on this router.
    pub egress_iface: String,
    /// Next-hop router hostname.
    pub next_hop_node: String,
}

/// Single entry in a router's SRv6 Local SID Table (MySID, RFC 8986).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6LocalSidEntry {
    /// Local SID prefix matched via IPv6 longest-prefix match (e.g., `fc00:0:2::/48` for `uN`,
    /// `fc00:0:2:e001::/64` for `uDT4`).
    pub sid_prefix: Ipv6Prefix,
    /// Bound RFC 8986 / RFC 9800 endpoint behavior.
    pub behavior: Srv6Behavior,
    /// Owning locator name (if locator-derived).
    pub locator: Option<String>,
    /// SID format (`F3216`, `F3232`, `Full128`).
    pub format: Srv6SidFormat,
    /// Algorithm ID (`0`, `1`, or `128..=255`).
    pub algorithm: u8,
    /// Target VRF name (for `End.DT4` / `uDT4` / `End.DT6` / `uDT6` / `End.DT46` / `uDT46`).
    pub vrf: Option<String>,
    /// Target egress interface (for `End.X` / `uA` / `End.DX4` / `End.DX6`).
    pub egress_iface: Option<String>,
    /// Adjacent next-hop router hostname (for `End.X` / `uA`).
    pub next_hop_node: Option<String>,
    /// Next-hop IPv6 address (for `End.X` / `uA`).
    pub next_hop_ip: Option<Ipv6Addr>,
    /// Target SRv6 carrier stack for `End.B6.Encaps` / `uB6.Encaps` Binding-SID entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_carriers: Vec<Ipv6Addr>,
}

/// Per-device SRv6 Local SID Table (MySID) supporting IPv6 longest-prefix match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6LocalSidTable {
    /// Entries ordered deterministically by `(sid_prefix, behavior)`.
    pub entries: Vec<Srv6LocalSidEntry>,
}

impl Srv6LocalSidTable {
    /// Inserts or replaces an entry for `entry.sid_prefix`.
    pub fn upsert(&mut self, entry: Srv6LocalSidEntry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.sid_prefix == entry.sid_prefix)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Longest-prefix match of an incoming IPv6 Destination Address against this router's MySID table.
    #[must_use]
    pub fn lookup(&self, dst: Ipv6Addr) -> Option<&Srv6LocalSidEntry> {
        self.entries
            .iter()
            .filter(|e| e.sid_prefix.contains(dst))
            .max_by_key(|e| e.sid_prefix.prefix_len())
    }
}

/// Headend `H.Encaps.Red` steering entry binding a `(vrf, dst_prefix, color)` to an SRv6 SID list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6HeadendEntry {
    /// Customer or global VRF name.
    pub vrf: String,
    /// Destination prefix (e.g., VPN customer prefix or egress PE loopback).
    pub prefix: IpPrefix,
    /// Optional BGP Color (`color:0:<C>`).
    pub color: Option<u32>,
    /// Outer IPv6 encapsulation source address (`encapsulation source-address`).
    pub outer_src: Ipv6Addr,
    /// Compressed uSID carrier list (or full 128-bit SIDs) with `carriers[0]` placed in outer `IPv6.DA`
    /// (`H.Encaps.Red`).
    pub carriers: Vec<Ipv6Addr>,
    /// Target egress router hostname.
    pub egress_node: String,
    /// Target egress VRF (for L3VPN `uDT4`/`uDT6` disposition).
    pub egress_vrf: String,
    /// First-hop egress interface on the headend (populated from `next_hops[0]` for compatibility).
    pub first_hop_iface: String,
    /// First-hop neighbor hostname (populated from `next_hops[0]` for compatibility).
    pub first_hop_node: String,
    /// Deterministic ECMP first-hop list ordered by `(egress_iface, next_hop_node)`.
    #[serde(default)]
    pub next_hops: Vec<Srv6NextHop>,
}

/// Resolved SRv6 SR-TE / ODN policy state for inspection and questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6ResolvedPolicy {
    /// Headend router hostname.
    pub headend: String,
    /// Policy name.
    pub name: String,
    /// BGP Color.
    pub color: u32,
    /// Tailend endpoint IP address.
    pub destination: IpAddr,
    /// Resolved tailend router hostname.
    pub destination_node: Option<String>,
    /// Optional SRv6 Binding-SID (`uB6.Encaps`).
    pub binding_sid: Option<Ipv6Addr>,
    /// Ordered router path.
    pub path_nodes: Vec<String>,
    /// Uncompressed logical SIDs (node/adj SIDs).
    pub sids: Vec<Ipv6Addr>,
    /// Compressed RFC 9800 uSID carrier(s) (`carriers.len() == 1` when `<= 6` `F3216` uSIDs).
    pub usid_carriers: Vec<Ipv6Addr>,
    /// Cumulative CSPF metric.
    pub total_cost: u64,
    /// Operational status (`Up` or `Down`).
    pub status: TeTunnelStatus,
    /// Diagnostic reason when `Down`.
    pub failure_reason: Option<String>,
}

/// Pre-computed RFC 9855 TI-LFA backup entry for an SRv6 locator prefix on a PLR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6TiLfaBackup {
    /// Point of Local Repair (PLR) router hostname.
    pub plr: String,
    /// Protected primary egress interface.
    pub protected_iface: String,
    /// Protected primary neighbor hostname.
    pub protected_neighbor: String,
    /// Protected destination SRv6 locator prefix.
    pub locator_prefix: Ipv6Prefix,
    /// Protected destination router hostname.
    pub dest_node: String,
    /// Algorithm ID (`0`, `1`, or `128..=255`).
    pub algorithm: u8,
    /// Backup egress interface on the PLR.
    pub backup_iface: String,
    /// Backup neighbor hostname (`v_1`).
    pub backup_neighbor: String,
    /// Achieved protection class (`SrlgDisjoint`, `NodeProtecting`, `LinkProtecting`).
    pub protection: TiLfaProtectionType,
    /// Uncompressed repair SIDs (`uN` + `uA`).
    pub repair_sids: Vec<Ipv6Addr>,
    /// Compressed RFC 9800 uSID carrier(s) pushed via `H.Encaps.Red`.
    pub usid_carriers: Vec<Ipv6Addr>,
    /// Whether verified loop-free against frozen pre-convergence remote IPv6 FIBs + MySID tables.
    pub verified_loop_free: bool,
    /// Whether carrier count / SID depth exceeds PLR's configured `max_srh_sids` (MSD).
    pub exceeds_msd: bool,
}

/// Per-device converged IPv6 locator forwarding entry (`locator_prefix -> (egress_iface, next_hop_node)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Srv6LocatorRoute {
    /// Advertised remote SRv6 locator prefix.
    pub prefix: Ipv6Prefix,
    /// Originating router hostname.
    pub owner: String,
    /// Algorithm ID.
    pub algorithm: u8,
    /// Primary egress interface on this router (populated from `next_hops[0]` for compatibility).
    pub egress_iface: String,
    /// Primary next-hop router hostname (populated from `next_hops[0]` for compatibility).
    pub next_hop_node: String,
    /// Deterministic ECMP next-hop list ordered by `(egress_iface, next_hop_node)`.
    #[serde(default)]
    pub next_hops: Vec<Srv6NextHop>,
}

/// Complete converged SRv6 dataplane attached to `ConvergedState`.
#[derive(Debug, Clone, Default)]
pub struct Srv6Dataplane {
    /// `false` on non-SRv6 snapshots (`O(1)` empty fast-path).
    pub is_active: bool,
    /// Per-device Local SID Tables (`hostname -> Srv6LocalSidTable`).
    pub sid_tables: BTreeMap<String, Srv6LocalSidTable>,
    /// Per-device IPv6 locator routing tables (`hostname -> Vec<Srv6LocatorRoute>`).
    pub locator_routes: BTreeMap<String, Vec<Srv6LocatorRoute>>,
    /// Per-device headend `H.Encaps.Red` steering tables (`hostname -> Vec<Srv6HeadendEntry>`).
    pub headends: BTreeMap<String, Vec<Srv6HeadendEntry>>,
    /// Resolved SRv6 SR-TE & ODN policies across all headends.
    pub te_policies: Vec<Srv6ResolvedPolicy>,
    /// Pre-computed RFC 9855 SRv6 TI-LFA backups across all PLRs.
    pub ti_lfa_backups: Vec<Srv6TiLfaBackup>,
}

impl Srv6Dataplane {
    /// Returns an empty inactive [`Srv6Dataplane`] for non-SRv6 snapshots.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Looks up `dst` in `device`'s SRv6 Local SID Table (MySID).
    #[must_use]
    pub fn lookup_local_sid(&self, device: &str, dst: Ipv6Addr) -> Option<&Srv6LocalSidEntry> {
        if !self.is_active {
            return None;
        }
        self.sid_tables.get(device).and_then(|t| t.lookup(dst))
    }

    /// Longest-prefix match of `dst` against `device`'s SRv6 IPv6 locator routes.
    #[must_use]
    pub fn lookup_locator_route(&self, device: &str, dst: Ipv6Addr) -> Option<&Srv6LocatorRoute> {
        if !self.is_active {
            return None;
        }
        self.locator_routes
            .get(device)?
            .iter()
            .filter(|r| r.prefix.contains(dst))
            .max_by_key(|r| r.prefix.prefix_len())
    }

    /// Finds a matching `H.Encaps.Red` headend steering entry on `device` for `(vrf, dst_ip, color)`.
    #[must_use]
    pub fn lookup_headend(
        &self,
        device: &str,
        vrf: &str,
        dst_ip: IpAddr,
        color: Option<u32>,
    ) -> Option<&Srv6HeadendEntry> {
        if !self.is_active {
            return None;
        }
        let entries = self.headends.get(device)?;
        crate::mpls::lfib::lookup_colored_prefix(entries, vrf, dst_ip, color, |e| {
            (&e.vrf, e.prefix, e.color)
        })
    }
}
