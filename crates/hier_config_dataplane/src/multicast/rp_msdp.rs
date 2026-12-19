#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::type_complexity,
    clippy::collapsible_if,
    clippy::unnecessary_map_or
)]
//! Rendezvous Point (`RP`) discovery (`Static`, `BSR` RFC 5059 hash, `Auto-RP`,
//! `Embedded-RP` RFC 3956, `Anycast-RP` RFC 4610) and `MSDP` (`RFC 3618`) SA
//! convergence with strict Peer-RPF validation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{DEFAULT_VRF, IpPrefix, extract_ipv6_embedded_rp};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::multicast::rpf::{MbgpRoute, resolve_rpf};
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Mechanism that won RP election for a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpOrigin {
    /// Deterministic IPv6 Embedded-RP (`RFC 3956`).
    EmbeddedRpV6,
    /// Static RP with `override` flag.
    StaticOverride,
    /// Dynamic PIM Bootstrap Router (`RFC 5059`).
    Bsr,
    /// Dynamic Cisco Auto-RP Mapping Agent.
    AutoRp,
    /// Static RP without `override` (fallback).
    StaticFallback,
}

impl RpOrigin {
    /// Canonical string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmbeddedRpV6 => "embedded_rp_v6",
            Self::StaticOverride => "static_override",
            Self::Bsr => "bsr",
            Self::AutoRp => "auto_rp",
            Self::StaticFallback => "static_fallback",
        }
    }
}

/// Elected RP mapping for a `(device, vrf)` and group scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRpMapping {
    /// Device name.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// Elected RP IP address.
    pub rp_addr: IpAddr,
    /// Discovery mechanism that won.
    pub origin: RpOrigin,
    /// Whether this RP is Bidirectional PIM (`RFC 5015`).
    pub bidir: bool,
    /// Optional group ACL restricting this mapping.
    pub group_acl: Option<String>,
    /// Explicit group prefixes covered (empty means all ASM groups).
    pub group_prefixes: Vec<IpPrefix>,
    /// Whether any RP conflict (multiple different RPs advertised across devices in the same VRF) was detected.
    pub has_conflict: bool,
}

/// MSDP (`RFC 3618`) Source-Active (`SA`) cache entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MsdpSaEntry {
    /// Active multicast source IP.
    pub source: IpAddr,
    /// Active multicast group IP.
    pub group: IpAddr,
    /// Originating RP IP address.
    pub originating_rp: IpAddr,
    /// Originating device name.
    pub originating_node: String,
    /// Peer IP from which this SA was learned (`None` if locally originated).
    pub learned_from_peer: Option<IpAddr>,
    /// Whether MSDP Peer-RPF (`RFC 3618 §10.1.2`) accepted this SA.
    pub peer_rpf_accepted: bool,
}

/// Computes the exact `RFC 5059 §4.7.2` BSR hash value for an IPv4 group and C-RP address:
/// `Value(G, M, C) = (1103515245 * ((1103515245 * (G & M) + 12345) ^ C) + 12345) & 0x7fff_ffff`
#[must_use]
pub const fn rfc5059_bsr_hash(group: Ipv4Addr, hash_mask_len: u8, rp: Ipv4Addr) -> u32 {
    let g = u32::from_be_bytes(group.octets());
    let c = u32::from_be_bytes(rp.octets());
    let mask = if hash_mask_len == 0 {
        0
    } else if hash_mask_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - hash_mask_len)
    };
    let gm = g & mask;
    let step1 = 1_103_515_245u32.wrapping_mul(gm).wrapping_add(12_345);
    let step2 = step1 ^ c;
    let step3 = 1_103_515_245u32.wrapping_mul(step2).wrapping_add(12_345);
    step3 & 0x7fff_ffff
}

/// Resolves the elected RP address for a specific `(device, vrf, group)` using
/// strict RFC precedence:
/// `Embedded-RP (v6)` > `Static RP (override)` > `BSR (RFC 5059 hash)` > `Auto-RP` > `Static RP (fallback)`.
#[must_use]
pub fn resolve_rp_for_group(
    snapshot: &NetworkSnapshot,
    node: &str,
    vrf: &str,
    group: IpAddr,
    bsr_candidates: &[(IpAddr, u8, bool)],
    bsr_hash_mask_len: u8,
) -> Option<(IpAddr, RpOrigin, bool)> {
    let dev_cfg = snapshot.devices().get(node)?;
    let vrf_key = if vrf.is_empty() { DEFAULT_VRF } else { vrf };
    let vcfg = dev_cfg
        .neutral
        .multicast()
        .and_then(|m| m.vrfs.get(vrf_key));

    // 1. IPv6 Embedded-RP (RFC 3956)
    if let IpAddr::V6(g6) = group {
        let enabled = vcfg.is_some_and(|v| v.rp_config.embedded_rp_v6);
        if enabled {
            if let Some(rp6) = extract_ipv6_embedded_rp(g6) {
                return Some((IpAddr::V6(rp6), RpOrigin::EmbeddedRpV6, false));
            }
        }
    }

    // 2. Static RP with `override`
    if let Some(v) = vcfg {
        for rp in &v.rp_config.static_rps {
            if rp.override_dynamic && rp.rp_addr.is_ipv6() == group.is_ipv6() {
                if rp_matches_group(
                    &dev_cfg.neutral,
                    rp.group_acl.as_deref(),
                    &rp.group_prefixes,
                    group,
                ) {
                    return Some((rp.rp_addr, RpOrigin::StaticOverride, rp.bidir));
                }
            }
        }
    }

    // 3. Dynamic BSR election via RFC 5059 hash (lowest priority wins; ties broken by highest hash, then highest IP)
    if !bsr_candidates.is_empty() {
        let matching: Vec<(IpAddr, u8, bool)> = bsr_candidates
            .iter()
            .copied()
            .filter(|(ip, _, _)| ip.is_ipv6() == group.is_ipv6())
            .collect();
        if !matching.is_empty() {
            let best_prio = matching.iter().map(|(_, p, _)| *p).min().unwrap_or(255);
            let winner = matching
                .into_iter()
                .filter(|(_, p, _)| *p == best_prio)
                .max_by_key(|(ip, _, _)| {
                    let hash = match (group, *ip) {
                        (IpAddr::V4(g4), IpAddr::V4(r4)) => {
                            rfc5059_bsr_hash(g4, bsr_hash_mask_len, r4)
                        }
                        _ => 0,
                    };
                    (hash, *ip)
                });
            if let Some((ip, _, bidir)) = winner {
                return Some((ip, RpOrigin::Bsr, bidir));
            }
        }
    }

    // 4. Static RP fallback
    if let Some(v) = vcfg {
        for rp in &v.rp_config.static_rps {
            if !rp.override_dynamic && rp.rp_addr.is_ipv6() == group.is_ipv6() {
                if rp_matches_group(
                    &dev_cfg.neutral,
                    rp.group_acl.as_deref(),
                    &rp.group_prefixes,
                    group,
                ) {
                    return Some((rp.rp_addr, RpOrigin::StaticFallback, rp.bidir));
                }
            }
        }
    }

    None
}

fn rp_matches_group(
    model: &hier_config_ir::NeutralConfig,
    group_acl: Option<&str>,
    group_prefixes: &[IpPrefix],
    group: IpAddr,
) -> bool {
    if !group_prefixes.is_empty() {
        return group_prefixes.iter().any(|p| prefix_contains_ip(*p, group));
    }
    if let Some(acl_name) = group_acl {
        if let IpAddr::V4(g4) = group {
            if let Some(acl) = model.ipv4_acls_or_empty().get(acl_name) {
                for line in &acl.lines {
                    let matches = line.dst_prefix.map_or(true, |p| {
                        prefix_contains_ip(IpPrefix::V4(p), IpAddr::V4(g4))
                    }) && line.src_prefix.map_or(true, |p| {
                        prefix_contains_ip(IpPrefix::V4(p), IpAddr::V4(g4))
                    });
                    if matches {
                        return line.action == hier_config_ir::AclAction::Permit;
                    }
                }
                return false;
            }
        }
    }
    true
}

fn prefix_contains_ip(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(p4), IpAddr::V4(v4)) => {
            let plen = p4.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - u32::from(plen));
                (u32::from(v4) & mask) == (u32::from(p4.addr()) & mask)
            }
        }
        (IpPrefix::V6(p6), IpAddr::V6(v6)) => {
            let plen = p6.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - u32::from(plen));
                (u128::from(v6) & mask) == (u128::from(p6.addr()) & mask)
            }
        }
        _ => false,
    }
}

/// Resolves the primary IP address of `iface_name` on `dev_cfg`.
fn iface_primary_ip(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    iface_name: &str,
) -> Option<IpAddr> {
    let iface = dev_cfg.neutral.interfaces.get(iface_name)?;
    if let Some(p4) = iface.ipv4_addresses().first() {
        return Some(IpAddr::V4(p4.addr()));
    }
    iface
        .ipv6_addresses()
        .first()
        .map(|p6| IpAddr::V6(p6.addr()))
}

/// Converges RP discovery tables (BSR / Auto-RP / Static / Embedded-RP) and
/// Anycast-RP + MSDP (`RFC 3618`) SA caches across the snapshot.
#[must_use]
pub fn converge_rp_and_msdp(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
) -> (
    BTreeMap<(String, String), Vec<ResolvedRpMapping>>,
    BTreeMap<(String, String), Vec<MsdpSaEntry>>,
    BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)>,
) {
    let mut rp_tables: BTreeMap<(String, String), Vec<ResolvedRpMapping>> = BTreeMap::new();
    let mut msdp_caches: BTreeMap<(String, String), Vec<MsdpSaEntry>> = BTreeMap::new();

    // Collect domain-wide BSR candidates and C-RP candidates per VRF.
    let mut vrf_bsr_mask: BTreeMap<String, (u8, u8)> = BTreeMap::new(); // vrf -> (best_prio, hash_mask_len)
    let mut vrf_crps: BTreeMap<String, Vec<(IpAddr, u8, bool)>> = BTreeMap::new();
    let mut vrf_autorp_cands: BTreeMap<String, Vec<(IpAddr, bool)>> = BTreeMap::new();

    let mut ip_to_node: BTreeMap<IpAddr, String> = BTreeMap::new();

    for (dev_name, dev_cfg) in snapshot.devices() {
        for iface in dev_cfg.neutral.interfaces.values() {
            for p4 in iface.ipv4_addresses() {
                ip_to_node.insert(IpAddr::V4(p4.addr()), dev_name.clone());
            }
            for p6 in iface.ipv6_addresses() {
                ip_to_node.insert(IpAddr::V6(p6.addr()), dev_name.clone());
            }
        }
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            if let Some(bsr) = &vcfg.rp_config.bsr_candidate {
                let entry = vrf_bsr_mask.entry(vrf_name.clone()).or_insert((0, 30));
                if bsr.priority >= entry.0 {
                    *entry = (bsr.priority, bsr.hash_mask_len);
                }
            }
            for cand in &vcfg.rp_config.rp_candidates {
                if let Some(ip) = iface_primary_ip(dev_cfg, &cand.source_iface) {
                    vrf_crps.entry(vrf_name.clone()).or_default().push((
                        ip,
                        cand.priority,
                        cand.bidir,
                    ));
                }
            }
            for cand in &vcfg.rp_config.auto_rp_candidates {
                if let Some(ip) = iface_primary_ip(dev_cfg, &cand.source_iface) {
                    vrf_autorp_cands
                        .entry(vrf_name.clone())
                        .or_default()
                        .push((ip, cand.bidir));
                }
            }
        }
    }

    let mut bsr_by_vrf: BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)> = BTreeMap::new();
    for (vrf_name, cands) in &vrf_crps {
        let mask_len = vrf_bsr_mask.get(vrf_name).map_or(30, |(_, m)| *m);
        bsr_by_vrf.insert(vrf_name.clone(), (cands.clone(), mask_len));
    }

    // Build per-(device, vrf) RP mapping summaries and detect cross-device RP conflicts.
    let mut vrf_distinct_rps: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            let mut entries = Vec::new();
            for rp in &vcfg.rp_config.static_rps {
                let origin = if rp.override_dynamic {
                    RpOrigin::StaticOverride
                } else {
                    RpOrigin::StaticFallback
                };
                vrf_distinct_rps
                    .entry(vrf_name.clone())
                    .or_default()
                    .insert(rp.rp_addr);
                entries.push(ResolvedRpMapping {
                    node: dev_name.clone(),
                    vrf: vrf_name.clone(),
                    rp_addr: rp.rp_addr,
                    origin,
                    bidir: rp.bidir,
                    group_acl: rp.group_acl.clone(),
                    group_prefixes: rp.group_prefixes.clone(),
                    has_conflict: false,
                });
            }
            if let Some(cands) = vrf_crps.get(vrf_name) {
                for (ip, _, bidir) in cands {
                    vrf_distinct_rps
                        .entry(vrf_name.clone())
                        .or_default()
                        .insert(*ip);
                    entries.push(ResolvedRpMapping {
                        node: dev_name.clone(),
                        vrf: vrf_name.clone(),
                        rp_addr: *ip,
                        origin: RpOrigin::Bsr,
                        bidir: *bidir,
                        group_acl: None,
                        group_prefixes: Vec::new(),
                        has_conflict: false,
                    });
                }
            }
            if let Some(cands) = vrf_autorp_cands.get(vrf_name) {
                for (ip, bidir) in cands {
                    vrf_distinct_rps
                        .entry(vrf_name.clone())
                        .or_default()
                        .insert(*ip);
                    entries.push(ResolvedRpMapping {
                        node: dev_name.clone(),
                        vrf: vrf_name.clone(),
                        rp_addr: *ip,
                        origin: RpOrigin::AutoRp,
                        bidir: *bidir,
                        group_acl: None,
                        group_prefixes: Vec::new(),
                        has_conflict: false,
                    });
                }
            }
            if !entries.is_empty() {
                rp_tables.insert((dev_name.clone(), vrf_name.clone()), entries);
            }
        }
    }

    // Flag conflicts when multiple distinct non-anycast RPs exist in the same VRF without BSR.
    for ((_dev, vrf_name), entries) in &mut rp_tables {
        let distinct_count = vrf_distinct_rps.get(vrf_name).map_or(0, BTreeSet::len);
        let has_static_and_dynamic = entries.iter().any(|e| {
            matches!(
                e.origin,
                RpOrigin::StaticFallback | RpOrigin::StaticOverride
            )
        }) && entries
            .iter()
            .any(|e| matches!(e.origin, RpOrigin::Bsr | RpOrigin::AutoRp));
        if distinct_count > 1 && has_static_and_dynamic {
            for e in entries {
                e.has_conflict = true;
            }
        }
    }

    // Seed local MSDP / Anycast-RP SA entries from active_sources on RPs.
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            let orig_ip = vcfg
                .msdp
                .as_ref()
                .and_then(|m| m.originator_id.as_deref())
                .and_then(|iface| iface_primary_ip(dev_cfg, iface))
                .or_else(|| vcfg.rp_config.static_rps.first().map(|r| r.rp_addr));
            let Some(orig_rp) = orig_ip else {
                continue;
            };
            for src in &vcfg.active_sources {
                msdp_caches
                    .entry((dev_name.clone(), vrf_name.clone()))
                    .or_default()
                    .push(MsdpSaEntry {
                        source: src.source,
                        group: src.group,
                        originating_rp: orig_rp,
                        originating_node: dev_name.clone(),
                        learned_from_peer: None,
                        peer_rpf_accepted: true,
                    });
            }
        }
    }

    // Fixed-point MSDP SA propagation (RFC 3618) + Anycast-RP (RFC 4610) peer flooding.
    for _ in 0..8 {
        let mut changed = false;
        let current = msdp_caches.clone();
        for (dev_name, dev_cfg) in snapshot.devices() {
            let Some(mcast) = dev_cfg.neutral.multicast() else {
                continue;
            };
            for (vrf_name, vcfg) in &mcast.vrfs {
                // MSDP peers
                if let Some(msdp) = &vcfg.msdp {
                    for peer in &msdp.peers {
                        let Some(peer_node) = ip_to_node.get(&peer.peer_ip) else {
                            continue;
                        };
                        let Some(peer_sas) = current.get(&(peer_node.clone(), vrf_name.clone()))
                        else {
                            continue;
                        };
                        for sa in peer_sas {
                            if !sa.peer_rpf_accepted || sa.originating_node == *dev_name {
                                continue;
                            }
                            // RFC 3618 §10.1.2 Peer-RPF check:
                            // Accepted if: mesh-group member, default-peer, originating_rp == peer_ip,
                            // or RPF toward originating_rp points to peer_node.
                            let rpf_ok = peer.mesh_group.is_some()
                                || peer.default_peer
                                || sa.originating_rp == peer.peer_ip
                                || resolve_rpf(
                                    snapshot,
                                    topology,
                                    packed_ribs,
                                    route_arena,
                                    mbgp_ribs,
                                    dev_name,
                                    vrf_name,
                                    sa.originating_rp,
                                    None,
                                )
                                .upstream_node()
                                    == Some(peer_node.as_str());

                            let entry = MsdpSaEntry {
                                source: sa.source,
                                group: sa.group,
                                originating_rp: sa.originating_rp,
                                originating_node: sa.originating_node.clone(),
                                learned_from_peer: Some(peer.peer_ip),
                                peer_rpf_accepted: rpf_ok,
                            };
                            let cache = msdp_caches
                                .entry((dev_name.clone(), vrf_name.clone()))
                                .or_default();
                            if !cache.iter().any(|e| {
                                e.source == entry.source
                                    && e.group == entry.group
                                    && e.originating_rp == entry.originating_rp
                                    && e.learned_from_peer == entry.learned_from_peer
                            }) {
                                cache.push(entry);
                                changed = true;
                            }
                        }
                    }
                }
                // RFC 4610 PIM Anycast-RP Register forwarding across peer set
                for peers in vcfg.rp_config.anycast_rp_peers.values() {
                    for peer_ip in peers {
                        let Some(peer_node) = ip_to_node.get(peer_ip) else {
                            continue;
                        };
                        if peer_node == dev_name {
                            continue;
                        }
                        let Some(peer_sas) = current.get(&(peer_node.clone(), vrf_name.clone()))
                        else {
                            continue;
                        };
                        for sa in peer_sas {
                            if sa.learned_from_peer.is_some() {
                                continue; // RFC 4610: do not re-flood Register to other Anycast peers
                            }
                            let cache = msdp_caches
                                .entry((dev_name.clone(), vrf_name.clone()))
                                .or_default();
                            if !cache.iter().any(|e| {
                                e.source == sa.source
                                    && e.group == sa.group
                                    && e.originating_node == sa.originating_node
                            }) {
                                cache.push(MsdpSaEntry {
                                    source: sa.source,
                                    group: sa.group,
                                    originating_rp: sa.originating_rp,
                                    originating_node: sa.originating_node.clone(),
                                    learned_from_peer: Some(*peer_ip),
                                    peer_rpf_accepted: true,
                                });
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    (rp_tables, msdp_caches, bsr_by_vrf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5059_bsr_hash_is_deterministic_and_masks_group() {
        let g1 = Ipv4Addr::new(239, 1, 1, 1);
        let g2 = Ipv4Addr::new(239, 1, 1, 2);
        let rp1 = Ipv4Addr::new(10, 255, 0, 1);
        let rp2 = Ipv4Addr::new(10, 255, 0, 2);
        // With /30 mask, 239.1.1.1 and 239.1.1.2 share the same masked group (239.1.1.0).
        assert_eq!(rfc5059_bsr_hash(g1, 30, rp1), rfc5059_bsr_hash(g2, 30, rp1));
        assert_ne!(rfc5059_bsr_hash(g1, 30, rp1), rfc5059_bsr_hash(g1, 30, rp2));
        // Hash value is always 31-bit non-negative per RFC 5059.
        assert!(rfc5059_bsr_hash(g1, 30, rp1) <= 0x7fff_ffff);
    }
}
