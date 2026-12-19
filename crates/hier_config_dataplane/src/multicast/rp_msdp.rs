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
//! convergence with strict Peer-RPF validation, `sa-filter` ACL evaluation, and
//! mesh-group split-horizon.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{AclAction, DEFAULT_VRF, IpPrefix, extract_ipv6_embedded_rp, is_multicast_ip};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::multicast::rpf::{MbgpRoute, RpfOutcome, resolve_rpf};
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

/// Computes the `RFC 5059 §4.7.2` BSR hash value for an IPv6 group and C-RP address
/// by XOR-folding the four 32-bit big-endian words of `(G & M)` and `C`.
const fn fold_u128(v: u128) -> u32 {
    let w0 = (v >> 96) as u32;
    let w1 = ((v >> 64) & 0xffff_ffff) as u32;
    let w2 = ((v >> 32) & 0xffff_ffff) as u32;
    let w3 = (v & 0xffff_ffff) as u32;
    w0 ^ w1 ^ w2 ^ w3
}

#[must_use]
pub const fn rfc5059_bsr_hash_v6(group: Ipv6Addr, hash_mask_len: u8, rp: Ipv6Addr) -> u32 {
    let g = u128::from_be_bytes(group.octets());
    let c = u128::from_be_bytes(rp.octets());
    let mask = if hash_mask_len == 0 {
        0
    } else if hash_mask_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - hash_mask_len)
    };
    let gm = g & mask;
    let gm_fold = fold_u128(gm);
    let c_fold = fold_u128(c);
    let step1 = 1_103_515_245u32.wrapping_mul(gm_fold).wrapping_add(12_345);
    let step2 = step1 ^ c_fold;
    let step3 = 1_103_515_245u32.wrapping_mul(step2).wrapping_add(12_345);
    step3 & 0x7fff_ffff
}

#[derive(Debug, Clone)]
struct ScopedCrp {
    owner_node: String,
    rp_addr: IpAddr,
    priority: u8,
    bidir: bool,
    group_acl: Option<String>,
    group_prefixes: Vec<IpPrefix>,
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

    // 2. Static RP with `override` (longest group prefix / first matching ACL wins)
    if let Some(v) = vcfg {
        let mut best_override: Option<(u8, IpAddr, bool)> = None;
        for rp in &v.rp_config.static_rps {
            if rp.override_dynamic && rp.rp_addr.is_ipv6() == group.is_ipv6() {
                if let Some(plen) = rp_matched_prefix_len(
                    &dev_cfg.neutral,
                    rp.group_acl.as_deref(),
                    &rp.group_prefixes,
                    group,
                ) {
                    if best_override.is_none_or(|(bp, _, _)| plen > bp) {
                        best_override = Some((plen, rp.rp_addr, rp.bidir));
                    }
                }
            }
        }
        if let Some((_, rp_addr, bidir)) = best_override {
            return Some((rp_addr, RpOrigin::StaticOverride, bidir));
        }
    }

    // 3. Dynamic BSR election via RFC 5059 hash (filter by C-RP group scope first;
    //    lowest priority value wins; ties broken by highest hash, then highest IP).
    let scoped_bsr_crps = collect_vrf_scoped_crps(snapshot, vrf_key, false);
    if !scoped_bsr_crps.is_empty() || !bsr_candidates.is_empty() {
        let mut matching: Vec<(IpAddr, u8, bool)> = Vec::new();
        if scoped_bsr_crps.is_empty() {
            for &(ip, prio, bidir) in bsr_candidates {
                if ip.is_ipv6() == group.is_ipv6() {
                    matching.push((ip, prio, bidir));
                }
            }
        } else {
            for crp in &scoped_bsr_crps {
                if crp.rp_addr.is_ipv6() != group.is_ipv6() {
                    continue;
                }
                let owner_neutral = snapshot
                    .devices()
                    .get(&crp.owner_node)
                    .map_or(&dev_cfg.neutral, |d| &d.neutral);
                if rp_matches_group(
                    owner_neutral,
                    crp.group_acl.as_deref(),
                    &crp.group_prefixes,
                    group,
                ) {
                    matching.push((crp.rp_addr, crp.priority, crp.bidir));
                }
            }
        }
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
                        (IpAddr::V6(g6), IpAddr::V6(r6)) => {
                            rfc5059_bsr_hash_v6(g6, bsr_hash_mask_len, r6)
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

    // 4. Cisco Auto-RP election (active when a Mapping Agent `send-rp-discovery` exists
    //    in the VRF; longest group prefix, then highest C-RP IP wins ties).
    if vrf_has_autorp_mapping_agent(snapshot, vrf_key) {
        let autorp_crps = collect_vrf_scoped_crps(snapshot, vrf_key, true);
        let mut best_autorp: Option<((u8, IpAddr), bool)> = None;
        for crp in &autorp_crps {
            if crp.rp_addr.is_ipv6() != group.is_ipv6() {
                continue;
            }
            let owner_neutral = snapshot
                .devices()
                .get(&crp.owner_node)
                .map_or(&dev_cfg.neutral, |d| &d.neutral);
            if let Some(plen) = rp_matched_prefix_len(
                owner_neutral,
                crp.group_acl.as_deref(),
                &crp.group_prefixes,
                group,
            ) {
                let key = (plen, crp.rp_addr);
                if best_autorp.is_none_or(|(bk, _)| key > bk) {
                    best_autorp = Some((key, crp.bidir));
                }
            }
        }
        if let Some(((_, rp_addr), bidir)) = best_autorp {
            return Some((rp_addr, RpOrigin::AutoRp, bidir));
        }
    }

    // 5. Static RP fallback (longest matching group prefix / first matching ACL)
    if let Some(v) = vcfg {
        let mut best_static: Option<(u8, IpAddr, bool)> = None;
        for rp in &v.rp_config.static_rps {
            if !rp.override_dynamic && rp.rp_addr.is_ipv6() == group.is_ipv6() {
                if let Some(plen) = rp_matched_prefix_len(
                    &dev_cfg.neutral,
                    rp.group_acl.as_deref(),
                    &rp.group_prefixes,
                    group,
                ) {
                    if best_static.is_none_or(|(bp, _, _)| plen > bp) {
                        best_static = Some((plen, rp.rp_addr, rp.bidir));
                    }
                }
            }
        }
        if let Some((_, rp_addr, bidir)) = best_static {
            return Some((rp_addr, RpOrigin::StaticFallback, bidir));
        }
    }

    None
}

fn vrf_has_autorp_mapping_agent(snapshot: &NetworkSnapshot, vrf: &str) -> bool {
    snapshot.devices().values().any(|d| {
        d.neutral
            .multicast()
            .and_then(|m| m.vrfs.get(vrf))
            .is_some_and(|v| v.rp_config.auto_rp_mapping_agent.is_some())
    })
}

fn collect_vrf_scoped_crps(snapshot: &NetworkSnapshot, vrf: &str, autorp: bool) -> Vec<ScopedCrp> {
    let mut out = Vec::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(vcfg) = dev_cfg.neutral.multicast().and_then(|m| m.vrfs.get(vrf)) else {
            continue;
        };
        let list = if autorp {
            &vcfg.rp_config.auto_rp_candidates
        } else {
            &vcfg.rp_config.rp_candidates
        };
        for cand in list {
            if let Some(ip) = iface_primary_ip(dev_cfg, &cand.source_iface) {
                out.push(ScopedCrp {
                    owner_node: dev_name.clone(),
                    rp_addr: ip,
                    priority: cand.priority,
                    bidir: cand.bidir,
                    group_acl: cand.group_acl.clone(),
                    group_prefixes: cand.group_prefixes.clone(),
                });
            }
        }
    }
    out
}

fn rp_matches_group(
    model: &hier_config_ir::NeutralConfig,
    group_acl: Option<&str>,
    group_prefixes: &[IpPrefix],
    group: IpAddr,
) -> bool {
    rp_matched_prefix_len(model, group_acl, group_prefixes, group).is_some()
}

fn rp_matched_prefix_len(
    model: &hier_config_ir::NeutralConfig,
    group_acl: Option<&str>,
    group_prefixes: &[IpPrefix],
    group: IpAddr,
) -> Option<u8> {
    if !group_prefixes.is_empty() {
        return group_prefixes
            .iter()
            .filter(|p| prefix_contains_ip(**p, group))
            .map(|p| match p {
                IpPrefix::V4(v4) => v4.prefix_len(),
                IpPrefix::V6(v6) => v6.prefix_len(),
            })
            .max();
    }
    if let Some(acl_name) = group_acl {
        match group {
            IpAddr::V4(g4) => {
                if let Some(acl) = model.ipv4_acls_or_empty().get(acl_name) {
                    for line in &acl.lines {
                        let matches = line
                            .dst_prefix
                            .is_none_or(|p| prefix_contains_ip(IpPrefix::V4(p), IpAddr::V4(g4)))
                            && line.src_prefix.is_none_or(|p| {
                                prefix_contains_ip(IpPrefix::V4(p), IpAddr::V4(g4))
                            });
                        if matches {
                            return (line.action == AclAction::Permit).then(|| {
                                line.dst_prefix
                                    .or(line.src_prefix)
                                    .map_or(4, hier_config_ir::Ipv4Prefix::prefix_len)
                            });
                        }
                    }
                    return None;
                }
            }
            IpAddr::V6(g6) => {
                if let Some(acl) = model.ipv6_acls_or_empty().get(acl_name) {
                    for line in &acl.lines {
                        let matches = line
                            .dst_prefix
                            .is_none_or(|p| prefix_contains_ip(IpPrefix::V6(p), IpAddr::V6(g6)))
                            && line.src_prefix.is_none_or(|p| {
                                prefix_contains_ip(IpPrefix::V6(p), IpAddr::V6(g6))
                            });
                        if matches {
                            return (line.action == AclAction::Permit).then(|| {
                                line.dst_prefix
                                    .or(line.src_prefix)
                                    .map_or(8, hier_config_ir::Ipv6Prefix::prefix_len)
                            });
                        }
                    }
                    return None;
                }
            }
        }
    }
    Some(0)
}

/// Evaluates an MSDP `sa-filter` ACL against `(source, group)`.
///
/// Standard ACLs (`dst_prefix == None`) match `group` when `src_prefix` is in
/// multicast space (`224/4` or `ff00::/8`) and match `source` when unicast;
/// extended ACLs match `src_prefix -> source` and `dst_prefix -> group`.
fn msdp_sa_permitted(
    model: &hier_config_ir::NeutralConfig,
    acl_name: Option<&str>,
    source: IpAddr,
    group: IpAddr,
) -> bool {
    let Some(name) = acl_name else {
        return true;
    };
    match (source, group) {
        (IpAddr::V4(s4), IpAddr::V4(g4)) => {
            let Some(acl) = model.ipv4_acls_or_empty().get(name) else {
                return true;
            };
            for line in &acl.lines {
                let matches = if let Some(dp) = line.dst_prefix {
                    let s_ok = line.src_prefix.map_or(true, |sp| {
                        prefix_contains_ip(IpPrefix::V4(sp), IpAddr::V4(s4))
                    });
                    let g_ok = prefix_contains_ip(IpPrefix::V4(dp), IpAddr::V4(g4));
                    s_ok && g_ok
                } else if let Some(sp) = line.src_prefix {
                    let target = if is_multicast_ip(IpAddr::V4(sp.addr())) {
                        IpAddr::V4(g4)
                    } else {
                        IpAddr::V4(s4)
                    };
                    prefix_contains_ip(IpPrefix::V4(sp), target)
                } else {
                    true
                };
                if matches {
                    return line.action == AclAction::Permit;
                }
            }
            false
        }
        (IpAddr::V6(s6), IpAddr::V6(g6)) => {
            let Some(acl) = model.ipv6_acls_or_empty().get(name) else {
                return true;
            };
            for line in &acl.lines {
                let matches = if let Some(dp) = line.dst_prefix {
                    let s_ok = line.src_prefix.map_or(true, |sp| {
                        prefix_contains_ip(IpPrefix::V6(sp), IpAddr::V6(s6))
                    });
                    let g_ok = prefix_contains_ip(IpPrefix::V6(dp), IpAddr::V6(g6));
                    s_ok && g_ok
                } else if let Some(sp) = line.src_prefix {
                    let target = if is_multicast_ip(IpAddr::V6(sp.addr())) {
                        IpAddr::V6(g6)
                    } else {
                        IpAddr::V6(s6)
                    };
                    prefix_contains_ip(IpPrefix::V6(sp), target)
                } else {
                    true
                };
                if matches {
                    return line.action == AclAction::Permit;
                }
            }
            false
        }
        _ => true,
    }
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

fn device_owns_ip(dev_cfg: &hier_config_ir::NeutralDeviceConfig, target: IpAddr) -> bool {
    for iface in dev_cfg.neutral.interfaces.values() {
        if !iface.enabled {
            continue;
        }
        match target {
            IpAddr::V4(v4) => {
                if iface.ipv4_addresses().iter().any(|p| p.addr() == v4) {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                if iface.ipv6_addresses().iter().any(|p| p.addr() == v6) {
                    return true;
                }
            }
        }
    }
    false
}

/// Walks unicast/RPF hops from `start_node` toward `rp_ip` to find the closest
/// device owning `rp_ip` (resolving Anycast-RP closest-instance PIM Register target!).
#[allow(clippy::too_many_arguments)]
fn resolve_closest_rp_node(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    start_node: &str,
    vrf: &str,
    rp_ip: IpAddr,
) -> Option<String> {
    let mut cur = start_node.to_string();
    let mut visited = BTreeSet::new();
    for _ in 0..16 {
        if !visited.insert(cur.clone()) {
            break;
        }
        if let Some(dcfg) = snapshot.devices().get(&cur) {
            if device_owns_ip(dcfg, rp_ip) {
                return Some(cur);
            }
        }
        match resolve_rpf(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mbgp_ribs,
            &cur,
            vrf,
            rp_ip,
            None,
        ) {
            RpfOutcome::Resolved {
                upstream_node: Some(next),
                ..
            } => {
                cur = next;
            }
            _ => break,
        }
    }
    // Fallback: if single unique owner of `rp_ip` exists in snapshot, return it.
    let mut owners = Vec::new();
    for (name, dcfg) in snapshot.devices() {
        if device_owns_ip(dcfg, rp_ip) {
            owners.push(name.clone());
        }
    }
    (owners.len() == 1).then(|| owners.remove(0))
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
    // RFC 5059 §3.1: highest (priority, bsr_ip) wins BSR election!
    let mut vrf_elected_bsr: BTreeMap<String, ((u8, IpAddr), u8)> = BTreeMap::new();
    let mut vrf_crps: BTreeMap<String, Vec<ScopedCrp>> = BTreeMap::new();
    let mut vrf_autorp_cands: BTreeMap<String, Vec<ScopedCrp>> = BTreeMap::new();
    let mut vrf_anycast_sets: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();

    let mut ip_to_node: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut node_ips: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();

    for (dev_name, dev_cfg) in snapshot.devices() {
        for iface in dev_cfg.neutral.interfaces.values() {
            for p4 in iface.ipv4_addresses() {
                let ip = IpAddr::V4(p4.addr());
                ip_to_node.insert(ip, dev_name.clone());
                node_ips.entry(dev_name.clone()).or_default().insert(ip);
            }
            for p6 in iface.ipv6_addresses() {
                let ip = IpAddr::V6(p6.addr());
                ip_to_node.insert(ip, dev_name.clone());
                node_ips.entry(dev_name.clone()).or_default().insert(ip);
            }
        }
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            for (anycast_ip, peers) in &vcfg.rp_config.anycast_rp_peers {
                let set = vrf_anycast_sets.entry(vrf_name.clone()).or_default();
                set.insert(*anycast_ip);
                set.extend(peers.iter().copied());
            }
            if let Some(bsr) = &vcfg.rp_config.bsr_candidate {
                let bsr_ip = iface_primary_ip(dev_cfg, &bsr.source_iface)
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                let rank = (bsr.priority, bsr_ip);
                let update = vrf_elected_bsr
                    .get(vrf_name)
                    .is_none_or(|(best_rank, _)| rank > *best_rank);
                if update {
                    vrf_elected_bsr.insert(vrf_name.clone(), (rank, bsr.hash_mask_len));
                }
            }
            for cand in &vcfg.rp_config.rp_candidates {
                if let Some(ip) = iface_primary_ip(dev_cfg, &cand.source_iface) {
                    vrf_crps
                        .entry(vrf_name.clone())
                        .or_default()
                        .push(ScopedCrp {
                            owner_node: dev_name.clone(),
                            rp_addr: ip,
                            priority: cand.priority,
                            bidir: cand.bidir,
                            group_acl: cand.group_acl.clone(),
                            group_prefixes: cand.group_prefixes.clone(),
                        });
                }
            }
            for cand in &vcfg.rp_config.auto_rp_candidates {
                if let Some(ip) = iface_primary_ip(dev_cfg, &cand.source_iface) {
                    vrf_autorp_cands
                        .entry(vrf_name.clone())
                        .or_default()
                        .push(ScopedCrp {
                            owner_node: dev_name.clone(),
                            rp_addr: ip,
                            priority: cand.priority,
                            bidir: cand.bidir,
                            group_acl: cand.group_acl.clone(),
                            group_prefixes: cand.group_prefixes.clone(),
                        });
                }
            }
        }
    }

    let mut bsr_by_vrf: BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)> = BTreeMap::new();
    for (vrf_name, cands) in &vrf_crps {
        let mask_len = vrf_elected_bsr.get(vrf_name).map_or(30, |(_, m)| *m);
        let tuples = cands
            .iter()
            .map(|c| (c.rp_addr, c.priority, c.bidir))
            .collect();
        bsr_by_vrf.insert(vrf_name.clone(), (tuples, mask_len));
    }

    // Build per-(device, vrf) RP mapping summaries and detect cross-device RP conflicts.
    let mut vrf_distinct_rps: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    let mut vrf_static_scopes: BTreeMap<
        (String, Option<String>, Vec<IpPrefix>, bool),
        BTreeSet<IpAddr>,
    > = BTreeMap::new();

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
                vrf_static_scopes
                    .entry((
                        vrf_name.clone(),
                        rp.group_acl.clone(),
                        rp.group_prefixes.clone(),
                        rp.rp_addr.is_ipv6(),
                    ))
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
                for crp in cands {
                    vrf_distinct_rps
                        .entry(vrf_name.clone())
                        .or_default()
                        .insert(crp.rp_addr);
                    entries.push(ResolvedRpMapping {
                        node: dev_name.clone(),
                        vrf: vrf_name.clone(),
                        rp_addr: crp.rp_addr,
                        origin: RpOrigin::Bsr,
                        bidir: crp.bidir,
                        group_acl: crp.group_acl.clone(),
                        group_prefixes: crp.group_prefixes.clone(),
                        has_conflict: false,
                    });
                }
            }
            if vrf_has_autorp_mapping_agent(snapshot, vrf_name) {
                if let Some(cands) = vrf_autorp_cands.get(vrf_name) {
                    for crp in cands {
                        vrf_distinct_rps
                            .entry(vrf_name.clone())
                            .or_default()
                            .insert(crp.rp_addr);
                        entries.push(ResolvedRpMapping {
                            node: dev_name.clone(),
                            vrf: vrf_name.clone(),
                            rp_addr: crp.rp_addr,
                            origin: RpOrigin::AutoRp,
                            bidir: crp.bidir,
                            group_acl: crp.group_acl.clone(),
                            group_prefixes: crp.group_prefixes.clone(),
                            has_conflict: false,
                        });
                    }
                }
            }
            if !entries.is_empty() {
                rp_tables.insert((dev_name.clone(), vrf_name.clone()), entries);
            }
        }
    }

    // Flag conflicts when:
    // (a) static and dynamic RPs advertise distinct non-anycast RP IPs in the same VRF, OR
    // (b) two devices configure different static RPs for the exact same group scope (non-anycast).
    for ((_dev, vrf_name), entries) in &mut rp_tables {
        let distinct_count = vrf_distinct_rps.get(vrf_name).map_or(0, BTreeSet::len);
        let anycast_set = vrf_anycast_sets.get(vrf_name);
        let has_static_and_dynamic = entries.iter().any(|e| {
            matches!(
                e.origin,
                RpOrigin::StaticFallback | RpOrigin::StaticOverride
            )
        }) && entries
            .iter()
            .any(|e| matches!(e.origin, RpOrigin::Bsr | RpOrigin::AutoRp));
        for e in entries {
            let static_scope_mismatch = matches!(
                e.origin,
                RpOrigin::StaticFallback | RpOrigin::StaticOverride
            ) && vrf_static_scopes
                .get(&(
                    vrf_name.clone(),
                    e.group_acl.clone(),
                    e.group_prefixes.clone(),
                    e.rp_addr.is_ipv6(),
                ))
                .is_some_and(|ips| {
                    ips.len() > 1
                        && !ips
                            .iter()
                            .all(|ip| anycast_set.is_some_and(|s| s.contains(ip)))
                });
            if (distinct_count > 1 && has_static_and_dynamic) || static_scope_mismatch {
                e.has_conflict = true;
            }
        }
    }

    // Track which mesh-group (if any) an SA entry was learned from so RFC 3618 §10.2
    // split-horizon suppresses re-flooding within the same mesh-group.
    let mut sa_mesh_origin: BTreeMap<
        (String, String, IpAddr, IpAddr, IpAddr, Option<IpAddr>),
        String,
    > = BTreeMap::new();

    // Seed local MSDP / Anycast-RP SA entries from active_sources (either directly on an RP
    // or via PIM-SM Register from a First-Hop Router to its closest Anycast-RP / RP!).
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            if vcfg.active_sources.is_empty() {
                continue;
            }
            let local_msdp_orig = vcfg
                .msdp
                .as_ref()
                .and_then(|m| m.originator_id.as_deref())
                .and_then(|iface| iface_primary_ip(dev_cfg, iface));

            let (bsr_cands, bsr_mask) = bsr_by_vrf
                .get(vrf_name)
                .map_or((&[][..], 30u8), |(c, m)| (c.as_slice(), *m));

            for src in &vcfg.active_sources {
                let rp_ip_opt = resolve_rp_for_group(
                    snapshot, dev_name, vrf_name, src.group, bsr_cands, bsr_mask,
                )
                .map(|(ip, _, _)| ip);

                // Determine target RP node receiving the active source / PIM Register.
                let (rp_node, orig_rp) = if let Some(orig) = local_msdp_orig {
                    (dev_name.clone(), orig)
                } else if let Some(rp_ip) = rp_ip_opt {
                    if device_owns_ip(dev_cfg, rp_ip) {
                        (dev_name.clone(), rp_ip)
                    } else if let Some(target_rp_node) = resolve_closest_rp_node(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mbgp_ribs,
                        dev_name,
                        vrf_name,
                        rp_ip,
                    ) {
                        let target_orig = snapshot
                            .devices()
                            .get(&target_rp_node)
                            .and_then(|d| d.neutral.multicast())
                            .and_then(|m| m.vrfs.get(vrf_name))
                            .and_then(|v| v.msdp.as_ref())
                            .and_then(|ms| ms.originator_id.as_deref())
                            .and_then(|ifn| {
                                snapshot
                                    .devices()
                                    .get(&target_rp_node)
                                    .and_then(|d| iface_primary_ip(d, ifn))
                            })
                            .unwrap_or(rp_ip);
                        (target_rp_node, target_orig)
                    } else {
                        (dev_name.clone(), rp_ip)
                    }
                } else {
                    continue;
                };

                let cache = msdp_caches
                    .entry((rp_node.clone(), vrf_name.clone()))
                    .or_default();
                if !cache.iter().any(|e| {
                    e.source == src.source && e.group == src.group && e.learned_from_peer.is_none()
                }) {
                    cache.push(MsdpSaEntry {
                        source: src.source,
                        group: src.group,
                        originating_rp: orig_rp,
                        originating_node: rp_node,
                        learned_from_peer: None,
                        peer_rpf_accepted: true,
                    });
                }
            }
        }
    }

    // Fixed-point MSDP SA propagation (RFC 3618) + Anycast-RP (RFC 4610) peer flooding.
    for _ in 0..8 {
        let mut changed = false;
        let current = msdp_caches.clone();
        let current_mesh = sa_mesh_origin.clone();

        for (dev_name, dev_cfg) in snapshot.devices() {
            let Some(mcast) = dev_cfg.neutral.multicast() else {
                continue;
            };
            let local_ips = node_ips.get(dev_name);

            for (vrf_name, vcfg) in &mcast.vrfs {
                // MSDP peers
                if let Some(msdp) = &vcfg.msdp {
                    let single_msdp_peer = msdp.peers.len() == 1;
                    for peer in &msdp.peers {
                        let Some(peer_node) = ip_to_node.get(&peer.peer_ip) else {
                            continue;
                        };
                        if peer_node == dev_name {
                            continue;
                        }
                        let Some(peer_cfg) = snapshot.devices().get(peer_node) else {
                            continue;
                        };
                        let Some(peer_sas) = current.get(&(peer_node.clone(), vrf_name.clone()))
                        else {
                            continue;
                        };

                        // Locate reverse peer entry on `peer_node` pointing back to `dev_name`.
                        let remote_peer_entry = peer_cfg
                            .neutral
                            .multicast()
                            .and_then(|pm| pm.vrfs.get(vrf_name))
                            .and_then(|pv| pv.msdp.as_ref())
                            .and_then(|pms| {
                                pms.peers.iter().find(|rp| {
                                    local_ips.is_some_and(|ips| ips.contains(&rp.peer_ip))
                                })
                            });
                        let remote_sa_out =
                            remote_peer_entry.and_then(|rp| rp.sa_filter_out.as_deref());
                        let mutual_mesh_group = match (&peer.mesh_group, remote_peer_entry) {
                            (Some(lg), Some(rp)) if rp.mesh_group.as_ref() == Some(lg) => {
                                Some(lg.clone())
                            }
                            (Some(lg), None) => Some(lg.clone()),
                            _ => None,
                        };

                        for sa in peer_sas {
                            if !sa.peer_rpf_accepted || sa.originating_node == *dev_name {
                                continue;
                            }
                            // RFC 3618 §10.2 Mesh-Group Split-Horizon:
                            // Never re-forward an SA learned from mesh-group M to another peer in M!
                            if let Some(ref mg) = mutual_mesh_group {
                                let prev_mg = current_mesh.get(&(
                                    peer_node.clone(),
                                    vrf_name.clone(),
                                    sa.source,
                                    sa.group,
                                    sa.originating_rp,
                                    sa.learned_from_peer,
                                ));
                                if prev_mg == Some(mg) {
                                    continue;
                                }
                            }

                            // Outbound sa-filter on sender + inbound sa-filter on receiver.
                            if !msdp_sa_permitted(
                                &peer_cfg.neutral,
                                remote_sa_out,
                                sa.source,
                                sa.group,
                            ) {
                                continue;
                            }
                            if !msdp_sa_permitted(
                                &dev_cfg.neutral,
                                peer.sa_filter_in.as_deref(),
                                sa.source,
                                sa.group,
                            ) {
                                continue;
                            }

                            // RFC 3618 §10.1.2 Peer-RPF check:
                            // Accepted if:
                            // (a) sending peer is the originating RP,
                            // (b) mutual mesh-group member,
                            // (c) configured default-peer or single MSDP peer,
                            // (d) RPF (unicast / MBGP / static mroute) toward originating_rp selects peer_node or peer_ip.
                            let rpf_to_orig = resolve_rpf(
                                snapshot,
                                topology,
                                packed_ribs,
                                route_arena,
                                mbgp_ribs,
                                dev_name,
                                vrf_name,
                                sa.originating_rp,
                                None,
                            );
                            let rpf_matches_peer = rpf_to_orig.upstream_node()
                                == Some(peer_node.as_str())
                                || matches!(
                                    rpf_to_orig,
                                    RpfOutcome::Resolved {
                                        upstream_ip: Some(uip),
                                        ..
                                    } if uip == peer.peer_ip
                                );

                            let peer_bypass_rpf = mutual_mesh_group.is_some()
                                || peer.default_peer
                                || single_msdp_peer;
                            let peer_is_originator = sa.originating_rp == peer.peer_ip
                                || sa.originating_node == *peer_node;
                            let rpf_ok =
                                peer_bypass_rpf || peer_is_originator || rpf_matches_peer;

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
                                if let Some(mg) = &mutual_mesh_group {
                                    sa_mesh_origin.insert(
                                        (
                                            dev_name.clone(),
                                            vrf_name.clone(),
                                            entry.source,
                                            entry.group,
                                            entry.originating_rp,
                                            entry.learned_from_peer,
                                        ),
                                        mg.clone(),
                                    );
                                }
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
    use crate::Dataplane;
    use hier_config_ir::{
        AclLine, BsrCandidate, IpAccessList, Ipv4Prefix, MsdpPeer, MsdpVrfConfig,
        MulticastActiveSource, NeutralConfig, NeutralDeviceConfig, NeutralInterface, PimMode,
        RpCandidate, StaticRoute, StaticRouteNextHop, StaticRpEntry,
    };

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn p4(a: u8, b: u8, c: u8, d: u8, plen: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), plen).expect("valid")
    }

    fn iface(name: &str, ip: Ipv4Prefix) -> NeutralInterface {
        let mut i = NeutralInterface::new(name);
        i.l3_mut().ipv4_addresses.push(ip);
        i
    }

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

        // IPv6 BSR hash masks group prefix and distinguishes C-RPs.
        let g6_a: Ipv6Addr = "ff0e::1:1".parse().unwrap();
        let g6_b: Ipv6Addr = "ff0e::1:2".parse().unwrap();
        let c6_1: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let c6_2: Ipv6Addr = "2001:db8::2".parse().unwrap();
        assert_eq!(
            rfc5059_bsr_hash_v6(g6_a, 126, c6_1),
            rfc5059_bsr_hash_v6(g6_b, 126, c6_1)
        );
        assert_ne!(
            rfc5059_bsr_hash_v6(g6_a, 126, c6_1),
            rfc5059_bsr_hash_v6(g6_a, 126, c6_2)
        );
    }

    #[test]
    fn auto_rp_mapping_agent_and_scoped_bsr_crp_election() {
        let mut ma = NeutralConfig::new();
        ma.system.hostname = Some("ma".into());
        ma.interfaces
            .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, 10, 32)));
        let m_ma = ma.multicast_mut().default_vrf_mut();
        m_ma.enabled = true;
        m_ma.rp_config.auto_rp_mapping_agent = Some("Loopback0".into());
        m_ma.rp_config.auto_rp_candidates.push(RpCandidate {
            source_iface: "Loopback0".into(),
            group_acl: None,
            group_prefixes: vec![IpPrefix::V4(p4(239, 200, 0, 0, 16))],
            priority: 192,
            bidir: false,
            holdtime_secs: None,
        });

        let mut crp2 = NeutralConfig::new();
        crp2.system.hostname = Some("crp2".into());
        crp2.interfaces
            .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, 20, 32)));
        let m_c2 = crp2.multicast_mut().default_vrf_mut();
        m_c2.enabled = true;
        m_c2.rp_config.auto_rp_candidates.push(RpCandidate {
            source_iface: "Loopback0".into(),
            group_acl: None,
            group_prefixes: vec![IpPrefix::V4(p4(239, 200, 0, 0, 16))],
            priority: 192,
            bidir: false,
            holdtime_secs: None,
        });
        // Also configure BSR with scoped group 239.100.0.0/16 ONLY so 239.200.1.1 falls through to Auto-RP!
        m_c2.rp_config.bsr_candidate = Some(BsrCandidate {
            source_iface: "Loopback0".into(),
            hash_mask_len: 30,
            priority: 100,
            scope_prefix: None,
        });
        m_c2.rp_config.rp_candidates.push(RpCandidate {
            source_iface: "Loopback0".into(),
            group_acl: None,
            group_prefixes: vec![IpPrefix::V4(p4(239, 100, 0, 0, 16))],
            priority: 100,
            bidir: false,
            holdtime_secs: None,
        });

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("ma".into(), NeutralDeviceConfig::from_model(ma)),
            ("crp2".into(), NeutralDeviceConfig::from_model(crp2)),
        ]);

        // 239.100.1.1 matches BSR C-RP (10.0.0.20).
        let bsr_win = resolve_rp_for_group(&snap, "ma", DEFAULT_VRF, v4(239, 100, 1, 1), &[], 30);
        assert_eq!(bsr_win, Some((v4(10, 0, 0, 20), RpOrigin::Bsr, false)));

        // 239.200.1.1 skips out-of-scope BSR C-RP and elects highest-IP Auto-RP candidate (10.0.0.20 > 10.0.0.10)!
        let autorp_win =
            resolve_rp_for_group(&snap, "ma", DEFAULT_VRF, v4(239, 200, 1, 1), &[], 30);
        assert_eq!(
            autorp_win,
            Some((v4(10, 0, 0, 20), RpOrigin::AutoRp, false))
        );
    }

    #[test]
    fn fhr_register_to_anycast_rp_and_msdp_sa_filter_and_split_horizon() {
        // Topology: fhr --- rp1 (anycast 10.255.0.1, orig 10.0.0.1) --- rp2 (orig 10.0.0.2) --- rp3 (orig 10.0.0.3)
        // rp1, rp2, rp3 are in MSDP mesh-group "MESH1" (rp1<->rp2 and rp2<->rp3, NOT rp1<->rp3):
        // split-horizon must prevent rp2 from re-forwarding rp1's mesh-group SA to rp3!
        let mut fhr = NeutralConfig::new();
        fhr.system.hostname = Some("fhr".into());
        fhr.interfaces
            .insert("Ethernet0".into(), iface("Ethernet0", p4(10, 1, 12, 1, 30)));
        fhr.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: IpPrefix::V4(p4(10, 255, 0, 1, 32)),
            next_hop: StaticRouteNextHop::Ip {
                address: v4(10, 1, 12, 2),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        let mfhr = fhr.multicast_mut();
        mfhr.default_vrf_mut().enabled = true;
        mfhr.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        mfhr.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 1),
                group_acl: None,
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: false,
            });
        // Two active sources on FHR: 239.1.1.1 (permitted) and 239.99.1.1 (denied by SA filter on rp2).
        mfhr.default_vrf_mut()
            .active_sources
            .push(MulticastActiveSource {
                source: v4(192, 168, 1, 10),
                group: v4(239, 1, 1, 1),
                ingress_iface: None,
                rate_kbps: None,
            });
        mfhr.default_vrf_mut()
            .active_sources
            .push(MulticastActiveSource {
                source: v4(192, 168, 1, 10),
                group: v4(239, 99, 1, 1),
                ingress_iface: None,
                rate_kbps: None,
            });

        let mut rp1 = NeutralConfig::new();
        rp1.system.hostname = Some("rp1".into());
        rp1.interfaces
            .insert("Ethernet0".into(), iface("Ethernet0", p4(10, 1, 12, 2, 30)));
        rp1.interfaces
            .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, 1, 32)));
        rp1.interfaces.insert(
            "Loopback1".into(),
            iface("Loopback1", p4(10, 255, 0, 1, 32)),
        );
        let mrp1 = rp1.multicast_mut();
        mrp1.default_vrf_mut().enabled = true;
        mrp1.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        mrp1.default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![MsdpPeer {
                peer_ip: v4(10, 0, 0, 2),
                connect_source: Some("Loopback0".into()),
                mesh_group: Some("MESH1".into()),
                sa_filter_in: None,
                sa_filter_out: None,
                default_peer: false,
                password: None,
            }],
        });

        let mut rp2 = NeutralConfig::new();
        rp2.system.hostname = Some("rp2".into());
        rp2.interfaces
            .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, 2, 32)));
        let mut deny_99 = AclLine::new(AclAction::Deny);
        deny_99.src_prefix = Some(p4(239, 99, 0, 0, 16));
        let allow_all = AclLine::new(AclAction::Permit);
        rp2.security_mut().ipv4_acls.insert(
            "SA_IN_FILTER".into(),
            IpAccessList {
                name: "SA_IN_FILTER".into(),
                lines: vec![deny_99, allow_all],
            },
        );
        rp2.multicast_mut().default_vrf_mut().enabled = true;
        rp2.multicast_mut().default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![
                MsdpPeer {
                    peer_ip: v4(10, 0, 0, 1),
                    connect_source: Some("Loopback0".into()),
                    mesh_group: Some("MESH1".into()),
                    sa_filter_in: Some("SA_IN_FILTER".into()),
                    sa_filter_out: None,
                    default_peer: false,
                    password: None,
                },
                MsdpPeer {
                    peer_ip: v4(10, 0, 0, 3),
                    connect_source: Some("Loopback0".into()),
                    mesh_group: Some("MESH1".into()),
                    sa_filter_in: None,
                    sa_filter_out: None,
                    default_peer: false,
                    password: None,
                },
            ],
        });

        let mut rp3 = NeutralConfig::new();
        rp3.system.hostname = Some("rp3".into());
        rp3.interfaces
            .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, 3, 32)));
        rp3.multicast_mut().default_vrf_mut().enabled = true;
        rp3.multicast_mut().default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![MsdpPeer {
                peer_ip: v4(10, 0, 0, 2),
                connect_source: Some("Loopback0".into()),
                mesh_group: Some("MESH1".into()),
                sa_filter_in: None,
                sa_filter_out: None,
                default_peer: false,
                password: None,
            }],
        });

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("fhr".into(), NeutralDeviceConfig::from_model(fhr)),
            ("rp1".into(), NeutralDeviceConfig::from_model(rp1)),
            ("rp2".into(), NeutralDeviceConfig::from_model(rp2)),
            ("rp3".into(), NeutralDeviceConfig::from_model(rp3)),
        ]);
        let dp = Dataplane::from_snapshot(&snap);

        // rp1 learned both sources via PIM Register from fhr; rp2 accepted 239.1.1.1 and filtered 239.99.1.1!
        let rp2_sas = dp
            .multicast()
            .msdp_sa_caches
            .get(&("rp2".into(), DEFAULT_VRF.into()))
            .expect("rp2 cache");
        assert!(rp2_sas.iter().any(|s| s.group == v4(239, 1, 1, 1)));
        assert!(!rp2_sas.iter().any(|s| s.group == v4(239, 99, 1, 1)));

        // Mesh-group split-horizon prevented rp2 from re-advertising MESH1 SA to rp3!
        assert!(
            !dp.multicast()
                .msdp_sa_caches
                .contains_key(&("rp3".into(), DEFAULT_VRF.into()))
        );
    }
}
