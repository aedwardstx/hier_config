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

use hier_config_ir::{DEFAULT_VRF, IpPrefix, extract_ipv6_embedded_rp};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use super::{
    acl_eval_group, acl_eval_sg, bsr_slice, collect_ip_maps, device_owns_ip, iface_primary_ip,
    ip_in_prefix, prefix_len, walk_rpf_to_rp_owner,
};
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

const fn rfc5059_lcg(gm: u32, c: u32) -> u32 {
    let step1 = 1_103_515_245u32.wrapping_mul(gm).wrapping_add(12_345);
    let step3 = 1_103_515_245u32
        .wrapping_mul(step1 ^ c)
        .wrapping_add(12_345);
    step3 & 0x7fff_ffff
}

/// Computes the exact `RFC 5059 §4.7.2` BSR hash value for an IPv4 group and C-RP address:
/// `Value(G, M, C) = (1103515245 * ((1103515245 * (G & M) + 12345) ^ C) + 12345) & 0x7fff_ffff`
#[must_use]
pub const fn rfc5059_bsr_hash(group: Ipv4Addr, hash_mask_len: u8, rp: Ipv4Addr) -> u32 {
    let mask = if hash_mask_len == 0 {
        0
    } else if hash_mask_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - hash_mask_len)
    };
    rfc5059_lcg(
        u32::from_be_bytes(group.octets()) & mask,
        u32::from_be_bytes(rp.octets()),
    )
}

/// Computes the `RFC 5059 §4.7.2` BSR hash value for an IPv6 group and C-RP address
/// by XOR-folding the four 32-bit big-endian words of `(G & M)` and `C`.
const fn fold_u128(v: u128) -> u32 {
    ((v >> 96) as u32)
        ^ (((v >> 64) & 0xffff_ffff) as u32)
        ^ (((v >> 32) & 0xffff_ffff) as u32)
        ^ ((v & 0xffff_ffff) as u32)
}

#[must_use]
pub const fn rfc5059_bsr_hash_v6(group: Ipv6Addr, hash_mask_len: u8, rp: Ipv6Addr) -> u32 {
    let mask = if hash_mask_len == 0 {
        0
    } else if hash_mask_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - hash_mask_len)
    };
    rfc5059_lcg(
        fold_u128(u128::from_be_bytes(group.octets()) & mask),
        fold_u128(u128::from_be_bytes(rp.octets())),
    )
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

fn resolve_static_rp(
    model: &hier_config_ir::NeutralConfig,
    static_rps: &[hier_config_ir::StaticRpEntry],
    group: IpAddr,
    override_dynamic: bool,
) -> Option<(IpAddr, bool)> {
    let mut best: Option<(u8, IpAddr, bool)> = None;
    for rp in static_rps {
        if rp.override_dynamic == override_dynamic && rp.rp_addr.is_ipv6() == group.is_ipv6() {
            if let Some(plen) =
                rp_matched_prefix_len(model, rp.group_acl.as_deref(), &rp.group_prefixes, group)
            {
                if best.is_none_or(|(bp, _, _)| plen > bp) {
                    best = Some((plen, rp.rp_addr, rp.bidir));
                }
            }
        }
    }
    best.map(|(_, ip, bidir)| (ip, bidir))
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
        if vcfg.is_some_and(|v| v.rp_config.embedded_rp_v6) {
            if let Some(rp6) = extract_ipv6_embedded_rp(g6) {
                return Some((IpAddr::V6(rp6), RpOrigin::EmbeddedRpV6, false));
            }
        }
    }

    // 2. Static RP with `override`
    if let Some((rp_addr, bidir)) =
        vcfg.and_then(|v| resolve_static_rp(&dev_cfg.neutral, &v.rp_config.static_rps, group, true))
    {
        return Some((rp_addr, RpOrigin::StaticOverride, bidir));
    }

    // 3. Dynamic BSR election via RFC 5059 hash
    let scoped_bsr_crps = collect_vrf_scoped_crps(snapshot, vrf_key, false);
    if !scoped_bsr_crps.is_empty() || !bsr_candidates.is_empty() {
        let matching: Vec<(IpAddr, u8, bool)> = if scoped_bsr_crps.is_empty() {
            bsr_candidates
                .iter()
                .copied()
                .filter(|(ip, _, _)| ip.is_ipv6() == group.is_ipv6())
                .collect()
        } else {
            scoped_bsr_crps
                .iter()
                .filter(|crp| {
                    crp.rp_addr.is_ipv6() == group.is_ipv6() && {
                        let owner = snapshot
                            .devices()
                            .get(&crp.owner_node)
                            .map_or(&dev_cfg.neutral, |d| &d.neutral);
                        rp_matched_prefix_len(
                            owner,
                            crp.group_acl.as_deref(),
                            &crp.group_prefixes,
                            group,
                        )
                        .is_some()
                    }
                })
                .map(|c| (c.rp_addr, c.priority, c.bidir))
                .collect()
        };
        if let Some(best_prio) = matching.iter().map(|(_, p, _)| *p).min() {
            if let Some((ip, _, bidir)) = matching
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
                })
            {
                return Some((ip, RpOrigin::Bsr, bidir));
            }
        }
    }

    // 4. Cisco Auto-RP election
    if vrf_has_autorp_mapping_agent(snapshot, vrf_key) {
        let winner = collect_vrf_scoped_crps(snapshot, vrf_key, true)
            .into_iter()
            .filter(|crp| crp.rp_addr.is_ipv6() == group.is_ipv6())
            .filter_map(|crp| {
                let owner = snapshot
                    .devices()
                    .get(&crp.owner_node)
                    .map_or(&dev_cfg.neutral, |d| &d.neutral);
                let plen = rp_matched_prefix_len(
                    owner,
                    crp.group_acl.as_deref(),
                    &crp.group_prefixes,
                    group,
                )?;
                Some(((plen, crp.rp_addr), crp.bidir))
            })
            .max_by_key(|(k, _)| *k);
        if let Some(((_, rp_addr), bidir)) = winner {
            return Some((rp_addr, RpOrigin::AutoRp, bidir));
        }
    }

    // 5. Static RP fallback
    vcfg.and_then(|v| resolve_static_rp(&dev_cfg.neutral, &v.rp_config.static_rps, group, false))
        .map(|(rp_addr, bidir)| (rp_addr, RpOrigin::StaticFallback, bidir))
}

fn vrf_has_autorp_mapping_agent(snapshot: &NetworkSnapshot, vrf: &str) -> bool {
    snapshot.devices().values().any(|d| {
        d.neutral
            .multicast()
            .and_then(|m| m.vrfs.get(vrf))
            .is_some_and(|v| v.rp_config.auto_rp_mapping_agent.is_some())
    })
}

fn push_scoped_crps(
    dev_name: &str,
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    list: &[hier_config_ir::RpCandidate],
    out: &mut Vec<ScopedCrp>,
) {
    for cand in list {
        if let Some(rp_addr) = iface_primary_ip(dev_cfg, &cand.source_iface) {
            out.push(ScopedCrp {
                owner_node: dev_name.to_string(),
                rp_addr,
                priority: cand.priority,
                bidir: cand.bidir,
                group_acl: cand.group_acl.clone(),
                group_prefixes: cand.group_prefixes.clone(),
            });
        }
    }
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
        push_scoped_crps(dev_name, dev_cfg, list, &mut out);
    }
    out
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
            .filter(|p| ip_in_prefix(group, **p))
            .map(|p| prefix_len(*p))
            .max();
    }
    if let Some(acl_name) = group_acl {
        if let Some((permitted, plen)) = acl_eval_group(model, acl_name, group) {
            return permitted.then_some(plen);
        }
    }
    Some(0)
}

fn msdp_originator_ip(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    vrf_name: &str,
) -> Option<IpAddr> {
    let ifn = dev_cfg
        .neutral
        .multicast()?
        .vrfs
        .get(vrf_name)?
        .msdp
        .as_ref()?
        .originator_id
        .as_deref()?;
    iface_primary_ip(dev_cfg, ifn)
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

    let (ip_to_node, node_ips) = collect_ip_maps(snapshot);

    for (dev_name, dev_cfg) in snapshot.devices() {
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
            push_scoped_crps(
                dev_name,
                dev_cfg,
                &vcfg.rp_config.rp_candidates,
                vrf_crps.entry(vrf_name.clone()).or_default(),
            );
            push_scoped_crps(
                dev_name,
                dev_cfg,
                &vcfg.rp_config.auto_rp_candidates,
                vrf_autorp_cands.entry(vrf_name.clone()).or_default(),
            );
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
            let mut push_crps = |cands: &[ScopedCrp], origin: RpOrigin| {
                for crp in cands {
                    vrf_distinct_rps
                        .entry(vrf_name.clone())
                        .or_default()
                        .insert(crp.rp_addr);
                    entries.push(ResolvedRpMapping {
                        node: dev_name.clone(),
                        vrf: vrf_name.clone(),
                        rp_addr: crp.rp_addr,
                        origin,
                        bidir: crp.bidir,
                        group_acl: crp.group_acl.clone(),
                        group_prefixes: crp.group_prefixes.clone(),
                        has_conflict: false,
                    });
                }
            };
            if let Some(cands) = vrf_crps.get(vrf_name) {
                push_crps(cands, RpOrigin::Bsr);
            }
            if vrf_has_autorp_mapping_agent(snapshot, vrf_name) {
                if let Some(cands) = vrf_autorp_cands.get(vrf_name) {
                    push_crps(cands, RpOrigin::AutoRp);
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
            let local_msdp_orig = msdp_originator_ip(dev_cfg, vrf_name);

            let (bsr_cands, bsr_mask) = bsr_slice(&bsr_by_vrf, vrf_name);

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
                    } else if let Some(target_rp_node) = walk_rpf_to_rp_owner(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mbgp_ribs,
                        dev_name,
                        vrf_name,
                        rp_ip,
                        false,
                    ) {
                        let target_orig = snapshot
                            .devices()
                            .get(&target_rp_node)
                            .and_then(|d| msdp_originator_ip(d, vrf_name))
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
                            if !remote_sa_out.is_none_or(|a| {
                                acl_eval_sg(&peer_cfg.neutral, a, sa.source, sa.group)
                            }) || !peer.sa_filter_in.as_deref().is_none_or(|a| {
                                acl_eval_sg(&dev_cfg.neutral, a, sa.source, sa.group)
                            }) {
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
                            let rpf_ok = peer_bypass_rpf || peer_is_originator || rpf_matches_peer;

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
    use crate::multicast::test_helpers::TestDataplane as Dataplane;
    use crate::multicast::test_helpers::{
        acl_v4, active_src, node, p4, snap, static_route, static_rp, v4,
    };
    use hier_config_ir::{
        AclAction, BsrCandidate, MsdpPeer, MsdpVrfConfig, PimMode, RpCandidate, StaticRouteNextHop,
    };

    fn crp(prefix: hier_config_ir::Ipv4Prefix, priority: u8) -> RpCandidate {
        RpCandidate {
            source_iface: "Loopback0".into(),
            group_acl: None,
            group_prefixes: vec![IpPrefix::V4(prefix)],
            priority,
            bidir: false,
            holdtime_secs: None,
        }
    }

    fn msdp_peer(peer_ip: IpAddr, mesh: &str, sa_in: Option<&str>) -> MsdpPeer {
        MsdpPeer {
            peer_ip,
            connect_source: Some("Loopback0".into()),
            mesh_group: Some(mesh.into()),
            sa_filter_in: sa_in.map(String::from),
            sa_filter_out: None,
            default_peer: false,
            password: None,
        }
    }

    #[test]
    fn rfc5059_bsr_hash_is_deterministic_and_masks_group() {
        let (g1, g2) = (Ipv4Addr::new(239, 1, 1, 1), Ipv4Addr::new(239, 1, 1, 2));
        let (rp1, rp2) = (Ipv4Addr::new(10, 255, 0, 1), Ipv4Addr::new(10, 255, 0, 2));
        assert_eq!(rfc5059_bsr_hash(g1, 30, rp1), rfc5059_bsr_hash(g2, 30, rp1));
        assert_ne!(rfc5059_bsr_hash(g1, 30, rp1), rfc5059_bsr_hash(g1, 30, rp2));
        assert!(rfc5059_bsr_hash(g1, 30, rp1) <= 0x7fff_ffff);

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
        let mut ma = node("ma", &[("Loopback0", p4(10, 0, 0, 10, 32))]);
        let m_ma = ma.multicast_mut().default_vrf_mut();
        m_ma.enabled = true;
        m_ma.rp_config.auto_rp_mapping_agent = Some("Loopback0".into());
        m_ma.rp_config
            .auto_rp_candidates
            .push(crp(p4(239, 200, 0, 0, 16), 192));

        let mut crp2 = node("crp2", &[("Loopback0", p4(10, 0, 0, 20, 32))]);
        let m_c2 = crp2.multicast_mut().default_vrf_mut();
        m_c2.enabled = true;
        m_c2.rp_config
            .auto_rp_candidates
            .push(crp(p4(239, 200, 0, 0, 16), 192));
        m_c2.rp_config.bsr_candidate = Some(BsrCandidate {
            source_iface: "Loopback0".into(),
            hash_mask_len: 30,
            priority: 100,
            scope_prefix: None,
        });
        m_c2.rp_config
            .rp_candidates
            .push(crp(p4(239, 100, 0, 0, 16), 100));

        let s = snap([("ma", ma), ("crp2", crp2)]);
        assert_eq!(
            resolve_rp_for_group(&s, "ma", DEFAULT_VRF, v4(239, 100, 1, 1), &[], 30),
            Some((v4(10, 0, 0, 20), RpOrigin::Bsr, false))
        );
        assert_eq!(
            resolve_rp_for_group(&s, "ma", DEFAULT_VRF, v4(239, 200, 1, 1), &[], 30),
            Some((v4(10, 0, 0, 20), RpOrigin::AutoRp, false))
        );
    }

    #[test]
    fn fhr_register_to_anycast_rp_and_msdp_sa_filter_and_split_horizon() {
        let mut fhr = node("fhr", &[("Ethernet0", p4(10, 1, 12, 1, 30))]);
        fhr.routing_mut().static_routes.push(static_route(
            DEFAULT_VRF,
            p4(10, 255, 0, 1, 32),
            StaticRouteNextHop::Ip {
                address: v4(10, 1, 12, 2),
            },
            1,
        ));
        let mfhr = fhr.multicast_mut();
        mfhr.default_vrf_mut().enabled = true;
        mfhr.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        mfhr.default_vrf_mut()
            .rp_config
            .static_rps
            .push(static_rp(v4(10, 255, 0, 1)));
        mfhr.default_vrf_mut().active_sources.extend([
            active_src(v4(192, 168, 1, 10), v4(239, 1, 1, 1), None, None),
            active_src(v4(192, 168, 1, 10), v4(239, 99, 1, 1), None, None),
        ]);

        let mut rp1 = node(
            "rp1",
            &[
                ("Ethernet0", p4(10, 1, 12, 2, 30)),
                ("Loopback0", p4(10, 0, 0, 1, 32)),
                ("Loopback1", p4(10, 255, 0, 1, 32)),
            ],
        );
        let mrp1 = rp1.multicast_mut();
        mrp1.default_vrf_mut().enabled = true;
        mrp1.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        mrp1.default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![msdp_peer(v4(10, 0, 0, 2), "MESH1", None)],
        });

        let mut rp2 = node("rp2", &[("Loopback0", p4(10, 0, 0, 2, 32))]);
        rp2.security_mut().ipv4_acls.insert_val(
            "SA_IN_FILTER",
            acl_v4(
                "SA_IN_FILTER",
                &[
                    (AclAction::Deny, Some(p4(239, 99, 0, 0, 16))),
                    (AclAction::Permit, None),
                ],
            ),
        );
        rp2.multicast_mut().default_vrf_mut().enabled = true;
        rp2.multicast_mut().default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![
                msdp_peer(v4(10, 0, 0, 1), "MESH1", Some("SA_IN_FILTER")),
                msdp_peer(v4(10, 0, 0, 3), "MESH1", None),
            ],
        });

        let mut rp3 = node("rp3", &[("Loopback0", p4(10, 0, 0, 3, 32))]);
        rp3.multicast_mut().default_vrf_mut().enabled = true;
        rp3.multicast_mut().default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![msdp_peer(v4(10, 0, 0, 2), "MESH1", None)],
        });

        let dp = Dataplane::from_snapshot(&snap([
            ("fhr", fhr),
            ("rp1", rp1),
            ("rp2", rp2),
            ("rp3", rp3),
        ]));
        let rp2_sas = dp
            .multicast()
            .msdp_sa_caches
            .get(&("rp2".into(), DEFAULT_VRF.into()))
            .expect("rp2 cache");
        assert!(rp2_sas.iter().any(|s| s.group == v4(239, 1, 1, 1)));
        assert!(!rp2_sas.iter().any(|s| s.group == v4(239, 99, 1, 1)));
        assert!(
            !dp.multicast()
                .msdp_sa_caches
                .contains_key(&("rp3".into(), DEFAULT_VRF.into()))
        );
    }
}
