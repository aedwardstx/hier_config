#![allow(clippy::doc_markdown, clippy::type_complexity)]
//! Native IPv4/IPv6, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and MPLS (`mLDP` /
//! `RSVP-TE P2MP` / `SR Tree-SID` / `BIER`) multicast control-plane and dataplane engine.
//!
//! Zero overhead on unicast-only snapshots: [`snapshot_has_multicast`] short-circuits
//! in `O(N)` and returns [`MulticastDataplane::empty()`].

pub mod mfib;
pub mod mvpn;
pub mod rp_msdp;
pub mod rpf;
pub mod trace;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    is_multicast_ip,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

pub use mfib::{
    IncomingSource, MfibEntry, MulticastPhase, OutgoingTarget, elect_pim_assert_or_bidir_df,
    elect_pim_dr, is_group_in_ssm_range, should_switch_to_spt, synthesize_mfibs,
    synthesize_mfibs_with_sa,
};
pub use mvpn::{
    EvpnSmetComparison, MvpnDataplane, MvpnRoute, MvpnRouteType, PmsiBinding, PmsiTunnelAttribute,
    UmhElectionRecord, converge_mvpn_and_evpn_smet, converge_mvpn_and_evpn_smet_with_ribs,
};
pub use rp_msdp::{
    MsdpSaEntry, ResolvedRpMapping, RpOrigin, converge_rp_and_msdp, resolve_rp_for_group,
    rfc5059_bsr_hash, rfc5059_bsr_hash_v6,
};
pub use rpf::{
    MbgpRoute, RpfCandidate, RpfOutcome, RpfSource, converge_mbgp_safi2, find_l3_peer_on_iface,
    find_local_iface_to_neighbor, resolve_rpf,
};
pub use trace::{
    MulticastDisposition, MulticastTraceOptions, ReplicationDag, ReplicationHop,
    iface_blocks_multicast, iface_blocks_multicast_full, trace_multicast,
    trace_multicast_with_options,
};

use crate::mpls::{
    BierDataplane, MplsMulticastDataplane, compute_bier_dataplane, compute_mpls_multicast,
};
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Observability counters for multicast dataplane convergence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MulticastStats {
    /// Total converged `MFIB` entries across all `(device, vrf)` pairs.
    pub mfib_entries: usize,
    /// Total converged BGP `NG-MVPN` (`SAFI 5`) routes across all devices.
    pub mvpn_routes: usize,
    /// Total `1-to-N` MPLS `MLFIB` replication branches across all LSRs.
    pub mlfib_branches: usize,
    /// Total stateless `BIER` `BIFT` entries across all BFRs.
    pub bier_bift_entries: usize,
}

/// Complete converged multicast dataplane attached to [`crate::Dataplane`].
#[derive(Debug, Clone, Default)]
pub struct MulticastDataplane {
    /// Converged `SAFI 2` (`MBGP`) per-device routes.
    pub mbgp_ribs: BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    /// Per-`(device, vrf)` resolved RP mappings.
    pub rp_tables: BTreeMap<(String, String), Vec<ResolvedRpMapping>>,
    /// Per-`(device, vrf)` MSDP / Anycast-RP Source-Active (`SA`) caches.
    pub msdp_sa_caches: BTreeMap<(String, String), Vec<MsdpSaEntry>>,
    /// Per-`(device, vrf)` converged `MFIB` entries (`(*,G)` and `(S,G)`).
    pub mfibs: BTreeMap<(String, String), Vec<MfibEntry>>,
    /// Converged BGP `NG-MVPN` (`SAFI 5` Types 1–7), Draft-Rosen, and `EVPN SMET` state.
    pub mvpn: MvpnDataplane,
    /// Converged MPLS Multicast `MLFIB` (`mLDP`, `RSVP-TE P2MP`, `SR Tree-SID`).
    pub mpls_multicast: MplsMulticastDataplane,
    /// Converged stateless `BIER` (`RFC 8279`) `256`-bit `BIFT` dataplane.
    pub bier: BierDataplane,
    /// Per-VRF elected BSR candidate tuples `(candidates, hash_mask_len)`.
    pub bsr_by_vrf: BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)>,
    /// Observability statistics.
    pub stats: MulticastStats,
}

impl MulticastDataplane {
    /// Returns an empty [`MulticastDataplane`] with zero allocations.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns `true` if no multicast tables were populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mbgp_ribs.is_empty()
            && self.rp_tables.is_empty()
            && self.msdp_sa_caches.is_empty()
            && self.mfibs.is_empty()
            && self.mvpn.is_empty()
            && self.mpls_multicast.is_empty()
            && self.bier.is_empty()
    }
}

/// Fast `O(N)` check returning `true` if any device in `snapshot` configures multicast.
#[must_use]
pub fn snapshot_has_multicast(snapshot: &NetworkSnapshot) -> bool {
    snapshot
        .devices()
        .values()
        .any(|d| d.neutral.multicast().is_some_and(|m| !m.is_empty()))
}

/// Converges the complete multicast control-plane and dataplane for `snapshot`.
///
/// Short-circuits in `O(N)` with zero allocations on unicast-only snapshots.
#[must_use]
pub fn compute_multicast_dataplane(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
) -> MulticastDataplane {
    if !snapshot_has_multicast(snapshot) {
        return MulticastDataplane::empty();
    }

    // Step 1: SAFI 2 MBGP convergence.
    let mbgp_ribs = converge_mbgp_safi2(snapshot, topology);

    // Step 2: RP Discovery (Static / BSR / Auto-RP / Embedded-RP) & Anycast-RP / MSDP SA convergence.
    let (rp_tables, msdp_sa_caches, bsr_by_vrf) =
        converge_rp_and_msdp(snapshot, topology, packed_ribs, route_arena, &mbgp_ribs);

    // Step 3: Native MFIB synthesis (RPT (*,G) + SPT (S,G) + MSDP SA + L2 IGMP snooping).
    let mut mfibs = synthesize_mfibs_with_sa(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        &mbgp_ribs,
        &bsr_by_vrf,
        &msdp_sa_caches,
    );

    // Step 4: BGP NG-MVPN (RFC 6513/6514 Types 1-7), Draft-Rosen GRE MDT & EVPN Type-6 SMET / OISM.
    let mvpn = converge_mvpn_and_evpn_smet_with_ribs(
        snapshot,
        packed_ribs,
        route_arena,
        &bsr_by_vrf,
        &mut mfibs,
    );

    // Step 5: MPLS Multicast Underlay (MLFIB for mLDP / RSVP-TE P2MP / Tree-SID) + Stateless BIER BIFT.
    let mpls_multicast = compute_mpls_multicast(snapshot, topology, &mvpn.pmsi_bindings);
    let bier = compute_bier_dataplane(snapshot, topology);

    let mfib_entries = mfibs.values().map(Vec::len).sum();
    let mvpn_routes = mvpn.routes.len();
    let mlfib_branches = mpls_multicast.total_branches();
    let bier_bift_entries = bier.total_bift_entries();
    let stats = MulticastStats {
        mfib_entries,
        mvpn_routes,
        mlfib_branches,
        bier_bift_entries,
    };

    MulticastDataplane {
        mbgp_ribs,
        rp_tables,
        msdp_sa_caches,
        mfibs,
        mvpn,
        mpls_multicast,
        bier,
        bsr_by_vrf,
        stats,
    }
}

pub(crate) const fn prefix_len(p: IpPrefix) -> u8 {
    match p {
        IpPrefix::V4(v4) => v4.prefix_len(),
        IpPrefix::V6(v6) => v6.prefix_len(),
    }
}

pub(crate) fn ip_in_prefix(ip: IpAddr, prefix: IpPrefix) -> bool {
    match (ip, prefix) {
        (IpAddr::V4(v4), IpPrefix::V4(p4)) => {
            let plen = p4.prefix_len();
            plen == 0 || {
                let mask = u32::MAX << (32 - u32::from(plen));
                (u32::from(v4) & mask) == (u32::from(p4.addr()) & mask)
            }
        }
        (IpAddr::V6(v6), IpPrefix::V6(p6)) => {
            let plen = p6.prefix_len();
            plen == 0 || {
                let mask = u128::MAX << (128 - u32::from(plen));
                (u128::from(v6) & mask) == (u128::from(p6.addr()) & mask)
            }
        }
        _ => false,
    }
}

pub(crate) fn fnv1a_ips(ips: &[IpAddr]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &ip in ips {
        let mut feed = |bytes: &[u8]| {
            for &b in bytes {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        };
        match ip {
            IpAddr::V4(v4) => feed(&v4.octets()),
            IpAddr::V6(v6) => feed(&v6.octets()),
        }
    }
    h
}

pub(crate) fn iface_owns_subnet(iface: &NeutralInterface, target: IpAddr) -> bool {
    match target {
        IpAddr::V4(v4) => iface
            .ipv4_addresses()
            .iter()
            .any(|p| ip_in_prefix(IpAddr::V4(v4), IpPrefix::V4(*p))),
        IpAddr::V6(v6) => iface
            .ipv6_addresses()
            .iter()
            .any(|p| ip_in_prefix(IpAddr::V6(v6), IpPrefix::V6(*p))),
    }
}

pub(crate) fn find_iface_for_ip_in_vrf(
    dev_cfg: &NeutralDeviceConfig,
    vrf_key: &str,
    ip: IpAddr,
) -> Option<String> {
    dev_cfg
        .neutral
        .interfaces
        .iter()
        .find_map(|(if_name, iface)| {
            (iface.is_enabled()
                && iface.vrf().unwrap_or(DEFAULT_VRF) == vrf_key
                && iface_owns_subnet(iface, ip))
            .then(|| if_name.clone())
        })
}

pub(crate) fn best_unicast_ad_metric_to_ip(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    node: &str,
    vrf: &str,
    target_ip: IpAddr,
    max_ad: Option<u8>,
) -> Option<(u8, u32)> {
    let dev_cfg = snapshot.devices().get(node)?;
    if find_iface_for_ip_in_vrf(dev_cfg, vrf, target_ip).is_some() {
        return Some((0, 0));
    }
    let rib = packed_ribs.get(node)?.get(vrf)?.to_vrf_rib(route_arena);
    let (_, routes) = rib
        .routes()
        .iter()
        .filter(|(pfx, routes)| {
            ip_in_prefix(target_ip, **pfx)
                && max_ad.is_none_or(|cap| routes.iter().any(|r| r.admin_distance < cap))
        })
        .max_by_key(|(pfx, _)| prefix_len(**pfx))?;
    let r = routes.first()?;
    Some((r.admin_distance, r.metric))
}

pub(crate) fn device_owns_ip(dev_cfg: &NeutralDeviceConfig, target: IpAddr) -> bool {
    dev_cfg.neutral.interfaces.values().any(|iface| {
        iface.is_enabled()
            && match target {
                IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
            }
    })
}

pub(crate) fn iface_primary_ip_by_af(
    dev_cfg: &NeutralDeviceConfig,
    iface_name: &str,
    is_v6: bool,
) -> Option<IpAddr> {
    let iface = dev_cfg.neutral.interfaces.get(iface_name)?;
    if is_v6 {
        iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))
    } else {
        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    }
}

pub(crate) fn iface_primary_ip(dev_cfg: &NeutralDeviceConfig, iface_name: &str) -> Option<IpAddr> {
    iface_primary_ip_by_af(dev_cfg, iface_name, false)
        .or_else(|| iface_primary_ip_by_af(dev_cfg, iface_name, true))
}

pub(crate) fn remote_iface_to_peer(
    node: &str,
    iface: &str,
    peer: &str,
    topology: &SynthesizedTopology,
) -> Option<String> {
    find_l3_peer_on_iface(node, iface, topology)
        .into_iter()
        .find(|(n, _)| n == peer)
        .map(|(_, rif)| rif)
}

pub(crate) fn collect_ip_maps(
    snapshot: &NetworkSnapshot,
) -> (BTreeMap<IpAddr, String>, BTreeMap<String, BTreeSet<IpAddr>>) {
    let mut ip_to_node = BTreeMap::new();
    let mut node_ips: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        let entry = node_ips.entry(dev_name.clone()).or_default();
        for iface in dev_cfg.neutral.interfaces.values() {
            for ip in iface
                .ipv4_addresses()
                .iter()
                .map(|p| IpAddr::V4(p.addr()))
                .chain(iface.ipv6_addresses().iter().map(|p| IpAddr::V6(p.addr())))
            {
                ip_to_node.insert(ip, dev_name.clone());
                entry.insert(ip);
            }
        }
    }
    (ip_to_node, node_ips)
}

pub(crate) fn collect_ip_to_node(snapshot: &NetworkSnapshot) -> BTreeMap<IpAddr, String> {
    collect_ip_maps(snapshot).0
}

pub(crate) fn parse_svi_vlan_id(if_name: &str) -> Option<u16> {
    if_name
        .strip_prefix("Vlan")
        .or_else(|| if_name.strip_prefix("vlan"))
        .or_else(|| if_name.strip_prefix("irb."))
        .and_then(|s| s.parse::<u16>().ok())
}

pub(crate) fn bsr_slice<'a>(
    bsr_by_vrf: &'a BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)>,
    vrf: &str,
) -> (&'a [(IpAddr, u8, bool)], u8) {
    bsr_by_vrf
        .get(vrf)
        .map_or((&[], 30), |(c, m)| (c.as_slice(), *m))
}

fn acl_lines_for_af(
    model: &NeutralConfig,
    acl_name: &str,
    is_v6: bool,
) -> Option<Vec<(AclAction, Option<IpPrefix>, Option<IpPrefix>)>> {
    if is_v6 {
        let acl = model.ipv6_acls_or_empty().get(acl_name)?;
        Some(
            acl.lines
                .iter()
                .map(|l| {
                    (
                        l.action,
                        l.src_prefix.map(IpPrefix::V6),
                        l.dst_prefix.map(IpPrefix::V6),
                    )
                })
                .collect(),
        )
    } else {
        let acl = model.ipv4_acls_or_empty().get(acl_name)?;
        Some(
            acl.lines
                .iter()
                .map(|l| {
                    (
                        l.action,
                        l.src_prefix.map(IpPrefix::V4),
                        l.dst_prefix.map(IpPrefix::V4),
                    )
                })
                .collect(),
        )
    }
}

/// Evaluates an IPv4/IPv6 ACL against a single multicast `group` IP.
/// Returns `None` if `acl_name` does not exist; otherwise `Some((permitted, matched_prefix_len))`.
pub(crate) fn acl_eval_group(
    model: &NeutralConfig,
    acl_name: &str,
    group: IpAddr,
) -> Option<(bool, u8)> {
    let lines = acl_lines_for_af(model, acl_name, group.is_ipv6())?;
    let default_plen = if group.is_ipv6() { 8 } else { 4 };
    for (action, src, dst) in lines {
        if dst.is_none_or(|p| ip_in_prefix(group, p)) && src.is_none_or(|p| ip_in_prefix(group, p))
        {
            let plen = dst.or(src).map_or(default_plen, prefix_len);
            return Some((action == AclAction::Permit, plen));
        }
    }
    Some((false, 0))
}

/// Evaluates an IPv4/IPv6 ACL against `(source, group)` (MSDP SA-filter and S-PMSI ACLs).
/// Returns `true` if `acl_name` is missing or AF mismatches.
pub(crate) fn acl_eval_sg(
    model: &NeutralConfig,
    acl_name: &str,
    source: IpAddr,
    group: IpAddr,
) -> bool {
    if source.is_ipv6() != group.is_ipv6() {
        return true;
    }
    let Some(lines) = acl_lines_for_af(model, acl_name, group.is_ipv6()) else {
        return true;
    };
    for (action, src, dst) in lines {
        let matches = if let Some(dp) = dst {
            src.is_none_or(|sp| ip_in_prefix(source, sp)) && ip_in_prefix(group, dp)
        } else if let Some(sp) = src {
            let sp_addr = match sp {
                IpPrefix::V4(v4) => IpAddr::V4(v4.addr()),
                IpPrefix::V6(v6) => IpAddr::V6(v6.addr()),
            };
            ip_in_prefix(
                if is_multicast_ip(sp_addr) {
                    group
                } else {
                    source
                },
                sp,
            )
        } else {
            true
        };
        if matches {
            return action == AclAction::Permit;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_rpf_to_rp_owner(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    start_node: &str,
    vrf: &str,
    rp_ip: IpAddr,
    fallback_any: bool,
) -> Option<String> {
    let mut cur = start_node.to_string();
    let mut visited = BTreeSet::new();
    for _ in 0..16 {
        if !visited.insert(cur.clone()) {
            break;
        }
        if snapshot
            .devices()
            .get(&cur)
            .is_some_and(|d| device_owns_ip(d, rp_ip))
        {
            return Some(cur);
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
            } => cur = next,
            _ => break,
        }
    }
    let mut owners = snapshot
        .devices()
        .iter()
        .filter(|(_, dcfg)| device_owns_ip(dcfg, rp_ip))
        .map(|(name, _)| name.clone());
    let first = owners.next()?;
    if fallback_any || owners.next().is_none() {
        Some(first)
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr};

    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpPrefix, Ipv4Prefix, MulticastActiveSource,
        MulticastGroupJoin, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf,
        StaticRoute, StaticRouteNextHop, StaticRpEntry,
    };
    use hier_config_topology::NetworkSnapshot;

    pub(crate) fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    pub(crate) fn p4(a: u8, b: u8, c: u8, d: u8, plen: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), plen).expect("valid")
    }

    pub(crate) fn iface(name: &str, ip: Ipv4Prefix) -> NeutralInterface {
        let mut i = NeutralInterface::new(name);
        i.l3_mut().ipv4_addresses.push(ip);
        i
    }

    pub(crate) fn vrf_iface(name: &str, ip: Ipv4Prefix, vrf: &str) -> NeutralInterface {
        let mut i = iface(name, ip);
        i.l3_mut().vrf = Some(vrf.into());
        i
    }

    pub(crate) fn node(name: &str, ifaces: &[(&str, Ipv4Prefix)]) -> NeutralConfig {
        let mut n = NeutralConfig::new();
        n.system.hostname = Some(name.into());
        for &(ifn, ip) in ifaces {
            n.interfaces.insert(ifn.into(), iface(ifn, ip));
        }
        n
    }

    pub(crate) fn static_route(
        vrf: &str,
        prefix: Ipv4Prefix,
        next_hop: StaticRouteNextHop,
        ad: u8,
    ) -> StaticRoute {
        let mut r = StaticRoute::new(IpPrefix::V4(prefix), next_hop);
        r.vrf = vrf.into();
        r.admin_distance = Some(ad);
        r
    }

    pub(crate) fn vrf(name: &str, rd: Option<&str>, rt: Option<&str>) -> NeutralVrf {
        let rts: BTreeSet<String> = rt.into_iter().map(String::from).collect();
        NeutralVrf {
            name: name.into(),
            route_distinguisher: rd.map(String::from),
            import_route_targets: rts.clone(),
            export_route_targets: rts,
            ..NeutralVrf::default()
        }
    }

    pub(crate) fn static_rp(rp_addr: IpAddr) -> StaticRpEntry {
        StaticRpEntry {
            rp_addr,
            group_acl: None,
            group_prefixes: vec![],
            bidir: false,
            override_dynamic: false,
        }
    }

    pub(crate) fn active_src(
        source: IpAddr,
        group: IpAddr,
        ingress_iface: Option<&str>,
        rate_kbps: Option<u64>,
    ) -> MulticastActiveSource {
        MulticastActiveSource {
            source,
            group,
            ingress_iface: ingress_iface.map(String::from),
            rate_kbps,
        }
    }

    pub(crate) fn join(group: IpAddr) -> MulticastGroupJoin {
        MulticastGroupJoin {
            group,
            source: None,
        }
    }

    pub(crate) fn acl_v4(name: &str, lines: &[(AclAction, Option<Ipv4Prefix>)]) -> IpAccessList {
        IpAccessList {
            name: name.into(),
            lines: lines
                .iter()
                .map(|&(action, src)| {
                    let mut l = AclLine::new(action);
                    l.src_prefix = src;
                    l
                })
                .collect(),
        }
    }

    pub(crate) fn snap(
        devices: impl IntoIterator<Item = (&'static str, NeutralConfig)>,
    ) -> NetworkSnapshot {
        let mut s = NetworkSnapshot::new();
        s.insert_devices(
            devices
                .into_iter()
                .map(|(n, cfg)| (n.into(), NeutralDeviceConfig::from_model(cfg))),
        );
        s
    }

    pub(crate) struct TestDataplane {
        snapshot: NetworkSnapshot,
        topology: hier_config_topology::SynthesizedTopology,
        packed_ribs: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, crate::route_arena::PackedVrfRib>,
        >,
        route_arena: crate::route_arena::RouteArena,
        multicast: super::MulticastDataplane,
    }

    impl TestDataplane {
        pub(crate) fn from_snapshot(snapshot: &NetworkSnapshot) -> Self {
            let topology = snapshot.synthesize();
            let cp = crate::control_plane::converge_control_plane_with_tracks(
                snapshot,
                &topology,
                crate::control_plane::MAX_CONTROL_PLANE_ITERATIONS,
                &crate::rib::TrackEvaluator::new(),
            );
            let multicast = super::compute_multicast_dataplane(
                snapshot,
                &topology,
                &cp.packed_ribs,
                &cp.route_arena,
            );
            Self {
                snapshot: snapshot.clone(),
                topology,
                packed_ribs: cp.packed_ribs,
                route_arena: cp.route_arena,
                multicast,
            }
        }

        pub(crate) fn snapshot(&self) -> &NetworkSnapshot {
            &self.snapshot
        }

        pub(crate) fn topology(&self) -> &hier_config_topology::SynthesizedTopology {
            &self.topology
        }

        pub(crate) fn packed_ribs(
            &self,
        ) -> &std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, crate::route_arena::PackedVrfRib>,
        > {
            &self.packed_ribs
        }

        pub(crate) fn route_arena(&self) -> &crate::route_arena::RouteArena {
            &self.route_arena
        }

        pub(crate) fn multicast(&self) -> &super::MulticastDataplane {
            &self.multicast
        }

        pub(crate) fn trace_multicast(
            &self,
            start_node: &str,
            vrf: &str,
            source: IpAddr,
            group: IpAddr,
            phase: super::MulticastPhase,
        ) -> super::ReplicationDag {
            super::trace_multicast(
                &self.snapshot,
                &self.topology,
                &self.packed_ribs,
                &self.route_arena,
                &self.multicast,
                start_node,
                vrf,
                source,
                group,
                phase,
                crate::linux_tc::DEFAULT_PACKET_TTL,
            )
        }
    }
}
