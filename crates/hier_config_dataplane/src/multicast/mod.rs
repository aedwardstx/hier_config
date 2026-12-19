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

use std::collections::BTreeMap;

use hier_config_ir::IpPrefix;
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
pub use trace::{MulticastDisposition, ReplicationDag, ReplicationHop, trace_multicast};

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
    pub bsr_by_vrf: BTreeMap<String, (Vec<(std::net::IpAddr, u8, bool)>, u8)>,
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
