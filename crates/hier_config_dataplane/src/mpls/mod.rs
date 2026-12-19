//! MPLS label-stack forwarding, Traffic Engineering Database (TED), CSPF, RFC 9350
//! Flex-Algorithm, LDP, SR-MPLS, RSVP-TE, SR-TE/ODN, and RFC 9855 TI-LFA engine.

pub mod bier;
pub mod cspf;
pub mod flex_algo;
pub mod ldp;
pub mod lfib;
pub mod multicast;
pub mod sr_mpls;
pub mod ti_lfa;

use std::collections::BTreeMap;

use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::isis::IsisAdjacency;

pub use bier::{
    BierBiftEntry, BierBitString, BierBslMismatch, BierCollision, BierDataplane,
    compute_bier_dataplane,
};
pub use cspf::{
    CspfFailureReason, CspfHop, CspfPath, CspfRequest, TedLink, TrafficEngineeringDb, solve_cspf,
};
pub use flex_algo::{ElectedFad, FlexAlgoNextHop, FlexAlgoSpfEntry, FlexAlgoTables};
pub use ldp::{LdpSession, compute_ldp_tables};
pub use lfib::{
    FrRerouteEntry, FtnEntry, LdpBlackhole, LfibEntry, MPLS_EXPLICIT_NULL_V4,
    MPLS_EXPLICIT_NULL_V6, MPLS_IMPLICIT_NULL, MplsDataplane, MplsFtn, MplsLabelEntry, MplsLfib,
    MplsProtocol, NhlfeAction, ResolvedTeTunnel, TeTunnelStatus, TiLfaProtectionType,
};
pub use multicast::{
    MldpTree, MlfibEntry, MplsMulticastDataplane, MplsMulticastLabelAction, MplsMulticastProtocol,
    MplsReplicationBranch, RsvpP2mpResolvedTree, compute_mpls_multicast,
};
pub use sr_mpls::{
    DYNAMIC_ADJ_SID_BASE, PrefixSidRecord, ResolvedAdjSid, SrDomainIndex, compress_path_to_sids,
    compute_sr_mpls_tables, compute_te_tunnels,
};
pub use ti_lfa::{TiLfaSid, compute_ti_lfa_backups};

/// Returns `true` if any device in `snapshot` configures MPLS, LDP, RSVP-TE, SR-MPLS, or TI-LFA.
/// Fast `O(N)` check ensuring zero overhead on non-MPLS snapshots.
#[must_use]
pub fn snapshot_has_mpls(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|dev_cfg| {
        let dev = &dev_cfg.neutral;
        if dev.mpls().is_some() {
            return true;
        }
        if dev
            .routing
            .isis_processes
            .iter()
            .any(|p| p.sr_mpls_enabled || !p.flex_algos.is_empty() || p.ti_lfa.is_some())
        {
            return true;
        }
        if dev
            .routing
            .ospf_processes
            .iter()
            .any(|p| p.sr_mpls_enabled || p.ti_lfa.is_some())
        {
            return true;
        }
        dev.interfaces.values().any(|i| {
            i.mpls().is_some()
                || i.isis().is_some_and(|ic| {
                    !ic.prefix_sids.is_empty() || ic.frr_ti_lfa || ic.ti_lfa.is_some()
                })
        })
    })
}

/// Computes the complete converged [`MplsDataplane`] for `snapshot`:
/// TED → RFC 9350 Flex-Algo → LDP → SR-MPLS (next-hop SRGB) → RSVP-TE / SR-TE / ODN → RFC 9855 TI-LFA.
///
/// Returns [`MplsDataplane::empty()`] in `O(N)` without allocating tables when no device configures MPLS.
#[must_use]
pub fn compute_mpls_dataplane(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    isis_adjacencies: &[IsisAdjacency],
) -> MplsDataplane {
    if !snapshot_has_mpls(snapshot) {
        return MplsDataplane::empty();
    }

    let mut ted = TrafficEngineeringDb::from_snapshot(snapshot, topology, isis_adjacencies);
    let flex_algo = FlexAlgoTables::compute(snapshot, &ted);
    let sr_idx = SrDomainIndex::build(snapshot, &ted);

    let mut lfibs: BTreeMap<String, MplsLfib> = BTreeMap::new();
    let mut ftns: BTreeMap<String, MplsFtn> = BTreeMap::new();
    let mut ldp_blackholes = Vec::new();

    // 1. LDP tables (and LDP blackhole detection).
    let _ldp_sessions = compute_ldp_tables(
        snapshot,
        &ted,
        &flex_algo,
        &mut lfibs,
        &mut ftns,
        &mut ldp_blackholes,
    );

    // 2. SR-MPLS Prefix-SID & Adj-SID tables (respecting `sr-prefer` over LDP).
    compute_sr_mpls_tables(snapshot, &sr_idx, &flex_algo, &mut lfibs, &mut ftns);

    // 3. RSVP-TE tunnels, SR-TE policies, Binding-SIDs, and ODN templates.
    let te_tunnels = compute_te_tunnels(snapshot, &mut ted, &sr_idx, &mut lfibs, &mut ftns);

    // 4. RFC 9855 TI-LFA backups + frozen pre-convergence loop-freedom verification.
    compute_ti_lfa_backups(snapshot, &ted, &flex_algo, &sr_idx, &mut lfibs, &mut ftns);

    MplsDataplane {
        is_active: true,
        ted,
        flex_algo,
        lfibs,
        ftns,
        te_tunnels,
        ldp_blackholes,
        node_srgbs: sr_idx.node_srgbs,
    }
}
