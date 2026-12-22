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
pub use ldp::{LdpSession, compute_ldp_tables, compute_ldp_tables_with_filters};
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
    compute_mpls_dataplane_with_filters(
        snapshot,
        topology,
        isis_adjacencies,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
    )
}

/// Computes the converged [`MplsDataplane`] while pruning obstructed link-LDP sessions
/// (`blocked_ldp_sessions`) and RSVP-blocked links (`blocked_rsvp_links`).
#[must_use]
pub fn compute_mpls_dataplane_with_filters(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    isis_adjacencies: &[IsisAdjacency],
    blocked_ldp_sessions: &std::collections::BTreeSet<(String, String, String)>,
    blocked_rsvp_links: &std::collections::BTreeSet<(String, String, String)>,
) -> MplsDataplane {
    if !snapshot_has_mpls(snapshot) {
        return MplsDataplane::empty();
    }

    let mut ted = TrafficEngineeringDb::from_snapshot(snapshot, topology, isis_adjacencies);
    if !blocked_rsvp_links.is_empty() {
        for (node, links) in &mut ted.links_by_node {
            for link in links {
                if blocked_rsvp_links.contains(&(
                    node.clone(),
                    link.from_iface.clone(),
                    link.to.clone(),
                )) || blocked_rsvp_links.contains(&(
                    link.to.clone(),
                    link.to_iface.clone(),
                    node.clone(),
                )) {
                    link.rsvp_enabled = false;
                }
            }
        }
    }
    let flex_algo = FlexAlgoTables::compute(snapshot, &ted);
    let sr_idx = SrDomainIndex::build(snapshot, &ted);

    let mut lfibs: BTreeMap<String, MplsLfib> = BTreeMap::new();
    let mut ftns: BTreeMap<String, MplsFtn> = BTreeMap::new();
    let mut ldp_blackholes = Vec::new();

    // 1. LDP tables (and LDP blackhole detection).
    let _ldp_sessions = compute_ldp_tables_with_filters(
        snapshot,
        &ted,
        &flex_algo,
        blocked_ldp_sessions,
        &mut lfibs,
        &mut ftns,
        &mut ldp_blackholes,
    );

    // 2. SR-MPLS Prefix-SID & Adj-SID tables (respecting `sr-prefer` over LDP).
    compute_sr_mpls_tables(snapshot, &sr_idx, &flex_algo, &mut lfibs, &mut ftns);

    // 3. RSVP-TE tunnels, SR-TE policies, Binding-SIDs, and ODN templates.
    let te_tunnels = sr_mpls::compute_te_tunnels_with_flex_algo(
        snapshot,
        &mut ted,
        Some(&flex_algo),
        &sr_idx,
        &mut lfibs,
        &mut ftns,
    );

    // 4. Static MPLS LSPs (`MplsConfig::static_lsps`) -> `MplsProtocol::Static` FTN & LFIB.
    compute_static_lsps(snapshot, &ted, &mut lfibs, &mut ftns);

    // 5. RFC 9855 TI-LFA backups + frozen pre-convergence loop-freedom verification.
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

/// Compiles `MplsConfig::static_lsps` into `MplsProtocol::Static` FTN and LFIB entries.
fn compute_static_lsps(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) {
    for (hostname, dev_cfg) in snapshot.devices() {
        let Some(mpls) = dev_cfg.neutral.mpls() else {
            continue;
        };
        if mpls.static_lsps.is_empty() {
            continue;
        }
        let links = ted.links_by_node.get(hostname);
        for lsp in &mpls.static_lsps {
            let matched_link = links.and_then(|ls| {
                ls.iter()
                    .find(|l| {
                        l.from_iface == lsp.egress_interface
                            && (lsp.next_hop_ip.is_none() || l.to_ip == lsp.next_hop_ip)
                    })
                    .or_else(|| ls.iter().find(|l| l.from_iface == lsp.egress_interface))
            });
            let next_hop_ip = lsp
                .next_hop_ip
                .or_else(|| matched_link.and_then(|l| l.to_ip));
            let next_hop_node = matched_link
                .map(|l| l.to.clone())
                .or_else(|| next_hop_ip.and_then(|ip| ted.resolve_node(ip).map(str::to_string)));

            if let Some(fec) = lsp.fec {
                let action = if lsp.out_labels.is_empty() {
                    NhlfeAction::PopForward {
                        egress_iface: lsp.egress_interface.clone(),
                        next_hop_ip,
                        next_hop_node: next_hop_node.clone(),
                    }
                } else {
                    NhlfeAction::Push {
                        labels: lsp.out_labels.clone(),
                        egress_iface: lsp.egress_interface.clone(),
                        next_hop_ip,
                        next_hop_node: next_hop_node.clone(),
                    }
                };
                ftns.entry(hostname.clone())
                    .or_default()
                    .upsert(FtnEntry::default_vrf(
                        fec,
                        MplsProtocol::Static,
                        None,
                        vec![action],
                    ));
            }

            if let Some(in_label) = lsp.in_label {
                let action = match lsp.out_labels.as_slice() {
                    [] if lsp.egress_interface.is_empty() => NhlfeAction::PopAndLookup {
                        vrf: "default".to_string(),
                    },
                    [] => NhlfeAction::PopForward {
                        egress_iface: lsp.egress_interface.clone(),
                        next_hop_ip,
                        next_hop_node,
                    },
                    [out_label] => NhlfeAction::Swap {
                        out_label: *out_label,
                        egress_iface: lsp.egress_interface.clone(),
                        next_hop_ip,
                        next_hop_node,
                    },
                    many => NhlfeAction::SwapAndPush {
                        swap_label: many[many.len() - 1],
                        push_labels: many[..many.len() - 1].to_vec(),
                        egress_iface: lsp.egress_interface.clone(),
                        next_hop_ip,
                        next_hop_node,
                    },
                };
                let fec_desc = lsp.fec.map_or_else(
                    || format!("Static LSP {in_label}"),
                    |p| format!("{p} (static)"),
                );
                lfibs
                    .entry(hostname.clone())
                    .or_default()
                    .insert(LfibEntry::new(
                        in_label,
                        fec_desc,
                        MplsProtocol::Static,
                        0,
                        vec![action],
                    ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        IpPrefix, Ipv4Prefix, MplsConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        StaticMplsLsp,
    };
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn static_lsps_compile_into_static_ftn_and_lfib_entries() {
        let mut snap = NetworkSnapshot::new();

        let mk_dev = |name: &str, ifn: &str, ip: [u8; 4], lsps: Vec<StaticMplsLsp>| {
            let mut cfg = NeutralConfig::new();
            cfg.system.hostname = Some(name.into());
            let mut iface = NeutralInterface::new(ifn);
            iface
                .l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(Ipv4Addr::from(ip), 30).expect("valid /30"));
            cfg.interfaces.insert(ifn.into(), iface);
            *cfg.mpls_mut() = MplsConfig {
                static_lsps: lsps,
                ..MplsConfig::default()
            };
            (name.to_string(), NeutralDeviceConfig::from_model(cfg))
        };

        let fec = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("valid"));
        snap.insert_devices([
            mk_dev(
                "R1",
                "eth0",
                [10, 0, 12, 1],
                vec![
                    StaticMplsLsp {
                        fec: Some(fec),
                        in_label: None,
                        out_labels: vec![500],
                        egress_interface: "eth0".into(),
                        next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
                    },
                    StaticMplsLsp {
                        fec: None,
                        in_label: Some(501),
                        out_labels: vec![700, 701],
                        egress_interface: "eth0".into(),
                        next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
                    },
                ],
            ),
            mk_dev(
                "R2",
                "eth0",
                [10, 0, 12, 2],
                vec![
                    StaticMplsLsp {
                        fec: None,
                        in_label: Some(500),
                        out_labels: vec![600],
                        egress_interface: "eth0".into(),
                        next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
                    },
                    StaticMplsLsp {
                        fec: None,
                        in_label: Some(600),
                        out_labels: Vec::new(),
                        egress_interface: "eth0".into(),
                        next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
                    },
                ],
            ),
        ]);

        let topo = snap.synthesize();
        let dp = compute_mpls_dataplane(&snap, &topo, &[]);

        let r1_ftn = dp
            .lookup_ftn(
                "R1",
                "default",
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
                None,
            )
            .expect("R1 static FTN");
        assert_eq!(r1_ftn.protocol, MplsProtocol::Static);
        assert!(matches!(
            &r1_ftn.primary[0],
            NhlfeAction::Push { labels, egress_iface, next_hop_node, .. }
            if labels == &vec![500] && egress_iface == "eth0" && next_hop_node.as_deref() == Some("R2")
        ));

        let r1_lfib = dp
            .lookup_lfib("R1", 501)
            .expect("R1 static SwapAndPush LFIB");
        assert_eq!(r1_lfib.protocol, MplsProtocol::Static);
        assert!(matches!(
            &r1_lfib.primary[0],
            NhlfeAction::SwapAndPush { swap_label: 701, push_labels, .. }
            if push_labels == &vec![700]
        ));

        let r2_swap = dp.lookup_lfib("R2", 500).expect("R2 static Swap LFIB");
        assert_eq!(r2_swap.protocol, MplsProtocol::Static);
        assert!(matches!(
            &r2_swap.primary[0],
            NhlfeAction::Swap { out_label: 600, .. }
        ));

        let r2_pop = dp
            .lookup_lfib("R2", 600)
            .expect("R2 static PopForward LFIB");
        assert_eq!(r2_pop.protocol, MplsProtocol::Static);
        assert!(matches!(&r2_pop.primary[0], NhlfeAction::PopForward { .. }));
    }
}
