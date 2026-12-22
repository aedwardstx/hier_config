//! LDP (RFC 5036) session convergence, deterministic FEC label allocation,
//! Penultimate Hop Popping (PHP / Explicit-Null), and LDP-IGP sync blackhole detection.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{IpPrefix, Ipv4Prefix};
use hier_config_topology::NetworkSnapshot;

use super::cspf::TrafficEngineeringDb;
use super::flex_algo::FlexAlgoTables;
use super::lfib::{
    FtnEntry, LdpBlackhole, LfibEntry, MPLS_EXPLICIT_NULL_V4, MplsFtn, MplsLfib, MplsProtocol,
    NhlfeAction,
};

/// Default base label for deterministic local LDP label allocation when no `label_range` is configured.
const DEFAULT_LDP_LABEL_BASE: u32 = 100_000;

/// Active link-LDP adjacency between two routers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LdpSession {
    /// Local router hostname.
    pub local_node: String,
    /// Local LDP-enabled interface.
    pub local_iface: String,
    /// Remote router hostname.
    pub remote_node: String,
    /// Remote LDP-enabled interface.
    pub remote_iface: String,
}

fn device_has_ldp(dev: &hier_config_ir::NeutralConfig) -> bool {
    dev.mpls()
        .and_then(|m| m.ldp.as_ref())
        .is_some_and(|l| l.enabled)
        || dev
            .interfaces
            .values()
            .any(|i| i.mpls().and_then(|m| m.ldp_enabled).unwrap_or(false))
}

/// Computes active link-LDP sessions, deterministic per-router FEC label bindings,
/// LDP LFIB/FTN entries, and detects LDP blackholes on non-LDP IGP transit links.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn compute_ldp_tables(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
    blackholes: &mut Vec<LdpBlackhole>,
) -> Vec<LdpSession> {
    compute_ldp_tables_with_filters(
        snapshot,
        ted,
        flex_algo,
        &BTreeSet::new(),
        lfibs,
        ftns,
        blackholes,
    )
}

/// Like [`compute_ldp_tables`], additionally pruning any link-LDP session in `blocked_sessions`
/// (`(local_node, local_iface, remote_node)`) obstructed by `UDP/646` hello ACLs, `TCP/646`
/// transport session drops, or LDP MD5 authentication mismatch.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn compute_ldp_tables_with_filters(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    blocked_sessions: &BTreeSet<(String, String, String)>,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
    blackholes: &mut Vec<LdpBlackhole>,
) -> Vec<LdpSession> {
    // 1. Identify LDP-enabled routers and active link-LDP sessions (both ends must have LDP enabled).
    let mut active_sessions: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut sessions = Vec::new();
    for (node, links) in &ted.links_by_node {
        for link in links {
            if !link.ldp_enabled {
                continue;
            }
            if blocked_sessions.contains(&(node.clone(), link.from_iface.clone(), link.to.clone()))
                || blocked_sessions.contains(&(
                    link.to.clone(),
                    link.to_iface.clone(),
                    node.clone(),
                ))
            {
                continue;
            }
            let reverse_ldp = ted.links_by_node.get(&link.to).is_some_and(|rev| {
                rev.iter()
                    .any(|r| r.from_iface == link.to_iface && r.to == *node && r.ldp_enabled)
            });
            if reverse_ldp {
                active_sessions.insert((node.clone(), link.from_iface.clone(), link.to.clone()));
                sessions.push(LdpSession {
                    local_node: node.clone(),
                    local_iface: link.from_iface.clone(),
                    remote_node: link.to.clone(),
                    remote_iface: link.to_iface.clone(),
                });
            }
        }
    }

    // 2. Collect loopback /32 FECs for all LDP-enabled routers.
    let mut router_fecs: Vec<(String, IpPrefix, bool)> = Vec::new();
    for (hostname, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        if !device_has_ldp(dev) {
            continue;
        }
        let explicit_null = dev
            .mpls()
            .and_then(|m| m.ldp.as_ref())
            .is_some_and(|l| l.explicit_null);
        if let Some(IpAddr::V4(rid)) = ted.node_router_id.get(hostname).copied()
            && let Ok(v4) = Ipv4Prefix::new(rid, 32)
        {
            let pfx = IpPrefix::V4(v4);
            router_fecs.push((hostname.clone(), pfx, explicit_null));
        }
    }
    router_fecs.sort_by(|a, b| a.0.cmp(&b.0));

    // 3. Assign deterministic local LDP labels per (router, fec_prefix).
    let mut local_labels: BTreeMap<(String, IpPrefix), u32> = BTreeMap::new();
    for (hostname, dev_cfg) in snapshot.devices() {
        let base = dev_cfg
            .neutral
            .mpls()
            .and_then(|m| m.ldp.as_ref())
            .and_then(|l| l.label_range.map(|r| r.start))
            .unwrap_or(DEFAULT_LDP_LABEL_BASE);
        let mut next_label = base;
        for (fec_owner, pfx, _exp_null) in &router_fecs {
            if fec_owner == hostname {
                continue;
            }
            local_labels.insert((hostname.clone(), *pfx), next_label);
            next_label = next_label.saturating_add(1);
        }
    }

    // 4. Populate LDP LFIB & FTN along Algo-0 IGP shortest paths.
    for (hostname, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        if !device_has_ldp(dev) {
            continue;
        }
        let lfib = lfibs.entry(hostname.clone()).or_default();
        let ftn = ftns.entry(hostname.clone()).or_default();

        for (fec_owner, pfx, owner_explicit_null) in &router_fecs {
            if fec_owner == hostname {
                continue;
            }
            let Some(spf) = flex_algo.lookup(0, hostname, fec_owner) else {
                continue;
            };
            let Some(&in_label) = local_labels.get(&(hostname.clone(), *pfx)) else {
                continue;
            };

            let mut lfib_actions = Vec::new();
            let mut ftn_actions = Vec::new();
            for nh in &spf.next_hops {
                let session_up = active_sessions.contains(&(
                    hostname.clone(),
                    nh.egress_iface.clone(),
                    nh.next_hop_node.clone(),
                ));
                if !session_up {
                    let sync_enabled = dev
                        .interfaces
                        .get(&nh.egress_iface)
                        .and_then(|i| i.mpls())
                        .is_some_and(|m| m.ldp_igp_sync);
                    if !sync_enabled {
                        blackholes.push(LdpBlackhole {
                            device: hostname.clone(),
                            prefix: *pfx,
                            missing_ldp_iface: nh.egress_iface.clone(),
                            next_hop_node: nh.next_hop_node.clone(),
                        });
                    }
                    continue;
                }

                let out_label = if nh.next_hop_node == *fec_owner {
                    if *owner_explicit_null {
                        Some(MPLS_EXPLICIT_NULL_V4)
                    } else {
                        lfib_actions.push(NhlfeAction::pop_to(nh));
                        None
                    }
                } else {
                    local_labels.get(&(nh.next_hop_node.clone(), *pfx)).copied()
                };
                if let Some(lbl) = out_label {
                    lfib_actions.push(NhlfeAction::swap_to(lbl, nh));
                    ftn_actions.push(NhlfeAction::push_to(vec![lbl], nh));
                }
            }

            if !lfib_actions.is_empty() {
                lfib.insert(LfibEntry::new(
                    in_label,
                    format!("{pfx} (ldp)"),
                    MplsProtocol::Ldp,
                    0,
                    lfib_actions,
                ));
            }
            if !ftn_actions.is_empty() {
                ftn.upsert(FtnEntry::default_vrf(
                    *pfx,
                    MplsProtocol::Ldp,
                    None,
                    ftn_actions,
                ));
            }
        }
    }

    sessions
}
