#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::collapsible_if,
    clippy::unnecessary_map_or
)]
//! Deterministic `1-to-N` multicast replication tree (`ReplicationDag`) tracer
//! supporting both pre-switchover (`RPT`/`I-PMSI`) and post-switchover (`SPT`/`S-PMSI`)
//! phases, RPF validation (toward `S` on SPT and `RP` on RPT/Bidir), boundary ACLs
//! (IPv4 & IPv6), TTL thresholds, hop-by-hop MPLS `MLFIB` (`mLDP`/`MoFRR`/`RSVP-P2MP`/`Tree-SID`)
//! and stateless `BIER BIFT` (`F-BM` mask clearing) core replication, and cycle detection.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{AclAction, BitStringLength, DEFAULT_VRF, PmsiTunnelSpec};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::mpls::{MlfibEntry, MplsMulticastLabelAction};
use crate::multicast::MulticastDataplane;
use crate::multicast::mfib::{
    MfibEntry, MulticastPhase, OutgoingTarget, find_rp_owner_node, is_group_in_ssm_range,
    should_switch_to_spt, walk_pim_join_upstream,
};
use crate::multicast::rp_msdp::resolve_rp_for_group;
use crate::multicast::rpf::{RpfOutcome, find_l3_peer_on_iface, resolve_rpf};
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Per-branch / leaf outcome of a multicast replication trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MulticastDisposition {
    /// Replicated onward to one or more downstream hops.
    Replicated,
    /// Delivered to a local IGMP/MLD receiver interface.
    DeliveredToReceiver,
    /// Delivered via L2 IGMP/MLD snooping pruned ports.
    DeliveredViaL2Snooping,
    /// Dropped due to Reverse Path Forwarding (`RPF`) failure.
    RpfFailure,
    /// Dropped because RPF interface lacks PIM (`unicast-vs-PIM blackhole`).
    NoPimOnInterface,
    /// Blocked by an interface `ip multicast boundary <acl>`.
    BoundaryAclDenied,
    /// Blocked by interface `ip multicast ttl-threshold`.
    TtlThresholdExceeded,
    /// No downstream receivers or OIFs (`pruned`).
    NoReceiversPruned,
    /// No RP resolved or RP unreachable for ASM group.
    RpUnreachable,
    /// Multicast forwarding loop detected on branch.
    LoopDetected,
    /// MPLS P2MP `MLFIB` label blackhole.
    MplsLabelBlackhole,
    /// BIER `BFR-ID` unknown, colliding, or `BSL` mismatch.
    BierBfrUnknown,
}

impl MulticastDisposition {
    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replicated => "replicated",
            Self::DeliveredToReceiver => "delivered_to_receiver",
            Self::DeliveredViaL2Snooping => "delivered_via_l2_snooping",
            Self::RpfFailure => "rpf_failure",
            Self::NoPimOnInterface => "no_pim_on_interface",
            Self::BoundaryAclDenied => "boundary_acl_denied",
            Self::TtlThresholdExceeded => "ttl_threshold_exceeded",
            Self::NoReceiversPruned => "no_receivers_pruned",
            Self::RpUnreachable => "rp_unreachable",
            Self::LoopDetected => "loop_detected",
            Self::MplsLabelBlackhole => "mpls_label_blackhole",
            Self::BierBfrUnknown => "bier_bfr_unknown",
        }
    }

    /// Returns `true` if this disposition represents successful delivery.
    #[must_use]
    pub const fn is_delivered(self) -> bool {
        matches!(
            self,
            Self::DeliveredToReceiver | Self::DeliveredViaL2Snooping
        )
    }
}

/// Single hop in a `1-to-N` [`ReplicationDag`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationHop {
    /// Device name.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// Incoming interface or tunnel label.
    pub in_iface: String,
    /// RPF verification status (`ok`, `directly_connected`, `no_pim_on_rpf_interface`, `no_rpf_route`, `rpf_mismatch`, `tunnel_ok`).
    pub rpf_status: String,
    /// Outgoing interfaces / receivers / tunnels replicated to from this hop.
    pub out_ifaces: Vec<String>,
    /// Active encapsulation stack at this hop (e.g. `native_ip`, `MPLS[mLDP:24001]`, `BIER[sd=0,bsl=256]`, `VXLAN[vni=10010]`).
    pub encap_stack: String,
    /// Disposition of this hop.
    pub disposition: MulticastDisposition,
    /// Human-readable detail or failure diagnostic.
    pub detail: String,
}

/// Complete `1-to-N` multicast replication tree returned by `trace_multicast()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationDag {
    /// Multicast source IP.
    pub source: IpAddr,
    /// Multicast group IP.
    pub group: IpAddr,
    /// VRF name.
    pub vrf: String,
    /// Evaluated phase (`SharedTree` or `ShortestPathTree`).
    pub phase: MulticastPhase,
    /// Root (source-attached) device name.
    pub root_node: String,
    /// Ordered list of replication hops across all branches.
    pub hops: Vec<ReplicationHop>,
    /// List of `(node, iface_or_ports)` where traffic was delivered to receivers.
    pub delivered_receivers: Vec<(String, String)>,
    /// Diagnostic failure reasons collected from any failed/pruned branches.
    pub failure_reasons: Vec<String>,
}

/// Builds query-time `(source, group)` SPT overlay entries when `active_sources` was not
/// pre-declared in CLI configuration, walking upstream from existing ASM `(*,G)` receivers.
#[allow(clippy::too_many_arguments)]
fn build_dynamic_spt_overlay(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mcast_dp: &MulticastDataplane,
    vrf_key: &str,
    source: IpAddr,
    group: IpAddr,
) -> BTreeMap<(String, String), Vec<MfibEntry>> {
    let mut table: BTreeMap<(String, String, Option<IpAddr>, IpAddr, MulticastPhase), MfibEntry> =
        BTreeMap::new();
    for ((node_name, entry_vrf), entries) in &mcast_dp.mfibs {
        if entry_vrf != vrf_key {
            continue;
        }
        let Some(dev_cfg) = snapshot.devices().get(node_name) else {
            continue;
        };
        if !should_switch_to_spt(dev_cfg, vrf_key, group, None) {
            continue;
        }
        for e in entries {
            if e.group != group || e.is_ssm {
                continue;
            }
            for oif in &e.oifs {
                if matches!(
                    oif,
                    OutgoingTarget::LocalReceiver { .. } | OutgoingTarget::L2SnoopingPorts { .. }
                ) {
                    walk_pim_join_upstream(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        &mcast_dp.mbgp_ribs,
                        node_name,
                        vrf_key,
                        Some(source),
                        group,
                        source,
                        MulticastPhase::ShortestPathTree,
                        e.rp_addr,
                        false,
                        oif.clone(),
                        &mut table,
                    );
                }
            }
        }
    }
    let mut out: BTreeMap<(String, String), Vec<MfibEntry>> = mcast_dp.mfibs.clone();
    for entry in table.into_values() {
        let list = out
            .entry((entry.node.clone(), entry.vrf.clone()))
            .or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|x| x.source == entry.source && x.group == entry.group && x.phase == entry.phase)
        {
            for oif in entry.oifs {
                if !existing.oifs.contains(&oif) {
                    existing.oifs.push(oif);
                }
            }
        } else {
            list.push(entry);
        }
    }
    out
}

/// Traces a multicast packet `(source, group)` from `(start_node, vrf)` through
/// the converged `MulticastDataplane`, returning a deterministic `1-to-N` [`ReplicationDag`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn trace_multicast(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mcast_dp: &MulticastDataplane,
    start_node: &str,
    vrf: &str,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
    initial_ttl: u8,
) -> ReplicationDag {
    let vrf_key = if vrf.is_empty() { DEFAULT_VRF } else { vrf };
    if phase == MulticastPhase::Both {
        let is_ssm = snapshot
            .devices()
            .get(start_node)
            .is_some_and(|d| is_group_in_ssm_range(d, vrf_key, group));
        let mut spt_dag = trace_multicast(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            start_node,
            vrf_key,
            source,
            group,
            MulticastPhase::ShortestPathTree,
            initial_ttl,
        );
        if !is_ssm {
            let rpt_dag = trace_multicast(
                snapshot,
                topology,
                packed_ribs,
                route_arena,
                mcast_dp,
                start_node,
                vrf_key,
                source,
                group,
                MulticastPhase::SharedTree,
                initial_ttl,
            );
            let mut combined_hops = rpt_dag.hops;
            combined_hops.extend(spt_dag.hops);
            spt_dag.hops = combined_hops;
            for rx in rpt_dag.delivered_receivers {
                if !spt_dag.delivered_receivers.contains(&rx) {
                    spt_dag.delivered_receivers.push(rx);
                }
            }
            for fr in rpt_dag.failure_reasons {
                if !spt_dag.failure_reasons.contains(&fr) {
                    spt_dag.failure_reasons.push(fr);
                }
            }
        }
        spt_dag.phase = MulticastPhase::Both;
        return spt_dag;
    }

    let effective_phase = phase;
    let mut dag = ReplicationDag {
        source,
        group,
        vrf: vrf_key.to_string(),
        phase: effective_phase,
        root_node: start_node.to_string(),
        hops: Vec::new(),
        delivered_receivers: Vec::new(),
        failure_reasons: Vec::new(),
    };

    // Check if we need dynamic query-time SPT synthesis for CLI configs without `active_sources`.
    let has_start_spt = mcast_dp
        .mfibs
        .get(&(start_node.to_string(), vrf_key.to_string()))
        .is_some_and(|v| {
            v.iter()
                .any(|e| e.group == group && e.source == Some(source) && e.phase == effective_phase)
        });
    let dynamic_mfibs_opt = if effective_phase == MulticastPhase::ShortestPathTree && !has_start_spt
    {
        Some(build_dynamic_spt_overlay(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            vrf_key,
            source,
            group,
        ))
    } else {
        None
    };
    let active_mfibs = dynamic_mfibs_opt.as_ref().unwrap_or(&mcast_dp.mfibs);

    // Handle SharedTree (RPT) FHR PIM-Register encapsulation & RP reachability check on `start_node`
    // when `start_node` is an ASM First-Hop DR distinct from the RP!
    if effective_phase == MulticastPhase::SharedTree {
        if let Some(start_dev) = snapshot.devices().get(start_node) {
            let is_ssm = is_group_in_ssm_range(start_dev, vrf_key, group);
            let has_mvpn = start_dev
                .neutral
                .multicast()
                .and_then(|m| m.vrfs.get(vrf_key))
                .is_some_and(|v| v.mvpn.is_some());
            let has_explicit_fhr_rpt = active_mfibs
                .get(&(start_node.to_string(), vrf_key.to_string()))
                .is_some_and(|v| {
                    v.iter()
                        .any(|e| e.group == group && e.phase == MulticastPhase::SharedTree)
                });
            if !is_ssm && !has_mvpn && !has_explicit_fhr_rpt {
                let (bsr_cands, bsr_mask) = mcast_dp
                    .bsr_by_vrf
                    .get(vrf_key)
                    .map_or((&[][..], 30u8), |(c, m)| (c.as_slice(), *m));
                let Some((rp_ip, _, _is_bidir)) =
                    resolve_rp_for_group(snapshot, start_node, vrf_key, group, bsr_cands, bsr_mask)
                else {
                    dag.hops.push(ReplicationHop {
                        node: start_node.to_string(),
                        vrf: vrf_key.to_string(),
                        in_iface: "local_source".to_string(),
                        rpf_status: "no_rp".to_string(),
                        out_ifaces: Vec::new(),
                        encap_stack: "native_ip".to_string(),
                        disposition: MulticastDisposition::RpUnreachable,
                        detail: format!("no RP configured or elected for ASM group {group}"),
                    });
                    dag.failure_reasons
                        .push(format!("{start_node}:{vrf_key} rp_unreachable for {group}"));
                    return dag;
                };
                let Some(rp_node) = find_rp_owner_node(
                    snapshot,
                    topology,
                    packed_ribs,
                    route_arena,
                    &mcast_dp.mbgp_ribs,
                    start_node,
                    vrf_key,
                    rp_ip,
                ) else {
                    dag.hops.push(ReplicationHop {
                        node: start_node.to_string(),
                        vrf: vrf_key.to_string(),
                        in_iface: "local_source".to_string(),
                        rpf_status: "rp_unreachable".to_string(),
                        out_ifaces: Vec::new(),
                        encap_stack: "native_ip".to_string(),
                        disposition: MulticastDisposition::RpUnreachable,
                        detail: format!("elected RP {rp_ip} is unreachable from {start_node}"),
                    });
                    dag.failure_reasons
                        .push(format!("{start_node}:{vrf_key} rp_unreachable ({rp_ip})"));
                    return dag;
                };
                if rp_node != start_node {
                    let reg_label = format!("pim_register:{rp_node}({rp_ip})");
                    dag.hops.push(ReplicationHop {
                        node: start_node.to_string(),
                        vrf: vrf_key.to_string(),
                        in_iface: "local_source".to_string(),
                        rpf_status: "directly_connected".to_string(),
                        out_ifaces: vec![reg_label],
                        encap_stack: "native_ip".to_string(),
                        disposition: MulticastDisposition::Replicated,
                        detail: format!(
                            "PIM Register encap ({source}, {group}) -> RP {rp_node} ({rp_ip})"
                        ),
                    });
                    let mut visited = BTreeSet::new();
                    trace_branch(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mcast_dp,
                        active_mfibs,
                        &rp_node,
                        vrf_key,
                        &format!("register:{start_node}"),
                        &format!("PIM-Register[{rp_ip}]"),
                        source,
                        group,
                        effective_phase,
                        initial_ttl.saturating_sub(1),
                        &mut visited,
                        &mut dag,
                    );
                    return dag;
                }
            }
        }
    }

    let mut visited: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    trace_branch(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mcast_dp,
        active_mfibs,
        start_node,
        vrf_key,
        "local_source",
        "native_ip",
        source,
        group,
        effective_phase,
        initial_ttl,
        &mut visited,
        &mut dag,
    );

    dag
}

fn select_mfib_entry<'a>(
    active_mfibs: &'a BTreeMap<(String, String), Vec<MfibEntry>>,
    node: &str,
    vrf: &str,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
) -> Option<&'a MfibEntry> {
    let entries = active_mfibs.get(&(node.to_string(), vrf.to_string()))?;
    if phase == MulticastPhase::SharedTree {
        entries
            .iter()
            .find(|e| e.group == group && e.source == Some(source) && e.phase == phase)
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.group == group && e.source.is_none() && e.phase == phase)
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.group == group && e.source.is_none())
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.group == group && e.source == Some(source))
            })
    } else {
        entries
            .iter()
            .find(|e| e.group == group && e.source == Some(source) && e.phase == phase)
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.group == group && e.source.is_none() && e.phase == phase)
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.group == group && e.source == Some(source))
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.group == group && e.source.is_none())
            })
    }
}

#[allow(clippy::too_many_arguments)]
fn trace_branch(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mcast_dp: &MulticastDataplane,
    active_mfibs: &BTreeMap<(String, String), Vec<MfibEntry>>,
    node: &str,
    vrf: &str,
    in_iface: &str,
    encap_stack: &str,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
    ttl: u8,
    visited: &mut BTreeSet<(String, String, String, String)>,
    dag: &mut ReplicationDag,
) {
    let visit_key = (
        node.to_string(),
        vrf.to_string(),
        in_iface.to_string(),
        encap_stack.to_string(),
    );
    if !visited.insert(visit_key.clone()) {
        dag.hops.push(ReplicationHop {
            node: node.to_string(),
            vrf: vrf.to_string(),
            in_iface: in_iface.to_string(),
            rpf_status: "loop".to_string(),
            out_ifaces: Vec::new(),
            encap_stack: encap_stack.to_string(),
            disposition: MulticastDisposition::LoopDetected,
            detail: format!("cycle detected revisiting ({node}, {vrf}, {in_iface})"),
        });
        dag.failure_reasons
            .push(format!("{node}:{vrf} loop_detected on {in_iface}"));
        return;
    }

    let entry = select_mfib_entry(active_mfibs, node, vrf, source, group, phase);

    // Perform RPF verification on non-source, native-IP hops:
    // - On (*,G) SharedTree / Bidir entries (`entry.source.is_none()`), RPF is checked toward `rp_addr`!
    // - On (S,G) ShortestPathTree entries, RPF is checked toward `source`!
    let rpf_target = entry
        .filter(|e| e.source.is_none())
        .and_then(|e| e.rp_addr)
        .unwrap_or(source);

    let mut rpf_status = "directly_connected".to_string();
    if in_iface != "local_source" && encap_stack == "native_ip" {
        let rpf = resolve_rpf(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            &mcast_dp.mbgp_ribs,
            node,
            vrf,
            rpf_target,
            Some(group),
        );
        match &rpf {
            RpfOutcome::DirectlyConnected { .. } => {
                rpf_status = "directly_connected".to_string();
            }
            RpfOutcome::Resolved { incoming_iface, .. } => {
                // On Bidirectional PIM upstream hops (`in_iface != incoming_iface` when travelling
                // from source FHR up toward RPA), packets arriving from a downstream branch going
                // up to RPA are valid on Bidir shared trees; otherwise enforce strict RPF interface match.
                let is_bidir_up = entry.is_some_and(|e| {
                    matches!(&e.iif, crate::multicast::IncomingSource::LocalSource { iface } if iface == "bidir_df")
                });
                if incoming_iface != in_iface && !is_bidir_up {
                    dag.hops.push(ReplicationHop {
                        node: node.to_string(),
                        vrf: vrf.to_string(),
                        in_iface: in_iface.to_string(),
                        rpf_status: "rpf_mismatch".to_string(),
                        out_ifaces: Vec::new(),
                        encap_stack: encap_stack.to_string(),
                        disposition: MulticastDisposition::RpfFailure,
                        detail: format!(
                            "arrived on {in_iface}, expected RPF interface {incoming_iface} toward {rpf_target}"
                        ),
                    });
                    dag.failure_reasons.push(format!(
                        "{node}:{vrf} rpf_failure arrived={in_iface} expected={incoming_iface}"
                    ));
                    visited.remove(&visit_key);
                    return;
                }
                rpf_status = "ok".to_string();
            }
            RpfOutcome::InterfaceNoPim { incoming_iface, .. } => {
                dag.hops.push(ReplicationHop {
                    node: node.to_string(),
                    vrf: vrf.to_string(),
                    in_iface: in_iface.to_string(),
                    rpf_status: "no_pim_on_rpf_interface".to_string(),
                    out_ifaces: Vec::new(),
                    encap_stack: encap_stack.to_string(),
                    disposition: MulticastDisposition::NoPimOnInterface,
                    detail: format!("RPF interface {incoming_iface} does not have PIM enabled"),
                });
                dag.failure_reasons
                    .push(format!("{node}:{vrf} no_pim_on_interface {incoming_iface}"));
                visited.remove(&visit_key);
                return;
            }
            RpfOutcome::NoRoute => {
                dag.hops.push(ReplicationHop {
                    node: node.to_string(),
                    vrf: vrf.to_string(),
                    in_iface: in_iface.to_string(),
                    rpf_status: "no_rpf_route".to_string(),
                    out_ifaces: Vec::new(),
                    encap_stack: encap_stack.to_string(),
                    disposition: MulticastDisposition::RpfFailure,
                    detail: format!("no RPF route toward {rpf_target}"),
                });
                dag.failure_reasons
                    .push(format!("{node}:{vrf} no_rpf_route to {rpf_target}"));
                visited.remove(&visit_key);
                return;
            }
        }
    } else if encap_stack != "native_ip" {
        rpf_status = "tunnel_ok".to_string();
    }

    let Some(mfib_entry) = entry else {
        dag.hops.push(ReplicationHop {
            node: node.to_string(),
            vrf: vrf.to_string(),
            in_iface: in_iface.to_string(),
            rpf_status,
            out_ifaces: Vec::new(),
            encap_stack: encap_stack.to_string(),
            disposition: MulticastDisposition::NoReceiversPruned,
            detail: format!("no MFIB state for ({source}, {group})"),
        });
        visited.remove(&visit_key);
        return;
    };

    if mfib_entry.oifs.is_empty() {
        dag.hops.push(ReplicationHop {
            node: node.to_string(),
            vrf: vrf.to_string(),
            in_iface: in_iface.to_string(),
            rpf_status,
            out_ifaces: Vec::new(),
            encap_stack: encap_stack.to_string(),
            disposition: MulticastDisposition::NoReceiversPruned,
            detail: "empty OIF list".to_string(),
        });
        visited.remove(&visit_key);
        return;
    }

    let mut out_labels = Vec::new();
    let mut next_hops: Vec<(String, String, String, String)> = Vec::new();
    let mut pmsi_core_walks: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut delivered_here = false;
    let mut delivered_snoop = false;

    // Post-decapsulation native IP stack when exiting a PIM-Register / PMSI / VXLAN tunnel.
    let child_native_stack = "native_ip";

    for oif in &mfib_entry.oifs {
        match oif {
            OutgoingTarget::LocalReceiver { iface } => {
                if !check_boundary_and_ttl(
                    snapshot,
                    node,
                    iface,
                    group,
                    ttl,
                    dag,
                    &rpf_status,
                    in_iface,
                    encap_stack,
                ) {
                    continue;
                }
                out_labels.push(format!("local:{iface}"));
                if !dag
                    .delivered_receivers
                    .contains(&(node.to_string(), iface.clone()))
                {
                    dag.delivered_receivers
                        .push((node.to_string(), iface.clone()));
                }
                delivered_here = true;
            }
            OutgoingTarget::L2SnoopingPorts { vlan, ports } => {
                if ports.is_empty() {
                    continue;
                }
                let label = format!("vlan{vlan}:[{}]", ports.join(","));
                out_labels.push(label.clone());
                if !dag
                    .delivered_receivers
                    .contains(&(node.to_string(), label.clone()))
                {
                    dag.delivered_receivers.push((node.to_string(), label));
                }
                delivered_snoop = true;
            }
            OutgoingTarget::Interface { iface, next_node } => {
                if iface == in_iface {
                    continue; // Split-horizon: never forward back out IIF
                }
                if !check_boundary_and_ttl(
                    snapshot,
                    node,
                    iface,
                    group,
                    ttl,
                    dag,
                    &rpf_status,
                    in_iface,
                    encap_stack,
                ) {
                    continue;
                }
                out_labels.push(iface.clone());
                if let Some(peer) = next_node {
                    let remote_if = find_l3_peer_on_iface(node, iface, topology)
                        .into_iter()
                        .find(|(n, _)| n == peer)
                        .map_or_else(|| "unknown".to_string(), |(_, rif)| rif);
                    next_hops.push((
                        peer.clone(),
                        vrf.to_string(),
                        remote_if,
                        child_native_stack.to_string(),
                    ));
                }
            }
            OutgoingTarget::PimRegister { rp_node, rp_addr } => {
                out_labels.push(format!("pim_register:{rp_node}({rp_addr})"));
                next_hops.push((
                    rp_node.clone(),
                    vrf.to_string(),
                    format!("register:{node}"),
                    format!("PIM-Register[{rp_addr}]"),
                ));
            }
            OutgoingTarget::MvpnPmsi {
                tunnel_kind,
                egress_pes,
                encap_stack: pmsi_stack,
            } => {
                for pe in egress_pes {
                    out_labels.push(format!("mvpn:{tunnel_kind}->{pe}"));
                }
                pmsi_core_walks.push((tunnel_kind.clone(), egress_pes.clone(), pmsi_stack.clone()));
            }
            OutgoingTarget::EvpnSmetVteps { vni, vteps } => {
                for vtep in vteps {
                    out_labels.push(format!("evpn:vni{vni}->{vtep}"));
                    next_hops.push((
                        vtep.clone(),
                        vrf.to_string(),
                        format!("vxlan:vni{vni}"),
                        format!("VXLAN[vni={vni},smet]"),
                    ));
                }
            }
        }
    }

    let disposition = if delivered_snoop && next_hops.is_empty() && pmsi_core_walks.is_empty() {
        MulticastDisposition::DeliveredViaL2Snooping
    } else if delivered_here && next_hops.is_empty() && pmsi_core_walks.is_empty() {
        MulticastDisposition::DeliveredToReceiver
    } else if !out_labels.is_empty() {
        MulticastDisposition::Replicated
    } else {
        MulticastDisposition::NoReceiversPruned
    };

    dag.hops.push(ReplicationHop {
        node: node.to_string(),
        vrf: vrf.to_string(),
        in_iface: in_iface.to_string(),
        rpf_status,
        out_ifaces: out_labels,
        encap_stack: encap_stack.to_string(),
        disposition,
        detail: format!("({source}, {group}) phase={}", phase.as_str()),
    });

    // Execute true 1-to-N MPLS MLFIB or Stateless BIER BIFT core replication when configured!
    for (tunnel_kind, egress_pes, pmsi_stack) in pmsi_core_walks {
        trace_pmsi_underlay(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            active_mfibs,
            node,
            vrf,
            &tunnel_kind,
            &egress_pes,
            &pmsi_stack,
            source,
            group,
            phase,
            ttl.saturating_sub(1),
            visited,
            dag,
        );
    }

    for (next_node, next_vrf, next_in_if, next_stack) in next_hops {
        trace_branch(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            active_mfibs,
            &next_node,
            &next_vrf,
            &next_in_if,
            &next_stack,
            source,
            group,
            phase,
            ttl.saturating_sub(1),
            visited,
            dag,
        );
    }

    visited.remove(&visit_key);
}

#[allow(clippy::too_many_arguments)]
fn trace_pmsi_underlay(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mcast_dp: &MulticastDataplane,
    active_mfibs: &BTreeMap<(String, String), Vec<MfibEntry>>,
    ingress_pe: &str,
    customer_vrf: &str,
    tunnel_kind: &str,
    egress_pes: &[String],
    pmsi_stack: &str,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
    ttl: u8,
    visited: &mut BTreeSet<(String, String, String, String)>,
    dag: &mut ReplicationDag,
) {
    // 1. Stateless BIER (`RFC 8279` / `RFC 8556`) hop-by-hop BIFT bitmask replication!
    if tunnel_kind == "bier" {
        let binding = mcast_dp.mvpn.pmsi_bindings.iter().find(|b| {
            b.ingress_pe == ingress_pe
                && b.vrf == customer_vrf
                && matches!(b.tunnel, PmsiTunnelSpec::Bier { .. })
        });
        let (sd_id, bsl) = match binding.map(|b| &b.tunnel) {
            Some(PmsiTunnelSpec::Bier { sub_domain_id, bsl }) => (*sub_domain_id, *bsl),
            _ => (0, BitStringLength::Bsl256),
        };

        // Check for BFR-ID collisions or BSL mismatches in this sub-domain.
        if let Some(col) = mcast_dp
            .bier
            .collisions
            .iter()
            .find(|c| c.sub_domain_id == sd_id)
        {
            dag.hops.push(ReplicationHop {
                node: ingress_pe.to_string(),
                vrf: DEFAULT_VRF.to_string(),
                in_iface: "bfir_encap".to_string(),
                rpf_status: "bier_error".to_string(),
                out_ifaces: Vec::new(),
                encap_stack: pmsi_stack.to_string(),
                disposition: MulticastDisposition::BierBfrUnknown,
                detail: format!(
                    "duplicate BIER BFR-ID {} collision on [{}]",
                    col.bfr_id,
                    col.nodes.join(",")
                ),
            });
            dag.failure_reasons.push(format!(
                "{ingress_pe}:bier-sd{sd_id} duplicate_bfr_id {}",
                col.bfr_id
            ));
            return;
        }
        if let Some(mm) = mcast_dp
            .bier
            .bsl_mismatches
            .iter()
            .find(|m| m.sub_domain_id == sd_id)
        {
            dag.hops.push(ReplicationHop {
                node: ingress_pe.to_string(),
                vrf: DEFAULT_VRF.to_string(),
                in_iface: "bfir_encap".to_string(),
                rpf_status: "bier_error".to_string(),
                out_ifaces: Vec::new(),
                encap_stack: pmsi_stack.to_string(),
                disposition: MulticastDisposition::BierBfrUnknown,
                detail: format!(
                    "BIER BSL mismatch in sd {sd_id}: {} ({}) vs {} ({})",
                    mm.node_a,
                    mm.bsl_a.bits(),
                    mm.node_b,
                    mm.bsl_b.bits()
                ),
            });
            dag.failure_reasons
                .push(format!("{ingress_pe}:bier-sd{sd_id} bsl_mismatch"));
            return;
        }

        if !mcast_dp.bier.bifts.is_empty() {
            let mut target_bfr_ids = Vec::new();
            for pe in egress_pes {
                if let Some((&(_, bid), _)) = mcast_dp
                    .bier
                    .bfr_id_map
                    .iter()
                    .find(|((s, _), owner)| *s == sd_id && *owner == pe)
                {
                    target_bfr_ids.push(bid);
                } else {
                    dag.hops.push(ReplicationHop {
                        node: ingress_pe.to_string(),
                        vrf: DEFAULT_VRF.to_string(),
                        in_iface: "bfir_encap".to_string(),
                        rpf_status: "bier_error".to_string(),
                        out_ifaces: Vec::new(),
                        encap_stack: pmsi_stack.to_string(),
                        disposition: MulticastDisposition::BierBfrUnknown,
                        detail: format!("egress BFER {pe} has no valid BFR-ID in BIER sd {sd_id}"),
                    });
                    dag.failure_reasons.push(format!(
                        "{ingress_pe}:bier-sd{sd_id} unknown_bfr_id for {pe}"
                    ));
                }
            }
            if !target_bfr_ids.is_empty() {
                let (delivered_bfers, bier_hops) = mcast_dp.bier.replicate_packet_detailed(
                    ingress_pe,
                    sd_id,
                    bsl,
                    &target_bfr_ids,
                );
                for (bfr, out_if, nbr, si, lbl, copy_bs) in &bier_hops {
                    if bfr == ingress_pe {
                        continue; // Already recorded on ingress_pe's MVPN encap hop
                    }
                    let bits = copy_bs.active_global_bfr_ids(*si, bsl);
                    dag.hops.push(ReplicationHop {
                        node: bfr.clone(),
                        vrf: DEFAULT_VRF.to_string(),
                        in_iface: "bier_transit".to_string(),
                        rpf_status: "tunnel_ok".to_string(),
                        out_ifaces: vec![format!("{out_if}->{nbr}")],
                        encap_stack: format!(
                            "BIER[sd={sd_id},si={si},bsl={},lbl={lbl},bs={bits:?}]",
                            bsl.bits()
                        ),
                        disposition: MulticastDisposition::Replicated,
                        detail: format!("stateless BIFT F-BM forward to {nbr}, bits={bits:?}"),
                    });
                }
                for bfer in delivered_bfers {
                    trace_branch(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mcast_dp,
                        active_mfibs,
                        &bfer,
                        customer_vrf,
                        "pmsi:bier",
                        pmsi_stack,
                        source,
                        group,
                        phase,
                        ttl,
                        visited,
                        dag,
                    );
                }
                return;
            }
            return;
        }
    }

    // 2. MPLS `1-to-N` `MLFIB` (`mLDP`, `RSVP-TE P2MP`, `SR Tree-SID`) hop-by-hop core replication!
    if matches!(tunnel_kind, "mldp_p2mp" | "rsvp_te_p2mp" | "sr_tree_sid") {
        if let Some(headend_entry) = find_headend_mlfib_entry(
            &mcast_dp.mpls_multicast.mlfibs,
            ingress_pe,
            customer_vrf,
            tunnel_kind,
        ) {
            if !headend_entry.branches.is_empty() {
                let leaf_set: BTreeSet<String> = egress_pes.iter().cloned().collect();
                let mut accepted_leaves: BTreeSet<String> = BTreeSet::new();
                let mut mlfib_visited: BTreeSet<(String, u32)> = BTreeSet::new();

                for br in &headend_entry.branches {
                    let active_if = select_active_branch_iface(snapshot, ingress_pe, br);
                    let Some(used_if) = active_if else {
                        continue;
                    };
                    let next_lbl = match br.label_action {
                        MplsMulticastLabelAction::Push(l) | MplsMulticastLabelAction::Swap(l) => l,
                        MplsMulticastLabelAction::Pop => 0,
                    };
                    let remote_in = find_l3_peer_on_iface(ingress_pe, &used_if, topology)
                        .into_iter()
                        .find(|(n, _)| n == &br.next_hop_node)
                        .map_or_else(|| "mpls_core".to_string(), |(_, rif)| rif);
                    trace_mpls_core_hop(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mcast_dp,
                        active_mfibs,
                        &br.next_hop_node,
                        &remote_in,
                        next_lbl,
                        &headend_entry.fec_key,
                        tunnel_kind,
                        customer_vrf,
                        &leaf_set,
                        source,
                        group,
                        phase,
                        ttl,
                        &mut accepted_leaves,
                        &mut mlfib_visited,
                        visited,
                        dag,
                    );
                }
                return;
            }
        }
    }

    // 3. Unicast / GRE / Overlay tunnel endpoint delivery (`IngressReplication`, `GreDefaultMdt`,
    //    `PimSsmProvider`, or topology-free control-plane tests).
    for pe in egress_pes {
        trace_branch(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            active_mfibs,
            pe,
            customer_vrf,
            &format!("pmsi:{tunnel_kind}"),
            pmsi_stack,
            source,
            group,
            phase,
            ttl,
            visited,
            dag,
        );
    }
}

fn find_headend_mlfib_entry<'a>(
    mlfibs: &'a BTreeMap<String, Vec<MlfibEntry>>,
    ingress_pe: &str,
    vrf: &str,
    tunnel_kind: &str,
) -> Option<&'a MlfibEntry> {
    let entries = mlfibs.get(ingress_pe)?;
    let prefix = match tunnel_kind {
        "mldp_p2mp" => format!("mldp:{ingress_pe}:{vrf}"),
        "rsvp_te_p2mp" => format!("rsvp-p2mp:{ingress_pe}:"),
        "sr_tree_sid" => "tree-sid:".to_string(),
        _ => return None,
    };
    entries
        .iter()
        .find(|e| e.in_label == 0 && e.fec_key.starts_with(&prefix))
}

fn select_active_branch_iface(
    snapshot: &NetworkSnapshot,
    node: &str,
    br: &crate::mpls::MplsReplicationBranch,
) -> Option<String> {
    let dev = snapshot.devices().get(node)?;
    let primary_up = dev
        .neutral
        .interfaces
        .get(&br.out_iface)
        .is_none_or(hier_config_ir::InterfaceConfig::is_enabled);
    if primary_up {
        return Some(br.out_iface.clone());
    }
    br.backup_iface.clone()
}

#[allow(clippy::too_many_arguments)]
fn trace_mpls_core_hop(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mcast_dp: &MulticastDataplane,
    active_mfibs: &BTreeMap<(String, String), Vec<MfibEntry>>,
    cur_lsr: &str,
    in_iface: &str,
    in_label: u32,
    fec_key: &str,
    tunnel_kind: &str,
    customer_vrf: &str,
    leaf_set: &BTreeSet<String>,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
    ttl: u8,
    accepted_leaves: &mut BTreeSet<String>,
    mlfib_visited: &mut BTreeSet<(String, u32)>,
    visited: &mut BTreeSet<(String, String, String, String)>,
    dag: &mut ReplicationDag,
) {
    let transit_entry = mcast_dp
        .mpls_multicast
        .mlfibs
        .get(cur_lsr)
        .and_then(|list| {
            list.iter()
                .find(|e| e.fec_key == fec_key && (e.in_label == in_label || in_label == 0))
        });

    // Pure leaf PE disposition (or bud leaf delivery):
    if leaf_set.contains(cur_lsr) && transit_entry.is_none() {
        // RFC 7431 MoFRR live-live stream selection: accept first arriving healthy stream per leaf PE!
        if accepted_leaves.insert(cur_lsr.to_string()) {
            let leaf_stack = format!("MPLS[{tunnel_kind}:pop->{customer_vrf}]");
            trace_branch(
                snapshot,
                topology,
                packed_ribs,
                route_arena,
                mcast_dp,
                active_mfibs,
                cur_lsr,
                customer_vrf,
                &format!("pmsi:{tunnel_kind}:{in_iface}"),
                &leaf_stack,
                source,
                group,
                phase,
                ttl,
                visited,
                dag,
            );
        }
        return;
    }

    let Some(mlfib_entry) = transit_entry else {
        dag.hops.push(ReplicationHop {
            node: cur_lsr.to_string(),
            vrf: DEFAULT_VRF.to_string(),
            in_iface: in_iface.to_string(),
            rpf_status: "mpls_blackhole".to_string(),
            out_ifaces: Vec::new(),
            encap_stack: format!("MPLS[{tunnel_kind}:{in_label}]"),
            disposition: MulticastDisposition::MplsLabelBlackhole,
            detail: format!("missing MLFIB entry for incoming label {in_label} ({fec_key})"),
        });
        dag.failure_reasons.push(format!(
            "{cur_lsr}:mpls_label_blackhole label={in_label} fec={fec_key}"
        ));
        return;
    };

    if !mlfib_visited.insert((cur_lsr.to_string(), in_label)) {
        return;
    }

    let mut out_labels = Vec::new();
    let mut children = Vec::new();
    for br in &mlfib_entry.branches {
        let Some(used_if) = select_active_branch_iface(snapshot, cur_lsr, br) else {
            continue;
        };
        let (act_desc, next_lbl) = match br.label_action {
            MplsMulticastLabelAction::Push(l) => (format!("push:{l}"), l),
            MplsMulticastLabelAction::Swap(l) => (format!("swap:{l}"), l),
            MplsMulticastLabelAction::Pop => ("pop".to_string(), 0),
        };
        out_labels.push(format!("{used_if}->{}({act_desc})", br.next_hop_node));
        let remote_in = find_l3_peer_on_iface(cur_lsr, &used_if, topology)
            .into_iter()
            .find(|(n, _)| n == &br.next_hop_node)
            .map_or_else(|| "mpls_core".to_string(), |(_, rif)| rif);
        children.push((br.next_hop_node.clone(), remote_in, next_lbl));
    }

    dag.hops.push(ReplicationHop {
        node: cur_lsr.to_string(),
        vrf: DEFAULT_VRF.to_string(),
        in_iface: in_iface.to_string(),
        rpf_status: "tunnel_ok".to_string(),
        out_ifaces: out_labels,
        encap_stack: format!("MPLS[{tunnel_kind}:{in_label}]"),
        disposition: MulticastDisposition::Replicated,
        detail: format!("1-to-{} MLFIB replication ({fec_key})", children.len()),
    });

    // If this transit LSR is ALSO a bud leaf PE, deliver locally as well!
    if leaf_set.contains(cur_lsr) && accepted_leaves.insert(cur_lsr.to_string()) {
        trace_branch(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            active_mfibs,
            cur_lsr,
            customer_vrf,
            &format!("pmsi:{tunnel_kind}:bud"),
            &format!("MPLS[{tunnel_kind}:bud->{customer_vrf}]"),
            source,
            group,
            phase,
            ttl.saturating_sub(1),
            visited,
            dag,
        );
    }

    for (next_lsr, next_in, next_lbl) in children {
        trace_mpls_core_hop(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            active_mfibs,
            &next_lsr,
            &next_in,
            next_lbl,
            fec_key,
            tunnel_kind,
            customer_vrf,
            leaf_set,
            source,
            group,
            phase,
            ttl.saturating_sub(1),
            accepted_leaves,
            mlfib_visited,
            visited,
            dag,
        );
    }

    mlfib_visited.remove(&(cur_lsr.to_string(), in_label));
}

#[allow(clippy::too_many_arguments)]
fn check_boundary_and_ttl(
    snapshot: &NetworkSnapshot,
    node: &str,
    out_iface: &str,
    group: IpAddr,
    ttl: u8,
    dag: &mut ReplicationDag,
    rpf_status: &str,
    in_iface: &str,
    encap_stack: &str,
) -> bool {
    let Some(dev_cfg) = snapshot.devices().get(node) else {
        return true;
    };
    let Some(icfg) = dev_cfg
        .neutral
        .multicast()
        .and_then(|m| m.interfaces.get(out_iface))
    else {
        return true;
    };
    if ttl < icfg.ttl_threshold {
        dag.hops.push(ReplicationHop {
            node: node.to_string(),
            vrf: dag.vrf.clone(),
            in_iface: in_iface.to_string(),
            rpf_status: rpf_status.to_string(),
            out_ifaces: vec![out_iface.to_string()],
            encap_stack: encap_stack.to_string(),
            disposition: MulticastDisposition::TtlThresholdExceeded,
            detail: format!(
                "TTL {ttl} < threshold {} on {out_iface}",
                icfg.ttl_threshold
            ),
        });
        dag.failure_reasons
            .push(format!("{node}:{out_iface} ttl_threshold_exceeded"));
        return false;
    }
    if let Some(acl_name) = &icfg.boundary_acl {
        let acl_check = match group {
            IpAddr::V4(g4) => dev_cfg
                .neutral
                .ipv4_acls_or_empty()
                .get(acl_name)
                .map(|acl| {
                    for line in &acl.lines {
                        let matches = line.dst_prefix.map_or(true, |p| {
                            let plen = p.prefix_len();
                            let mask = if plen == 0 {
                                0
                            } else {
                                u32::MAX << (32 - u32::from(plen))
                            };
                            (u32::from(g4) & mask) == (u32::from(p.addr()) & mask)
                        }) && line.src_prefix.map_or(true, |p| {
                            let plen = p.prefix_len();
                            let mask = if plen == 0 {
                                0
                            } else {
                                u32::MAX << (32 - u32::from(plen))
                            };
                            (u32::from(g4) & mask) == (u32::from(p.addr()) & mask)
                        });
                        if matches {
                            return line.action == AclAction::Permit;
                        }
                    }
                    false
                }),
            IpAddr::V6(g6) => dev_cfg
                .neutral
                .ipv6_acls_or_empty()
                .get(acl_name)
                .map(|acl| {
                    for line in &acl.lines {
                        let matches = line.dst_prefix.map_or(true, |p| {
                            let plen = p.prefix_len();
                            let mask = if plen == 0 {
                                0
                            } else {
                                u128::MAX << (128 - u32::from(plen))
                            };
                            (u128::from(g6) & mask) == (u128::from(p.addr()) & mask)
                        }) && line.src_prefix.map_or(true, |p| {
                            let plen = p.prefix_len();
                            let mask = if plen == 0 {
                                0
                            } else {
                                u128::MAX << (128 - u32::from(plen))
                            };
                            (u128::from(g6) & mask) == (u128::from(p.addr()) & mask)
                        });
                        if matches {
                            return line.action == AclAction::Permit;
                        }
                    }
                    false
                }),
        };
        if acl_check == Some(false) {
            dag.hops.push(ReplicationHop {
                node: node.to_string(),
                vrf: dag.vrf.clone(),
                in_iface: in_iface.to_string(),
                rpf_status: rpf_status.to_string(),
                out_ifaces: vec![out_iface.to_string()],
                encap_stack: encap_stack.to_string(),
                disposition: MulticastDisposition::BoundaryAclDenied,
                detail: format!("group {group} denied by boundary ACL {acl_name} on {out_iface}"),
            });
            dag.failure_reasons.push(format!(
                "{node}:{out_iface} boundary_acl_denied ({acl_name})"
            ));
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dataplane;
    use hier_config_ir::{
        BgpProcess, BierEncap, BierSubDomainConfig, BierUnderlay, Ipv4Prefix, LabelBlock,
        MulticastActiveSource, MulticastGroupJoin, MvpnSignalingMode, MvpnVrfConfig, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, NeutralVrf, PimMode, StaticRoute,
        StaticRouteNextHop, StaticRpEntry,
    };
    use std::net::Ipv4Addr;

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
    fn trace_multicast_traverses_mldp_mlfib_and_stateless_bier_transit_core_hops() {
        // Core topology: pe1 --- p_core --- pe2
        //                              \--- pe3
        let make_core = |name: &str, lo: u8, bfr_id: u16| {
            let mut n = NeutralConfig::new();
            n.system.hostname = Some(name.into());
            n.routing.bgp_processes.push(BgpProcess::new(65001));
            n.interfaces
                .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, lo, 32)));
            let mp = n.multicast_mut().mpls_mut();
            mp.mldp_enabled = true;
            mp.bier_domains.insert(
                0,
                BierSubDomainConfig {
                    sub_domain_id: 0,
                    bfr_id,
                    bfr_prefix: hier_config_ir::IpPrefix::V4(p4(10, 0, 0, lo, 32)),
                    bsl: BitStringLength::Bsl256,
                    encap: BierEncap::Mpls {
                        label_block: LabelBlock::new(
                            16_000 + u32::from(lo) * 16,
                            16_015 + u32::from(lo) * 16,
                        ),
                    },
                    underlay_igp: BierUnderlay::Isis,
                },
            );
            n
        };

        let mut pe1 = make_core("pe1", 1, 1);
        pe1.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 10, 1, 30)));
        let mut cust1 = iface("Ethernet0", p4(192, 168, 1, 1, 24));
        cust1.l3_mut().vrf = Some("CORP".into());
        pe1.interfaces.insert("Ethernet0".into(), cust1);
        pe1.vrfs.insert(
            "CORP".into(),
            NeutralVrf {
                name: "CORP".into(),
                description: None,
                route_distinguisher: Some("65001:1".into()),
                import_route_targets: ["65001:500".into()].into_iter().collect(),
                export_route_targets: ["65001:500".into()].into_iter().collect(),
                max_ecmp_paths: None,
                leak_policy: None,
                ipv4_routing: None,
                ipv6_routing: None,
            },
        );
        let mv1 = pe1.multicast_mut().vrf_mut("CORP");
        mv1.enabled = true;
        mv1.mvpn = Some(MvpnVrfConfig {
            mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
            default_mdt_or_ipmsi: Some(PmsiTunnelSpec::MldpP2mp {
                in_band_signaling: false,
                recursive_fec: false,
            }),
            data_mdt_or_spmsi: vec![hier_config_ir::SPmsiPolicySpec {
                name: "BIER_S_PMSI".into(),
                c_source_prefix: None,
                c_group_prefix: None,
                acl_match: None,
                threshold_kbps: Some(100),
                tunnel: PmsiTunnelSpec::Bier {
                    sub_domain_id: 0,
                    bsl: BitStringLength::Bsl256,
                },
                max_tunnels: None,
            }],
            ..MvpnVrfConfig::default()
        });
        mv1.active_sources.push(MulticastActiveSource {
            source: v4(192, 168, 1, 50),
            group: v4(239, 8, 8, 8),
            ingress_iface: Some("Ethernet0".into()),
            rate_kbps: Some(1000),
        });

        let mut p_core = make_core("p_core", 10, 0);
        p_core
            .interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 10, 2, 30)));
        p_core
            .interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 20, 1, 30)));
        p_core
            .interfaces
            .insert("Ethernet3".into(), iface("Ethernet3", p4(10, 1, 30, 1, 30)));

        let make_rx_pe = |name: &str, lo: u8, bfr_id: u16, core_ip: Ipv4Prefix| {
            let mut pe = make_core(name, lo, bfr_id);
            pe.interfaces
                .insert("Ethernet1".into(), iface("Ethernet1", core_ip));
            let mut cust = iface("Ethernet0", p4(192, 168, lo, 1, 24));
            cust.l3_mut().vrf = Some("CORP".into());
            pe.interfaces.insert("Ethernet0".into(), cust);
            pe.vrfs.insert(
                "CORP".into(),
                NeutralVrf {
                    name: "CORP".into(),
                    description: None,
                    route_distinguisher: Some(format!("65001:{lo}")),
                    import_route_targets: ["65001:500".into()].into_iter().collect(),
                    export_route_targets: ["65001:500".into()].into_iter().collect(),
                    max_ecmp_paths: None,
                    leak_policy: None,
                    ipv4_routing: None,
                    ipv6_routing: None,
                },
            );
            pe.multicast_mut().vrf_mut("CORP").mvpn = Some(MvpnVrfConfig::default());
            pe.multicast_mut()
                .interface_mut("Ethernet0")
                .static_joins
                .push(MulticastGroupJoin {
                    group: v4(239, 8, 8, 8),
                    source: None,
                });
            pe
        };
        let pe2 = make_rx_pe("pe2", 2, 2, p4(10, 1, 20, 2, 30));
        let pe3 = make_rx_pe("pe3", 3, 3, p4(10, 1, 30, 2, 30));

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("pe1".into(), NeutralDeviceConfig::from_model(pe1)),
            ("p_core".into(), NeutralDeviceConfig::from_model(p_core)),
            ("pe2".into(), NeutralDeviceConfig::from_model(pe2)),
            ("pe3".into(), NeutralDeviceConfig::from_model(pe3)),
        ]);
        let dp = Dataplane::from_snapshot(&snap);

        // Pre-switchover (SharedTree / I-PMSI over mLDP): traverses transit LSR `p_core` 1-to-2 MLFIB!
        let rpt_dag = dp.trace_multicast(
            "pe1",
            "CORP",
            v4(192, 168, 1, 50),
            v4(239, 8, 8, 8),
            MulticastPhase::SharedTree,
        );
        assert!(
            rpt_dag
                .hops
                .iter()
                .any(|h| h.node == "p_core" && h.encap_stack.starts_with("MPLS[mldp_p2mp:"))
        );
        assert_eq!(rpt_dag.delivered_receivers.len(), 2);

        // Post-switchover (ShortestPathTree / S-PMSI over BIER): traverses `p_core` stateless BIFT!
        let spt_dag = dp.trace_multicast(
            "pe1",
            "CORP",
            v4(192, 168, 1, 50),
            v4(239, 8, 8, 8),
            MulticastPhase::ShortestPathTree,
        );
        assert!(
            spt_dag
                .hops
                .iter()
                .any(|h| h.node == "p_core" && h.encap_stack.starts_with("BIER["))
        );
        assert_eq!(spt_dag.delivered_receivers.len(), 2);
    }

    #[test]
    fn asymmetric_rpt_vs_spt_triangle_validates_rpf_against_rp_on_shared_tree() {
        // Triangle topology:
        //   fhr --- (direct link) --- lhr
        //    \--- rp -----------------/
        // lhr's RPF to `source` (on fhr) is direct link Ethernet1,
        // while lhr's RPF to `rp` is Ethernet2!
        // SharedTree (RPT) arrives on lhr:Ethernet2 from `rp` -> MUST succeed (RPF checked against RP)!
        // ShortestPathTree (SPT) arrives on lhr:Ethernet1 from `fhr` -> MUST succeed!
        let mut fhr = NeutralConfig::new();
        fhr.system.hostname = Some("fhr".into());
        fhr.interfaces.insert(
            "Ethernet0".into(),
            iface("Ethernet0", p4(192, 168, 1, 1, 24)),
        );
        fhr.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 13, 1, 30)));
        fhr.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 0, 12, 1, 30)));
        fhr.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: hier_config_ir::IpPrefix::V4(p4(10, 255, 0, 1, 32)),
            next_hop: StaticRouteNextHop::Ip {
                address: v4(10, 0, 12, 2),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        let mf = fhr.multicast_mut();
        mf.default_vrf_mut().enabled = true;
        mf.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 1),
                group_acl: None,
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: false,
            });
        mf.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        mf.interface_mut("Ethernet2").pim_mode = Some(PimMode::Sparse);

        let mut rp = NeutralConfig::new();
        rp.system.hostname = Some("rp".into());
        rp.interfaces.insert(
            "Loopback0".into(),
            iface("Loopback0", p4(10, 255, 0, 1, 32)),
        );
        rp.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 12, 2, 30)));
        rp.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 0, 23, 1, 30)));
        let mr = rp.multicast_mut();
        mr.default_vrf_mut().enabled = true;
        mr.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 1),
                group_acl: None,
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: false,
            });
        mr.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        mr.interface_mut("Ethernet2").pim_mode = Some(PimMode::Sparse);

        let mut lhr = NeutralConfig::new();
        lhr.system.hostname = Some("lhr".into());
        lhr.interfaces.insert(
            "Ethernet0".into(),
            iface("Ethernet0", p4(192, 168, 30, 1, 24)),
        );
        lhr.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 13, 2, 30)));
        lhr.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 0, 23, 2, 30)));
        lhr.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: hier_config_ir::IpPrefix::V4(p4(192, 168, 1, 0, 24)),
            next_hop: StaticRouteNextHop::Ip {
                address: v4(10, 0, 13, 1),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        lhr.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: hier_config_ir::IpPrefix::V4(p4(10, 255, 0, 1, 32)),
            next_hop: StaticRouteNextHop::Ip {
                address: v4(10, 0, 23, 1),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        let ml = lhr.multicast_mut();
        ml.default_vrf_mut().enabled = true;
        ml.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 1),
                group_acl: None,
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: false,
            });
        ml.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        ml.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        ml.interface_mut("Ethernet2").pim_mode = Some(PimMode::Sparse);
        ml.interface_mut("Ethernet0")
            .static_joins
            .push(MulticastGroupJoin {
                group: v4(239, 42, 42, 42),
                source: None,
            });

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("fhr".into(), NeutralDeviceConfig::from_model(fhr)),
            ("rp".into(), NeutralDeviceConfig::from_model(rp)),
            ("lhr".into(), NeutralDeviceConfig::from_model(lhr)),
        ]);
        let dp = Dataplane::from_snapshot(&snap);

        // Notice: ZERO `active_sources` configured in IR (pure CLI-style config)!
        // 1) SharedTree (RPT): fhr PIM-Registers -> rp -> lhr:Ethernet2 -> delivered!
        let rpt = dp.trace_multicast(
            "fhr",
            DEFAULT_VRF,
            v4(192, 168, 1, 55),
            v4(239, 42, 42, 42),
            MulticastPhase::SharedTree,
        );
        assert!(
            rpt.failure_reasons.is_empty(),
            "RPT failed: {:?}",
            rpt.failure_reasons
        );
        assert!(rpt.hops.iter().any(|h| h.node == "rp"));
        assert_eq!(
            rpt.delivered_receivers,
            vec![("lhr".into(), "Ethernet0".into())]
        );

        // 2) ShortestPathTree (SPT): fhr -> lhr:Ethernet1 directly (bypassing rp)!
        let spt = dp.trace_multicast(
            "fhr",
            DEFAULT_VRF,
            v4(192, 168, 1, 55),
            v4(239, 42, 42, 42),
            MulticastPhase::ShortestPathTree,
        );
        assert!(
            spt.failure_reasons.is_empty(),
            "SPT failed: {:?}",
            spt.failure_reasons
        );
        assert!(!spt.hops.iter().any(|h| h.node == "rp"));
        assert_eq!(
            spt.delivered_receivers,
            vec![("lhr".into(), "Ethernet0".into())]
        );
    }
}
