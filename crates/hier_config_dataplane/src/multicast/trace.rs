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

use hier_config_ir::{BitStringLength, DEFAULT_VRF, PmsiTunnelSpec};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use super::{acl_eval_group, bsr_slice, remote_iface_to_peer};
use crate::mpls::{MlfibEntry, MplsMulticastLabelAction};
use crate::multicast::MulticastDataplane;
use crate::multicast::mfib::{
    MfibEntry, MulticastPhase, OutgoingTarget, find_rp_owner_node, is_group_in_ssm_range,
    should_switch_to_spt, walk_pim_join_upstream,
};
use crate::multicast::rp_msdp::resolve_rp_for_group;
use crate::multicast::rpf::{RpfOutcome, resolve_rpf};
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
        let run = |ph| {
            trace_multicast(
                snapshot,
                topology,
                packed_ribs,
                route_arena,
                mcast_dp,
                start_node,
                vrf_key,
                source,
                group,
                ph,
                initial_ttl,
            )
        };
        let is_ssm = snapshot
            .devices()
            .get(start_node)
            .is_some_and(|d| is_group_in_ssm_range(d, vrf_key, group));
        let mut spt_dag = run(MulticastPhase::ShortestPathTree);
        if !is_ssm {
            let mut rpt_dag = run(MulticastPhase::SharedTree);
            rpt_dag.hops.extend(spt_dag.hops);
            spt_dag.hops = rpt_dag.hops;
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
    let ctx = TraceCtx {
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mcast_dp,
        active_mfibs,
        source,
        group,
        phase: effective_phase,
    };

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
                let (bsr_cands, bsr_mask) = bsr_slice(&mcast_dp.bsr_by_vrf, vrf_key);
                let Some((rp_ip, _, _is_bidir)) =
                    resolve_rp_for_group(snapshot, start_node, vrf_key, group, bsr_cands, bsr_mask)
                else {
                    fail_hop(
                        &mut dag,
                        (start_node, vrf_key, "local_source", "no_rp", "native_ip"),
                        MulticastDisposition::RpUnreachable,
                        format!("no RP configured or elected for ASM group {group}"),
                        format!("{start_node}:{vrf_key} rp_unreachable for {group}"),
                    );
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
                    fail_hop(
                        &mut dag,
                        (
                            start_node,
                            vrf_key,
                            "local_source",
                            "rp_unreachable",
                            "native_ip",
                        ),
                        MulticastDisposition::RpUnreachable,
                        format!("elected RP {rp_ip} is unreachable from {start_node}"),
                        format!("{start_node}:{vrf_key} rp_unreachable ({rp_ip})"),
                    );
                    return dag;
                };
                if rp_node != start_node {
                    push_hop(
                        &mut dag,
                        (
                            start_node,
                            vrf_key,
                            "local_source",
                            "directly_connected",
                            "native_ip",
                        ),
                        vec![format!("pim_register:{rp_node}({rp_ip})")],
                        MulticastDisposition::Replicated,
                        format!("PIM Register encap ({source}, {group}) -> RP {rp_node} ({rp_ip})"),
                    );
                    ctx.trace_branch(
                        &rp_node,
                        vrf_key,
                        &format!("register:{start_node}"),
                        &format!("PIM-Register[{rp_ip}]"),
                        initial_ttl.saturating_sub(1),
                        &mut BTreeSet::new(),
                        &mut dag,
                    );
                    return dag;
                }
            }
        }
    }

    ctx.trace_branch(
        start_node,
        vrf_key,
        "local_source",
        "native_ip",
        initial_ttl,
        &mut BTreeSet::new(),
        &mut dag,
    );

    dag
}

type HopMeta<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str);

fn push_hop(
    dag: &mut ReplicationDag,
    (node, vrf, in_iface, rpf_status, encap_stack): HopMeta<'_>,
    out_ifaces: Vec<String>,
    disposition: MulticastDisposition,
    detail: String,
) {
    dag.hops.push(ReplicationHop {
        node: node.to_string(),
        vrf: vrf.to_string(),
        in_iface: in_iface.to_string(),
        rpf_status: rpf_status.to_string(),
        out_ifaces,
        encap_stack: encap_stack.to_string(),
        disposition,
        detail,
    });
}

fn fail_hop(
    dag: &mut ReplicationDag,
    meta: HopMeta<'_>,
    disposition: MulticastDisposition,
    detail: String,
    reason: String,
) {
    push_hop(dag, meta, Vec::new(), disposition, detail);
    dag.failure_reasons.push(reason);
}

struct MplsWalk<'a> {
    fec_key: &'a str,
    tunnel_kind: &'a str,
    customer_vrf: &'a str,
    leaf_set: BTreeSet<String>,
    accepted_leaves: BTreeSet<String>,
    mlfib_visited: BTreeSet<(String, u32)>,
}

struct TraceCtx<'a> {
    snapshot: &'a NetworkSnapshot,
    topology: &'a SynthesizedTopology,
    packed_ribs: &'a BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &'a RouteArena,
    mcast_dp: &'a MulticastDataplane,
    active_mfibs: &'a BTreeMap<(String, String), Vec<MfibEntry>>,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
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
    let find = |src: Option<IpAddr>, ph: Option<MulticastPhase>| {
        entries
            .iter()
            .find(|e| e.group == group && e.source == src && ph.is_none_or(|p| e.phase == p))
    };
    let (fb1, fb2) = if phase == MulticastPhase::SharedTree {
        (None, Some(source))
    } else {
        (Some(source), None)
    };
    find(Some(source), Some(phase))
        .or_else(|| find(None, Some(phase)))
        .or_else(|| find(fb1, None))
        .or_else(|| find(fb2, None))
}

impl TraceCtx<'_> {
    #[allow(clippy::too_many_arguments)]
    fn trace_branch(
        &self,
        node: &str,
        vrf: &str,
        in_iface: &str,
        encap_stack: &str,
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
            fail_hop(
                dag,
                (node, vrf, in_iface, "loop", encap_stack),
                MulticastDisposition::LoopDetected,
                format!("cycle detected revisiting ({node}, {vrf}, {in_iface})"),
                format!("{node}:{vrf} loop_detected on {in_iface}"),
            );
            return;
        }

        let entry = select_mfib_entry(
            self.active_mfibs,
            node,
            vrf,
            self.source,
            self.group,
            self.phase,
        );
        let rpf_target = entry
            .filter(|e| e.source.is_none())
            .and_then(|e| e.rp_addr)
            .unwrap_or(self.source);

        let mut rpf_status = "directly_connected".to_string();
        if in_iface != "local_source" && encap_stack == "native_ip" {
            let rpf = resolve_rpf(
                self.snapshot,
                self.topology,
                self.packed_ribs,
                self.route_arena,
                &self.mcast_dp.mbgp_ribs,
                node,
                vrf,
                rpf_target,
                Some(self.group),
            );
            match &rpf {
                RpfOutcome::DirectlyConnected { .. } => {
                    rpf_status = "directly_connected".to_string();
                }
                RpfOutcome::Resolved { incoming_iface, .. } => {
                    let is_bidir_up = entry.is_some_and(|e| {
                        matches!(&e.iif, crate::multicast::IncomingSource::LocalSource { iface } if iface == "bidir_df")
                    });
                    if incoming_iface != in_iface && !is_bidir_up {
                        fail_hop(
                            dag,
                            (node, vrf, in_iface, "rpf_mismatch", encap_stack),
                            MulticastDisposition::RpfFailure,
                            format!(
                                "arrived on {in_iface}, expected RPF interface {incoming_iface} toward {rpf_target}"
                            ),
                            format!(
                                "{node}:{vrf} rpf_failure arrived={in_iface} expected={incoming_iface}"
                            ),
                        );
                        visited.remove(&visit_key);
                        return;
                    }
                    rpf_status = "ok".to_string();
                }
                RpfOutcome::InterfaceNoPim { incoming_iface, .. } => {
                    fail_hop(
                        dag,
                        (node, vrf, in_iface, "no_pim_on_rpf_interface", encap_stack),
                        MulticastDisposition::NoPimOnInterface,
                        format!("RPF interface {incoming_iface} does not have PIM enabled"),
                        format!("{node}:{vrf} no_pim_on_interface {incoming_iface}"),
                    );
                    visited.remove(&visit_key);
                    return;
                }
                RpfOutcome::NoRoute => {
                    fail_hop(
                        dag,
                        (node, vrf, in_iface, "no_rpf_route", encap_stack),
                        MulticastDisposition::RpfFailure,
                        format!("no RPF route toward {rpf_target}"),
                        format!("{node}:{vrf} no_rpf_route to {rpf_target}"),
                    );
                    visited.remove(&visit_key);
                    return;
                }
            }
        } else if encap_stack != "native_ip" {
            rpf_status = "tunnel_ok".to_string();
        }

        let Some(mfib_entry) = entry else {
            push_hop(
                dag,
                (node, vrf, in_iface, &rpf_status, encap_stack),
                Vec::new(),
                MulticastDisposition::NoReceiversPruned,
                format!("no MFIB state for ({}, {})", self.source, self.group),
            );
            visited.remove(&visit_key);
            return;
        };

        if mfib_entry.oifs.is_empty() {
            push_hop(
                dag,
                (node, vrf, in_iface, &rpf_status, encap_stack),
                Vec::new(),
                MulticastDisposition::NoReceiversPruned,
                "empty OIF list".to_string(),
            );
            visited.remove(&visit_key);
            return;
        }

        let mut out_labels = Vec::new();
        let mut next_hops: Vec<(String, String, String, String)> = Vec::new();
        let mut pmsi_core_walks: Vec<(String, Vec<String>, String)> = Vec::new();
        let mut delivered_here = false;
        let mut delivered_snoop = false;

        for oif in &mfib_entry.oifs {
            match oif {
                OutgoingTarget::LocalReceiver { iface } => {
                    if !self.check_boundary_and_ttl(
                        node,
                        iface,
                        ttl,
                        dag,
                        &rpf_status,
                        in_iface,
                        encap_stack,
                    ) {
                        continue;
                    }
                    out_labels.push(format!("local:{iface}"));
                    let rx = (node.to_string(), iface.clone());
                    if !dag.delivered_receivers.contains(&rx) {
                        dag.delivered_receivers.push(rx);
                    }
                    delivered_here = true;
                }
                OutgoingTarget::L2SnoopingPorts { vlan, ports } => {
                    if ports.is_empty() {
                        continue;
                    }
                    let label = format!("vlan{vlan}:[{}]", ports.join(","));
                    out_labels.push(label.clone());
                    let rx = (node.to_string(), label);
                    if !dag.delivered_receivers.contains(&rx) {
                        dag.delivered_receivers.push(rx);
                    }
                    delivered_snoop = true;
                }
                OutgoingTarget::Interface { iface, next_node } => {
                    if iface == in_iface
                        || !self.check_boundary_and_ttl(
                            node,
                            iface,
                            ttl,
                            dag,
                            &rpf_status,
                            in_iface,
                            encap_stack,
                        )
                    {
                        continue;
                    }
                    out_labels.push(iface.clone());
                    if let Some(peer) = next_node {
                        let remote_if = remote_iface_to_peer(node, iface, peer, self.topology)
                            .unwrap_or_else(|| "unknown".to_string());
                        next_hops.push((
                            peer.clone(),
                            vrf.to_string(),
                            remote_if,
                            "native_ip".to_string(),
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
                    pmsi_core_walks.push((
                        tunnel_kind.clone(),
                        egress_pes.clone(),
                        pmsi_stack.clone(),
                    ));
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

        push_hop(
            dag,
            (node, vrf, in_iface, &rpf_status, encap_stack),
            out_labels,
            disposition,
            format!(
                "({}, {}) phase={}",
                self.source,
                self.group,
                self.phase.as_str()
            ),
        );

        let next_ttl = ttl.saturating_sub(1);
        for (tunnel_kind, egress_pes, pmsi_stack) in pmsi_core_walks {
            self.trace_pmsi_underlay(
                node,
                vrf,
                &tunnel_kind,
                &egress_pes,
                &pmsi_stack,
                next_ttl,
                visited,
                dag,
            );
        }
        for (next_node, next_vrf, next_in_if, next_stack) in next_hops {
            self.trace_branch(
                &next_node,
                &next_vrf,
                &next_in_if,
                &next_stack,
                next_ttl,
                visited,
                dag,
            );
        }

        visited.remove(&visit_key);
    }

    #[allow(clippy::too_many_arguments)]
    fn trace_pmsi_underlay(
        &self,
        ingress_pe: &str,
        customer_vrf: &str,
        tunnel_kind: &str,
        egress_pes: &[String],
        pmsi_stack: &str,
        ttl: u8,
        visited: &mut BTreeSet<(String, String, String, String)>,
        dag: &mut ReplicationDag,
    ) {
        // 1. Stateless BIER (`RFC 8279` / `RFC 8556`) hop-by-hop BIFT bitmask replication!
        if tunnel_kind == "bier" {
            let binding = self.mcast_dp.mvpn.pmsi_bindings.iter().find(|b| {
                b.ingress_pe == ingress_pe
                    && b.vrf == customer_vrf
                    && matches!(b.tunnel, PmsiTunnelSpec::Bier { .. })
            });
            let (sd_id, bsl) = match binding.map(|b| &b.tunnel) {
                Some(PmsiTunnelSpec::Bier { sub_domain_id, bsl }) => (*sub_domain_id, *bsl),
                _ => (0, BitStringLength::Bsl256),
            };

            let bfir_meta = (
                ingress_pe,
                DEFAULT_VRF,
                "bfir_encap",
                "bier_error",
                pmsi_stack,
            );
            if let Some(col) = self
                .mcast_dp
                .bier
                .collisions
                .iter()
                .find(|c| c.sub_domain_id == sd_id)
            {
                fail_hop(
                    dag,
                    bfir_meta,
                    MulticastDisposition::BierBfrUnknown,
                    format!(
                        "duplicate BIER BFR-ID {} collision on [{}]",
                        col.bfr_id,
                        col.nodes.join(",")
                    ),
                    format!(
                        "{ingress_pe}:bier-sd{sd_id} duplicate_bfr_id {}",
                        col.bfr_id
                    ),
                );
                return;
            }
            if let Some(mm) = self
                .mcast_dp
                .bier
                .bsl_mismatches
                .iter()
                .find(|m| m.sub_domain_id == sd_id)
            {
                fail_hop(
                    dag,
                    bfir_meta,
                    MulticastDisposition::BierBfrUnknown,
                    format!(
                        "BIER BSL mismatch in sd {sd_id}: {} ({}) vs {} ({})",
                        mm.node_a,
                        mm.bsl_a.bits(),
                        mm.node_b,
                        mm.bsl_b.bits()
                    ),
                    format!("{ingress_pe}:bier-sd{sd_id} bsl_mismatch"),
                );
                return;
            }

            if !self.mcast_dp.bier.bifts.is_empty() {
                let mut target_bfr_ids = Vec::new();
                for pe in egress_pes {
                    if let Some((&(_, bid), _)) = self
                        .mcast_dp
                        .bier
                        .bfr_id_map
                        .iter()
                        .find(|((s, _), owner)| *s == sd_id && *owner == pe)
                    {
                        target_bfr_ids.push(bid);
                    } else {
                        fail_hop(
                            dag,
                            bfir_meta,
                            MulticastDisposition::BierBfrUnknown,
                            format!("egress BFER {pe} has no valid BFR-ID in BIER sd {sd_id}"),
                            format!("{ingress_pe}:bier-sd{sd_id} unknown_bfr_id for {pe}"),
                        );
                    }
                }
                if !target_bfr_ids.is_empty() {
                    let (delivered_bfers, bier_hops) = self
                        .mcast_dp
                        .bier
                        .replicate_packet_detailed(ingress_pe, sd_id, bsl, &target_bfr_ids);
                    for (bfr, out_if, nbr, si, lbl, copy_bs) in &bier_hops {
                        if bfr == ingress_pe {
                            continue;
                        }
                        let bits = copy_bs.active_global_bfr_ids(*si, bsl);
                        push_hop(
                            dag,
                            (
                                bfr,
                                DEFAULT_VRF,
                                "bier_transit",
                                "tunnel_ok",
                                &format!(
                                    "BIER[sd={sd_id},si={si},bsl={},lbl={lbl},bs={bits:?}]",
                                    bsl.bits()
                                ),
                            ),
                            vec![format!("{out_if}->{nbr}")],
                            MulticastDisposition::Replicated,
                            format!("stateless BIFT F-BM forward to {nbr}, bits={bits:?}"),
                        );
                    }
                    for bfer in delivered_bfers {
                        self.trace_branch(
                            &bfer,
                            customer_vrf,
                            "pmsi:bier",
                            pmsi_stack,
                            ttl,
                            visited,
                            dag,
                        );
                    }
                }
                return;
            }
        }

        // 2. MPLS `1-to-N` `MLFIB` (`mLDP`, `RSVP-TE P2MP`, `SR Tree-SID`) hop-by-hop core replication!
        if matches!(tunnel_kind, "mldp_p2mp" | "rsvp_te_p2mp" | "sr_tree_sid") {
            if let Some(headend_entry) = find_headend_mlfib_entry(
                &self.mcast_dp.mpls_multicast.mlfibs,
                ingress_pe,
                customer_vrf,
                tunnel_kind,
            ) {
                if !headend_entry.branches.is_empty() {
                    let mut walk = MplsWalk {
                        fec_key: &headend_entry.fec_key,
                        tunnel_kind,
                        customer_vrf,
                        leaf_set: egress_pes.iter().cloned().collect(),
                        accepted_leaves: BTreeSet::new(),
                        mlfib_visited: BTreeSet::new(),
                    };

                    for br in &headend_entry.branches {
                        let Some(used_if) =
                            select_active_branch_iface(self.snapshot, ingress_pe, br)
                        else {
                            continue;
                        };
                        let next_lbl = match br.label_action {
                            MplsMulticastLabelAction::Push(l)
                            | MplsMulticastLabelAction::Swap(l) => l,
                            MplsMulticastLabelAction::Pop => 0,
                        };
                        let remote_in = remote_iface_to_peer(
                            ingress_pe,
                            &used_if,
                            &br.next_hop_node,
                            self.topology,
                        )
                        .unwrap_or_else(|| "mpls_core".to_string());
                        self.trace_mpls_core_hop(
                            &br.next_hop_node,
                            &remote_in,
                            next_lbl,
                            ttl,
                            &mut walk,
                            visited,
                            dag,
                        );
                    }
                    return;
                }
            }
        }

        // 3. Unicast / GRE / Overlay tunnel endpoint delivery.
        for pe in egress_pes {
            self.trace_branch(
                pe,
                customer_vrf,
                &format!("pmsi:{tunnel_kind}"),
                pmsi_stack,
                ttl,
                visited,
                dag,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn trace_mpls_core_hop(
        &self,
        cur_lsr: &str,
        in_iface: &str,
        in_label: u32,
        ttl: u8,
        walk: &mut MplsWalk<'_>,
        visited: &mut BTreeSet<(String, String, String, String)>,
        dag: &mut ReplicationDag,
    ) {
        let transit_entry = self
            .mcast_dp
            .mpls_multicast
            .mlfibs
            .get(cur_lsr)
            .and_then(|list| {
                list.iter().find(|e| {
                    e.fec_key == walk.fec_key && (e.in_label == in_label || in_label == 0)
                })
            });

        if walk.leaf_set.contains(cur_lsr) && transit_entry.is_none() {
            if walk.accepted_leaves.insert(cur_lsr.to_string()) {
                self.trace_branch(
                    cur_lsr,
                    walk.customer_vrf,
                    &format!("pmsi:{}:{in_iface}", walk.tunnel_kind),
                    &format!("MPLS[{}:pop->{}]", walk.tunnel_kind, walk.customer_vrf),
                    ttl,
                    visited,
                    dag,
                );
            }
            return;
        }

        let Some(mlfib_entry) = transit_entry else {
            let stack = format!("MPLS[{}:{in_label}]", walk.tunnel_kind);
            fail_hop(
                dag,
                (cur_lsr, DEFAULT_VRF, in_iface, "mpls_blackhole", &stack),
                MulticastDisposition::MplsLabelBlackhole,
                format!(
                    "missing MLFIB entry for incoming label {in_label} ({})",
                    walk.fec_key
                ),
                format!(
                    "{cur_lsr}:mpls_label_blackhole label={in_label} fec={}",
                    walk.fec_key
                ),
            );
            return;
        };

        if !walk.mlfib_visited.insert((cur_lsr.to_string(), in_label)) {
            return;
        }

        let mut out_labels = Vec::new();
        let mut children = Vec::new();
        for br in &mlfib_entry.branches {
            let Some(used_if) = select_active_branch_iface(self.snapshot, cur_lsr, br) else {
                continue;
            };
            let (act_desc, next_lbl) = match br.label_action {
                MplsMulticastLabelAction::Push(l) => (format!("push:{l}"), l),
                MplsMulticastLabelAction::Swap(l) => (format!("swap:{l}"), l),
                MplsMulticastLabelAction::Pop => ("pop".to_string(), 0),
            };
            out_labels.push(format!("{used_if}->{}({act_desc})", br.next_hop_node));
            let remote_in =
                remote_iface_to_peer(cur_lsr, &used_if, &br.next_hop_node, self.topology)
                    .unwrap_or_else(|| "mpls_core".to_string());
            children.push((br.next_hop_node.clone(), remote_in, next_lbl));
        }

        let stack = format!("MPLS[{}:{in_label}]", walk.tunnel_kind);
        push_hop(
            dag,
            (cur_lsr, DEFAULT_VRF, in_iface, "tunnel_ok", &stack),
            out_labels,
            MulticastDisposition::Replicated,
            format!(
                "1-to-{} MLFIB replication ({})",
                children.len(),
                walk.fec_key
            ),
        );

        let next_ttl = ttl.saturating_sub(1);
        if walk.leaf_set.contains(cur_lsr) && walk.accepted_leaves.insert(cur_lsr.to_string()) {
            self.trace_branch(
                cur_lsr,
                walk.customer_vrf,
                &format!("pmsi:{}:bud", walk.tunnel_kind),
                &format!("MPLS[{}:bud->{}]", walk.tunnel_kind, walk.customer_vrf),
                next_ttl,
                visited,
                dag,
            );
        }

        for (next_lsr, next_in, next_lbl) in children {
            self.trace_mpls_core_hop(&next_lsr, &next_in, next_lbl, next_ttl, walk, visited, dag);
        }

        walk.mlfib_visited.remove(&(cur_lsr.to_string(), in_label));
    }

    #[allow(clippy::too_many_arguments)]
    fn check_boundary_and_ttl(
        &self,
        node: &str,
        out_iface: &str,
        ttl: u8,
        dag: &mut ReplicationDag,
        rpf_status: &str,
        in_iface: &str,
        encap_stack: &str,
    ) -> bool {
        let Some(dev_cfg) = self.snapshot.devices().get(node) else {
            return true;
        };
        let Some(icfg) = dev_cfg
            .neutral
            .multicast()
            .and_then(|m| m.interfaces.get(out_iface))
        else {
            return true;
        };
        let dag_vrf = dag.vrf.clone();
        if ttl < icfg.ttl_threshold {
            push_hop(
                dag,
                (node, &dag_vrf, in_iface, rpf_status, encap_stack),
                vec![out_iface.to_string()],
                MulticastDisposition::TtlThresholdExceeded,
                format!(
                    "TTL {ttl} < threshold {} on {out_iface}",
                    icfg.ttl_threshold
                ),
            );
            dag.failure_reasons
                .push(format!("{node}:{out_iface} ttl_threshold_exceeded"));
            return false;
        }
        if let Some(acl_name) = &icfg.boundary_acl {
            if acl_eval_group(&dev_cfg.neutral, acl_name, self.group).is_some_and(|(p, _)| !p) {
                push_hop(
                    dag,
                    (node, &dag_vrf, in_iface, rpf_status, encap_stack),
                    vec![out_iface.to_string()],
                    MulticastDisposition::BoundaryAclDenied,
                    format!(
                        "group {} denied by boundary ACL {acl_name} on {out_iface}",
                        self.group
                    ),
                );
                dag.failure_reasons.push(format!(
                    "{node}:{out_iface} boundary_acl_denied ({acl_name})"
                ));
                return false;
            }
        }
        true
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
    if dev
        .neutral
        .interfaces
        .get(&br.out_iface)
        .is_none_or(hier_config_ir::InterfaceConfig::is_enabled)
    {
        Some(br.out_iface.clone())
    } else {
        br.backup_iface.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dataplane;
    use crate::multicast::test_helpers::{
        active_src, iface, join, node, p4, snap, static_route, static_rp, v4, vrf, vrf_iface,
    };
    use hier_config_ir::{
        BgpProcess, BierEncap, BierSubDomainConfig, BierUnderlay, Ipv4Prefix, LabelBlock,
        MvpnSignalingMode, MvpnVrfConfig, PimMode, StaticRouteNextHop,
    };

    #[test]
    fn trace_multicast_traverses_mldp_mlfib_and_stateless_bier_transit_core_hops() {
        let make_core = |name: &str, lo: u8, bfr_id: u16| {
            let mut n = node(name, &[("Loopback0", p4(10, 0, 0, lo, 32))]);
            n.routing.bgp_processes.push(BgpProcess::new(65001));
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
        pe1.interfaces.insert(
            "Ethernet0".into(),
            vrf_iface("Ethernet0", p4(192, 168, 1, 1, 24), "CORP"),
        );
        pe1.vrfs.insert(
            "CORP".into(),
            vrf("CORP", Some("65001:1"), Some("65001:500")),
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
        mv1.active_sources.push(active_src(
            v4(192, 168, 1, 50),
            v4(239, 8, 8, 8),
            Some("Ethernet0"),
            Some(1000),
        ));

        let mut p_core = make_core("p_core", 10, 0);
        for (ifn, ip) in [
            ("Ethernet1", p4(10, 1, 10, 2, 30)),
            ("Ethernet2", p4(10, 1, 20, 1, 30)),
            ("Ethernet3", p4(10, 1, 30, 1, 30)),
        ] {
            p_core.interfaces.insert(ifn.into(), iface(ifn, ip));
        }

        let make_rx_pe = |name: &str, lo: u8, bfr_id: u16, core_ip: Ipv4Prefix| {
            let mut pe = make_core(name, lo, bfr_id);
            pe.interfaces
                .insert("Ethernet1".into(), iface("Ethernet1", core_ip));
            pe.interfaces.insert(
                "Ethernet0".into(),
                vrf_iface("Ethernet0", p4(192, 168, lo, 1, 24), "CORP"),
            );
            pe.vrfs.insert(
                "CORP".into(),
                vrf("CORP", Some(&format!("65001:{lo}")), Some("65001:500")),
            );
            pe.multicast_mut().vrf_mut("CORP").mvpn = Some(MvpnVrfConfig::default());
            pe.multicast_mut()
                .interface_mut("Ethernet0")
                .static_joins
                .push(join(v4(239, 8, 8, 8)));
            pe
        };

        let dp = Dataplane::from_snapshot(&snap([
            ("pe1", pe1),
            ("p_core", p_core),
            ("pe2", make_rx_pe("pe2", 2, 2, p4(10, 1, 20, 2, 30))),
            ("pe3", make_rx_pe("pe3", 3, 3, p4(10, 1, 30, 2, 30))),
        ]));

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
        let setup_pim = |cfg: &mut hier_config_ir::NeutralConfig, pim_ifaces: &[&str]| {
            let m = cfg.multicast_mut();
            m.default_vrf_mut().enabled = true;
            m.default_vrf_mut()
                .rp_config
                .static_rps
                .push(static_rp(v4(10, 255, 0, 1)));
            for &ifn in pim_ifaces {
                m.interface_mut(ifn).pim_mode = Some(PimMode::Sparse);
            }
        };

        let mut fhr = node(
            "fhr",
            &[
                ("Ethernet0", p4(192, 168, 1, 1, 24)),
                ("Ethernet1", p4(10, 0, 13, 1, 30)),
                ("Ethernet2", p4(10, 0, 12, 1, 30)),
            ],
        );
        fhr.routing.static_routes.push(static_route(
            DEFAULT_VRF,
            p4(10, 255, 0, 1, 32),
            StaticRouteNextHop::Ip {
                address: v4(10, 0, 12, 2),
            },
            1,
        ));
        setup_pim(&mut fhr, &["Ethernet1", "Ethernet2"]);

        let mut rp = node(
            "rp",
            &[
                ("Loopback0", p4(10, 255, 0, 1, 32)),
                ("Ethernet1", p4(10, 0, 12, 2, 30)),
                ("Ethernet2", p4(10, 0, 23, 1, 30)),
            ],
        );
        setup_pim(&mut rp, &["Ethernet1", "Ethernet2"]);

        let mut lhr = node(
            "lhr",
            &[
                ("Ethernet0", p4(192, 168, 30, 1, 24)),
                ("Ethernet1", p4(10, 0, 13, 2, 30)),
                ("Ethernet2", p4(10, 0, 23, 2, 30)),
            ],
        );
        lhr.routing.static_routes.extend([
            static_route(
                DEFAULT_VRF,
                p4(192, 168, 1, 0, 24),
                StaticRouteNextHop::Ip {
                    address: v4(10, 0, 13, 1),
                },
                1,
            ),
            static_route(
                DEFAULT_VRF,
                p4(10, 255, 0, 1, 32),
                StaticRouteNextHop::Ip {
                    address: v4(10, 0, 23, 1),
                },
                1,
            ),
        ]);
        setup_pim(&mut lhr, &["Ethernet0", "Ethernet1", "Ethernet2"]);
        lhr.multicast_mut()
            .interface_mut("Ethernet0")
            .static_joins
            .push(join(v4(239, 42, 42, 42)));

        let dp = Dataplane::from_snapshot(&snap([("fhr", fhr), ("rp", rp), ("lhr", lhr)]));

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
