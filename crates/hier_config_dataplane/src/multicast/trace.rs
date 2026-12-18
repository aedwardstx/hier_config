#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::collapsible_if,
    clippy::unnecessary_map_or
)]
//! Deterministic `1-to-N` multicast replication tree (`ReplicationDag`) tracer
//! supporting both pre-switchover (`RPT`/`I-PMSI`) and post-switchover (`SPT`/`S-PMSI`)
//! phases, RPF validation, boundary ACLs, TTL thresholds, MPLS/BIER/MVPN/EVPN
//! encapsulation transitions, and per-branch cycle detection.

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_ir::{AclAction, DEFAULT_VRF, IpPrefix};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::multicast::MulticastDataplane;
use crate::multicast::mfib::{MfibEntry, MulticastPhase, OutgoingTarget};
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
    /// BIER `BFR-ID` unknown or `BSL` mismatch.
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
    /// RPF verification status (`ok`, `directly_connected`, `no_pim_on_rpf_interface`, `no_rpf_route`, `rpf_mismatch`).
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
    let effective_phase = match phase {
        MulticastPhase::Both => MulticastPhase::ShortestPathTree,
        p => p,
    };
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

    let mut visited: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    trace_branch(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mcast_dp,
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

#[allow(clippy::too_many_arguments)]
fn trace_branch(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mcast_dp: &MulticastDataplane,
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

    // Perform RPF verification on non-source, native-IP hops.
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
            source,
            Some(group),
        );
        match &rpf {
            RpfOutcome::DirectlyConnected { .. } => {
                rpf_status = "directly_connected".to_string();
            }
            RpfOutcome::Resolved { incoming_iface, .. } => {
                if incoming_iface != in_iface {
                    dag.hops.push(ReplicationHop {
                        node: node.to_string(),
                        vrf: vrf.to_string(),
                        in_iface: in_iface.to_string(),
                        rpf_status: "rpf_mismatch".to_string(),
                        out_ifaces: Vec::new(),
                        encap_stack: encap_stack.to_string(),
                        disposition: MulticastDisposition::RpfFailure,
                        detail: format!(
                            "arrived on {in_iface}, expected RPF interface {incoming_iface}"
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
                    detail: format!("no RPF route toward source {source}"),
                });
                dag.failure_reasons
                    .push(format!("{node}:{vrf} no_rpf_route to {source}"));
                visited.remove(&visit_key);
                return;
            }
        }
    } else if encap_stack != "native_ip" {
        rpf_status = "tunnel_ok".to_string();
    }

    // Look up matching MFIB entry: prefer (S,G) for SPT, (*,G) for SharedTree (with fallback).
    let entry: Option<&MfibEntry> = mcast_dp
        .mfibs
        .get(&(node.to_string(), vrf.to_string()))
        .and_then(|entries| {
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
        });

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
    let mut delivered_here = false;
    let mut delivered_snoop = false;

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
                dag.delivered_receivers
                    .push((node.to_string(), iface.clone()));
                delivered_here = true;
            }
            OutgoingTarget::L2SnoopingPorts { vlan, ports } => {
                let label = format!("vlan{vlan}:[{}]", ports.join(","));
                out_labels.push(label.clone());
                dag.delivered_receivers.push((node.to_string(), label));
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
                        "native_ip".to_string(),
                    ));
                }
            }
            OutgoingTarget::MvpnPmsi {
                tunnel_kind,
                egress_pes,
                encap_stack: pmsi_stack,
            } => {
                for pe in egress_pes {
                    out_labels.push(format!("mvpn:{tunnel_kind}->{pe}"));
                    next_hops.push((
                        pe.clone(),
                        vrf.to_string(),
                        format!("pmsi:{tunnel_kind}"),
                        pmsi_stack.clone(),
                    ));
                }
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

    let disposition = if delivered_snoop {
        MulticastDisposition::DeliveredViaL2Snooping
    } else if delivered_here && next_hops.is_empty() {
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

    for (next_node, next_vrf, next_in_if, next_stack) in next_hops {
        trace_branch(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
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
        .model
        .multicast
        .as_deref()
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
        if let IpAddr::V4(g4) = group {
            if let Some(acl) = dev_cfg.model.ipv4_acls.get(acl_name) {
                let mut permitted = false;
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
                        permitted = line.action == AclAction::Permit;
                        break;
                    }
                }
                if !permitted {
                    dag.hops.push(ReplicationHop {
                        node: node.to_string(),
                        vrf: dag.vrf.clone(),
                        in_iface: in_iface.to_string(),
                        rpf_status: rpf_status.to_string(),
                        out_ifaces: vec![out_iface.to_string()],
                        encap_stack: encap_stack.to_string(),
                        disposition: MulticastDisposition::BoundaryAclDenied,
                        detail: format!(
                            "group {group} denied by boundary ACL {acl_name} on {out_iface}"
                        ),
                    });
                    dag.failure_reasons.push(format!(
                        "{node}:{out_iface} boundary_acl_denied ({acl_name})"
                    ));
                    return false;
                }
            }
        }
    }
    true
}

use std::collections::BTreeMap;

/// Keeps `IpPrefix` cleanly available for future IPv6 boundary ACL matching.
#[allow(dead_code)]
const fn _keep_prefix() -> usize {
    size_of::<IpPrefix>()
}
