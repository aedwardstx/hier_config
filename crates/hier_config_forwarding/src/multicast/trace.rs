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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::firewall::InterfaceFilterContext;
use hier_config_ir::{AclAction, BitStringLength, DEFAULT_VRF, NeutralConfig, PmsiTunnelSpec};
use hier_config_topology::{NetworkSnapshot, RuntimeResolutions, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use super::{acl_eval_group, bsr_slice, remote_iface_to_peer};
use crate::acl::{test_filter_full_with_resolutions, test_ipv6_filter_full_with_resolutions};
use crate::header_space::{Flow, TcpFlags};
use crate::linux_tc::{DEFAULT_PACKET_TTL, PacketMeta};
use crate::mpls::bier::bfr_id_to_si_and_bit;
use crate::mpls::{BierBitString, MlfibEntry, MplsMulticastLabelAction};
use crate::multicast::MulticastDataplane;
use crate::multicast::mfib::{
    MfibEntry, MulticastPhase, OutgoingTarget, find_rp_owner_node, is_group_in_ssm_range,
    should_switch_to_spt, walk_pim_join_upstream,
};
use crate::multicast::rp_msdp::resolve_rp_for_group;
use crate::multicast::rpf::{RpfOutcome, find_l3_peer_on_iface, resolve_rpf};
use crate::route_arena::{PackedVrfRib, RouteArena};
use crate::trace_extensions::FailureMask;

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
    /// Blocked by an interface ingress or egress IPv4/IPv6 ACL.
    DeniedByAcl,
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
            Self::DeniedByAcl => "denied_by_acl",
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

/// Optional per-query parameters for [`trace_multicast_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MulticastTraceOptions<'a> {
    /// Ephemeral link/node failure mask applied without rebuilding [`NetworkSnapshot`].
    pub failure_mask: Option<&'a FailureMask>,
    /// 6-bit IP DSCP value (`0..=63`) for extended ACL evaluation.
    pub dscp: u8,
    /// Initial IP TTL / hop-limit (`64` by default).
    pub initial_ttl: u8,
    /// IP protocol number for ACL evaluation (`17` = UDP by default).
    pub ip_protocol: u8,
    /// Source L4 port for ACL evaluation (`0` by default).
    pub src_port: u16,
    /// Destination L4 port for ACL evaluation (`0` by default).
    pub dst_port: u16,
    /// Optional Junos `from interface` / `from interface-group` filter context.
    pub interface_filter_ctx: Option<&'a InterfaceFilterContext>,
}

impl Default for MulticastTraceOptions<'_> {
    fn default() -> Self {
        Self {
            failure_mask: None,
            dscp: 0,
            initial_ttl: DEFAULT_PACKET_TTL,
            ip_protocol: 17,
            src_port: 0,
            dst_port: 0,
            interface_filter_ctx: None,
        }
    }
}

impl<'a> MulticastTraceOptions<'a> {
    /// Attaches an ephemeral [`FailureMask`] (`fail_nodes` + `fail_edges`).
    #[must_use]
    pub const fn with_failure_mask(mut self, failure_mask: &'a FailureMask) -> Self {
        self.failure_mask = Some(failure_mask);
        self
    }

    /// Sets the 6-bit IP DSCP value (`0..=63`) carried into ACL evaluation.
    #[must_use]
    pub const fn with_dscp(mut self, dscp: u8) -> Self {
        self.dscp = dscp & 0x3f;
        self
    }

    /// Sets the initial IP TTL / hop-limit.
    #[must_use]
    pub const fn with_initial_ttl(mut self, initial_ttl: u8) -> Self {
        self.initial_ttl = initial_ttl;
        self
    }

    /// Sets the IP protocol number for ACL evaluation (default `17` = UDP).
    #[must_use]
    pub const fn with_ip_protocol(mut self, ip_protocol: u8) -> Self {
        self.ip_protocol = ip_protocol;
        self
    }

    /// Sets the L4 source and destination ports for ACL evaluation.
    #[must_use]
    pub const fn with_ports(mut self, src_port: u16, dst_port: u16) -> Self {
        self.src_port = src_port;
        self.dst_port = dst_port;
        self
    }

    /// Attaches an optional Junos [`InterfaceFilterContext`].
    #[must_use]
    pub const fn with_interface_filter_context(mut self, ctx: &'a InterfaceFilterContext) -> Self {
        self.interface_filter_ctx = Some(ctx);
        self
    }
}

/// Zero-clone two-tier MFIB view checking a small per-query SPT delta overlay
/// before falling back to `&mcast_dp.mfibs`.
struct MfibView<'a> {
    base: &'a BTreeMap<(String, String), Vec<MfibEntry>>,
    overlay: Option<BTreeMap<(String, String), Vec<MfibEntry>>>,
}

impl<'a> MfibView<'a> {
    const fn new(
        base: &'a BTreeMap<(String, String), Vec<MfibEntry>>,
        overlay: Option<BTreeMap<(String, String), Vec<MfibEntry>>>,
    ) -> Self {
        Self { base, overlay }
    }

    fn has_phase_entry(&self, node: &str, vrf: &str, group: IpAddr, phase: MulticastPhase) -> bool {
        let key = (node.to_string(), vrf.to_string());
        let matches_phase =
            |entries: &[MfibEntry]| entries.iter().any(|e| e.group == group && e.phase == phase);
        self.overlay
            .as_ref()
            .and_then(|m| m.get(&key))
            .is_some_and(|v| matches_phase(v))
            || self.base.get(&key).is_some_and(|v| matches_phase(v))
    }

    fn select_entry(
        &self,
        node: &str,
        vrf: &str,
        source: IpAddr,
        group: IpAddr,
        phase: MulticastPhase,
    ) -> Option<&MfibEntry> {
        let key = (node.to_string(), vrf.to_string());
        let overlay_entries = self.overlay.as_ref().and_then(|m| m.get(&key));
        let base_entries = self.base.get(&key);
        let find_in = |entries: Option<&'a Vec<MfibEntry>>,
                       src: Option<IpAddr>,
                       ph: Option<MulticastPhase>| {
            entries?
                .iter()
                .find(|e| e.group == group && e.source == src && ph.is_none_or(|p| e.phase == p))
        };
        let find = |src: Option<IpAddr>, ph: Option<MulticastPhase>| {
            overlay_entries
                .and_then(|v| {
                    v.iter().find(|e| {
                        e.group == group && e.source == src && ph.is_none_or(|p| e.phase == p)
                    })
                })
                .or_else(|| find_in(base_entries, src, ph))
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
}

/// Builds query-time `(source, group)` SPT delta overlay entries when `active_sources` was not
/// pre-declared in CLI configuration, walking upstream from existing ASM `(*,G)` receivers.
///
/// Only `(node, vrf)` keys actually touched by the dynamic SPT walk are inserted into the
/// returned delta map — avoiding fleet-wide `mcast_dp.mfibs.clone()`.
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
    let mut overlay: BTreeMap<(String, String), Vec<MfibEntry>> = BTreeMap::new();
    for entry in table.into_values() {
        let key = (entry.node.clone(), entry.vrf.clone());
        let list = overlay.entry(key.clone()).or_default();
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
            let mut merged = entry;
            if let Some(base_existing) = mcast_dp.mfibs.get(&key).and_then(|v| {
                v.iter().find(|x| {
                    x.source == merged.source && x.group == merged.group && x.phase == merged.phase
                })
            }) {
                let mut combined = base_existing.clone();
                for oif in merged.oifs {
                    if !combined.oifs.contains(&oif) {
                        combined.oifs.push(oif);
                    }
                }
                merged = combined;
            }
            list.push(merged);
        }
    }
    overlay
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
    trace_multicast_with_options(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mcast_dp,
        start_node,
        vrf,
        source,
        group,
        phase,
        MulticastTraceOptions::default().with_initial_ttl(initial_ttl),
    )
}

/// Traces a multicast packet `(source, group)` from `(start_node, vrf)` through
/// the converged `MulticastDataplane` with [`MulticastTraceOptions`] (`FailureMask`,
/// DSCP, TTL, L4 ports, and optional [`InterfaceFilterContext`]).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn trace_multicast_with_options(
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
    options: MulticastTraceOptions<'_>,
) -> ReplicationDag {
    let vrf_key = if vrf.is_empty() { DEFAULT_VRF } else { vrf };
    if phase == MulticastPhase::Both {
        let run = |ph| {
            trace_multicast_with_options(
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
                options,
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

    if options
        .failure_mask
        .is_some_and(|m| m.is_node_failed(start_node))
    {
        fail_hop(
            &mut dag,
            (
                start_node,
                vrf_key,
                "local_source",
                "node_failed",
                "native_ip",
            ),
            MulticastDisposition::RpfFailure,
            format!("start node {start_node} failed by FailureMask"),
            format!("{start_node}:{vrf_key} node_failed"),
        );
        return dag;
    }

    // Check if we need dynamic query-time SPT synthesis for CLI configs without `active_sources`.
    let has_start_spt = mcast_dp
        .mfibs
        .get(&(start_node.to_string(), vrf_key.to_string()))
        .is_some_and(|v| {
            v.iter()
                .any(|e| e.group == group && e.source == Some(source) && e.phase == effective_phase)
        });
    let dynamic_overlay = if effective_phase == MulticastPhase::ShortestPathTree && !has_start_spt {
        let ov = build_dynamic_spt_overlay(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mcast_dp,
            vrf_key,
            source,
            group,
        );
        (!ov.is_empty()).then_some(ov)
    } else {
        None
    };
    let mfib_view = MfibView::new(&mcast_dp.mfibs, dynamic_overlay);
    let ctx = TraceCtx {
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mcast_dp,
        mfib_view: &mfib_view,
        source,
        group,
        phase: effective_phase,
        failure_mask: options.failure_mask,
        dscp: options.dscp,
        ip_protocol: options.ip_protocol,
        src_port: options.src_port,
        dst_port: options.dst_port,
        interface_filter_ctx: options.interface_filter_ctx,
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
            let has_explicit_fhr_rpt =
                mfib_view.has_phase_entry(start_node, vrf_key, group, MulticastPhase::SharedTree);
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
                if ctx.is_node_failed(&rp_node) {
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
                        format!("elected RP {rp_node} ({rp_ip}) failed by FailureMask"),
                        format!("{start_node}:{vrf_key} rp_unreachable ({rp_node} failed)"),
                    );
                    return dag;
                }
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
                        options.initial_ttl.saturating_sub(1),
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
        options.initial_ttl,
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
    mfib_view: &'a MfibView<'a>,
    source: IpAddr,
    group: IpAddr,
    phase: MulticastPhase,
    failure_mask: Option<&'a FailureMask>,
    dscp: u8,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    interface_filter_ctx: Option<&'a InterfaceFilterContext>,
}

impl TraceCtx<'_> {
    fn is_node_failed(&self, node: &str) -> bool {
        self.failure_mask.is_some_and(|m| m.is_node_failed(node))
    }

    fn is_iface_failed(&self, node: &str, iface: &str) -> bool {
        self.failure_mask
            .is_some_and(|m| m.is_interface_failed(node, iface))
    }

    fn is_link_failed(&self, node: &str, out_iface: &str, peer: Option<&str>) -> bool {
        if self.is_iface_failed(node, out_iface) {
            return true;
        }
        if let Some(p) = peer {
            if self.is_node_failed(p) {
                return true;
            }
            if let Some(remote_if) = remote_iface_to_peer(node, out_iface, p, self.topology)
                && self.is_iface_failed(p, &remote_if)
            {
                return true;
            }
        }
        false
    }

    fn replicate_bier_with_failure_mask(
        &self,
        bfir: &str,
        sub_domain_id: u8,
        bsl: BitStringLength,
        target_bfr_ids: &[u16],
    ) -> (
        Vec<String>,
        Vec<(String, String, String, u16, u32, BierBitString)>,
    ) {
        let bier = &self.mcast_dp.bier;
        let mut by_si: BTreeMap<u16, BierBitString> = BTreeMap::new();
        for &id in target_bfr_ids {
            if let Some((si, bit)) = bfr_id_to_si_and_bit(id, bsl) {
                by_si.entry(si).or_default().set_bfr(bit);
            }
        }
        let mut delivered = Vec::new();
        let mut hops = Vec::new();

        for (set_id, initial_bs) in by_si {
            let mut queue: VecDeque<(String, BierBitString)> = VecDeque::new();
            let mut visited: BTreeSet<(String, BierBitString)> = BTreeSet::new();
            queue.push_back((bfir.to_string(), initial_bs));

            while let Some((cur_node, mut rem_bs)) = queue.pop_front() {
                if rem_bs.is_empty()
                    || self.is_node_failed(&cur_node)
                    || !visited.insert((cur_node.clone(), rem_bs))
                {
                    continue;
                }
                for bit in rem_bs.active_bfr_ids() {
                    let global_id = set_id.saturating_mul(bsl.bits()).saturating_add(bit);
                    if bier
                        .bfr_id_map
                        .get(&(sub_domain_id, global_id))
                        .is_some_and(|n| n == &cur_node)
                    {
                        if !delivered.contains(&cur_node) {
                            delivered.push(cur_node.clone());
                        }
                        let mut self_mask = BierBitString::empty();
                        self_mask.set_bfr(bit);
                        rem_bs = rem_bs.bitand_not(self_mask);
                    }
                }
                if rem_bs.is_empty() {
                    continue;
                }
                if let Some(entries) = bier.bifts.get(&cur_node) {
                    for entry in entries
                        .iter()
                        .filter(|e| e.sub_domain_id == sub_domain_id && e.set_id == set_id)
                    {
                        if self.is_link_failed(&cur_node, &entry.out_iface, Some(&entry.nbr_node)) {
                            continue;
                        }
                        let copy_bs = rem_bs.bitand(entry.f_bm);
                        if !copy_bs.is_empty() {
                            hops.push((
                                cur_node.clone(),
                                entry.out_iface.clone(),
                                entry.nbr_node.clone(),
                                set_id,
                                entry.out_bift_label,
                                copy_bs,
                            ));
                            rem_bs = rem_bs.bitand_not(entry.f_bm);
                            queue.push_back((entry.nbr_node.clone(), copy_bs));
                        }
                        if rem_bs.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        delivered.sort();
        (delivered, hops)
    }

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
        if self.is_node_failed(node) {
            fail_hop(
                dag,
                (node, vrf, in_iface, "node_failed", encap_stack),
                MulticastDisposition::RpfFailure,
                format!("node {node} failed by FailureMask"),
                format!("{node}:{vrf} node_failed"),
            );
            return;
        }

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

        let entry = self
            .mfib_view
            .select_entry(node, vrf, self.source, self.group, self.phase);
        let rpf_target = entry
            .filter(|e| e.source.is_none())
            .and_then(|e| e.rp_addr)
            .unwrap_or(self.source);

        let mut rpf_status = "directly_connected".to_string();
        if in_iface != "local_source" && encap_stack == "native_ip" {
            if self.is_iface_failed(node, in_iface) {
                fail_hop(
                    dag,
                    (node, vrf, in_iface, "interface_failed", encap_stack),
                    MulticastDisposition::RpfFailure,
                    format!("incoming interface {in_iface} failed by FailureMask"),
                    format!("{node}:{in_iface} interface_failed"),
                );
                visited.remove(&visit_key);
                return;
            }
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
                RpfOutcome::Resolved {
                    incoming_iface,
                    upstream_node,
                    ..
                } => {
                    let is_bidir_up = entry.is_some_and(|e| {
                        matches!(&e.iif, crate::multicast::IncomingSource::LocalSource { iface } if iface == "bidir_df")
                    });
                    let primary_rpf_failed =
                        self.is_link_failed(node, incoming_iface, upstream_node.as_deref());
                    if incoming_iface == in_iface {
                        if primary_rpf_failed {
                            fail_hop(
                                dag,
                                (node, vrf, in_iface, "rpf_link_failed", encap_stack),
                                MulticastDisposition::RpfFailure,
                                format!(
                                    "RPF link {incoming_iface} toward {rpf_target} failed by FailureMask"
                                ),
                                format!("{node}:{vrf} rpf_link_failed {incoming_iface}"),
                            );
                            visited.remove(&visit_key);
                            return;
                        }
                        rpf_status = "ok".to_string();
                    } else if is_bidir_up {
                        rpf_status = "ok".to_string();
                    } else if primary_rpf_failed {
                        let has_pim = self
                            .snapshot
                            .devices()
                            .get(node)
                            .and_then(|d| d.neutral.multicast())
                            .and_then(|m| m.interfaces.get(in_iface))
                            .is_some_and(|ic| ic.pim_mode.is_some());
                        if !has_pim {
                            fail_hop(
                                dag,
                                (node, vrf, in_iface, "no_pim_on_rpf_interface", encap_stack),
                                MulticastDisposition::NoPimOnInterface,
                                format!(
                                    "failover RPF interface {in_iface} does not have PIM enabled"
                                ),
                                format!("{node}:{vrf} no_pim_on_interface {in_iface}"),
                            );
                            visited.remove(&visit_key);
                            return;
                        }
                        rpf_status = "rpf_failover_ok".to_string();
                    } else {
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
            if let Some(dev_cfg) = self.snapshot.devices().get(node) {
                if let Some(acl_name) = iface_blocks_multicast_full(
                    &dev_cfg.neutral,
                    Some(self.snapshot.resolutions()),
                    in_iface,
                    Some(self.source),
                    self.group,
                    true,
                    self.ip_protocol,
                    self.src_port,
                    self.dst_port,
                    PacketMeta::with_dscp(self.dscp).with_ttl(ttl),
                    self.interface_filter_ctx,
                ) {
                    fail_hop(
                        dag,
                        (node, vrf, in_iface, &rpf_status, encap_stack),
                        MulticastDisposition::DeniedByAcl,
                        format!(
                            "multicast ({}, {}) denied by ingress ACL {acl_name} on {in_iface}",
                            self.source, self.group
                        ),
                        format!("{node}:{in_iface} denied_by_acl ({acl_name})"),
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

        let hops_before = dag.hops.len();
        let mut out_labels = Vec::new();
        let mut next_hops: Vec<(String, String, String, String)> = Vec::new();
        let mut pmsi_core_walks: Vec<(String, Vec<String>, String)> = Vec::new();
        let mut delivered_here = false;
        let mut delivered_snoop = false;

        for oif in &mfib_entry.oifs {
            match oif {
                OutgoingTarget::LocalReceiver { iface } => {
                    if self.is_iface_failed(node, iface) {
                        dag.failure_reasons
                            .push(format!("{node}:{iface} interface_failed"));
                        continue;
                    }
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
                    if iface == in_iface {
                        continue;
                    }
                    if self.is_link_failed(node, iface, next_node.as_deref()) {
                        dag.failure_reasons
                            .push(format!("{node}:{iface} link_failed"));
                        continue;
                    }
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
                    if self.is_node_failed(rp_node) {
                        dag.failure_reasons
                            .push(format!("{node}:pim_register->{rp_node} node_failed"));
                        continue;
                    }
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
                        if self.is_node_failed(vtep) {
                            dag.failure_reasons
                                .push(format!("{node}:evpn:vni{vni}->{vtep} node_failed"));
                            continue;
                        }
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

        if !(out_labels.is_empty() && dag.hops.len() > hops_before) {
            let disposition =
                if delivered_snoop && next_hops.is_empty() && pmsi_core_walks.is_empty() {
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
        }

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
                    let (delivered_bfers, bier_hops) =
                        if self.failure_mask.is_some_and(|m| !m.is_empty()) {
                            self.replicate_bier_with_failure_mask(
                                ingress_pe,
                                sd_id,
                                bsl,
                                &target_bfr_ids,
                            )
                        } else {
                            self.mcast_dp.bier.replicate_packet_detailed(
                                ingress_pe,
                                sd_id,
                                bsl,
                                &target_bfr_ids,
                            )
                        };
                    if delivered_bfers.is_empty()
                        && self.failure_mask.is_some_and(|m| !m.is_empty())
                    {
                        fail_hop(
                            dag,
                            bfir_meta,
                            MulticastDisposition::MplsLabelBlackhole,
                            format!(
                                "BIER replication from {ingress_pe} blocked by FailureMask in sd {sd_id}"
                            ),
                            format!("{ingress_pe}:bier-sd{sd_id} failed_by_mask"),
                        );
                    }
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

                    let mut active_branches = 0usize;
                    for br in &headend_entry.branches {
                        let Some(used_if) = select_active_branch_iface(
                            self.snapshot,
                            self.topology,
                            self.failure_mask,
                            ingress_pe,
                            br,
                        ) else {
                            continue;
                        };
                        active_branches += 1;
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
                    if active_branches == 0 {
                        let stack = format!("MPLS[{tunnel_kind}:headend]");
                        fail_hop(
                            dag,
                            (ingress_pe, DEFAULT_VRF, "headend", "branch_failed", &stack),
                            MulticastDisposition::MplsLabelBlackhole,
                            format!(
                                "all headend MLFIB branches failed on {ingress_pe} ({})",
                                headend_entry.fec_key
                            ),
                            format!(
                                "{ingress_pe}:all_mlfib_branches_failed fec={}",
                                headend_entry.fec_key
                            ),
                        );
                    }
                    return;
                }
            }
        }

        // 3. Unicast / GRE / Overlay tunnel endpoint delivery.
        for pe in egress_pes {
            if self.is_node_failed(pe) {
                dag.failure_reasons
                    .push(format!("{ingress_pe}:pmsi:{tunnel_kind}->{pe} node_failed"));
                continue;
            }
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
        if ttl == 0 {
            let stack = format!("MPLS[{}:{in_label}]", walk.tunnel_kind);
            fail_hop(
                dag,
                (cur_lsr, DEFAULT_VRF, in_iface, "ttl_exceeded", &stack),
                MulticastDisposition::TtlThresholdExceeded,
                format!(
                    "MPLS multicast TTL expired at {cur_lsr} (label={in_label}, fec={})",
                    walk.fec_key
                ),
                format!(
                    "{cur_lsr}:ttl_threshold_exceeded mpls_label={in_label} fec={}",
                    walk.fec_key
                ),
            );
            return;
        }

        if self.is_node_failed(cur_lsr) {
            let stack = format!("MPLS[{}:{in_label}]", walk.tunnel_kind);
            fail_hop(
                dag,
                (cur_lsr, DEFAULT_VRF, in_iface, "node_failed", &stack),
                MulticastDisposition::MplsLabelBlackhole,
                format!("transit LSR {cur_lsr} failed by FailureMask"),
                format!("{cur_lsr}:node_failed fec={}", walk.fec_key),
            );
            return;
        }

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
            let Some(used_if) = select_active_branch_iface(
                self.snapshot,
                self.topology,
                self.failure_mask,
                cur_lsr,
                br,
            ) else {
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
        if !mlfib_entry.branches.is_empty() && children.is_empty() {
            fail_hop(
                dag,
                (cur_lsr, DEFAULT_VRF, in_iface, "branch_failed", &stack),
                MulticastDisposition::MplsLabelBlackhole,
                format!("all MLFIB branches failed on {cur_lsr} ({})", walk.fec_key),
                format!("{cur_lsr}:all_mlfib_branches_failed fec={}", walk.fec_key),
            );
            walk.mlfib_visited.remove(&(cur_lsr.to_string(), in_label));
            return;
        }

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
        let dag_vrf = dag.vrf.clone();
        if let Some(acl_name) = iface_blocks_multicast_full(
            &dev_cfg.neutral,
            Some(self.snapshot.resolutions()),
            out_iface,
            Some(self.source),
            self.group,
            false,
            self.ip_protocol,
            self.src_port,
            self.dst_port,
            PacketMeta::with_dscp(self.dscp).with_ttl(ttl),
            self.interface_filter_ctx,
        ) {
            push_hop(
                dag,
                (node, &dag_vrf, in_iface, rpf_status, encap_stack),
                vec![out_iface.to_string()],
                MulticastDisposition::DeniedByAcl,
                format!(
                    "multicast ({}, {}) denied by egress ACL {acl_name} on {out_iface}",
                    self.source, self.group
                ),
            );
            dag.failure_reasons
                .push(format!("{node}:{out_iface} denied_by_acl ({acl_name})"));
            return false;
        }
        let Some(icfg) = dev_cfg
            .neutral
            .multicast()
            .and_then(|m| m.interfaces.get(out_iface))
        else {
            return true;
        };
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

/// Evaluates whether an interface's ingress or egress IPv4/IPv6 ACL blocks multicast
/// traffic `(source, group)` using full ACL evaluation via
/// [`test_filter_full_with_resolutions`] / [`test_ipv6_filter_full_with_resolutions`]
/// (honoring object groups, FQDN resolutions, wildcards, L4 ports, DSCP, TTL, and
/// [`InterfaceFilterContext`]).
///
/// Returns the denying ACL's name when blocked.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn iface_blocks_multicast_full(
    model: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
    iface_name: &str,
    source: Option<IpAddr>,
    group: IpAddr,
    is_ingress: bool,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    meta: PacketMeta,
    interface_filter_ctx: Option<&InterfaceFilterContext>,
) -> Option<String> {
    let iface = model.interfaces.get(iface_name)?;
    match group {
        IpAddr::V4(g4) => {
            let acl_name = if is_ingress {
                iface.ingress_ipv4_acl()?
            } else {
                iface.egress_ipv4_acl()?
            };
            let acl = model.ipv4_acls_or_empty().get(acl_name)?;
            let src_ip = match source {
                Some(IpAddr::V4(s4)) => IpAddr::V4(s4),
                _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            };
            let flow = Flow {
                src_ip,
                dst_ip: IpAddr::V4(g4),
                ip_protocol,
                src_port,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::default(),
            };
            let res = test_filter_full_with_resolutions(
                Some(model),
                resolutions,
                acl,
                flow,
                meta,
                Some(iface_name),
                interface_filter_ctx,
            );
            (res.action == AclAction::Deny).then(|| acl_name.to_string())
        }
        IpAddr::V6(g6) => {
            let acl_name = if is_ingress {
                iface.ingress_ipv6_acl()?
            } else {
                iface.egress_ipv6_acl()?
            };
            let acl = model.ipv6_acls_or_empty().get(acl_name)?;
            let src_ip = match source {
                Some(IpAddr::V6(s6)) => IpAddr::V6(s6),
                _ => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let flow = Flow {
                src_ip,
                dst_ip: IpAddr::V6(g6),
                ip_protocol,
                src_port,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::default(),
            };
            let res = test_ipv6_filter_full_with_resolutions(
                Some(model),
                resolutions,
                acl,
                flow,
                meta,
                Some(iface_name),
                interface_filter_ctx,
            );
            (res.action == AclAction::Deny).then(|| acl_name.to_string())
        }
    }
}

/// Evaluates whether an interface's ingress or egress IPv4/IPv6 ACL blocks multicast
/// traffic `(source, group)`, returning the denying ACL's name when blocked.
#[must_use]
pub fn iface_blocks_multicast(
    model: &NeutralConfig,
    iface_name: &str,
    source: Option<IpAddr>,
    group: IpAddr,
    is_ingress: bool,
) -> Option<String> {
    iface_blocks_multicast_full(
        model,
        None,
        iface_name,
        source,
        group,
        is_ingress,
        17,
        0,
        0,
        PacketMeta::default(),
        None,
    )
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
    topology: &SynthesizedTopology,
    failure_mask: Option<&FailureMask>,
    node: &str,
    br: &crate::mpls::MplsReplicationBranch,
) -> Option<String> {
    if failure_mask.is_some_and(|m| m.is_node_failed(node) || m.is_node_failed(&br.next_hop_node)) {
        return None;
    }
    let dev = snapshot.devices().get(node)?;
    let iface_usable = |if_name: &str| {
        let statically_up = dev
            .neutral
            .interfaces
            .get(if_name)
            .is_none_or(hier_config_ir::InterfaceConfig::is_enabled);
        if !statically_up {
            return false;
        }
        let Some(mask) = failure_mask else {
            return true;
        };
        if mask.is_interface_failed(node, if_name) {
            return false;
        }
        if let Some(remote_if) = remote_iface_to_peer(node, if_name, &br.next_hop_node, topology)
            && mask.is_interface_failed(&br.next_hop_node, &remote_if)
        {
            return false;
        }
        let peers = find_l3_peer_on_iface(node, if_name, topology);
        peers.is_empty()
            || peers.iter().any(|(peer, rif)| {
                !mask.is_node_failed(peer) && !mask.is_interface_failed(peer, rif)
            })
    };
    if iface_usable(&br.out_iface) {
        Some(br.out_iface.clone())
    } else {
        br.backup_iface
            .as_ref()
            .filter(|b| iface_usable(b))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multicast::test_helpers::TestDataplane as Dataplane;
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
        let setup_pim = |cfg: &mut NeutralConfig, pim_ifaces: &[&str]| {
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

    #[test]
    fn mpls_p2mp_core_hop_halts_when_ttl_reaches_zero() {
        let make_core = |name: &str, lo: u8| {
            let mut n = node(name, &[("Loopback0", p4(10, 0, 0, lo, 32))]);
            n.routing.bgp_processes.push(BgpProcess::new(65001));
            n.multicast_mut().mpls_mut().mldp_enabled = true;
            n
        };

        let mut pe1 = make_core("pe1", 1);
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
            ..MvpnVrfConfig::default()
        });
        mv1.active_sources.push(active_src(
            v4(192, 168, 1, 50),
            v4(239, 8, 8, 8),
            Some("Ethernet0"),
            Some(1000),
        ));

        let mut p_core = make_core("p_core", 10);
        p_core
            .interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 10, 2, 30)));
        p_core
            .interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 20, 1, 30)));

        let mut pe2 = make_core("pe2", 2);
        pe2.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 20, 2, 30)));
        pe2.interfaces.insert(
            "Ethernet0".into(),
            vrf_iface("Ethernet0", p4(192, 168, 2, 1, 24), "CORP"),
        );
        pe2.vrfs.insert(
            "CORP".into(),
            vrf("CORP", Some("65001:2"), Some("65001:500")),
        );
        pe2.multicast_mut().vrf_mut("CORP").mvpn = Some(MvpnVrfConfig::default());
        pe2.multicast_mut()
            .interface_mut("Ethernet0")
            .static_joins
            .push(join(v4(239, 8, 8, 8)));

        let dp = Dataplane::from_snapshot(&snap([("pe1", pe1), ("p_core", p_core), ("pe2", pe2)]));

        let dag = trace_multicast(
            dp.snapshot(),
            dp.topology(),
            dp.packed_ribs(),
            dp.route_arena(),
            dp.multicast(),
            "pe1",
            "CORP",
            v4(192, 168, 1, 50),
            v4(239, 8, 8, 8),
            MulticastPhase::SharedTree,
            1,
        );
        assert!(
            dag.delivered_receivers.is_empty(),
            "TTL=1 must not cross p_core to pe2, got {:?}",
            dag.delivered_receivers
        );
        assert!(
            dag.hops.iter().any(|h| h.node == "p_core"
                && h.disposition == MulticastDisposition::TtlThresholdExceeded),
            "expected TtlThresholdExceeded at p_core, got {:?}",
            dag.hops
        );
    }

    #[test]
    fn iface_blocks_multicast_honors_object_groups() {
        use hier_config_ir::{AclLine, IpAccessList, NetworkObjectGroup};

        let mut cfg = node("r1", &[("Ethernet0", p4(10, 0, 0, 1, 24))]);
        cfg.interfaces
            .get_mut("Ethernet0")
            .expect("e0")
            .security_mut()
            .ingress_ipv4_acl = Some("MCAST_OG".into());
        cfg.security_mut().network_object_groups.insert(
            "ALLOWED_GROUPS",
            NetworkObjectGroup {
                name: "ALLOWED_GROUPS".into(),
                prefixes: vec![p4(239, 10, 0, 0, 16)],
                ..NetworkObjectGroup::default()
            },
        );
        let mut permit_og = AclLine::new(AclAction::Permit);
        permit_og.dst_object_group = Some("ALLOWED_GROUPS".into());
        cfg.security_mut().ipv4_acls.insert_val(
            "MCAST_OG",
            IpAccessList {
                name: "MCAST_OG".into(),
                lines: vec![permit_og],
            },
        );

        // Group inside object-group is permitted; group outside is denied by implicit deny.
        assert_eq!(
            iface_blocks_multicast(
                &cfg,
                "Ethernet0",
                Some(v4(10, 0, 0, 5)),
                v4(239, 10, 1, 1),
                true
            ),
            None
        );
        assert_eq!(
            iface_blocks_multicast(
                &cfg,
                "Ethernet0",
                Some(v4(10, 0, 0, 5)),
                v4(239, 99, 1, 1),
                true
            ),
            Some("MCAST_OG".into())
        );
    }

    #[test]
    fn dynamic_spt_overlay_only_contains_touched_keys_without_cloning_fleet_mfibs() {
        let mut fhr = node(
            "fhr",
            &[
                ("Ethernet0", p4(192, 168, 1, 1, 24)),
                ("Ethernet1", p4(10, 0, 12, 1, 30)),
            ],
        );
        fhr.multicast_mut().default_vrf_mut().enabled = true;
        fhr.multicast_mut()
            .default_vrf_mut()
            .rp_config
            .static_rps
            .push(static_rp(v4(10, 0, 12, 2)));
        fhr.multicast_mut().interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);

        let mut lhr = node(
            "lhr",
            &[
                ("Loopback0", p4(10, 0, 12, 2, 32)),
                ("Ethernet1", p4(10, 0, 12, 2, 30)),
                ("Ethernet0", p4(192, 168, 2, 1, 24)),
            ],
        );
        lhr.routing.static_routes.push(static_route(
            DEFAULT_VRF,
            p4(192, 168, 1, 0, 24),
            StaticRouteNextHop::Ip {
                address: v4(10, 0, 12, 1),
            },
            1,
        ));
        lhr.multicast_mut().default_vrf_mut().enabled = true;
        lhr.multicast_mut()
            .default_vrf_mut()
            .rp_config
            .static_rps
            .push(static_rp(v4(10, 0, 12, 2)));
        lhr.multicast_mut().interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        lhr.multicast_mut().interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        lhr.multicast_mut()
            .interface_mut("Ethernet0")
            .static_joins
            .push(join(v4(239, 50, 50, 50)));

        // Unrelated router in a different VRF that must NOT be cloned into the SPT delta overlay.
        let mut other = node("other", &[("Ethernet0", p4(172, 16, 1, 1, 24))]);
        other
            .interfaces
            .get_mut("Ethernet0")
            .expect("e0")
            .l3_mut()
            .vrf = Some("OTHER_VRF".into());
        other
            .vrfs
            .insert("OTHER_VRF".into(), vrf("OTHER_VRF", None, None));
        other.multicast_mut().vrf_mut("OTHER_VRF").enabled = true;
        other.multicast_mut().vrf_mut("OTHER_VRF").ssm_enabled = true;
        other.multicast_mut().interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        other
            .multicast_mut()
            .interface_mut("Ethernet0")
            .static_joins
            .push(hier_config_ir::MulticastGroupJoin {
                group: v4(232, 99, 99, 99),
                source: Some(v4(172, 16, 1, 10)),
            });

        let dp = Dataplane::from_snapshot(&snap([("fhr", fhr), ("lhr", lhr), ("other", other)]));
        assert!(
            dp.multicast()
                .mfibs
                .contains_key(&("other".into(), "OTHER_VRF".into()))
        );

        let overlay = build_dynamic_spt_overlay(
            dp.snapshot(),
            dp.topology(),
            dp.packed_ribs(),
            dp.route_arena(),
            dp.multicast(),
            DEFAULT_VRF,
            v4(192, 168, 1, 55),
            v4(239, 50, 50, 50),
        );
        assert!(
            !overlay.is_empty(),
            "dynamic SPT overlay should contain synthesized (S,G) entries"
        );
        assert!(
            !overlay.contains_key(&("other".into(), "OTHER_VRF".into())),
            "delta overlay must not clone untouched fleet MFIB keys"
        );

        let view = MfibView::new(&dp.multicast().mfibs, Some(overlay));
        assert!(
            view.select_entry(
                "other",
                "OTHER_VRF",
                v4(172, 16, 1, 10),
                v4(232, 99, 99, 99),
                MulticastPhase::ShortestPathTree,
            )
            .is_some(),
            "MfibView must fall back to base mfibs for untouched keys"
        );
    }
}
