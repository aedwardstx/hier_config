#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
//! Five first-class IP, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and MPLS (`mLDP` /
//! `RSVP-TE P2MP` / `SR Tree-SID` / `BIER`) multicast verification questions:
//!
//! - [`MulticastTreeQuestion`] (`multicastTree`)
//! - [`MulticastRpfAuditQuestion`] (`multicastRpfAudit`)
//! - [`MulticastRpStatusQuestion`] (`multicastRpStatus`)
//! - [`MvpnPmsiStatusQuestion`] (`mvpnPmsiStatus`)
//! - [`EvpnMulticastSmetQuestion`] (`evpnMulticastSmet`)

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_dataplane::{
    Dataplane, IncomingSource, MulticastPhase, OutgoingTarget, is_group_in_ssm_range,
    resolve_rp_for_group,
};
use hier_config_ir::{AclAction, DEFAULT_VRF, IpProtocol, PimMode};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable};

/// Traces a `1-to-N` multicast replication tree (`ReplicationDag`) for `(source, group)`
/// from `(start_node, vrf)` in `RPT` (`SharedTree`), `SPT` (`ShortestPathTree`), or `Both` phases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MulticastTreeQuestion {
    /// Root / source-attached device name.
    pub start_node: String,
    /// Customer / native multicast source IP.
    pub source: IpAddr,
    /// Customer / native multicast group IP.
    pub group: IpAddr,
    /// VRF name (defaults to `"default"`).
    pub vrf: String,
    /// Forwarding phase (`SharedTree`, `ShortestPathTree`, or `Both`).
    pub phase: MulticastPhase,
}

impl MulticastTreeQuestion {
    /// Creates a new [`MulticastTreeQuestion`] in `ShortestPathTree` (`SPT`) phase.
    #[must_use]
    pub fn new(start_node: impl Into<String>, source: IpAddr, group: IpAddr) -> Self {
        Self {
            start_node: start_node.into(),
            source,
            group,
            vrf: DEFAULT_VRF.to_string(),
            phase: MulticastPhase::ShortestPathTree,
        }
    }

    /// Sets the target VRF name.
    #[must_use]
    pub fn with_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.vrf = vrf.into();
        self
    }

    /// Sets the forwarding phase (`SharedTree` / `ShortestPathTree` / `Both`).
    #[must_use]
    pub const fn with_phase(mut self, phase: MulticastPhase) -> Self {
        self.phase = phase;
        self
    }

    /// Executes `trace_multicast` over `dataplane` and returns the tabular `ReplicationDag`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("source", AnswerColumnType::String),
            AnswerColumn::new("group", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("phase", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("in_iface", AnswerColumnType::String),
            AnswerColumn::new("rpf_status", AnswerColumnType::String),
            AnswerColumn::new("out_ifaces", AnswerColumnType::String),
            AnswerColumn::new("encap_stack", AnswerColumnType::String),
            AnswerColumn::new("leaf_disposition", AnswerColumnType::String),
            AnswerColumn::new("detail", AnswerColumnType::String),
        ];

        let phases_to_run: Vec<MulticastPhase> = if self.phase == MulticastPhase::Both {
            let vrf_key = if self.vrf.is_empty() {
                DEFAULT_VRF
            } else {
                self.vrf.as_str()
            };
            let is_ssm = dataplane
                .snapshot()
                .devices()
                .get(&self.start_node)
                .is_some_and(|d| is_group_in_ssm_range(d, vrf_key, self.group));
            if is_ssm {
                vec![MulticastPhase::ShortestPathTree]
            } else {
                vec![MulticastPhase::SharedTree, MulticastPhase::ShortestPathTree]
            }
        } else {
            vec![self.phase]
        };

        let mut rows = Vec::new();
        for ph in phases_to_run {
            let dag =
                dataplane.trace_multicast(&self.start_node, &self.vrf, self.source, self.group, ph);
            for h in &dag.hops {
                rows.push(
                    AnswerRow::new()
                        .with_value("source", dag.source.to_string())
                        .with_value("group", dag.group.to_string())
                        .with_value("vrf", h.vrf.as_str())
                        .with_value("phase", ph.as_str())
                        .with_value("node", h.node.as_str())
                        .with_value("in_iface", h.in_iface.as_str())
                        .with_value("rpf_status", h.rpf_status.as_str())
                        .with_value("out_ifaces", h.out_ifaces.join(","))
                        .with_value("encap_stack", h.encap_stack.as_str())
                        .with_value("leaf_disposition", h.disposition.as_str())
                        .with_value("detail", h.detail.as_str()),
                );
            }
        }

        AnswerTable::new("multicastTree", columns).with_rows(rows)
    }
}

/// Audits multicast RPF and control-plane health across all devices, surfacing:
/// - RPF failures and unicast-vs-PIM interface blackholes
/// - BIER `BFR-ID` collisions and `BSL` mismatches
/// - Missing RP mappings for ASM receiver joins & cross-device RP conflicts
/// - MSDP Peer-RPF rejections
/// - MVPN Route-Reflector `retain route-target all` drops & RSVP-TE P2MP CSPF leaf failures
/// - Interface ACL / firewall rules blocking multicast traffic along active trees
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MulticastRpfAuditQuestion {
    /// Optional device hostname filter (empty audits all devices).
    pub nodes: Vec<String>,
}

impl MulticastRpfAuditQuestion {
    /// Creates a new [`MulticastRpfAuditQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts audited rows to the given device hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    fn matches_node(&self, node: &str) -> bool {
        self.nodes.is_empty() || self.nodes.iter().any(|n| n == node)
    }

    /// Executes the RPF and multicast health audit over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("source", AnswerColumnType::String),
            AnswerColumn::new("group", AnswerColumnType::String),
            AnswerColumn::new("issue_kind", AnswerColumnType::String),
            AnswerColumn::new("detail", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        let mut seen: BTreeSet<(String, String, String, String, String)> = BTreeSet::new();
        let mcast = dataplane.multicast();
        let snapshot = dataplane.snapshot();

        let mut push_issue =
            |node: &str, vrf: &str, src: &str, grp: &str, kind: &str, detail: String| {
                let key = (
                    node.to_string(),
                    vrf.to_string(),
                    src.to_string(),
                    grp.to_string(),
                    kind.to_string(),
                );
                if seen.insert(key) {
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node)
                            .with_value("vrf", vrf)
                            .with_value("source", src)
                            .with_value("group", grp)
                            .with_value("issue_kind", kind)
                            .with_value("detail", detail),
                    );
                }
            };

        // 1. MFIB RPF failures, unicast-vs-PIM blackholes, and interface ACL drops.
        for ((node, vrf), entries) in &mcast.mfibs {
            if !self.matches_node(node) {
                continue;
            }
            let dev_cfg = snapshot.devices().get(node);
            for e in entries {
                let src_s = e.source.map_or_else(|| "*".to_string(), |s| s.to_string());
                let grp_s = e.group.to_string();
                if !e.rpf_ok {
                    let detail = match &e.iif {
                        IncomingSource::RpfFailed { reason } => reason.clone(),
                        _ => "rpf_failed".to_string(),
                    };
                    let issue_kind = if detail.contains("no PIM") {
                        "no_pim_on_rpf_interface"
                    } else {
                        "rpf_failure"
                    };
                    push_issue(node, vrf, &src_s, &grp_s, issue_kind, detail);
                }

                // Check interface ingress/egress ACLs along active MFIB interfaces.
                if let Some(dcfg) = dev_cfg {
                    if let IncomingSource::Interface { iface, .. } = &e.iif
                        && let Some(acl_name) =
                            iface_blocks_multicast(&dcfg.neutral, iface, e.source, e.group, true)
                    {
                        push_issue(
                            node,
                            vrf,
                            &src_s,
                            &grp_s,
                            "multicast_acl_blocked",
                            format!(
                                "ingress ACL {acl_name} on RPF interface {iface} denies multicast group {}",
                                e.group
                            ),
                        );
                    }
                    for oif in &e.oifs {
                        let out_if = match oif {
                            OutgoingTarget::Interface { iface, .. }
                            | OutgoingTarget::LocalReceiver { iface } => Some(iface.as_str()),
                            _ => None,
                        };
                        if let Some(ifn) = out_if
                            && let Some(acl_name) =
                                iface_blocks_multicast(&dcfg.neutral, ifn, e.source, e.group, false)
                        {
                            push_issue(
                                node,
                                vrf,
                                &src_s,
                                &grp_s,
                                "multicast_acl_blocked",
                                format!(
                                    "egress ACL {acl_name} on OIF {ifn} denies multicast group {}",
                                    e.group
                                ),
                            );
                        }
                    }
                }
            }
        }

        // 2. ASM receiver joins missing any resolved RP (when not using MVPN or EVPN SMET).
        for (node, dev_cfg) in snapshot.devices() {
            if !self.matches_node(node) {
                continue;
            }
            let Some(mc) = dev_cfg.neutral.multicast() else {
                continue;
            };
            if mc.evpn.as_ref().is_some_and(|e| !e.is_empty()) {
                continue;
            }
            for (if_name, icfg) in &mc.interfaces {
                let vrf_name = dev_cfg
                    .neutral
                    .interfaces
                    .get(if_name)
                    .and_then(|i| i.vrf())
                    .unwrap_or(DEFAULT_VRF);
                if mc.vrfs.get(vrf_name).is_some_and(|v| v.mvpn.is_some()) {
                    continue;
                }
                let (bsr_cands, bsr_mask) = mcast
                    .bsr_by_vrf
                    .get(vrf_name)
                    .map_or((&[][..], 30u8), |(c, m)| (c.as_slice(), *m));
                for join in icfg.static_joins.iter().chain(icfg.igmp_join_groups.iter()) {
                    if join.source.is_some()
                        || !icfg.ssm_maps.is_empty()
                        || is_group_in_ssm_range(dev_cfg, vrf_name, join.group)
                        || icfg.pim_mode == Some(PimMode::Dense)
                        || icfg.pim_mode == Some(PimMode::SsmOnly)
                    {
                        continue;
                    }
                    if resolve_rp_for_group(
                        snapshot, node, vrf_name, join.group, bsr_cands, bsr_mask,
                    )
                    .is_none()
                    {
                        push_issue(
                            node,
                            vrf_name,
                            "*",
                            &join.group.to_string(),
                            "missing_rp_for_asm_group",
                            format!(
                                "ASM join for {} on {if_name} has no Static, BSR, Auto-RP, or Embedded-RP mapping",
                                join.group
                            ),
                        );
                    }
                }
            }
        }

        // 3. Cross-device RP mapping conflicts & MSDP Peer-RPF rejections.
        for ((node, vrf), mappings) in &mcast.rp_tables {
            if !self.matches_node(node) {
                continue;
            }
            for m in mappings {
                if m.has_conflict {
                    push_issue(
                        node,
                        vrf,
                        "*",
                        &m.rp_addr.to_string(),
                        "rp_mapping_conflict",
                        format!(
                            "conflicting RP {} ({}) in VRF {vrf}",
                            m.rp_addr,
                            m.origin.as_str()
                        ),
                    );
                }
            }
        }
        for ((node, vrf), sas) in &mcast.msdp_sa_caches {
            if !self.matches_node(node) {
                continue;
            }
            for sa in sas {
                if !sa.peer_rpf_accepted {
                    push_issue(
                        node,
                        vrf,
                        &sa.source.to_string(),
                        &sa.group.to_string(),
                        "msdp_peer_rpf_rejected",
                        format!(
                            "MSDP SA ({}, {}) from peer {:?} (orig RP {}) failed RFC 3618 Peer-RPF",
                            sa.source, sa.group, sa.learned_from_peer, sa.originating_rp
                        ),
                    );
                }
            }
        }

        // 4. MVPN anomalies (e.g. RR missing `retain route-target all`) & RSVP-TE P2MP CSPF failures.
        for (node, vrf, kind, detail) in &mcast.mvpn.anomalies {
            if self.matches_node(node) {
                push_issue(node, vrf, "*", "*", kind, detail.clone());
            }
        }
        for tree in &mcast.mpls_multicast.rsvp_p2mp_trees {
            if !self.matches_node(&tree.headend) {
                continue;
            }
            for (leaf_ip, reason) in &tree.cspf_failures {
                push_issue(
                    &tree.headend,
                    DEFAULT_VRF,
                    "*",
                    &format!("rsvp-p2mp:{}", tree.name),
                    "rsvp_p2mp_cspf_failure",
                    format!(
                        "P2MP tunnel {} leaf {leaf_ip} failed CSPF: {reason}",
                        tree.name
                    ),
                );
            }
        }

        // 5. Surface BIER BFR-ID collisions and BSL mismatches as audit findings.
        for col in &mcast.bier.collisions {
            for node in &col.nodes {
                if !self.matches_node(node) {
                    continue;
                }
                push_issue(
                    node,
                    DEFAULT_VRF,
                    "*",
                    &format!("bier-sd:{}", col.sub_domain_id),
                    "bier_bfr_id_collision",
                    format!(
                        "duplicate BFR-ID {} shared by [{}]",
                        col.bfr_id,
                        col.nodes.join(",")
                    ),
                );
            }
        }
        for mm in &mcast.bier.bsl_mismatches {
            if !self.nodes.is_empty()
                && !self
                    .nodes
                    .iter()
                    .any(|n| n == &mm.node_a || n == &mm.node_b)
            {
                continue;
            }
            push_issue(
                &mm.node_b,
                DEFAULT_VRF,
                "*",
                &format!("bier-sd:{}", mm.sub_domain_id),
                "bier_bsl_mismatch",
                format!(
                    "BSL {} on {} mismatches {} on {}",
                    mm.bsl_b.bits(),
                    mm.node_b,
                    mm.bsl_a.bits(),
                    mm.node_a
                ),
            );
        }

        AnswerTable::new("multicastRpfAudit", columns).with_rows(rows)
    }
}

fn iface_blocks_multicast(
    model: &hier_config_ir::NeutralConfig,
    iface_name: &str,
    source: Option<IpAddr>,
    group: IpAddr,
    is_ingress: bool,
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
            for line in &acl.lines {
                let proto_ok = matches!(
                    line.protocol,
                    IpProtocol::Any | IpProtocol::Udp | IpProtocol::Igmp | IpProtocol::Number(103)
                );
                if !proto_ok {
                    continue;
                }
                let src_ok = match (line.src_prefix, source) {
                    (Some(sp), Some(IpAddr::V4(s4))) => {
                        let plen = sp.prefix_len();
                        let mask = if plen == 0 {
                            0
                        } else {
                            u32::MAX << (32 - u32::from(plen))
                        };
                        (u32::from(s4) & mask) == (u32::from(sp.addr()) & mask)
                    }
                    (Some(sp), None) => sp.prefix_len() == 0,
                    _ => true,
                };
                let dst_ok = line.dst_prefix.is_none_or(|dp| {
                    let plen = dp.prefix_len();
                    let mask = if plen == 0 {
                        0
                    } else {
                        u32::MAX << (32 - u32::from(plen))
                    };
                    (u32::from(g4) & mask) == (u32::from(dp.addr()) & mask)
                });
                if src_ok && dst_ok {
                    return (line.action == AclAction::Deny).then(|| acl_name.to_string());
                }
            }
            Some(acl_name.to_string()) // Implicit deny at end of ACL
        }
        IpAddr::V6(g6) => {
            let acl_name = if is_ingress {
                iface.ingress_ipv6_acl()?
            } else {
                iface.egress_ipv6_acl()?
            };
            let acl = model.ipv6_acls_or_empty().get(acl_name)?;
            for line in &acl.lines {
                let proto_ok = matches!(
                    line.protocol,
                    IpProtocol::Any | IpProtocol::Udp | IpProtocol::Igmp | IpProtocol::Number(103)
                );
                if !proto_ok {
                    continue;
                }
                let src_ok = match (line.src_prefix, source) {
                    (Some(sp), Some(IpAddr::V6(s6))) => {
                        let plen = sp.prefix_len();
                        let mask = if plen == 0 {
                            0
                        } else {
                            u128::MAX << (128 - u32::from(plen))
                        };
                        (u128::from(s6) & mask) == (u128::from(sp.addr()) & mask)
                    }
                    (Some(sp), None) => sp.prefix_len() == 0,
                    _ => true,
                };
                let dst_ok = line.dst_prefix.is_none_or(|dp| {
                    let plen = dp.prefix_len();
                    let mask = if plen == 0 {
                        0
                    } else {
                        u128::MAX << (128 - u32::from(plen))
                    };
                    (u128::from(g6) & mask) == (u128::from(dp.addr()) & mask)
                });
                if src_ok && dst_ok {
                    return (line.action == AclAction::Deny).then(|| acl_name.to_string());
                }
            }
            Some(acl_name.to_string())
        }
    }
}

/// Audits elected Rendezvous Point (`RP`) mappings, static-vs-dynamic conflicts,
/// and `MSDP` / `Anycast-RP` Source-Active (`SA`) cache counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MulticastRpStatusQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl MulticastRpStatusQuestion {
    /// Creates a new [`MulticastRpStatusQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the given device hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the RP status query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("rp_addr", AnswerColumnType::String),
            AnswerColumn::new("origin", AnswerColumnType::String),
            AnswerColumn::new("bidir", AnswerColumnType::Boolean),
            AnswerColumn::new("group_acl", AnswerColumnType::String),
            AnswerColumn::new("has_conflict", AnswerColumnType::Boolean),
            AnswerColumn::new("msdp_sa_count", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        let mcast = dataplane.multicast();
        for ((node, vrf), mappings) in &mcast.rp_tables {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let sa_count = mcast
                .msdp_sa_caches
                .get(&(node.clone(), vrf.clone()))
                .map_or(0, |v| v.iter().filter(|s| s.peer_rpf_accepted).count());
            for m in mappings {
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vrf", vrf.as_str())
                        .with_value("rp_addr", m.rp_addr.to_string())
                        .with_value("origin", m.origin.as_str())
                        .with_value("bidir", m.bidir)
                        .with_value("group_acl", m.group_acl.clone())
                        .with_value("has_conflict", m.has_conflict)
                        .with_value("msdp_sa_count", i64::try_from(sa_count).unwrap_or(i64::MAX)),
                );
            }
        }

        AnswerTable::new("multicastRpStatus", columns).with_rows(rows)
    }
}

/// Audits BGP `NG-MVPN` (`RFC 6513`/`6514` Types 1–7) provider PMSI tunnel bindings
/// (`I-PMSI` and `S-PMSI`), `UMH` election, and egress leaf membership.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MvpnPmsiStatusQuestion {
    /// Optional device hostname filter (empty inspects all PEs).
    pub nodes: Vec<String>,
}

impl MvpnPmsiStatusQuestion {
    /// Creates a new [`MvpnPmsiStatusQuestion`] covering all PEs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the given ingress PE hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the MVPN PMSI status query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("ingress_pe", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("binding_kind", AnswerColumnType::String),
            AnswerColumn::new("tunnel_kind", AnswerColumnType::String),
            AnswerColumn::new("source", AnswerColumnType::String),
            AnswerColumn::new("group", AnswerColumnType::String),
            AnswerColumn::new("leaf_pes", AnswerColumnType::String),
            AnswerColumn::new("encap_stack", AnswerColumnType::String),
            AnswerColumn::new("mvpn_route_count", AnswerColumnType::Integer),
        ];

        let mvpn = &dataplane.multicast().mvpn;
        let total_routes = i64::try_from(mvpn.routes.len()).unwrap_or(i64::MAX);
        let mut rows = Vec::new();
        for b in &mvpn.pmsi_bindings {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &b.ingress_pe) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("ingress_pe", b.ingress_pe.as_str())
                    .with_value("vrf", b.vrf.as_str())
                    .with_value(
                        "binding_kind",
                        if b.is_selective { "s_pmsi" } else { "i_pmsi" },
                    )
                    .with_value("tunnel_kind", b.tunnel.kind_name())
                    .with_value(
                        "source",
                        b.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
                    )
                    .with_value(
                        "group",
                        b.group.map_or_else(|| "*".to_string(), |g| g.to_string()),
                    )
                    .with_value("leaf_pes", b.leaf_pes.join(","))
                    .with_value("encap_stack", b.encap_stack.as_str())
                    .with_value("mvpn_route_count", total_routes),
            );
        }

        AnswerTable::new("mvpnPmsiStatus", columns).with_rows(rows)
    }
}

/// Compares flooded BUM VTEPs (`EVPN Type-3 IMET`) against selective multicast
/// VTEPs (`EVPN Type-6 SMET`, `RFC 9251`) and `OISM` (`RFC 9572` / `RFC 9625`) SBD VNI state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvpnMulticastSmetQuestion {
    /// Optional VTEP hostname filter (empty inspects all VTEPs).
    pub nodes: Vec<String>,
}

impl EvpnMulticastSmetQuestion {
    /// Creates a new [`EvpnMulticastSmetQuestion`] covering all VTEPs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the given VTEP hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the EVPN SMET pruning audit over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vni", AnswerColumnType::Integer),
            AnswerColumn::new("group", AnswerColumnType::String),
            AnswerColumn::new("source", AnswerColumnType::String),
            AnswerColumn::new("imet_flood_vteps", AnswerColumnType::String),
            AnswerColumn::new("smet_pruned_vteps", AnswerColumnType::String),
            AnswerColumn::new("pruned_count", AnswerColumnType::Integer),
            AnswerColumn::new("oism_sbd_vni", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for c in &dataplane.multicast().mvpn.evpn_smet {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &c.node) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("node", c.node.as_str())
                    .with_value("vni", i64::from(c.vni))
                    .with_value("group", c.group.to_string())
                    .with_value(
                        "source",
                        c.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
                    )
                    .with_value("imet_flood_vteps", c.imet_flood_vteps.join(","))
                    .with_value("smet_pruned_vteps", c.smet_pruned_vteps.join(","))
                    .with_value(
                        "pruned_count",
                        i64::try_from(c.pruned_count).unwrap_or(i64::MAX),
                    )
                    .with_value("oism_sbd_vni", c.oism_sbd_vni.map(i64::from)),
            );
        }

        AnswerTable::new("evpnMulticastSmet", columns).with_rows(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LazySnapshot;
    use hier_config_core::Platform;
    use hier_config_ir::{
        AclLine, IpAccessList, Ipv4Prefix, MulticastGroupJoin, NeutralConfig, NeutralDeviceConfig,
        NeutralInterface, StaticRpEntry,
    };
    use hier_config_topology::NetworkSnapshot;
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
    fn rpf_audit_surfaces_missing_rp_conflict_and_acl_blocked_multicast() {
        let mut r1 = NeutralConfig::new();
        r1.system.hostname = Some("r1".into());
        let mut g0 = iface("Ethernet0", p4(10, 0, 0, 1, 24));
        g0.security_mut().egress_ipv4_acl = Some("DENY_MCAST".into());
        r1.interfaces.insert("Ethernet0".into(), g0);
        let mut deny = AclLine::new(AclAction::Deny);
        deny.dst_prefix = Some(p4(239, 0, 0, 0, 8));
        r1.security_mut().ipv4_acls.insert(
            "DENY_MCAST".into(),
            IpAccessList {
                name: "DENY_MCAST".into(),
                lines: vec![deny],
            },
        );
        let m1 = r1.multicast_mut();
        m1.default_vrf_mut().enabled = true;
        m1.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 1),
                group_acl: None,
                group_prefixes: vec![hier_config_ir::IpPrefix::V4(p4(239, 1, 0, 0, 16))],
                bidir: false,
                override_dynamic: false,
            });
        m1.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        // 239.1.1.1 has RP 10.255.0.1 (on r1? no, static RP) and egress ACL blocks it;
        // 239.99.1.1 has NO RP at all -> missing_rp_for_asm_group!
        m1.interface_mut("Ethernet0")
            .static_joins
            .push(MulticastGroupJoin {
                group: v4(239, 1, 1, 1),
                source: None,
            });
        m1.interface_mut("Ethernet0")
            .static_joins
            .push(MulticastGroupJoin {
                group: v4(239, 99, 1, 1),
                source: None,
            });

        let mut r2 = NeutralConfig::new();
        r2.system.hostname = Some("r2".into());
        // Conflicting static RP for 239.1.0.0/16!
        let m2 = r2.multicast_mut();
        m2.default_vrf_mut().enabled = true;
        m2.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 2),
                group_acl: None,
                group_prefixes: vec![hier_config_ir::IpPrefix::V4(p4(239, 1, 0, 0, 16))],
                bidir: false,
                override_dynamic: false,
            });

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("r1".into(), NeutralDeviceConfig::from_model(r1)),
            ("r2".into(), NeutralDeviceConfig::from_model(r2)),
        ]);
        let dp = Dataplane::from_snapshot(&snap);
        let tbl = MulticastRpfAuditQuestion::new().execute(&dp);
        let kinds: BTreeSet<String> = tbl
            .rows()
            .iter()
            .filter_map(|r| {
                r.get("issue_kind")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .collect();
        assert!(kinds.contains("missing_rp_for_asm_group"));
        assert!(kinds.contains("rp_mapping_conflict"));
        assert!(kinds.contains("multicast_acl_blocked"));
    }

    #[test]
    fn lazy_snapshot_hydrates_multihop_transit_core_and_skips_disconnected_unicast() {
        // Multi-hop core: R1 (PIM) --- P1 (pure OSPF/static, 0 multicast tokens) --- P2 (pure static) --- R4 (PIM)
        // Plus disconnected OOB switch `oob_sw` (pure unicast) -> must NOT be hydrated!
        let r1 = "\
hostname R1
ip multicast-routing
ip pim ssm default
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 ip pim sparse-mode
interface GigabitEthernet0/1
 ip address 10.0.12.1 255.255.255.252
 ip pim sparse-mode
";
        let p1 = "\
hostname P1
interface GigabitEthernet0/1
 ip address 10.0.12.2 255.255.255.252
interface GigabitEthernet0/2
 ip address 10.0.23.1 255.255.255.252
ip route 192.168.1.0 255.255.255.0 10.0.12.1
";
        let p2 = "\
hostname P2
interface GigabitEthernet0/1
 ip address 10.0.23.2 255.255.255.252
interface GigabitEthernet0/2
 ip address 10.0.34.1 255.255.255.252
ip route 192.168.1.0 255.255.255.0 10.0.23.1
";
        let r4 = "\
hostname R4
ip multicast-routing
ip pim ssm default
interface GigabitEthernet0/1
 ip address 10.0.34.2 255.255.255.252
 ip pim sparse-mode
interface GigabitEthernet0/0
 ip address 192.168.40.1 255.255.255.0
 ip pim sparse-mode
 ip igmp version 3
 ip igmp static-group 232.1.1.1 source 192.168.1.10
ip route 192.168.1.0 255.255.255.0 10.0.34.1
";
        let oob = "\
hostname OOB_SW
interface Management1
 ip address 172.31.255.1 255.255.255.0
";
        let mut lazy = LazySnapshot::from_map(
            [
                ("R1".into(), (Some(Platform::CiscoIos), r1.into())),
                ("P1".into(), (Some(Platform::CiscoIos), p1.into())),
                ("P2".into(), (Some(Platform::CiscoIos), p2.into())),
                ("R4".into(), (Some(Platform::CiscoIos), r4.into())),
                ("OOB_SW".into(), (Some(Platform::CiscoIos), oob.into())),
            ]
            .into_iter()
            .collect(),
        );
        let lazy_audit = lazy.multicast_rpf_audit(&[]).expect("lazy audit");
        assert_eq!(
            lazy.stats().hydrated_devices,
            4,
            "OOB_SW must stay unhydrated while P1 & P2 hydrate"
        );

        let eager_snap = lazy.materialize().expect("eager");
        let eager_dp = Dataplane::from_snapshot(&eager_snap);
        let eager_audit = MulticastRpfAuditQuestion::new().execute(&eager_dp);
        assert_eq!(
            lazy_audit.rows(),
            eager_audit.rows(),
            "lazy == eager parity"
        );
    }
}
