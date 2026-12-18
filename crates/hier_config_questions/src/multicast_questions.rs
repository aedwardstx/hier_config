#![allow(clippy::doc_markdown)]
//! Five first-class IP, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and MPLS (`mLDP` /
//! `RSVP-TE P2MP` / `SR Tree-SID` / `BIER`) multicast verification questions:
//!
//! - [`MulticastTreeQuestion`] (`multicastTree`)
//! - [`MulticastRpfAuditQuestion`] (`multicastRpfAudit`)
//! - [`MulticastRpStatusQuestion`] (`multicastRpStatus`)
//! - [`MvpnPmsiStatusQuestion`] (`mvpnPmsiStatus`)
//! - [`EvpnMulticastSmetQuestion`] (`evpnMulticastSmet`)

use std::net::IpAddr;

use hier_config_dataplane::{Dataplane, IncomingSource, MulticastPhase};
use hier_config_ir::DEFAULT_VRF;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable};

/// Traces a `1-to-N` multicast replication tree (`ReplicationDag`) for `(source, group)`
/// from `(start_node, vrf)` in either `RPT` (`SharedTree`) or `SPT` (`ShortestPathTree`) phase.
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
    /// Forwarding phase (`SharedTree` or `ShortestPathTree`).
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

    /// Sets the forwarding phase (`SharedTree` / `ShortestPathTree`).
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

        let dag = dataplane.trace_multicast(
            &self.start_node,
            &self.vrf,
            self.source,
            self.group,
            self.phase,
        );

        let rows = dag
            .hops
            .iter()
            .map(|h| {
                AnswerRow::new()
                    .with_value("source", dag.source.to_string())
                    .with_value("group", dag.group.to_string())
                    .with_value("vrf", h.vrf.as_str())
                    .with_value("phase", dag.phase.as_str())
                    .with_value("node", h.node.as_str())
                    .with_value("in_iface", h.in_iface.as_str())
                    .with_value("rpf_status", h.rpf_status.as_str())
                    .with_value("out_ifaces", h.out_ifaces.join(","))
                    .with_value("encap_stack", h.encap_stack.as_str())
                    .with_value("leaf_disposition", h.disposition.as_str())
                    .with_value("detail", h.detail.as_str())
            })
            .collect();

        AnswerTable::new("multicastTree", columns).with_rows(rows)
    }
}

/// Audits multicast RPF health across all devices, surfacing RPF failures,
/// unicast-vs-PIM interface blackholes, and BIER `BFR-ID` / `BSL` anomalies.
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
        let mcast = dataplane.multicast();

        for ((node, vrf), entries) in &mcast.mfibs {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for e in entries {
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
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("vrf", vrf.as_str())
                            .with_value(
                                "source",
                                e.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
                            )
                            .with_value("group", e.group.to_string())
                            .with_value("issue_kind", issue_kind)
                            .with_value("detail", detail),
                    );
                }
            }
        }

        // Surface BIER BFR-ID collisions and BSL mismatches as audit findings.
        for col in &mcast.bier.collisions {
            for node in &col.nodes {
                if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vrf", DEFAULT_VRF)
                        .with_value("source", "*")
                        .with_value("group", format!("bier-sd:{}", col.sub_domain_id))
                        .with_value("issue_kind", "bier_bfr_id_collision")
                        .with_value(
                            "detail",
                            format!(
                                "duplicate BFR-ID {} shared by [{}]",
                                col.bfr_id,
                                col.nodes.join(",")
                            ),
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
            rows.push(
                AnswerRow::new()
                    .with_value("node", mm.node_b.as_str())
                    .with_value("vrf", DEFAULT_VRF)
                    .with_value("source", "*")
                    .with_value("group", format!("bier-sd:{}", mm.sub_domain_id))
                    .with_value("issue_kind", "bier_bsl_mismatch")
                    .with_value(
                        "detail",
                        format!(
                            "BSL {} on {} mismatches {} on {}",
                            mm.bsl_b.bits(),
                            mm.node_b,
                            mm.bsl_a.bits(),
                            mm.node_a
                        ),
                    ),
            );
        }

        AnswerTable::new("multicastRpfAudit", columns).with_rows(rows)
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
/// VTEPs (`EVPN Type-6 SMET`, `RFC 9251`) and `OISM` (`RFC 9572`) SBD VNI state.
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
