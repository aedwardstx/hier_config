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

use crate::answer::AnswerTable;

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

impl_question_builders!(MulticastTreeQuestion {
    into_set vrf => with_vrf,
    const_set phase: MulticastPhase => with_phase,
});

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

    /// Sets the forwarding phase (`SharedTree` / `ShortestPathTree`).
    /// Executes `trace_multicast` over `dataplane` and returns the tabular `ReplicationDag`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "source": Str, "group": Str, "vrf": Str, "phase": Str, "node": Str,
            "in_iface": Str, "rpf_status": Str, "out_ifaces": Str, "encap_stack": Str,
            "leaf_disposition": Str, "detail": Str,
        };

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
                answer_row! {
                    "source" => dag.source.to_string(),
                    "group" => dag.group.to_string(), "vrf" => h.vrf.as_str(),
                    "phase" => dag.phase.as_str(), "node" => h.node.as_str(),
                    "in_iface" => h.in_iface.as_str(),
                    "rpf_status" => h.rpf_status.as_str(),
                    "out_ifaces" => h.out_ifaces.join(","),
                    "encap_stack" => h.encap_stack.as_str(),
                    "leaf_disposition" => h.disposition.as_str(),
                    "detail" => h.detail.as_str(),
                }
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

impl_question_builders!(MulticastRpfAuditQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl MulticastRpfAuditQuestion {
    /// Executes the RPF and multicast health audit over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "source": Str, "group": Str, "issue_kind": Str,
            "detail": Str,
        };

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
                    rows.push(answer_row! {
                        "node" => node.as_str(), "vrf" => vrf.as_str(),
                        "source" => e.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
                        "group" => e.group.to_string(),
                        "issue_kind" => issue_kind, "detail" => detail,
                    });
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
                    answer_row! {
                        "node" => node.as_str(), "vrf" => DEFAULT_VRF,
                        "source" => "*",
                        "group" => format!("bier-sd:{}", col.sub_domain_id),
                        "issue_kind" => "bier_bfr_id_collision",
                        "detail" => format!( "duplicate BFR-ID {} shared by [{}]", col.bfr_id, col.nodes.join(",") ),
                    },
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
                answer_row! {
                    "node" => mm.node_b.as_str(), "vrf" => DEFAULT_VRF,
                    "source" => "*",
                    "group" => format!("bier-sd:{}", mm.sub_domain_id),
                    "issue_kind" => "bier_bsl_mismatch",
                    "detail" => format!( "BSL {} on {} mismatches {} on {}", mm.bsl_b.bits(), mm.node_b, mm.bsl_a.bits(), mm.node_a ),
                },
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

impl_question_builders!(MulticastRpStatusQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl MulticastRpStatusQuestion {
    /// Executes the RP status query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "rp_addr": Str, "origin": Str, "bidir": Bool,
            "group_acl": Str, "has_conflict": Bool, "msdp_sa_count": Int,
        };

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
                rows.push(answer_row! {
                    "node" => node.as_str(), "vrf" => vrf.as_str(),
                    "rp_addr" => m.rp_addr.to_string(),
                    "origin" => m.origin.as_str(), "bidir" => m.bidir,
                    "group_acl" => m.group_acl.clone(),
                    "has_conflict" => m.has_conflict,
                    "msdp_sa_count" => i64::try_from(sa_count).unwrap_or(i64::MAX),
                });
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

impl_question_builders!(MvpnPmsiStatusQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl MvpnPmsiStatusQuestion {
    /// Executes the MVPN PMSI status query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "ingress_pe": Str, "vrf": Str, "binding_kind": Str, "tunnel_kind": Str,
            "source": Str, "group": Str, "leaf_pes": Str, "encap_stack": Str,
            "mvpn_route_count": Int,
        };

        let mvpn = &dataplane.multicast().mvpn;
        let total_routes = i64::try_from(mvpn.routes.len()).unwrap_or(i64::MAX);
        let mut rows = Vec::new();
        for b in &mvpn.pmsi_bindings {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &b.ingress_pe) {
                continue;
            }
            rows.push(answer_row! {
                "ingress_pe" => b.ingress_pe.as_str(), "vrf" => b.vrf.as_str(),
                "binding_kind" => if b.is_selective { "s_pmsi" } else { "i_pmsi" },
                "tunnel_kind" => b.tunnel.kind_name(),
                "source" => b.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
                "group" => b.group.map_or_else(|| "*".to_string(), |g| g.to_string()),
                "leaf_pes" => b.leaf_pes.join(","),
                "encap_stack" => b.encap_stack.as_str(),
                "mvpn_route_count" => total_routes,
            });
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

impl_question_builders!(EvpnMulticastSmetQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl EvpnMulticastSmetQuestion {
    /// Executes the EVPN SMET pruning audit over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vni": Int, "group": Str, "source": Str,
            "imet_flood_vteps": Str, "smet_pruned_vteps": Str, "pruned_count": Int,
            "oism_sbd_vni": Int,
        };

        let mut rows = Vec::new();
        for c in &dataplane.multicast().mvpn.evpn_smet {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &c.node) {
                continue;
            }
            rows.push(answer_row! {
                "node" => c.node.as_str(), "vni" => i64::from(c.vni),
                "group" => c.group.to_string(),
                "source" => c.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
                "imet_flood_vteps" => c.imet_flood_vteps.join(","),
                "smet_pruned_vteps" => c.smet_pruned_vteps.join(","),
                "pruned_count" => i64::try_from(c.pruned_count).unwrap_or(i64::MAX),
                "oism_sbd_vni" => c.oism_sbd_vni.map(i64::from),
            });
        }

        AnswerTable::new("evpnMulticastSmet", columns).with_rows(rows)
    }
}
