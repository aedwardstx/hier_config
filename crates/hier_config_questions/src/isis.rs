//! Batfish-analogous IS-IS edges and session compatibility questions.
//!
//! - [`IsisEdgesQuestion`]: returns established L1/L2 IS-IS neighbor adjacencies.
//! - [`IsisSessionCompatibilityQuestion`]: diagnoses IS-IS interface adjacency
//!   compatibility (`UNIQUE_MATCH`, `PASSIVE`, `AREA_MISMATCH`, `LEVEL_MISMATCH`,
//!   `NETWORK_TYPE_MISMATCH`, `AUTH_MISMATCH`, `INCOMPATIBLE`).

use std::collections::BTreeSet;

use hier_config_dataplane::{
    Dataplane, IsisInterfaceBinding, compute_isis_hold_time_secs, effective_isis_priority,
    evaluate_isis_bfd_compatibility, resolve_isis_bfd_endpoint, resolve_isis_interface_binding,
};
use hier_config_topology::NodeInterface;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};

/// Canonical compatibility status for an IS-IS interface adjacency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IsisSessionStatus {
    /// Both adjacent interfaces form a compatible L1 and/or L2 IS-IS adjacency.
    #[serde(rename = "UNIQUE_MATCH")]
    UniqueMatch,
    /// Local or remote IS-IS interface is configured as passive.
    #[serde(rename = "PASSIVE")]
    Passive,
    /// L1-only adjacent interfaces have different ISO area IDs.
    #[serde(rename = "AREA_MISMATCH")]
    AreaMismatch,
    /// Adjacent interfaces have disjoint IS-IS levels (e.g. Level 1 vs Level 2).
    #[serde(rename = "LEVEL_MISMATCH")]
    LevelMismatch,
    /// Adjacent interfaces have different IS-IS circuit network types (`Broadcast` vs `PointToPoint`).
    #[serde(rename = "NETWORK_TYPE_MISMATCH")]
    NetworkTypeMismatch,
    /// Adjacent interfaces have mismatched IS-IS authentication presence or key values.
    #[serde(rename = "AUTH_MISMATCH")]
    AuthMismatch,
    /// Missing adjacency, remote interface not running IS-IS, missing NET, or duplicate system ID.
    #[serde(rename = "INCOMPATIBLE")]
    Incompatible,
}

impl IsisSessionStatus {
    /// Returns the canonical Batfish-aligned status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UniqueMatch => "UNIQUE_MATCH",
            Self::Passive => "PASSIVE",
            Self::AreaMismatch => "AREA_MISMATCH",
            Self::LevelMismatch => "LEVEL_MISMATCH",
            Self::NetworkTypeMismatch => "NETWORK_TYPE_MISMATCH",
            Self::AuthMismatch => "AUTH_MISMATCH",
            Self::Incompatible => "INCOMPATIBLE",
        }
    }
}

/// Batfish-analogous IS-IS edges question returning established L1/L2 IS-IS adjacencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IsisEdgesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(IsisEdgesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl IsisEdgesQuestion {
    /// Executes the IS-IS edges query over `dataplane` and returns a sorted [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "interface": Str, "ip": Str, "area_id": Str,
            "system_id": Str, "remote_node": Str, "remote_interface": Str,
            "remote_ip": Str, "remote_area_id": Str, "remote_system_id": Str,
            "level": Str, "network_type": Str,
        };

        let mut rows = Vec::new();
        for adj in dataplane.isis_adjacencies() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &adj.node) {
                continue;
            }
            rows.push(answer_row! {
                "node" => adj.node.as_str(), "vrf" => adj.vrf.as_str(),
                "interface" => adj.interface.as_str(),
                "ip" => adj.ip.map(|ip| ip.to_string()),
                "area_id" => adj.area_id.as_str(),
                "system_id" => adj.system_id.as_str(),
                "remote_node" => adj.remote_node.as_str(),
                "remote_interface" => adj.remote_interface.as_str(),
                "remote_ip" => adj.remote_ip.map(|ip| ip.to_string()),
                "remote_area_id" => adj.remote_area_id.as_str(),
                "remote_system_id" => adj.remote_system_id.as_str(),
                "level" => adj.level.as_str(),
                "network_type" => adj.network_type.as_str(),
            });
        }

        AnswerTable::new("isis_edges", columns).with_rows(rows)
    }
}

/// Batfish-analogous IS-IS session compatibility question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IsisSessionCompatibilityQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(IsisSessionCompatibilityQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl IsisSessionCompatibilityQuestion {
    /// a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "interface": Str, "area_id": Str, "level": Str,
            "network_type": Str, "remote_node": Str, "remote_interface": Str,
            "remote_area_id": Str, "remote_level": Str, "remote_network_type": Str,
            "status": Str, "reason": Str, "hold_time": Int, "priority": Int,
            "is_dis": Bool, "bfd_enabled": Bool, "bfd_compatible": Bool,
        };

        let snapshot = dataplane.snapshot();
        let established = dataplane.isis_adjacencies();
        let mut rows = Vec::new();

        for (device_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for iface in device.neutral.interfaces.values() {
                let Some(local) = resolve_isis_interface_binding(&device.neutral, &iface.name)
                else {
                    continue;
                };
                let peers =
                    collect_neighbor_endpoints(dataplane, device_name, &iface.name, local.vrf);

                if peers.is_empty() {
                    let (status, reason) = if local.passive {
                        (IsisSessionStatus::Passive, "interface is passive")
                    } else {
                        (
                            IsisSessionStatus::Incompatible,
                            "no Layer 3 or Layer 1 adjacency on interface",
                        )
                    };
                    let bfd_en = resolve_isis_bfd_endpoint(&device.neutral, &local).is_some();
                    rows.push(make_session_row(
                        device_name,
                        &local,
                        None,
                        None,
                        None,
                        status,
                        reason,
                        None,
                        bfd_en,
                        !bfd_en,
                    ));
                    continue;
                }

                for (remote_node, remote_iface) in peers {
                    let remote_dev = snapshot.devices().get(&remote_node);
                    let remote_binding = remote_dev
                        .and_then(|d| resolve_isis_interface_binding(&d.neutral, &remote_iface));
                    let (bfd_enabled, bfd_compatible) = evaluate_isis_bfd_compatibility(
                        &device.neutral,
                        &local,
                        remote_dev.map(|d| &d.neutral),
                        remote_binding.as_ref(),
                    );
                    let (status, reason) = evaluate_isis_pair(
                        &local,
                        remote_binding.as_ref(),
                        bfd_enabled,
                        bfd_compatible,
                    );
                    let adj_match = established.iter().find(|a| {
                        a.node == *device_name
                            && a.interface == iface.name
                            && a.remote_node == remote_node
                            && a.remote_interface == remote_iface
                    });
                    rows.push(make_session_row(
                        device_name,
                        &local,
                        Some(&remote_node),
                        Some(&remote_iface),
                        remote_binding.as_ref(),
                        status,
                        reason,
                        adj_match,
                        bfd_enabled,
                        bfd_compatible,
                    ));
                }
            }
        }

        AnswerTable::new("isis_session_compatibility", columns).with_rows(rows)
    }
}

fn collect_neighbor_endpoints(
    dataplane: &Dataplane,
    device_name: &str,
    iface_name: &str,
    vrf: &str,
) -> Vec<(String, String)> {
    let topology = dataplane.topology();
    let endpoint = NodeInterface::new(device_name.to_string(), iface_name.to_string());
    let mut peers: BTreeSet<(String, String)> = BTreeSet::new();

    for edge in topology.layer3.neighbors(&endpoint) {
        if edge.vrf == vrf && edge.node2.node != device_name {
            peers.insert((edge.node2.node.clone(), edge.node2.interface.clone()));
        }
    }

    if let Some(layer1) = &topology.layer1 {
        for l1 in layer1.edges() {
            if l1.node1 == endpoint && l1.node2.node != device_name {
                peers.insert((l1.node2.node.clone(), l1.node2.interface.clone()));
            } else if l1.node2 == endpoint && l1.node1.node != device_name {
                peers.insert((l1.node1.node.clone(), l1.node1.interface.clone()));
            }
        }
    }

    peers.into_iter().collect()
}

fn evaluate_isis_pair(
    local: &IsisInterfaceBinding<'_>,
    remote_opt: Option<&IsisInterfaceBinding<'_>>,
    bfd_enabled: bool,
    bfd_compatible: bool,
) -> (IsisSessionStatus, &'static str) {
    let Some(remote) = remote_opt else {
        return if local.passive {
            (IsisSessionStatus::Passive, "local interface is passive")
        } else {
            (
                IsisSessionStatus::Incompatible,
                "remote interface does not participate in IS-IS",
            )
        };
    };

    if local.vrf != remote.vrf {
        return (IsisSessionStatus::Incompatible, "VRF mismatch");
    }
    if local.passive || remote.passive {
        return (
            IsisSessionStatus::Passive,
            "local or remote interface is passive",
        );
    }

    let (Some(net1), Some(net2)) = (&local.process.net_address, &remote.process.net_address) else {
        return (
            IsisSessionStatus::Incompatible,
            "missing IS-IS NET address on local or remote process",
        );
    };
    if net1.system_id == net2.system_id {
        return (IsisSessionStatus::Incompatible, "duplicate IS-IS system ID");
    }

    if local.network_type != remote.network_type {
        return (
            IsisSessionStatus::NetworkTypeMismatch,
            "IS-IS network type mismatch",
        );
    }

    if local.config.authentication_key != remote.config.authentication_key {
        return (
            IsisSessionStatus::AuthMismatch,
            "IS-IS authentication mismatch",
        );
    }

    let (Some(eff1), Some(eff2)) = (local.effective_level, remote.effective_level) else {
        return (IsisSessionStatus::LevelMismatch, "IS-IS level mismatch");
    };

    let common = eff1.intersect(eff2);
    let Some(common_level) = common else {
        return (IsisSessionStatus::LevelMismatch, "IS-IS level mismatch");
    };

    let l1_ok = common_level.supports_l1() && net1.area_id == net2.area_id;
    let l2_ok = common_level.supports_l2();
    if !l1_ok && !l2_ok {
        return (IsisSessionStatus::AreaMismatch, "IS-IS L1 area ID mismatch");
    }

    if bfd_enabled && !bfd_compatible {
        return (
            IsisSessionStatus::Incompatible,
            "IS-IS BFD session incompatible",
        );
    }

    (IsisSessionStatus::UniqueMatch, "compatible")
}

#[allow(clippy::too_many_arguments)]
fn make_session_row(
    node: &str,
    local: &IsisInterfaceBinding<'_>,
    remote_node: Option<&str>,
    remote_iface: Option<&str>,
    remote: Option<&IsisInterfaceBinding<'_>>,
    status: IsisSessionStatus,
    reason: &str,
    adj_match: Option<&hier_config_dataplane::IsisAdjacency>,
    bfd_enabled: bool,
    bfd_compatible: bool,
) -> AnswerRow {
    let eff_lvl = local
        .effective_level
        .unwrap_or(hier_config_ir::IsisLevel::Level1_2);
    let priority = adj_match.map_or_else(
        || effective_isis_priority(local.config, eff_lvl),
        |a| a.priority,
    );
    let is_dis = adj_match.is_some_and(|a| a.is_dis);
    let hold_time = adj_match.map_or_else(
        || compute_isis_hold_time_secs(local.config, eff_lvl, local.network_type, is_dis),
        |a| a.hold_time_secs,
    );
    let local_level = local
        .effective_level
        .map_or("none", hier_config_ir::IsisLevel::as_str);
    let remote_area = remote
        .and_then(|r| r.process.area_id())
        .map_or(AnswerValue::Null, AnswerValue::from);
    let remote_level = remote
        .and_then(|r| r.effective_level)
        .map_or(AnswerValue::Null, |l| AnswerValue::from(l.as_str()));
    let remote_net_type = remote.map_or(AnswerValue::Null, |r| {
        AnswerValue::from(r.network_type.as_str())
    });

    answer_row! {
        "node" => node, "vrf" => local.vrf,
        "interface" => local.interface.name.as_str(),
        "area_id" => local.process.area_id().map(str::to_string),
        "level" => local_level, "network_type" => local.network_type.as_str(),
        "remote_node" => remote_node.map(str::to_string),
        "remote_interface" => remote_iface.map(str::to_string),
        "remote_area_id" => remote_area, "remote_level" => remote_level,
        "remote_network_type" => remote_net_type, "status" => status.as_str(),
        "reason" => reason, "hold_time" => u64::from(hold_time),
        "priority" => u64::from(priority), "is_dis" => is_dis,
        "bfd_enabled" => bfd_enabled, "bfd_compatible" => bfd_compatible,
    }
}

/// Returns IS-IS process-level configuration properties including SR-MPLS, SRGB, Flex-Algos,
/// microloop avoidance, and TI-LFA defaults (`#10136`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IsisProcessConfigQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(IsisProcessConfigQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl IsisProcessConfigQuestion {
    /// Executes the IS-IS process configuration query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "tag": Str, "vrf": Str, "net_address": Str, "level": Str,
            "metric_style": Str, "sr_mpls_enabled": Bool, "sr_mpls_prefer": Bool,
            "microloop_avoidance_sr": Bool, "srgb": Str, "flex_algos": List,
            "ti_lfa_enabled": Bool,
        };

        let mut rows = Vec::new();
        for (hostname, dev_cfg) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            let dev = &dev_cfg.neutral;
            for proc in &dev.routing.isis_processes {
                let srgb = proc
                    .srgb
                    .or_else(|| dev.mpls().and_then(|m| m.srgb))
                    .map(|b| format!("{}-{}", b.start, b.end));
                let flex_ids: Vec<AnswerValue> = proc
                    .flex_algos
                    .keys()
                    .map(|&id| AnswerValue::from(i64::from(id)))
                    .collect();
                let ti_lfa_on = proc.ti_lfa.as_ref().is_some_and(|t| t.enabled)
                    || dev.interfaces.values().any(|i| {
                        i.isis().is_some_and(|ic| {
                            ic.frr_ti_lfa || ic.ti_lfa.as_ref().is_some_and(|t| t.enabled)
                        })
                    });
                rows.push(answer_row! {
                    "node" => hostname.as_str(), "tag" => proc.tag.as_str(),
                    "vrf" => proc.vrf.as_str(),
                    "net_address" => proc.net_address.as_ref().map(|n| n.raw.clone()),
                    "level" => format!("{:?}", proc.level),
                    "metric_style" => format!("{:?}", proc.metric_style),
                    "sr_mpls_enabled" => proc.sr_mpls_enabled,
                    "sr_mpls_prefer" => proc.sr_mpls_prefer,
                    "microloop_avoidance_sr" => proc.microloop_avoidance_sr,
                    "srgb" => srgb, "flex_algos" => AnswerValue::List(flex_ids),
                    "ti_lfa_enabled" => ti_lfa_on,
                });
            }
        }
        AnswerTable::new("isisProcessConfig", columns).with_rows(rows)
    }
}
