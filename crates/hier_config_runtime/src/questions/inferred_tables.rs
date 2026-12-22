//! Synthesized dataplane answer tables (adjacency obstructions, ARP/ND, MFIB, VRF leaks, EVPN ESI DF).

use std::collections::BTreeSet;

use hier_config_dataplane::Dataplane;
use hier_config_dataplane::evpn::{
    elect_evpn_esi_designated_forwarders, verify_vxlan_underlay_reachability,
};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions::{
    AdjacencyObstructionsQuestion, BgpSessionCompatibilityQuestion, IpsecSessionStatusQuestion,
    IsisSessionCompatibilityQuestion, OspfSessionCompatibilityQuestion,
};
use hier_config_questions_core::{AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

use super::params::answer_cols;

pub(super) fn row_str_opt<'a>(r: &'a AnswerRow, k: &str) -> &'a str {
    r.get(k).and_then(AnswerValue::as_str).unwrap_or("")
}

pub(super) fn row_str_or<'a>(r: &'a AnswerRow, primary: &str, fallback: &str) -> &'a str {
    let v = row_str_opt(r, primary);
    if v.is_empty() {
        row_str_opt(r, fallback)
    } else {
        v
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn build_adjacency_obstructions_table(
    dataplane: &Dataplane,
    nodes: &[String],
) -> AnswerTable {
    let columns = answer_cols(&[
        ("protocol", AnswerColumnType::String),
        ("node", AnswerColumnType::String),
        ("vrf", AnswerColumnType::String),
        ("interface", AnswerColumnType::String),
        ("peer", AnswerColumnType::String),
        ("obstruction_kind", AnswerColumnType::String),
        ("reason", AnswerColumnType::String),
        ("blame_device", AnswerColumnType::String),
        ("blame_interface", AnswerColumnType::String),
        ("blame_rule", AnswerColumnType::String),
        ("matched_line", AnswerColumnType::Integer),
    ]);
    let mut rows = Vec::new();
    let mut seen: BTreeSet<(String, String, String, String)> = BTreeSet::new();

    let mut obs_q = AdjacencyObstructionsQuestion::new();
    if !nodes.is_empty() {
        obs_q = obs_q.with_nodes(nodes.to_vec());
    }
    for r in obs_q.execute(dataplane).rows() {
        let proto = row_str_opt(r, "protocol");
        let node = row_str_opt(r, "local_node");
        let vrf = row_str_opt(r, "vrf");
        let iface = row_str_opt(r, "local_interface");
        let peer = {
            let rn = row_str_opt(r, "remote_node");
            if rn.is_empty() {
                row_str_opt(r, "remote_ip")
            } else {
                rn
            }
        };
        let blame_device = {
            let bd = row_str_opt(r, "blame_device");
            if bd.is_empty() {
                node.to_string()
            } else {
                bd.to_string()
            }
        };
        let blame_interface = r
            .get("blame_interface")
            .cloned()
            .unwrap_or(AnswerValue::Null);
        let blame_rule = r.get("blame_rule").cloned().unwrap_or(AnswerValue::Null);
        let matched_line = r.get("matched_line").cloned().unwrap_or(AnswerValue::Null);

        let proto_family = proto
            .split('_')
            .next()
            .unwrap_or(proto)
            .to_ascii_lowercase();
        seen.insert((
            proto_family,
            node.to_string(),
            iface.to_string(),
            peer.to_string(),
        ));
        rows.push(
            AnswerRow::new()
                .with_value("protocol", proto)
                .with_value("node", node)
                .with_value("vrf", vrf)
                .with_value("interface", iface)
                .with_value("peer", peer)
                .with_value("obstruction_kind", row_str_opt(r, "cause_code"))
                .with_value("reason", row_str_opt(r, "summary"))
                .with_value("blame_device", blame_device)
                .with_value("blame_interface", blame_interface)
                .with_value("blame_rule", blame_rule)
                .with_value("matched_line", matched_line),
        );
    }

    let mut push_compat_obs = |proto: &str,
                               node: &str,
                               vrf: &str,
                               iface: &str,
                               peer: &str,
                               kind: &str,
                               reason: String| {
        let key = (
            proto.to_ascii_lowercase(),
            node.to_string(),
            iface.to_string(),
            peer.to_string(),
        );
        if !seen.insert(key) {
            return;
        }
        let blame_iface = (!iface.is_empty()).then(|| iface.to_string());
        rows.push(
            AnswerRow::new()
                .with_value("protocol", proto)
                .with_value("node", node)
                .with_value("vrf", vrf)
                .with_value("interface", iface)
                .with_value("peer", peer)
                .with_value("obstruction_kind", kind)
                .with_value("reason", reason)
                .with_value("blame_device", node)
                .with_value("blame_interface", blame_iface)
                .with_value("blame_rule", AnswerValue::Null)
                .with_value("matched_line", AnswerValue::Null),
        );
    };

    for r in exec_nodes!(
        BgpSessionCompatibilityQuestion::new(),
        nodes.to_vec(),
        dataplane
    )
    .rows()
    {
        let status = row_str_opt(r, "status");
        if !status.eq_ignore_ascii_case("UNIQUE_MATCH") {
            let node = row_str_opt(r, "node");
            let peer = {
                let rn = row_str_opt(r, "remote_node");
                if rn.is_empty() {
                    row_str_opt(r, "remote_ip")
                } else {
                    rn
                }
            };
            let reason = {
                let rs = row_str_opt(r, "reason");
                if rs.is_empty() {
                    format!("BGP session compatibility status is {status}")
                } else {
                    rs.to_string()
                }
            };
            push_compat_obs(
                "bgp",
                node,
                row_str_opt(r, "vrf"),
                row_str_opt(r, "local_interface"),
                peer,
                status,
                reason,
            );
        }
    }

    for r in exec_nodes!(
        OspfSessionCompatibilityQuestion::new(),
        nodes.to_vec(),
        dataplane
    )
    .rows()
    {
        let status = row_str_opt(r, "status");
        let is_passive_stub = status.eq_ignore_ascii_case("PASSIVE")
            && (r
                .get("remote_node")
                .is_none_or(|v| matches!(v, AnswerValue::Null))
                || r.get("remote_area")
                    .is_none_or(|v| matches!(v, AnswerValue::Null)));
        if !is_passive_stub && !status.eq_ignore_ascii_case("UNIQUE_MATCH") {
            let reason = {
                let rs = row_str_opt(r, "reason");
                if rs.is_empty() {
                    format!("OSPF adjacency status is {status}")
                } else {
                    rs.to_string()
                }
            };
            push_compat_obs(
                "ospf",
                row_str_or(r, "node", "local_node"),
                row_str_opt(r, "vrf"),
                row_str_or(r, "interface", "local_interface"),
                row_str_opt(r, "remote_node"),
                status,
                reason,
            );
        }
    }

    for r in exec_nodes!(
        IsisSessionCompatibilityQuestion::new(),
        nodes.to_vec(),
        dataplane
    )
    .rows()
    {
        let status = row_str_opt(r, "status");
        let is_passive_stub = status.eq_ignore_ascii_case("PASSIVE")
            && r.get("remote_node")
                .is_none_or(|v| matches!(v, AnswerValue::Null));
        if !is_passive_stub && !status.eq_ignore_ascii_case("UNIQUE_MATCH") {
            let vrf = {
                let v = row_str_opt(r, "vrf");
                if v.is_empty() { DEFAULT_VRF } else { v }
            };
            let reason = {
                let rs = row_str_opt(r, "reason");
                if rs.is_empty() {
                    format!("IS-IS adjacency status is {status}")
                } else {
                    rs.to_string()
                }
            };
            push_compat_obs(
                "isis",
                row_str_or(r, "node", "local_node"),
                vrf,
                row_str_or(r, "interface", "local_interface"),
                row_str_opt(r, "remote_node"),
                status,
                reason,
            );
        }
    }

    let mut ipsec_q = IpsecSessionStatusQuestion::new();
    if !nodes.is_empty() {
        ipsec_q = ipsec_q.with_nodes(nodes.to_vec());
    }
    for r in ipsec_q.execute(dataplane).rows() {
        let status = row_str_opt(r, "status");
        if !status.is_empty() && !status.eq_ignore_ascii_case("IPSEC_SESSION_ESTABLISHED") {
            let peer = {
                let rn = row_str_opt(r, "remote_node");
                if rn.is_empty() {
                    row_str_opt(r, "remote_ip")
                } else {
                    rn
                }
            };
            let iface = row_str_or(r, "node_interface", "tunnel_interface");
            let reason = {
                let rs = row_str_opt(r, "reason");
                if rs.is_empty() {
                    format!("IPsec tunnel status is {status}")
                } else {
                    rs.to_string()
                }
            };
            push_compat_obs(
                "ipsec",
                row_str_opt(r, "node"),
                DEFAULT_VRF,
                iface,
                peer,
                status,
                reason,
            );
        }
    }

    let vxlan_res = verify_vxlan_underlay_reachability(dataplane);
    for pair in &vxlan_res.pairs {
        if !nodes.is_empty()
            && !nodes
                .iter()
                .any(|n| n == &pair.src_node || n == &pair.dst_node)
        {
            continue;
        }
        if !pair.reachable {
            push_compat_obs(
                "vxlan",
                &pair.src_node,
                DEFAULT_VRF,
                &pair.src_vtep_ip.to_string(),
                &pair.dst_node,
                "VXLAN_UNDERLAY_UNREACHABLE",
                format!(
                    "VTEP {} cannot reach remote VTEP {} ({})",
                    pair.src_vtep_ip, pair.dst_vtep_ip, pair.dst_node
                ),
            );
        }
    }

    AnswerTable::new("adjacency_obstructions", columns).with_rows(rows)
}

/// Synthesizes a device-filterable partial / inferred ARP & IPv6 ND table combining:
/// - configured static ARP entries (`static_arp`),
/// - inferred L3 neighbor reachability across shared subnets (`inferred_l3_neighbor`), and
/// - elected active FHRP (VRRP/HSRP) virtual IP owners (`fhrp_vip`).
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn build_inferred_arp_nd_table(
    dataplane: &Dataplane,
    nodes: &[String],
    vrfs: &[String],
) -> AnswerTable {
    let columns = answer_cols(&[
        ("node", AnswerColumnType::String),
        ("vrf", AnswerColumnType::String),
        ("interface", AnswerColumnType::String),
        ("ip", AnswerColumnType::String),
        ("family", AnswerColumnType::String),
        ("mac", AnswerColumnType::String),
        ("peer_node", AnswerColumnType::String),
        ("peer_interface", AnswerColumnType::String),
        ("source", AnswerColumnType::String),
        ("proxy_arp", AnswerColumnType::Boolean),
    ]);
    let mut rows = Vec::new();
    let mut seen: BTreeSet<(String, String, String, String, String)> = BTreeSet::new();
    let node_ok = |n: &str| nodes.is_empty() || nodes.iter().any(|x| x == n);
    let vrf_ok = |v: &str| vrfs.is_empty() || vrfs.iter().any(|x| x == v);

    let snap = dataplane.snapshot();
    // 1. Static ARP entries configured on interfaces.
    for (dev_name, dev) in snap.devices() {
        if !node_ok(dev_name) {
            continue;
        }
        for (iface_name, iface) in &dev.neutral.interfaces {
            let vrf = iface.vrf().filter(|s| !s.is_empty()).unwrap_or(DEFAULT_VRF);
            if !vrf_ok(vrf) {
                continue;
            }
            let proxy_arp = iface.local_proxy_arp();
            for entry in iface.static_arp_entries() {
                let ip_s = entry.ip.to_string();
                let family = if entry.ip.is_ipv6() {
                    "ipv6_nd"
                } else {
                    "ipv4_arp"
                };
                let key = (
                    dev_name.clone(),
                    vrf.to_string(),
                    iface_name.clone(),
                    ip_s.clone(),
                    "static_arp".to_string(),
                );
                if !seen.insert(key) {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("node", dev_name.clone())
                        .with_value("vrf", vrf.to_string())
                        .with_value("interface", iface_name.clone())
                        .with_value("ip", ip_s)
                        .with_value("family", family)
                        .with_value("mac", entry.mac.clone().unwrap_or_default())
                        .with_value("peer_node", String::new())
                        .with_value(
                            "peer_interface",
                            entry.l2_interface.clone().unwrap_or_default(),
                        )
                        .with_value("source", "static_arp")
                        .with_value("proxy_arp", proxy_arp),
                );
            }
        }
    }

    // 2. Inferred L3 neighbor reachability from synthesized Layer 3 broadcast-domain edges.
    for edge in dataplane.topology().layer3.edges() {
        if !node_ok(&edge.node1.node) || !vrf_ok(&edge.vrf) {
            continue;
        }
        let proxy_arp = snap
            .devices()
            .get(&edge.node1.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node1.interface))
            .is_some_and(hier_config_ir::NeutralInterface::local_proxy_arp);
        let ip_s = edge.ip2.to_string();
        let family = if edge.ip2.is_ipv6() {
            "ipv6_nd"
        } else {
            "ipv4_arp"
        };
        let key = (
            edge.node1.node.clone(),
            edge.vrf.clone(),
            edge.node1.interface.clone(),
            ip_s.clone(),
            "inferred_l3_neighbor".to_string(),
        );
        if !seen.insert(key) {
            continue;
        }
        rows.push(
            AnswerRow::new()
                .with_value("node", edge.node1.node.clone())
                .with_value("vrf", edge.vrf.clone())
                .with_value("interface", edge.node1.interface.clone())
                .with_value("ip", ip_s)
                .with_value("family", family)
                .with_value("mac", String::new())
                .with_value("peer_node", edge.node2.node.clone())
                .with_value("peer_interface", edge.node2.interface.clone())
                .with_value("source", "inferred_l3_neighbor")
                .with_value("proxy_arp", proxy_arp),
        );
    }

    // 3. Elected FHRP (VRRP/HSRP) active virtual IP owners.
    for owner in &dataplane.topology().ip_owners.fhrp_active {
        if !node_ok(&owner.active_node) || !vrf_ok(&owner.vrf) {
            continue;
        }
        let proxy_arp = snap
            .devices()
            .get(&owner.active_node)
            .and_then(|d| d.neutral.interfaces.get(&owner.active_interface))
            .is_some_and(hier_config_ir::NeutralInterface::local_proxy_arp);
        let ip_s = owner.virtual_ip.to_string();
        let family = if owner.virtual_ip.is_ipv6() {
            "ipv6_nd"
        } else {
            "ipv4_arp"
        };
        let key = (
            owner.active_node.clone(),
            owner.vrf.clone(),
            owner.active_interface.clone(),
            ip_s.clone(),
            "fhrp_vip".to_string(),
        );
        if !seen.insert(key) {
            continue;
        }
        rows.push(
            AnswerRow::new()
                .with_value("node", owner.active_node.clone())
                .with_value("vrf", owner.vrf.clone())
                .with_value("interface", owner.active_interface.clone())
                .with_value("ip", ip_s)
                .with_value("family", family)
                .with_value("mac", String::new())
                .with_value(
                    "peer_node",
                    format!("{:?}", owner.protocol).to_ascii_lowercase(),
                )
                .with_value("peer_interface", format!("group {}", owner.group_id))
                .with_value("source", "fhrp_vip")
                .with_value("proxy_arp", proxy_arp),
        );
    }

    AnswerTable::new("inferred_arp_nd", columns).with_rows(rows)
}

/// Exposes converged multicast forwarding entries (`MfibEntry`) from [`Dataplane::multicast`].
pub(super) fn build_multicast_mfib_table(
    dataplane: &Dataplane,
    nodes: &[String],
    vrfs: &[String],
) -> AnswerTable {
    let columns = answer_cols(&[
        ("node", AnswerColumnType::String),
        ("vrf", AnswerColumnType::String),
        ("source", AnswerColumnType::String),
        ("group", AnswerColumnType::String),
        ("phase", AnswerColumnType::String),
        ("iif", AnswerColumnType::String),
        ("oifs", AnswerColumnType::String),
        ("rp_addr", AnswerColumnType::String),
        ("is_ssm", AnswerColumnType::Boolean),
        ("rpf_ok", AnswerColumnType::Boolean),
    ]);
    let mut rows = Vec::new();
    for ((node, vrf), entries) in &dataplane.multicast().mfibs {
        if !nodes.is_empty() && !nodes.iter().any(|n| n == node) {
            continue;
        }
        if !vrfs.is_empty() && !vrfs.iter().any(|v| v == vrf) {
            continue;
        }
        for entry in entries {
            let oifs = entry
                .oifs
                .iter()
                .map(|o| format!("{o:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            rows.push(
                AnswerRow::new()
                    .with_value("node", entry.node.clone())
                    .with_value("vrf", entry.vrf.clone())
                    .with_value(
                        "source",
                        entry
                            .source
                            .map_or_else(|| "*".to_string(), |s| s.to_string()),
                    )
                    .with_value("group", entry.group.to_string())
                    .with_value("phase", format!("{:?}", entry.phase))
                    .with_value("iif", format!("{:?}", entry.iif))
                    .with_value("oifs", oifs)
                    .with_value(
                        "rp_addr",
                        entry.rp_addr.map_or_else(String::new, |ip| ip.to_string()),
                    )
                    .with_value("is_ssm", entry.is_ssm)
                    .with_value("rpf_ok", entry.rpf_ok),
            );
        }
    }
    AnswerTable::new("multicast_mfib", columns).with_rows(rows)
}

/// Exposes converged cross-VRF leaked routes (`CrossVrfRouteProvenance`) from [`Dataplane::vrf_leaks`].
pub(super) fn build_vrf_leaks_table(
    dataplane: &Dataplane,
    nodes: &[String],
    vrfs: &[String],
) -> AnswerTable {
    let columns = answer_cols(&[
        ("node", AnswerColumnType::String),
        ("source_vrf", AnswerColumnType::String),
        ("target_vrf", AnswerColumnType::String),
        ("prefix", AnswerColumnType::String),
        ("mechanism", AnswerColumnType::String),
    ]);
    let mut rows = Vec::new();
    for (node, leaks) in dataplane.vrf_leaks() {
        if !nodes.is_empty() && !nodes.iter().any(|n| n == node) {
            continue;
        }
        for leak in leaks {
            if !vrfs.is_empty()
                && !vrfs
                    .iter()
                    .any(|v| v == &leak.source_vrf || v == &leak.target_vrf)
            {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("node", node.clone())
                    .with_value("source_vrf", leak.source_vrf.clone())
                    .with_value("target_vrf", leak.target_vrf.clone())
                    .with_value("prefix", leak.prefix.to_string())
                    .with_value("mechanism", format!("{:?}", leak.mechanism)),
            );
        }
    }
    AnswerTable::new("vrf_leaks", columns).with_rows(rows)
}

/// Exposes EVPN Type-4 Ethernet Segment Designated Forwarder (DF) election results.
pub(super) fn build_evpn_esi_df_table(dataplane: &Dataplane, nodes: &[String]) -> AnswerTable {
    let columns = answer_cols(&[
        ("esi", AnswerColumnType::String),
        ("service_id", AnswerColumnType::Integer),
        ("designated_forwarder", AnswerColumnType::String),
        ("candidate_nodes", AnswerColumnType::String),
        ("all_active", AnswerColumnType::Boolean),
    ]);
    let mut rows = Vec::new();
    for rec in elect_evpn_esi_designated_forwarders(dataplane.snapshot()) {
        if !nodes.is_empty()
            && !nodes
                .iter()
                .any(|n| n == &rec.designated_forwarder || rec.candidate_nodes.contains(n))
        {
            continue;
        }
        rows.push(
            AnswerRow::new()
                .with_value("esi", rec.esi)
                .with_value("service_id", u64::from(rec.service_id))
                .with_value("designated_forwarder", rec.designated_forwarder)
                .with_value("candidate_nodes", rec.candidate_nodes.join(", "))
                .with_value("all_active", rec.all_active),
        );
    }
    AnswerTable::new("evpn_esi_df", columns).with_rows(rows)
}
