//! Semantic lens builders (L1, L2/STP, L3 routing, VRF/EVPN, security/NAT, epistemic,
//! compliance).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig};
use hier_config_questions_core::UnknownsLedger;
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::model::{EdgeStatus, Lens, NodeKind, VisualEdge, VisualGroup, VisualNode};

use super::folding::{enrich_endpoint_metadata, enrich_interface_edge_metadata};
use super::nodes::{extract_site_pod, is_mgmt_interface, is_mgmt_vrf};
use super::{build_node_index, extend_kv, is_svi_interface, kv_map, make_edge, make_node};

pub(super) fn build_lens_edges_and_groups(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    lens: Lens,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    match lens {
        Lens::L1Interfaces => build_l1_lens(snapshot, topology, nodes),
        Lens::L2Stp => build_l2_stp_lens(snapshot, topology),
        Lens::L3Routing => build_l3_routing_lens(snapshot, topology, nodes),
        Lens::VrfEvpnMulticast => build_vrf_evpn_lens(snapshot, topology, nodes),
        Lens::SecurityNat => build_security_nat_lens(snapshot, topology, nodes),
        Lens::EpistemicTrust => build_epistemic_lens(snapshot, topology, nodes),
        Lens::Compliance => build_compliance_lens(snapshot, topology, nodes),
    }
}

fn undirected_key(a: &str, ai: &str, b: &str, bi: &str) -> (String, String, String, String) {
    if (a, ai) <= (b, bi) {
        (a.to_string(), ai.to_string(), b.to_string(), bi.to_string())
    } else {
        (b.to_string(), bi.to_string(), a.to_string(), ai.to_string())
    }
}

fn append_iface_edges<'a>(
    snapshot: &NetworkSnapshot,
    raw_edges: impl IntoIterator<Item = (&'a str, &'a str, &'a str, &'a str)>,
    protocol: &str,
    origin: &str,
    label_fn: impl Fn(&str, &str) -> String,
    edges: &mut Vec<VisualEdge>,
) {
    let mut seen = BTreeSet::new();
    for (n1, i1, n2, i2) in raw_edges {
        let key = undirected_key(n1, i1, n2, i2);
        if !seen.insert(key.clone()) {
            continue;
        }
        let mut metadata = kv_map([("link_origin", origin.to_string())]);
        let status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        let label = label_fn(&key.1, &key.3);
        edges.push(make_edge(
            format!("{protocol}:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1),
            Some(key.3),
            label,
            protocol,
            status,
            true,
            metadata,
        ));
    }
}

/// Returns `true` for point-to-point prefixes (`/31`, `/32`, `/127`, `/128`) and RFC 3927
/// link-local subnets (`169.254.0.0/16`) which are routinely reused across unrelated MLAG/vPC
/// peer-link SVIs (e.g. `Vlan4094` `169.254.0.0/30` or `169.254.1.0/31`) and must never be
/// collapsed into a fake fleet-wide multipoint `SharedSegment` star hub.
fn is_non_multipoint_reused_subnet(net_str: &str) -> bool {
    net_str.ends_with("/31")
        || net_str.ends_with("/32")
        || net_str.ends_with("/127")
        || net_str.ends_with("/128")
        || net_str.starts_with("169.254.")
}

/// Appends L3 interface edges, collapsing any shared L3 subnet / stretched-VLAN broadcast
/// domain with `>= 3` participating devices into a single [`NodeKind::SharedSegment`] bus node
/// plus `k` spoke edges instead of `k*(k-1)/2` pairwise clique chords.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn append_l3_edges_with_shared_segments(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    protocol: &str,
    origin: &str,
    label_fn: impl Fn(&str, &str) -> String,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
) {
    // 1. Collect all (node, iface) participants per shared (vrf, canonical_subnet) from Layer3Edge.
    let mut subnet_members: BTreeMap<(String, String), BTreeSet<(String, String)>> =
        BTreeMap::new();
    let mut edge_subnets: BTreeMap<(String, String, String, String), (String, String)> =
        BTreeMap::new();

    for edge in topology.layer3.edges() {
        let key = undirected_key(
            &edge.node1.node,
            &edge.node1.interface,
            &edge.node2.node,
            &edge.node2.interface,
        );
        if edge_subnets.contains_key(&key) {
            continue;
        }
        let sub = (edge.vrf.clone(), edge.prefix.canonical().to_string());
        let entry = subnet_members.entry(sub.clone()).or_default();
        entry.insert((key.0.clone(), key.1.clone()));
        entry.insert((key.2.clone(), key.3.clone()));
        edge_subnets.insert(key, sub);
    }

    // 2. Identify multipoint subnets with k >= 3 distinct devices.
    // Point-to-point prefixes (/31, /32, /127, /128) and RFC 3927 link-local subnets
    // (169.254.0.0/16, commonly reused across independent MLAG/vPC peer-link SVIs such as
    // Vlan4094) cannot be a 3+ host shared broadcast domain: suppress them from both
    // SharedSegment promotion and false cross-pair L3 cliques.
    let mut multipoint_subnets: BTreeSet<(String, String)> = BTreeSet::new();
    let existing_ids: BTreeSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
    for (sub_key, members) in &subnet_members {
        let distinct_devices: BTreeSet<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
        if distinct_devices.len() < 3 {
            continue;
        }
        let (vrf, net_str) = sub_key;
        if is_non_multipoint_reused_subnet(net_str) {
            multipoint_subnets.insert(sub_key.clone());
            continue;
        }
        multipoint_subnets.insert(sub_key.clone());
        let seg_id = format!("seg:{vrf}:{net_str}");

        // Detect common VLAN/SVI prefix (e.g. "Vlan1000") across participating interfaces.
        let vlan_names: BTreeSet<String> = members
            .iter()
            .filter(|(_, iname)| is_svi_interface(iname))
            .map(|(_, iname)| iname.clone())
            .collect();
        let vlan_prefix = if vlan_names.len() == 1 {
            format!("{} · ", vlan_names.iter().next().map_or("", String::as_str))
        } else {
            String::new()
        };
        let participant_count = distinct_devices.len();
        let seg_label = format!("{vlan_prefix}{net_str} ({participant_count})");
        let is_mgmt_seg =
            is_mgmt_vrf(vrf) || members.iter().all(|(_, iname)| is_mgmt_interface(iname));

        if !existing_ids.contains(&seg_id) {
            let mut meta = kv_map([
                ("subnet", net_str.clone()),
                ("vrf", vrf.clone()),
                ("participants", participant_count.to_string()),
            ]);
            if is_mgmt_seg {
                meta.insert("plane".to_string(), "mgmt".to_string());
            }
            if vlan_names.len() == 1
                && let Some(vname) = vlan_names.iter().next()
            {
                meta.insert("vlan".to_string(), vname.clone());
            }
            nodes.push(make_node(
                seg_id.clone(),
                seg_label,
                NodeKind::SharedSegment,
                "shared_segment",
                5,
                format!(
                    "Shared L3 broadcast segment ({participant_count} participants on {net_str})"
                ),
                None,
                "proven",
                meta,
            ));
        }

        for (dev_name, iname) in members {
            let mut meta = kv_map([
                ("link_origin", origin.to_string()),
                ("subnet", net_str.clone()),
                ("vrf", vrf.clone()),
                ("shared_segment", seg_id.clone()),
            ]);
            let mut status = EdgeStatus::Up;
            if let Some(iface) = snapshot
                .device(dev_name)
                .and_then(|d| d.neutral.interfaces.get(iname))
            {
                let (enabled, _) = enrich_endpoint_metadata(iface, "source", &mut meta);
                if !enabled {
                    meta.insert(
                        "problem_reason".to_string(),
                        format!("{dev_name}:{iname} is administratively shutdown"),
                    );
                    status = EdgeStatus::Down;
                }
            }
            if is_mgmt_seg || is_mgmt_interface(iname) || is_mgmt_vrf(vrf) {
                meta.insert("plane".to_string(), "mgmt".to_string());
            }
            edges.push(make_edge(
                format!("{protocol}_seg:{dev_name}:{iname}-{seg_id}"),
                dev_name.clone(),
                seg_id.clone(),
                Some(iname.clone()),
                None,
                format!("{iname} → {net_str}"),
                protocol,
                status,
                true,
                meta,
            ));
        }
    }

    // 3. Emit normal point-to-point edges for non-multipoint L3 links.
    let mut seen = BTreeSet::new();
    for (key, sub) in edge_subnets {
        if multipoint_subnets.contains(&sub) {
            continue;
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        let mut metadata = kv_map([("link_origin", origin.to_string()), ("subnet", sub.1)]);
        let status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        let label = label_fn(&key.1, &key.3);
        edges.push(make_edge(
            format!("{protocol}:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1),
            Some(key.3),
            label,
            protocol,
            status,
            true,
            metadata,
        ));
    }
}

fn build_l1_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    if let Some(l1) = &topology.layer1 {
        append_iface_edges(
            snapshot,
            l1.edges().iter().map(|e| {
                (
                    e.node1.node.as_str(),
                    e.node1.interface.as_str(),
                    e.node2.node.as_str(),
                    e.node2.interface.as_str(),
                )
            }),
            "l1",
            "explicit_l1",
            |i1, i2| format!("{i1} ↔ {i2}"),
            &mut edges,
        );
    }
    if edges.is_empty() {
        append_l3_edges_with_shared_segments(
            snapshot,
            topology,
            "l1_inferred",
            "inferred_l3",
            |i1, i2| format!("{i1} ↔ {i2}"),
            nodes,
            &mut edges,
        );
    }
    (edges, Vec::new())
}

fn format_vlan_set(vlans: &BTreeSet<u16>) -> String {
    vlans
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Default)]
struct L2TrunkAggregate {
    forwarding_vlans: BTreeSet<u16>,
    blocked_vlans: BTreeSet<u16>,
    has_forwarding_untagged: bool,
    has_blocked_untagged: bool,
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn build_l2_stp_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    let mut groups = Vec::new();

    for (&vlan, stp_vlan) in topology.stp.vlans() {
        let mut members = BTreeSet::new();
        for ni in stp_vlan.ports.keys() {
            members.insert(ni.node.clone());
        }
        groups.push(VisualGroup {
            id: format!("stp_vlan:{vlan}"),
            label: format!("VLAN {vlan} (root: {})", stp_vlan.root_bridge),
            kind: "stp_vlan".to_string(),
            member_ids: members.into_iter().collect(),
        });
    }

    let mut trunks: BTreeMap<(String, String, String, String), L2TrunkAggregate> = BTreeMap::new();
    for edge in topology.layer2.edges_iter() {
        if edge.node1.node == edge.node2.node {
            continue;
        }
        let key = undirected_key(
            &edge.node1.node,
            &edge.node1.interface,
            &edge.node2.node,
            &edge.node2.interface,
        );
        let agg = trunks.entry(key).or_default();
        match (edge.node1.vlan, edge.node2.vlan) {
            (Some(v1), Some(v2)) => {
                agg.forwarding_vlans.insert(v1);
                agg.forwarding_vlans.insert(v2);
            }
            (Some(v), None) | (None, Some(v)) => {
                agg.forwarding_vlans.insert(v);
            }
            (None, None) => {
                agg.has_forwarding_untagged = true;
            }
        }
    }
    for edge in topology.layer2.stp_blocked_edges_iter() {
        if edge.node1.node == edge.node2.node {
            continue;
        }
        let key = undirected_key(
            &edge.node1.node,
            &edge.node1.interface,
            &edge.node2.node,
            &edge.node2.interface,
        );
        let agg = trunks.entry(key).or_default();
        match (edge.node1.vlan, edge.node2.vlan) {
            (Some(v1), Some(v2)) => {
                agg.blocked_vlans.insert(v1);
                agg.blocked_vlans.insert(v2);
            }
            (Some(v), None) | (None, Some(v)) => {
                agg.blocked_vlans.insert(v);
            }
            (None, None) => {
                agg.has_blocked_untagged = true;
            }
        }
    }

    let mut native_mismatches: BTreeMap<(String, String, String, String), (u16, u16)> =
        BTreeMap::new();
    for m in topology.layer2.native_vlan_mismatches() {
        let key = undirected_key(
            &m.node1.node,
            &m.node1.interface,
            &m.node2.node,
            &m.node2.interface,
        );
        native_mismatches.entry(key).or_insert((m.vlan1, m.vlan2));
    }

    for (key, agg) in trunks {
        let has_fwd = agg.has_forwarding_untagged || !agg.forwarding_vlans.is_empty();
        let has_blk = agg.has_blocked_untagged || !agg.blocked_vlans.is_empty();
        let all_blocked = !has_fwd && has_blk;
        let partial_blocked = has_fwd && has_blk;
        let mismatch = native_mismatches.get(&key).copied();

        let mut metadata = kv_map([("link_origin", "inferred_l2".to_string())]);
        let iface_status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        if !agg.forwarding_vlans.is_empty() {
            metadata.insert(
                "forwarding_vlans".to_string(),
                format_vlan_set(&agg.forwarding_vlans),
            );
        }
        if !agg.blocked_vlans.is_empty() {
            metadata.insert(
                "blocked_vlans".to_string(),
                format_vlan_set(&agg.blocked_vlans),
            );
        }
        if let Some((v1, v2)) = mismatch {
            metadata.insert("native_vlan_mismatch".to_string(), format!("{v1}<->{v2}"));
        }
        metadata.insert(
            "stp_state".to_string(),
            if all_blocked {
                "blocking"
            } else if partial_blocked {
                "partial_blocking"
            } else {
                "forwarding"
            }
            .to_string(),
        );

        let (status, label) = if iface_status == EdgeStatus::Down {
            (EdgeStatus::Down, format!("L2 {} / {}", key.1, key.3))
        } else if all_blocked {
            metadata
                .entry("problem_reason".to_string())
                .or_insert_with(|| "STP port in blocking/alternate state".to_string());
            let lbl = if agg.blocked_vlans.is_empty() {
                format!("STP BLK {} / {}", key.1, key.3)
            } else {
                format!(
                    "STP BLK {} / {} (VLANs {})",
                    key.1,
                    key.3,
                    format_vlan_set(&agg.blocked_vlans)
                )
            };
            (EdgeStatus::Blocked, lbl)
        } else if partial_blocked {
            metadata
                .entry("problem_reason".to_string())
                .or_insert_with(|| "Partial per-VLAN STP block".to_string());
            (
                EdgeStatus::Degraded,
                format!(
                    "STP PARTIAL {} / {} (BLK {})",
                    key.1,
                    key.3,
                    format_vlan_set(&agg.blocked_vlans)
                ),
            )
        } else if let Some((v1, v2)) = mismatch {
            metadata
                .entry("problem_reason".to_string())
                .or_insert_with(|| format!("Native VLAN mismatch ({v1} <-> {v2})"));
            (
                EdgeStatus::Degraded,
                format!("L2 {} / {} (Native VLAN {v1}↔{v2})", key.1, key.3),
            )
        } else {
            (iface_status, format!("L2 {} / {}", key.1, key.3))
        };

        edges.push(make_edge(
            format!("l2:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1),
            Some(key.3),
            label,
            "stp",
            status,
            true,
            metadata,
        ));
    }

    for pair in &topology.mlag_pairs {
        edges.push(make_edge(
            format!("mlag:{}-{}", pair.node1, pair.node2),
            pair.node1.clone(),
            pair.node2.clone(),
            pair.peer_link1.clone(),
            pair.peer_link2.clone(),
            format!("MLAG domain {}", pair.domain_id),
            "mlag",
            EdgeStatus::Up,
            true,
            BTreeMap::new(),
        ));
    }

    (edges, groups)
}

fn evaluate_bgp_peer_status(
    snapshot: &NetworkSnapshot,
    bgp: &hier_config_ir::BgpProcess,
    nbr: &hier_config_ir::BgpNeighbor,
    session_vrf: &str,
    remote_name: &str,
    local_ips: &[IpAddr],
) -> (EdgeStatus, &'static str, &'static str) {
    if !nbr.is_enabled() {
        return (
            EdgeStatus::Down,
            "INCOMPATIBLE",
            "local neighbor is administratively shutdown",
        );
    }
    let Some(remote_as) = nbr.remote_as else {
        return (
            EdgeStatus::Down,
            "NO_REMOTE_AS",
            "neighbor missing remote-as",
        );
    };
    let Some(remote_dev) = snapshot.device(remote_name) else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer not in snapshot",
        );
    };
    let Some(rbgp) = remote_dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == session_vrf)
    else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer has no BGP process in VRF",
        );
    };
    if let Some(rnbr) = local_ips.iter().find_map(|ip| rbgp.neighbors.get(ip)) {
        if !rnbr.is_enabled() {
            (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote neighbor is administratively shutdown",
            )
        } else if rbgp.local_as != remote_as || rnbr.remote_as != Some(bgp.local_as) {
            (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "BGP ASN mismatch between local and remote peers",
            )
        } else {
            (EdgeStatus::Up, "UNIQUE_MATCH", "")
        }
    } else if !rbgp.dynamic_peer_ranges.is_empty() && rbgp.local_as == remote_as {
        (
            EdgeStatus::Degraded,
            "DYNAMIC_MATCH",
            "remote peer uses dynamic BGP listen range",
        )
    } else {
        (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer missing reciprocal BGP neighbor",
        )
    }
}

type BgpIpIndex<'a> = (
    HashMap<(&'a str, IpAddr), &'a str>,
    HashMap<(&'a str, &'a str), Vec<IpAddr>>,
);

fn collect_bgp_ip_owners<'a>(
    snapshot: &'a NetworkSnapshot,
    topology: &'a SynthesizedTopology,
) -> BgpIpIndex<'a> {
    let mut ip_owners: HashMap<(&'a str, IpAddr), &'a str> = HashMap::new();
    let mut device_ips: HashMap<(&'a str, &'a str), Vec<IpAddr>> = HashMap::new();

    if !topology.ip_owners.owners.is_empty() {
        for (vrf, ip_map) in &topology.ip_owners.owners {
            for (&ip, endpoints) in ip_map {
                for ep in endpoints {
                    if snapshot.device(&ep.node).is_some() {
                        ip_owners
                            .entry((vrf.as_str(), ip))
                            .or_insert(ep.node.as_str());
                        device_ips
                            .entry((ep.node.as_str(), vrf.as_str()))
                            .or_default()
                            .push(ip);
                    }
                }
            }
        }
        return (ip_owners, device_ips);
    }

    for (dev_name, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            let entry = device_ips.entry((dev_name.as_str(), vrf)).or_default();
            for p in iface.ipv4_addresses() {
                let ip = IpAddr::V4(p.addr());
                ip_owners.entry((vrf, ip)).or_insert(dev_name.as_str());
                entry.push(ip);
            }
            for p in iface.ipv6_addresses() {
                let ip = IpAddr::V6(p.addr());
                ip_owners.entry((vrf, ip)).or_insert(dev_name.as_str());
                entry.push(ip);
            }
        }
    }
    (ip_owners, device_ips)
}

fn evaluate_bgp_interface_neighbor_status(
    snapshot: &NetworkSnapshot,
    bgp: &hier_config_ir::BgpProcess,
    if_nbr: &hier_config_ir::BgpInterfaceNeighbor,
    remote_name: &str,
    remote_iface: &str,
) -> (EdgeStatus, &'static str, &'static str) {
    if !if_nbr.is_enabled() {
        return (
            EdgeStatus::Down,
            "INCOMPATIBLE",
            "local BGP interface neighbor is administratively shutdown",
        );
    }
    let Some(remote_dev) = snapshot.device(remote_name) else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer not in snapshot",
        );
    };
    let Some(rbgp) = remote_dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == bgp.vrf)
    else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer has no BGP process in VRF",
        );
    };
    let Some(rnbr) = rbgp.interface_neighbors.get(remote_iface) else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer missing reciprocal BGP interface neighbor",
        );
    };
    if !rnbr.is_enabled() {
        return (
            EdgeStatus::Down,
            "INCOMPATIBLE",
            "remote BGP interface neighbor is administratively shutdown",
        );
    }
    let local_ok = if let Some(ras) = if_nbr.remote_as {
        rbgp.local_as == ras
    } else if if_nbr.remote_as_external {
        rbgp.local_as != bgp.local_as
    } else {
        true
    };
    let remote_ok = if let Some(ras) = rnbr.remote_as {
        bgp.local_as == ras
    } else if rnbr.remote_as_external {
        bgp.local_as != rbgp.local_as
    } else {
        true
    };
    if local_ok && remote_ok {
        (EdgeStatus::Up, "UNIQUE_MATCH", "")
    } else {
        (
            EdgeStatus::Down,
            "INCOMPATIBLE",
            "BGP ASN mismatch between unnumbered peers",
        )
    }
}

fn build_direct_endpoint_peer_map(
    topology: &SynthesizedTopology,
) -> HashMap<(String, String), Vec<(String, String)>> {
    let mut map: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
    for l3 in topology.layer3.edges() {
        map.entry((l3.node1.node.clone(), l3.node1.interface.clone()))
            .or_default()
            .push((l3.node2.node.clone(), l3.node2.interface.clone()));
    }
    if let Some(l1_topo) = topology.layer1.as_ref() {
        for l1 in l1_topo.edges() {
            map.entry((l1.node1.node.clone(), l1.node1.interface.clone()))
                .or_default()
                .push((l1.node2.node.clone(), l1.node2.interface.clone()));
        }
    }
    for peers in map.values_mut() {
        peers.sort();
        peers.dedup();
    }
    map
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn append_bgp_session_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let (ip_owners, device_ips) = collect_bgp_ip_owners(snapshot, topology);

    for (dev_name, dev) in snapshot.devices() {
        for bgp in &dev.neutral.routing.bgp_processes {
            for nbr in bgp.neighbors.values() {
                let session_vrf = nbr.session_vrf.as_deref().unwrap_or(&bgp.vrf);
                let Some(&remote_name) = ip_owners.get(&(session_vrf, nbr.peer_ip)) else {
                    continue;
                };
                if remote_name == dev_name.as_str() {
                    continue;
                }
                let (a, b) = if dev_name.as_str() <= remote_name {
                    (dev_name.clone(), remote_name.to_string())
                } else {
                    (remote_name.to_string(), dev_name.clone())
                };
                if !seen.insert(("bgp".to_string(), a.clone(), b.clone())) {
                    continue;
                }

                let local_ips = device_ips
                    .get(&(dev_name.as_str(), session_vrf))
                    .map_or_default(Vec::as_slice);
                let (status, status_raw, reason) = evaluate_bgp_peer_status(
                    snapshot,
                    bgp,
                    nbr,
                    session_vrf,
                    remote_name,
                    local_ips,
                );

                let mut metadata = kv_map([
                    ("status", status_raw.to_string()),
                    ("link_origin", "protocol".to_string()),
                    ("vrf", session_vrf.to_string()),
                    ("local_as", bgp.local_as.to_string()),
                    ("remote_ip", nbr.peer_ip.to_string()),
                ]);
                if let Some(ras) = nbr.remote_as {
                    metadata.insert("remote_as".to_string(), ras.to_string());
                }
                if !reason.is_empty() {
                    metadata.insert("reason".to_string(), reason.to_string());
                    if status.is_problem() {
                        metadata.insert("problem_reason".to_string(), reason.to_string());
                    }
                }
                if is_mgmt_vrf(session_vrf) {
                    metadata.insert("plane".to_string(), "mgmt".to_string());
                }
                edges.push(make_edge(
                    format!("bgp:{a}-{b}"),
                    a,
                    b,
                    None,
                    None,
                    format!("BGP ({status_raw})"),
                    "bgp",
                    status,
                    true,
                    metadata,
                ));
            }
        }
    }

    // RFC 5549 / BGP unnumbered interface neighbors matched across direct L3 / L1 links.
    let has_if_neighbors = snapshot.devices().values().any(|d| {
        d.neutral
            .routing
            .bgp_processes
            .iter()
            .any(|b| !b.interface_neighbors.is_empty())
    });
    if !has_if_neighbors {
        return;
    }
    let peer_map = build_direct_endpoint_peer_map(topology);
    for (dev_name, dev) in snapshot.devices() {
        for bgp in &dev.neutral.routing.bgp_processes {
            for if_nbr in bgp.interface_neighbors.values() {
                let Some(peers) = peer_map.get(&(dev_name.clone(), if_nbr.interface.clone()))
                else {
                    continue;
                };
                for (remote_name, remote_iface) in peers {
                    if remote_name == dev_name {
                        continue;
                    }
                    let (a, b, a_if, b_if) = if dev_name <= remote_name {
                        (
                            dev_name.clone(),
                            remote_name.clone(),
                            if_nbr.interface.clone(),
                            remote_iface.clone(),
                        )
                    } else {
                        (
                            remote_name.clone(),
                            dev_name.clone(),
                            remote_iface.clone(),
                            if_nbr.interface.clone(),
                        )
                    };
                    if !seen.insert(("bgp".to_string(), a.clone(), b.clone())) {
                        continue;
                    }
                    let (status, status_raw, reason) = evaluate_bgp_interface_neighbor_status(
                        snapshot,
                        bgp,
                        if_nbr,
                        remote_name,
                        remote_iface,
                    );
                    let mut metadata = kv_map([
                        ("status", status_raw.to_string()),
                        ("link_origin", "protocol".to_string()),
                        ("session_type", "rfc5549_unnumbered".to_string()),
                        ("vrf", bgp.vrf.clone()),
                        ("local_as", bgp.local_as.to_string()),
                    ]);
                    if let Some(ras) = if_nbr.remote_as {
                        metadata.insert("remote_as".to_string(), ras.to_string());
                    }
                    if !reason.is_empty() {
                        metadata.insert("reason".to_string(), reason.to_string());
                        if status.is_problem() {
                            metadata.insert("problem_reason".to_string(), reason.to_string());
                        }
                    }
                    if is_mgmt_vrf(&bgp.vrf) {
                        metadata.insert("plane".to_string(), "mgmt".to_string());
                    }
                    edges.push(make_edge(
                        format!("bgp:{a}-{b}"),
                        a,
                        b,
                        Some(a_if),
                        Some(b_if),
                        format!("BGP Unnumbered ({status_raw})"),
                        "bgp",
                        status,
                        true,
                        metadata,
                    ));
                }
            }
        }
    }
}

fn find_ospf_participation(
    dev: &NeutralDeviceConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(u32, bool)> {
    let iface = dev.neutral.interfaces.get(iface_name)?;
    if !iface.is_enabled() || iface.bundle_id().is_some() {
        return None;
    }
    if iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    for ospf in &dev.neutral.routing.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, iface.ipv4_addresses()) {
            return Some((area, ospf.is_interface_passive(iface_name)));
        }
    }
    None
}

fn append_ospf_session_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    if !snapshot
        .devices()
        .values()
        .any(|d| !d.neutral.routing.ospf_processes.is_empty())
    {
        return;
    }

    for l3 in topology.layer3.edges() {
        let n1 = &l3.node1.node;
        let n2 = &l3.node2.node;
        if n1 == n2 {
            continue;
        }
        let (Some(d1), Some(d2)) = (snapshot.device(n1), snapshot.device(n2)) else {
            continue;
        };
        let p1 = find_ospf_participation(d1, &l3.vrf, &l3.node1.interface);
        let p2 = find_ospf_participation(d2, &l3.vrf, &l3.node2.interface);
        let (status, status_raw, reason, area) = match (p1, p2) {
            (None | Some((_, true)), None | Some((_, true))) => continue,
            (Some((a1, false)), Some((a2, false))) if a1 == a2 => {
                (EdgeStatus::Up, "COMPATIBLE", "", a1)
            }
            (Some((a1, _)), Some((a2, _))) if a1 != a2 => {
                (EdgeStatus::Down, "INCOMPATIBLE", "OSPF area mismatch", a1)
            }
            (Some((a1, _)), Some((_, _))) => {
                (EdgeStatus::Degraded, "HALF_OPEN", "one side is passive", a1)
            }
            (Some((a1, false)), None) => (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote interface does not participate in OSPF",
                a1,
            ),
            (None, Some((a2, false))) => (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote interface does not participate in OSPF",
                a2,
            ),
        };

        let (a, b) = if n1 <= n2 {
            (n1.clone(), n2.clone())
        } else {
            (n2.clone(), n1.clone())
        };
        if !seen.insert(("ospf".to_string(), a.clone(), b.clone())) {
            continue;
        }
        let mut metadata = kv_map([
            ("status", status_raw.to_string()),
            ("link_origin", "protocol".to_string()),
            ("vrf", l3.vrf.clone()),
            ("area", area.to_string()),
            ("interface", l3.node1.interface.clone()),
            ("remote_interface", l3.node2.interface.clone()),
        ]);
        if !reason.is_empty() {
            metadata.insert("reason".to_string(), reason.to_string());
            if status.is_problem() {
                metadata.insert("problem_reason".to_string(), reason.to_string());
            }
        }
        if is_mgmt_vrf(&l3.vrf)
            || is_mgmt_interface(&l3.node1.interface)
            || is_mgmt_interface(&l3.node2.interface)
        {
            metadata.insert("plane".to_string(), "mgmt".to_string());
        }
        edges.push(make_edge(
            format!("ospf:{a}-{b}"),
            a,
            b,
            Some(l3.node1.interface.clone()),
            Some(l3.node2.interface.clone()),
            format!("OSPF ({status_raw})"),
            "ospf",
            status,
            true,
            metadata,
        ));
    }
}

fn has_isis_interface(dev: &NeutralDeviceConfig, iface_name: &str) -> bool {
    dev.neutral
        .interfaces
        .get(iface_name)
        .is_some_and(|i| i.is_enabled() && i.isis().is_some())
}

fn append_isis_session_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    if !snapshot
        .devices()
        .values()
        .any(|d| !d.neutral.routing.isis_processes.is_empty())
    {
        return;
    }

    for l3 in topology.layer3.edges() {
        let n1 = &l3.node1.node;
        let n2 = &l3.node2.node;
        if n1 == n2 {
            continue;
        }
        let (Some(d1), Some(d2)) = (snapshot.device(n1), snapshot.device(n2)) else {
            continue;
        };
        let i1 = has_isis_interface(d1, &l3.node1.interface);
        let i2 = has_isis_interface(d2, &l3.node2.interface);
        if !i1 && !i2 {
            continue;
        }
        let (a, b) = if n1 <= n2 {
            (n1.clone(), n2.clone())
        } else {
            (n2.clone(), n1.clone())
        };
        if !seen.insert(("isis".to_string(), a.clone(), b.clone())) {
            continue;
        }
        let (status, status_raw, reason) = if i1 && i2 {
            (EdgeStatus::Up, "COMPATIBLE", "")
        } else {
            (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote interface does not participate in IS-IS",
            )
        };
        let mut metadata = kv_map([
            ("status", status_raw.to_string()),
            ("link_origin", "protocol".to_string()),
            ("vrf", l3.vrf.clone()),
            ("interface", l3.node1.interface.clone()),
            ("remote_interface", l3.node2.interface.clone()),
        ]);
        if !reason.is_empty() {
            metadata.insert("reason".to_string(), reason.to_string());
            metadata.insert("problem_reason".to_string(), reason.to_string());
        }
        edges.push(make_edge(
            format!("isis:{a}-{b}"),
            a,
            b,
            Some(l3.node1.interface.clone()),
            Some(l3.node2.interface.clone()),
            format!("ISIS ({status_raw})"),
            "isis",
            status,
            true,
            metadata,
        ));
    }
}

fn build_l3_routing_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    append_l3_edges_with_shared_segments(
        snapshot,
        topology,
        "l3",
        "inferred_l3",
        |i1, i2| format!("L3 {i1} / {i2}"),
        nodes,
        &mut edges,
    );

    let mut seen_proto = BTreeSet::new();
    append_bgp_session_edges(snapshot, topology, &mut edges, &mut seen_proto);
    append_ospf_session_edges(snapshot, topology, &mut edges, &mut seen_proto);
    append_isis_session_edges(snapshot, topology, &mut edges, &mut seen_proto);

    (edges, Vec::new())
}

fn resolve_ip_owner_node<'a>(
    snapshot: &'a NetworkSnapshot,
    topology: &'a SynthesizedTopology,
    vrf: &str,
    ip: IpAddr,
    exclude_node: &str,
) -> Option<&'a str> {
    if let Some(node) = topology
        .ip_owners
        .owners
        .get(vrf)
        .and_then(|m| m.get(&ip))
        .and_then(|eps| {
            eps.iter()
                .find(|ep| ep.node != exclude_node && snapshot.device(&ep.node).is_some())
        })
        .map(|ep| ep.node.as_str())
    {
        return Some(node);
    }
    for ip_map in topology.ip_owners.owners.values() {
        if let Some(ep) = ip_map
            .get(&ip)
            .and_then(|eps| eps.iter().find(|ep| ep.node != exclude_node))
            && snapshot.device(&ep.node).is_some()
        {
            return Some(ep.node.as_str());
        }
    }
    for (dev_name, dev) in snapshot.devices() {
        if dev_name == exclude_node {
            continue;
        }
        for iface in dev.neutral.interfaces.values() {
            if iface
                .ipv4_addresses()
                .iter()
                .any(|p| IpAddr::V4(p.addr()) == ip)
                || iface
                    .ipv6_addresses()
                    .iter()
                    .any(|p| IpAddr::V6(p.addr()) == ip)
            {
                return Some(dev_name.as_str());
            }
        }
    }
    None
}

fn append_down_ipsec_tunnel_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
) {
    let mut seen_down: BTreeSet<(String, String, String)> = BTreeSet::new();
    for ni in &topology.down_ipsec_tunnels {
        let Some(dev) = snapshot.device(&ni.node) else {
            continue;
        };
        let Some(iface) = dev.neutral.interfaces.get(&ni.interface) else {
            continue;
        };
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        let dest_ip = iface.tunnel.as_deref().and_then(|t| t.destination_ip);
        let remote_node = dest_ip
            .and_then(|ip| resolve_ip_owner_node(snapshot, topology, vrf, ip, &ni.node))
            .map(str::to_string);

        let (src, dst, src_if, dst_if, dedup_key) = if let Some(remote) = remote_node {
            let (a, b) = if ni.node <= remote {
                (ni.node.clone(), remote)
            } else {
                (remote, ni.node.clone())
            };
            let key = (a.clone(), b.clone(), ni.interface.clone());
            (a, b, Some(ni.interface.clone()), None, key)
        } else {
            let key = (ni.node.clone(), ni.node.clone(), ni.interface.clone());
            (
                ni.node.clone(),
                ni.node.clone(),
                Some(ni.interface.clone()),
                None,
                key,
            )
        };
        if !seen_down.insert(dedup_key) {
            continue;
        }
        let mut metadata = kv_map([
            ("link_origin", "overlay".to_string()),
            ("tunnel_state", "down".to_string()),
            (
                "problem_reason",
                "IPsec phase1/phase2 or underlay unreachable".to_string(),
            ),
            ("vrf", vrf.to_string()),
        ]);
        if let Some(ip) = dest_ip {
            metadata.insert("destination_ip".to_string(), ip.to_string());
        }
        let is_self = src == dst;
        edges.push(make_edge(
            format!("tunnel_down:{}:{}-{dst}", ni.node, ni.interface),
            src,
            dst,
            src_if,
            dst_if,
            format!("IPsec Down ({})", ni.interface),
            "tunnel",
            EdgeStatus::Down,
            !is_self,
            metadata,
        ));
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn append_multicast_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
) {
    // 1. PIM-enabled L3 adjacencies (undirected, deduplicated).
    let mut seen_pim: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for l3 in topology.layer3.edges() {
        let (a, ai) = (&l3.node1.node, &l3.node1.interface);
        let (b, bi) = (&l3.node2.node, &l3.node2.interface);
        if a == b {
            continue;
        }
        let pim_a = snapshot
            .device(a)
            .and_then(|d| d.neutral.multicast())
            .and_then(|mc| mc.interfaces.get(ai))
            .is_some_and(|imc| imc.pim_mode.is_some() || imc.pim_v6_mode.is_some());
        let pim_b = snapshot
            .device(b)
            .and_then(|d| d.neutral.multicast())
            .and_then(|mc| mc.interfaces.get(bi))
            .is_some_and(|imc| imc.pim_mode.is_some() || imc.pim_v6_mode.is_some());
        if !pim_a || !pim_b {
            continue;
        }
        let key = undirected_key(a, ai, b, bi);
        if !seen_pim.insert(key.clone()) {
            continue;
        }
        let metadata = kv_map([
            ("link_origin", "protocol".to_string()),
            ("vrf", l3.vrf.clone()),
        ]);
        edges.push(make_edge(
            format!("pim:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1.clone()),
            Some(key.3.clone()),
            format!("PIM {} / {}", key.1, key.3),
            "pim",
            EdgeStatus::Up,
            true,
            metadata,
        ));
    }

    // 2. Static RP and MSDP peerings.
    let mut seen_rp: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut seen_msdp: BTreeSet<(String, String, String)> = BTreeSet::new();
    for (dev_name, dev) in snapshot.devices() {
        let Some(mc) = dev.neutral.multicast() else {
            continue;
        };
        for (vrf, vrf_mc) in &mc.vrfs {
            for rp in &vrf_mc.rp_config.static_rps {
                let Some(rp_owner) =
                    resolve_ip_owner_node(snapshot, topology, vrf, rp.rp_addr, dev_name)
                else {
                    continue;
                };
                if seen_rp.insert((
                    dev_name.clone(),
                    rp_owner.to_string(),
                    rp.rp_addr.to_string(),
                )) {
                    let metadata = kv_map([
                        ("link_origin", "protocol".to_string()),
                        ("vrf", vrf.clone()),
                        ("rp_addr", rp.rp_addr.to_string()),
                    ]);
                    edges.push(make_edge(
                        format!("pim_rp:{dev_name}-{rp_owner}:{}", rp.rp_addr),
                        dev_name.clone(),
                        rp_owner.to_string(),
                        None,
                        None,
                        format!("PIM RP {}", rp.rp_addr),
                        "pim_rp",
                        EdgeStatus::Up,
                        false,
                        metadata,
                    ));
                }
            }
            if let Some(msdp) = &vrf_mc.msdp {
                for peer in &msdp.peers {
                    let Some(remote) =
                        resolve_ip_owner_node(snapshot, topology, vrf, peer.peer_ip, dev_name)
                    else {
                        continue;
                    };
                    let (a, b) = if dev_name.as_str() <= remote {
                        (dev_name.clone(), remote.to_string())
                    } else {
                        (remote.to_string(), dev_name.clone())
                    };
                    if seen_msdp.insert((a.clone(), b.clone(), vrf.clone())) {
                        let metadata = kv_map([
                            ("link_origin", "protocol".to_string()),
                            ("vrf", vrf.clone()),
                            ("peer_ip", peer.peer_ip.to_string()),
                        ]);
                        edges.push(make_edge(
                            format!("msdp:{a}-{b}:{vrf}"),
                            a,
                            b,
                            None,
                            None,
                            format!("MSDP {}", peer.peer_ip),
                            "msdp",
                            EdgeStatus::Up,
                            true,
                            metadata,
                        ));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn build_vrf_evpn_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    let mut vrf_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (name, dev) in snapshot.devices() {
        for vrf_name in dev.neutral.vrfs.keys() {
            vrf_members
                .entry(vrf_name.clone())
                .or_default()
                .insert(name.clone());
        }
    }

    let groups = vrf_members
        .into_iter()
        .map(|(vrf, members)| VisualGroup {
            id: format!("vrf:{vrf}"),
            label: format!("VRF {vrf}"),
            kind: "vrf".to_string(),
            member_ids: members.into_iter().collect(),
        })
        .collect();

    let mut seen_vxlan: BTreeSet<(String, String, u32)> = BTreeSet::new();
    for vxlan in &topology.vxlan_edges {
        let (a, b) = if vxlan.node1 <= vxlan.node2 {
            (vxlan.node1.clone(), vxlan.node2.clone())
        } else {
            (vxlan.node2.clone(), vxlan.node1.clone())
        };
        if !seen_vxlan.insert((a.clone(), b.clone(), vxlan.vni)) {
            continue;
        }
        edges.push(make_edge(
            format!("vxlan:{a}-{b}:{}", vxlan.vni),
            a,
            b,
            None,
            None,
            format!("VXLAN VNI {}", vxlan.vni),
            "vxlan",
            EdgeStatus::Up,
            true,
            BTreeMap::new(),
        ));
    }

    let mut seen_tunnels: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for tunnel in &topology.tunnel_edges {
        let key = undirected_key(
            &tunnel.node1.node,
            &tunnel.node1.interface,
            &tunnel.node2.node,
            &tunnel.node2.interface,
        );
        if !seen_tunnels.insert(key.clone()) {
            continue;
        }
        edges.push(make_edge(
            format!("tunnel:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1),
            Some(key.3),
            if tunnel.is_ipsec || tunnel.ipsec_profile.is_some() {
                "IPsec Tunnel".to_string()
            } else {
                "GRE Tunnel".to_string()
            },
            "tunnel",
            EdgeStatus::Up,
            true,
            BTreeMap::new(),
        ));
    }

    append_down_ipsec_tunnel_edges(snapshot, topology, &mut edges);

    let mut seen_sdwan: BTreeSet<(String, String, String)> = BTreeSet::new();
    for sdwan in &topology.sdwan_overlay_edges {
        let (a, ai, b, bi) = if sdwan.node1 <= sdwan.node2 {
            (
                sdwan.node1.clone(),
                sdwan.iface1.clone(),
                sdwan.node2.clone(),
                sdwan.iface2.clone(),
            )
        } else {
            (
                sdwan.node2.clone(),
                sdwan.iface2.clone(),
                sdwan.node1.clone(),
                sdwan.iface1.clone(),
            )
        };
        if !seen_sdwan.insert((a.clone(), b.clone(), sdwan.color.clone())) {
            continue;
        }
        edges.push(make_edge(
            format!("sdwan:{a}-{b}:{}", sdwan.color),
            a,
            b,
            Some(ai),
            Some(bi),
            format!("SD-WAN {}", sdwan.color),
            "sdwan",
            EdgeStatus::Up,
            true,
            BTreeMap::new(),
        ));
    }

    append_multicast_edges(snapshot, topology, &mut edges);

    if edges.is_empty() {
        let (l1_edges, _) = build_l1_lens(snapshot, topology, nodes);
        edges.extend(l1_edges);
    }

    (edges, groups)
}

#[allow(clippy::cognitive_complexity)]
fn append_zone_policy_edges(
    dev_name: &str,
    sec: &hier_config_ir::SecurityConfig,
    peer_map: &HashMap<(String, String), Vec<(String, String)>>,
    edges: &mut Vec<VisualEdge>,
) {
    if sec.zone_policies.is_empty() {
        return;
    }
    let mut zone_peers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (zone_name, zone) in &sec.security_zones {
        let entry = zone_peers.entry(zone_name.as_str()).or_default();
        for iface in &zone.interfaces {
            if let Some(peers) = peer_map.get(&(dev_name.to_string(), iface.clone())) {
                for (remote, _) in peers {
                    if remote != dev_name {
                        entry.insert(remote.as_str());
                    }
                }
            }
        }
    }

    let mut counts: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for rule in &sec.zone_policies {
        if !rule.enabled {
            continue;
        }
        let srcs: Vec<&str> = if rule.src_zones.is_empty() {
            vec!["any"]
        } else {
            rule.src_zones.iter().collect()
        };
        let dsts: Vec<&str> = if rule.dst_zones.is_empty() {
            vec!["any"]
        } else {
            rule.dst_zones.iter().collect()
        };
        for sz in &srcs {
            for dz in &dsts {
                let entry = counts
                    .entry(((*sz).to_string(), (*dz).to_string()))
                    .or_insert((0, 0));
                match rule.action {
                    hier_config_ir::AclAction::Permit => entry.0 += 1,
                    hier_config_ir::AclAction::Deny => entry.1 += 1,
                }
            }
        }
    }

    for ((sz, dz), (permit_count, deny_count)) in counts {
        let src_peer = zone_peers
            .get(sz.as_str())
            .and_then(|s| s.iter().next().copied());
        let dst_peer = zone_peers
            .get(dz.as_str())
            .and_then(|s| s.iter().next().copied());
        let (source, target) = match (src_peer, dst_peer) {
            (Some(s), Some(d)) if s != d => (s.to_string(), d.to_string()),
            (Some(s), _) => (s.to_string(), dev_name.to_string()),
            (None, Some(d)) => (dev_name.to_string(), d.to_string()),
            (None, None) => (dev_name.to_string(), dev_name.to_string()),
        };
        let status = if permit_count == 0 && deny_count > 0 {
            EdgeStatus::Blocked
        } else {
            EdgeStatus::Up
        };
        let metadata = kv_map([
            ("firewall", dev_name.to_string()),
            ("src_zone", sz.clone()),
            ("dst_zone", dz.clone()),
            ("permit_rules", permit_count.to_string()),
            ("deny_rules", deny_count.to_string()),
        ]);
        edges.push(make_edge(
            format!("zone_policy:{dev_name}:{sz}-{dz}"),
            source,
            target,
            None,
            None,
            format!("{sz} → {dz} ({permit_count}P/{deny_count}D)"),
            "zone_policy",
            status,
            false,
            metadata,
        ));
    }
}

fn append_inline_nfv_chain_edges(topology: &SynthesizedTopology, edges: &mut Vec<VisualEdge>) {
    let mut seen_hops: BTreeSet<(String, String, String)> = BTreeSet::new();
    for l3 in topology.layer3.edges() {
        if l3.inline_nfv_chain.is_empty() {
            continue;
        }
        let mut prev_node = l3.node1.node.clone();
        let mut prev_iface = Some(l3.node1.interface.clone());
        for hop in &l3.inline_nfv_chain {
            let key = (prev_node.clone(), hop.node.clone(), hop.chain_name.clone());
            if seen_hops.insert(key) {
                let mut metadata = kv_map([
                    ("chain_name", hop.chain_name.clone()),
                    ("link_origin", "inline_nfv".to_string()),
                ]);
                if let Some(acl) = &hop.inline_acl {
                    metadata.insert("inline_acl".to_string(), acl.clone());
                }
                if let Some(dscp) = hop.rewrite_dscp {
                    metadata.insert("rewrite_dscp".to_string(), dscp.to_string());
                }
                edges.push(make_edge(
                    format!("nfv:{}-{}:{}", prev_node, hop.node, hop.chain_name),
                    prev_node.clone(),
                    hop.node.clone(),
                    prev_iface.clone(),
                    Some(hop.ingress_iface.clone()),
                    format!("NFV {}", hop.chain_name),
                    "inline_nfv_chain",
                    EdgeStatus::Up,
                    false,
                    metadata,
                ));
            }
            prev_node.clone_from(&hop.node);
            prev_iface = Some(hop.egress_iface.clone());
        }
        if let Some(last_hop) = l3.inline_nfv_chain.last() {
            let key = (
                prev_node.clone(),
                l3.node2.node.clone(),
                last_hop.chain_name.clone(),
            );
            if seen_hops.insert(key) {
                let metadata = kv_map([
                    ("chain_name", last_hop.chain_name.clone()),
                    ("link_origin", "inline_nfv".to_string()),
                ]);
                edges.push(make_edge(
                    format!(
                        "nfv:{}-{}:{}",
                        prev_node, l3.node2.node, last_hop.chain_name
                    ),
                    prev_node,
                    l3.node2.node.clone(),
                    prev_iface,
                    Some(l3.node2.interface.clone()),
                    format!("NFV {}", last_hop.chain_name),
                    "inline_nfv_chain",
                    EdgeStatus::Up,
                    false,
                    metadata,
                ));
            }
        }
    }
}

fn build_security_nat_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (mut edges, _) = build_l1_lens(snapshot, topology, nodes);
    let mut groups = Vec::new();
    let mut extra_nodes = Vec::new();
    let node_index: BTreeMap<String, usize> = build_node_index(nodes)
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    let peer_map = build_direct_endpoint_peer_map(topology);

    for (name, dev) in snapshot.devices() {
        let (acl_count, nat_count, zone_count, zp_count) =
            dev.neutral.security.as_deref().map_or((0, 0, 0, 0), |s| {
                (
                    s.ipv4_acls.len() + s.ipv6_acls.len(),
                    s.nat_rules.len(),
                    s.security_zones.len(),
                    s.zone_policies.len(),
                )
            });

        if let Some(&idx) = node_index.get(name.as_str()) {
            extend_kv(
                &mut nodes[idx].metadata,
                [
                    ("acls", acl_count.to_string()),
                    ("nat_rules", nat_count.to_string()),
                    ("security_zones", zone_count.to_string()),
                    ("zone_policies", zp_count.to_string()),
                ],
            );
        }

        if let Some(sec) = dev.neutral.security.as_deref() {
            for zone_name in sec.security_zones.keys() {
                groups.push(VisualGroup {
                    id: format!("zone:{name}:{zone_name}"),
                    label: format!("{name} zone {zone_name}"),
                    kind: "zone".to_string(),
                    member_ids: vec![name.clone()],
                });
            }
            append_zone_policy_edges(name, sec, &peer_map, &mut edges);
        }

        if let Some(svc) = dev.neutral.services.as_deref() {
            for (vip_name, vip) in &svc.virtual_servers {
                let vip_id = format!("vip:{name}:{vip_name}");
                let port_str = vip
                    .vip_port
                    .map_or_else(|| "any".to_string(), |p| p.to_string());
                let meta = kv_map([("vip_ip", vip.vip.to_string()), ("port", port_str.clone())]);
                extra_nodes.push(make_node(
                    vip_id.clone(),
                    format!("VIP {vip_name} ({}:{port_str})", vip.vip),
                    NodeKind::VirtualServer,
                    "vip",
                    5,
                    format!("Load-balancer virtual server hosted on {name}"),
                    extract_site_pod(name),
                    "proven",
                    meta,
                ));
                edges.push(make_edge(
                    format!("vip_edge:{name}-{vip_id}"),
                    name.clone(),
                    vip_id,
                    None,
                    None,
                    format!("VIP :{port_str}"),
                    "load_balancer",
                    EdgeStatus::Up,
                    false,
                    BTreeMap::new(),
                ));
            }
        }
    }

    append_down_ipsec_tunnel_edges(snapshot, topology, &mut edges);
    append_inline_nfv_chain_edges(topology, &mut edges);

    nodes.extend(extra_nodes);
    (edges, groups)
}

fn build_epistemic_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (edges, _) = build_l1_lens(snapshot, topology, nodes);
    let mut proven = Vec::new();
    let mut conditional = Vec::new();
    let mut unverifiable = Vec::new();

    for node in nodes.iter_mut() {
        if snapshot.device(&node.id).is_some() {
            let ledger = UnknownsLedger::from_device(snapshot, &node.id);
            node.metadata.insert(
                "residual_lines".to_string(),
                ledger.entries.len().to_string(),
            );
            node.metadata
                .insert("verdict".to_string(), node.epistemic_verdict.clone());
        }
        match node.epistemic_verdict.as_str() {
            "unverifiable" => unverifiable.push(node.id.clone()),
            "conditional" => conditional.push(node.id.clone()),
            _ => proven.push(node.id.clone()),
        }
    }

    let groups = [
        ("trust:proven", "Proven", proven),
        ("trust:conditional", "Conditional", conditional),
        ("trust:unverifiable", "Unverifiable", unverifiable),
    ]
    .into_iter()
    .filter(|(_, _, members)| !members.is_empty())
    .map(|(id, label, member_ids)| VisualGroup {
        id: id.to_string(),
        label: label.to_string(),
        kind: "epistemic".to_string(),
        member_ids,
    })
    .collect();
    (edges, groups)
}

/// Policy-free base of the compliance lens: L1 wiring with devices split into
/// policy-enforcement points (security zones or ACLs) and non-filtering transit devices.
/// [`crate::apply_compliance_overlay`] later regroups nodes by PCI scope tier.
fn build_compliance_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (edges, _) = build_l1_lens(snapshot, topology, nodes);
    let mut enforcing = Vec::new();
    let mut transit = Vec::new();
    for node in nodes.iter_mut() {
        let Some(dev) = snapshot.device(&node.id) else {
            continue;
        };
        let (zones, acls) = dev.neutral.security.as_deref().map_or_else(
            || (Vec::new(), 0),
            |s| {
                (
                    s.security_zones.keys().cloned().collect::<Vec<_>>(),
                    s.ipv4_acls.len() + s.ipv6_acls.len(),
                )
            },
        );
        let is_enforcing = !zones.is_empty() || acls > 0;
        extend_kv(
            &mut node.metadata,
            [
                ("firewall_zones", zones.join(",")),
                ("acls", acls.to_string()),
                (
                    "enforcement_point",
                    if is_enforcing { "true" } else { "false" }.to_string(),
                ),
            ],
        );
        if is_enforcing {
            enforcing.push(node.id.clone());
        } else {
            transit.push(node.id.clone());
        }
    }
    let groups = [
        (
            "segmentation:enforcing",
            "Policy enforcement points",
            enforcing,
        ),
        ("segmentation:transit", "Non-filtering transit", transit),
    ]
    .into_iter()
    .filter(|(_, _, members)| !members.is_empty())
    .map(|(id, label, member_ids)| VisualGroup {
        id: id.to_string(),
        label: label.to_string(),
        kind: "segmentation".to_string(),
        member_ids,
    })
    .collect();
    (edges, groups)
}
