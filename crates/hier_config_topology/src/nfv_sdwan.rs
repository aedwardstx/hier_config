//! Transparent L2/SFC bump-in-the-wire NFV chaining and SD-WAN overlay fabric
//! topology synthesis.

use crate::layer1::Layer1Topology;
use crate::layer3::{Layer3Edge, is_valid_ipv4_peering_address, is_valid_ipv6_peering_address};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, SdWanTopologyMode, SwitchportMode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// Maximum number of chained inline NFV hops traversed along a single bump-in-the-wire path.
pub const MAX_INLINE_NFV_CHAIN_DEPTH: usize = 16;

/// Single transparent inline NFV hop traversed along a synthesized [`Layer3Edge`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InlineNfvHop {
    /// NFV device name in the [`NetworkSnapshot`].
    pub node: String,
    /// Name of the [`hier_config_ir::TransparentBridgeChain`] traversed on `node`.
    pub chain_name: String,
    /// Ingress interface on `node` for this directed traversal.
    pub ingress_iface: String,
    /// Egress interface on `node` for this directed traversal.
    pub egress_iface: String,
    /// Optional inline ACL evaluated as packets traverse this hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_acl: Option<String>,
    /// Optional DSCP rewrite applied to permitted traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_dscp: Option<u8>,
    /// Whether traffic fails open if the inline ACL is missing.
    #[serde(default)]
    pub fail_open: bool,
}

/// Directed SD-WAN overlay tunnel edge between two SD-WAN edge devices sharing
/// a transport tunnel color.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SdWanOverlayEdge {
    /// Local SD-WAN edge device name.
    pub node1: String,
    /// Local WAN transport interface name.
    pub iface1: String,
    /// Local SD-WAN site ID.
    pub site_id1: u32,
    /// Local SD-WAN system IP.
    pub system_ip1: IpAddr,
    /// Remote SD-WAN edge device name.
    pub node2: String,
    /// Remote WAN transport interface name.
    pub iface2: String,
    /// Remote SD-WAN site ID.
    pub site_id2: u32,
    /// Remote SD-WAN system IP.
    pub system_ip2: IpAddr,
    /// Shared transport tunnel color (e.g. `"mpls"`, `"biz-internet"`).
    pub color: String,
}

#[derive(Debug, Clone)]
struct L3EndpointAddr {
    vrf: String,
    prefix: IpPrefix,
    ip: IpAddr,
}

#[derive(Debug, Clone)]
struct BridgeTransition {
    egress_endpoint: NodeInterface,
    hop: InlineNfvHop,
    vlan_filter: BTreeSet<u16>,
}

/// Synthesizes Layer 3 adjacencies bridged transparently through one or more
/// L2/SFC bump-in-the-wire NFV nodes configured with
/// [`hier_config_ir::TransparentBridgeChain`].
///
/// When an NFV node bridges `(A:if1 <-> NFV:in)` and `(NFV:out <-> C:if1)` via a
/// `TransparentBridgeChain` with no Layer 3 IP addresses on `NFV:in` or `NFV:out`,
/// this synthesizes the directed [`Layer3Edge`] `A:if1 -> C:if1` (and reverse)
/// annotated with [`Layer3Edge::inline_nfv_chain`].
pub fn synthesize_transparent_nfv_l3_edges(
    snapshot: &NetworkSnapshot,
    active_l1: Option<&Layer1Topology>,
) -> Vec<Layer3Edge> {
    let Some(l1) = active_l1 else {
        return Vec::new();
    };

    let bridge_map = collect_transparent_bridge_transitions(snapshot);
    if bridge_map.is_empty() {
        return Vec::new();
    }

    let l3_endpoints = collect_l3_endpoint_addrs(snapshot);
    let mut synthesized: BTreeSet<Layer3Edge> = BTreeSet::new();

    for (start_ep, start_addrs) in &l3_endpoints {
        let mut visited_nfv_nodes = BTreeSet::new();
        let mut current_chain = Vec::new();
        dfs_transparent_chains(
            snapshot,
            l1,
            &bridge_map,
            &l3_endpoints,
            start_ep,
            start_addrs,
            start_ep,
            &mut visited_nfv_nodes,
            &mut current_chain,
            &mut synthesized,
        );
    }

    synthesized.into_iter().collect()
}

fn collect_transparent_bridge_transitions(
    snapshot: &NetworkSnapshot,
) -> BTreeMap<NodeInterface, Vec<BridgeTransition>> {
    let mut map: BTreeMap<NodeInterface, Vec<BridgeTransition>> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        let Some(sw) = device.neutral.switching.as_deref() else {
            continue;
        };
        for chain in &sw.transparent_bridges {
            if chain.ingress_iface == chain.egress_iface {
                continue;
            }
            let Some(in_iface) = device.neutral.interfaces.get(&chain.ingress_iface) else {
                continue;
            };
            let Some(out_iface) = device.neutral.interfaces.get(&chain.egress_iface) else {
                continue;
            };
            // Transparent bump-in-the-wire ports must be enabled and carry NO L3 IPs.
            let is_transparent_l2 = |iface: &hier_config_ir::NeutralInterface| {
                iface.is_enabled()
                    && iface.ipv4_addresses().is_empty()
                    && iface.ipv6_addresses().is_empty()
            };
            if !is_transparent_l2(in_iface) || !is_transparent_l2(out_iface) {
                continue;
            }

            let in_ep = NodeInterface::new(device_name.clone(), chain.ingress_iface.clone());
            let out_ep = NodeInterface::new(device_name.clone(), chain.egress_iface.clone());

            let forward_hop = InlineNfvHop {
                node: device_name.clone(),
                chain_name: chain.name.clone(),
                ingress_iface: chain.ingress_iface.clone(),
                egress_iface: chain.egress_iface.clone(),
                inline_acl: chain.inline_acl.clone(),
                rewrite_dscp: chain.rewrite_dscp,
                fail_open: chain.fail_open,
            };
            let reverse_hop = InlineNfvHop {
                node: device_name.clone(),
                chain_name: chain.name.clone(),
                ingress_iface: chain.egress_iface.clone(),
                egress_iface: chain.ingress_iface.clone(),
                inline_acl: chain.inline_acl.clone(),
                rewrite_dscp: chain.rewrite_dscp,
                fail_open: chain.fail_open,
            };

            map.entry(in_ep.clone())
                .or_default()
                .push(BridgeTransition {
                    egress_endpoint: out_ep.clone(),
                    hop: forward_hop,
                    vlan_filter: chain.vlan_filter.clone(),
                });
            map.entry(out_ep).or_default().push(BridgeTransition {
                egress_endpoint: in_ep,
                hop: reverse_hop,
                vlan_filter: chain.vlan_filter.clone(),
            });
        }
    }

    map
}

fn collect_peering_addrs(
    vrf: &str,
    ipv4_addresses: &[hier_config_ir::Ipv4Prefix],
    ipv6_addresses: &[hier_config_ir::Ipv6Prefix],
) -> Vec<L3EndpointAddr> {
    let mut addrs = Vec::new();
    for &prefix in ipv4_addresses {
        if is_valid_ipv4_peering_address(prefix) {
            addrs.push(L3EndpointAddr {
                vrf: vrf.to_string(),
                prefix: IpPrefix::V4(prefix.canonical()),
                ip: IpAddr::V4(prefix.addr()),
            });
        }
    }
    for &prefix in ipv6_addresses {
        if is_valid_ipv6_peering_address(prefix) {
            addrs.push(L3EndpointAddr {
                vrf: vrf.to_string(),
                prefix: IpPrefix::V6(prefix.canonical()),
                ip: IpAddr::V6(prefix.addr()),
            });
        }
    }
    addrs
}

fn collect_l3_endpoint_addrs(
    snapshot: &NetworkSnapshot,
) -> BTreeMap<NodeInterface, Vec<L3EndpointAddr>> {
    let mut endpoints: BTreeMap<NodeInterface, Vec<L3EndpointAddr>> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.bundle_id.is_some() || iface.tunnel.is_some() {
                continue;
            }
            if matches!(
                iface.switchport_mode(),
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let endpoint = NodeInterface::new(device_name.clone(), iface.name.clone());
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            let addrs = collect_peering_addrs(vrf, iface.ipv4_addresses(), iface.ipv6_addresses());
            if !addrs.is_empty() {
                endpoints.insert(endpoint, addrs);
            }
        }
    }

    for host in snapshot.hosts().values() {
        if !host.enabled {
            continue;
        }
        let addrs = collect_peering_addrs(
            host.effective_vrf(),
            &host.ipv4_addresses,
            &host.ipv6_addresses,
        );
        if !addrs.is_empty() {
            endpoints.insert(host.node_interface(), addrs);
        }
    }

    endpoints
}

fn vlan_filter_allows_endpoint(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
    vlan_filter: &BTreeSet<u16>,
) -> bool {
    if vlan_filter.is_empty() {
        return true;
    }
    let Some(iface) = snapshot.interface(endpoint) else {
        return true;
    };
    let mut configured_vlans = BTreeSet::new();
    if let Some(v) = iface.access_vlan() {
        configured_vlans.insert(v);
    }
    if let Some(v) = iface.native_vlan() {
        configured_vlans.insert(v);
    }
    if let Some(vlans) = iface.allowed_vlans() {
        configured_vlans.extend(vlans.iter());
    }
    if configured_vlans.is_empty() {
        return true;
    }
    configured_vlans.iter().any(|v| vlan_filter.contains(v))
}

#[allow(clippy::too_many_arguments)]
fn dfs_transparent_chains(
    snapshot: &NetworkSnapshot,
    l1: &Layer1Topology,
    bridge_map: &BTreeMap<NodeInterface, Vec<BridgeTransition>>,
    l3_endpoints: &BTreeMap<NodeInterface, Vec<L3EndpointAddr>>,
    start_ep: &NodeInterface,
    start_addrs: &[L3EndpointAddr],
    cur_ep: &NodeInterface,
    visited_nfv_nodes: &mut BTreeSet<String>,
    current_chain: &mut Vec<InlineNfvHop>,
    synthesized: &mut BTreeSet<Layer3Edge>,
) {
    for neighbor in l1.neighbors(cur_ep) {
        if let Some(transitions) = bridge_map.get(neighbor) {
            if current_chain.len() >= MAX_INLINE_NFV_CHAIN_DEPTH {
                continue;
            }
            for tr in transitions {
                if visited_nfv_nodes.contains(&tr.hop.node) {
                    continue;
                }
                if !vlan_filter_allows_endpoint(snapshot, cur_ep, &tr.vlan_filter) {
                    continue;
                }
                visited_nfv_nodes.insert(tr.hop.node.clone());
                current_chain.push(tr.hop.clone());
                dfs_transparent_chains(
                    snapshot,
                    l1,
                    bridge_map,
                    l3_endpoints,
                    start_ep,
                    start_addrs,
                    &tr.egress_endpoint,
                    visited_nfv_nodes,
                    current_chain,
                    synthesized,
                );
                current_chain.pop();
                visited_nfv_nodes.remove(&tr.hop.node);
            }
        } else if !current_chain.is_empty()
            && neighbor.node != start_ep.node
            && let Some(target_addrs) = l3_endpoints.get(neighbor)
        {
            for a in start_addrs {
                for b in target_addrs {
                    if a.vrf == b.vrf && a.prefix == b.prefix && a.ip != b.ip {
                        synthesized.insert(
                            Layer3Edge::new(
                                start_ep.clone(),
                                neighbor.clone(),
                                a.ip,
                                b.ip,
                                a.prefix,
                                a.vrf.clone(),
                            )
                            .with_inline_nfv_chain(current_chain.clone()),
                        );
                    }
                }
            }
        }
    }
}

struct SdWanNodeInfo<'a> {
    name: &'a str,
    cfg: &'a hier_config_ir::SdWanOverlayConfig,
    enabled_by_color: HashMap<&'a str, Vec<&'a str>>,
}

struct SdWanIndex<'a> {
    nodes: Vec<SdWanNodeInfo<'a>>,
    by_name: HashMap<&'a str, usize>,
    by_color: HashMap<&'a str, Vec<usize>>,
}

fn build_sdwan_index(snapshot: &NetworkSnapshot) -> SdWanIndex<'_> {
    let mut nodes: Vec<SdWanNodeInfo<'_>> = Vec::new();
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    let mut by_color: HashMap<&str, Vec<usize>> = HashMap::new();

    for (name, dev) in snapshot.devices() {
        let Some(cfg) = dev
            .neutral
            .overlays
            .as_deref()
            .and_then(|o| o.sdwan_overlay.as_ref())
        else {
            continue;
        };
        let mut enabled_by_color: HashMap<&str, Vec<&str>> = HashMap::new();
        for (iface, color) in &cfg.tunnel_colors {
            if is_sdwan_iface_enabled(snapshot, name, iface) {
                enabled_by_color
                    .entry(color.as_str())
                    .or_default()
                    .push(iface.as_str());
            }
        }
        if enabled_by_color.is_empty() {
            continue;
        }
        let idx = nodes.len();
        by_name.insert(name.as_str(), idx);
        for &color in enabled_by_color.keys() {
            by_color.entry(color).or_default().push(idx);
        }
        nodes.push(SdWanNodeInfo {
            name: name.as_str(),
            cfg,
            enabled_by_color,
        });
    }

    SdWanIndex {
        nodes,
        by_name,
        by_color,
    }
}

fn emit_sdwan_color_pairs(
    out: &mut BTreeSet<SdWanOverlayEdge>,
    local: &SdWanNodeInfo<'_>,
    peer: &SdWanNodeInfo<'_>,
    color: &str,
    ifaces1: &[&str],
    ifaces2: &[&str],
) {
    for &iface1 in ifaces1 {
        for &iface2 in ifaces2 {
            out.insert(SdWanOverlayEdge {
                node1: local.name.to_string(),
                iface1: iface1.to_string(),
                site_id1: local.cfg.site_id,
                system_ip1: local.cfg.system_ip,
                node2: peer.name.to_string(),
                iface2: iface2.to_string(),
                site_id2: peer.cfg.site_id,
                system_ip2: peer.cfg.system_ip,
                color: color.to_string(),
            });
        }
    }
}

/// Synthesizes directed SD-WAN overlay tunnel edges ([`SdWanOverlayEdge`]) across
/// all devices in `snapshot` configured with [`hier_config_ir::SdWanOverlayConfig`],
/// respecting `FullMesh` and `HubAndSpoke` peering rules and matching transport colors.
pub fn synthesize_sdwan_overlay_edges(snapshot: &NetworkSnapshot) -> Vec<SdWanOverlayEdge> {
    let index = build_sdwan_index(snapshot);
    let mut edges: BTreeSet<SdWanOverlayEdge> = BTreeSet::new();

    for (idx1, local) in index.nodes.iter().enumerate() {
        if let SdWanTopologyMode::HubAndSpoke { hubs } = &local.cfg.topology_mode
            && !hubs.contains(local.name)
        {
            emit_spoke_to_hub_edges(&mut edges, &index, idx1, local, hubs);
            continue;
        }

        for (&color, ifaces1) in &local.enabled_by_color {
            let Some(peer_indices) = index.by_color.get(color) else {
                continue;
            };
            for &idx2 in peer_indices {
                if idx1 == idx2 {
                    continue;
                }
                let peer = &index.nodes[idx2];
                if !sdwan_pair_allowed(
                    local.name,
                    &local.cfg.topology_mode,
                    peer.name,
                    &peer.cfg.topology_mode,
                ) {
                    continue;
                }
                if let Some(ifaces2) = peer.enabled_by_color.get(color) {
                    emit_sdwan_color_pairs(&mut edges, local, peer, color, ifaces1, ifaces2);
                }
            }
        }
    }

    edges.into_iter().collect()
}

fn emit_spoke_to_hub_edges(
    out: &mut BTreeSet<SdWanOverlayEdge>,
    index: &SdWanIndex<'_>,
    idx1: usize,
    local: &SdWanNodeInfo<'_>,
    hubs: &BTreeSet<String>,
) {
    for hub_name in hubs {
        let Some(&idx2) = index.by_name.get(hub_name.as_str()) else {
            continue;
        };
        if idx1 == idx2 {
            continue;
        }
        let peer = &index.nodes[idx2];
        if !sdwan_pair_allowed(
            local.name,
            &local.cfg.topology_mode,
            peer.name,
            &peer.cfg.topology_mode,
        ) {
            continue;
        }
        for (&color, ifaces1) in &local.enabled_by_color {
            if let Some(ifaces2) = peer.enabled_by_color.get(color) {
                emit_sdwan_color_pairs(out, local, peer, color, ifaces1, ifaces2);
            }
        }
    }
}

fn sdwan_pair_allowed(
    node1: &str,
    mode1: &SdWanTopologyMode,
    node2: &str,
    mode2: &SdWanTopologyMode,
) -> bool {
    let ok1 = match mode1 {
        SdWanTopologyMode::FullMesh => true,
        SdWanTopologyMode::HubAndSpoke { hubs } => hubs.contains(node1) || hubs.contains(node2),
    };
    let ok2 = match mode2 {
        SdWanTopologyMode::FullMesh => true,
        SdWanTopologyMode::HubAndSpoke { hubs } => hubs.contains(node1) || hubs.contains(node2),
    };
    ok1 && ok2
}

fn is_sdwan_iface_enabled(snapshot: &NetworkSnapshot, node: &str, iface_name: &str) -> bool {
    snapshot
        .device(node)
        .and_then(|dev| dev.neutral.interfaces.get(iface_name))
        .is_none_or(hier_config_ir::InterfaceConfig::is_enabled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, SdWanOverlayConfig,
        TransparentBridgeChain,
    };
    use std::net::Ipv4Addr;

    fn make_l3_router(iface_name: &str, ip: Ipv4Addr, prefix_len: u8) -> NeutralDeviceConfig {
        let mut cfg = NeutralConfig::new();
        let mut iface = NeutralInterface::new(iface_name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(ip, prefix_len).expect("valid v4"));
        cfg.interfaces.insert(iface_name.to_string(), iface);
        NeutralDeviceConfig::from_model(cfg)
    }

    #[test]
    fn synthesizes_bump_in_the_wire_l3_adjacency_without_nfv_ips() {
        let r1 = make_l3_router("Eth1", Ipv4Addr::new(192, 0, 2, 1), 30);
        let r2 = make_l3_router("Eth1", Ipv4Addr::new(192, 0, 2, 2), 30);

        let mut vfw_cfg = NeutralConfig::new();
        vfw_cfg
            .interfaces
            .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
        vfw_cfg
            .interfaces
            .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
        vfw_cfg.switching_mut().transparent_bridges.push(
            TransparentBridgeChain::new("vfw-wire", "Eth1", "Eth2").with_inline_acl("VFW_POLICY"),
        );

        let l1 = Layer1Topology::new()
            .with_bidirectional_edge(
                NodeInterface::new("r1", "Eth1"),
                NodeInterface::new("vfw", "Eth1"),
            )
            .with_bidirectional_edge(
                NodeInterface::new("vfw", "Eth2"),
                NodeInterface::new("r2", "Eth1"),
            );

        let snapshot = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("vfw", NeutralDeviceConfig::from_model(vfw_cfg))
            .with_device("r2", r2)
            .with_layer1(l1);

        let topo = snapshot.synthesize();
        let forward = topo.layer3.neighbors(&NodeInterface::new("r1", "Eth1"));
        assert_eq!(forward.len(), 1);
        assert_eq!(forward[0].node2, NodeInterface::new("r2", "Eth1"));
        assert_eq!(forward[0].inline_nfv_chain.len(), 1);
        assert_eq!(forward[0].inline_nfv_chain[0].node, "vfw");
        assert_eq!(
            forward[0].inline_nfv_chain[0].inline_acl.as_deref(),
            Some("VFW_POLICY")
        );

        let reverse = topo.layer3.neighbors(&NodeInterface::new("r2", "Eth1"));
        assert_eq!(reverse.len(), 1);
        assert_eq!(reverse[0].node2, NodeInterface::new("r1", "Eth1"));
        assert_eq!(reverse[0].inline_nfv_chain[0].ingress_iface, "Eth2");
        assert_eq!(reverse[0].inline_nfv_chain[0].egress_iface, "Eth1");
    }

    #[test]
    fn synthesizes_sdwan_full_mesh_and_hub_and_spoke_edges() {
        let mut hub_cfg = NeutralConfig::new();
        hub_cfg.overlays_mut().sdwan_overlay = Some(
            SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
                .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                    hubs: BTreeSet::from(["hub1".to_string()]),
                })
                .with_tunnel_color("Gig0/0", "mpls")
                .with_tunnel_color("Gig0/1", "biz-internet"),
        );

        let mut spoke1_cfg = NeutralConfig::new();
        spoke1_cfg.overlays_mut().sdwan_overlay = Some(
            SdWanOverlayConfig::new(2, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)))
                .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                    hubs: BTreeSet::from(["hub1".to_string()]),
                })
                .with_tunnel_color("Gig0/0", "mpls")
                .with_tunnel_color("Gig0/1", "biz-internet"),
        );

        let mut spoke2_cfg = NeutralConfig::new();
        spoke2_cfg.overlays_mut().sdwan_overlay = Some(
            SdWanOverlayConfig::new(3, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)))
                .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                    hubs: BTreeSet::from(["hub1".to_string()]),
                })
                .with_tunnel_color("Gig0/0", "mpls"),
        );

        let snapshot = NetworkSnapshot::new()
            .with_device("hub1", NeutralDeviceConfig::from_model(hub_cfg))
            .with_device("spoke1", NeutralDeviceConfig::from_model(spoke1_cfg))
            .with_device("spoke2", NeutralDeviceConfig::from_model(spoke2_cfg));

        let topo = snapshot.synthesize();
        // hub1 <-> spoke1 on mpls + biz-internet (4 directed), hub1 <-> spoke2 on mpls (2 directed)
        // spoke1 <-> spoke2 forbidden under HubAndSpoke!
        assert_eq!(topo.sdwan_overlay_edges.len(), 6);
        assert!(
            !topo
                .sdwan_overlay_edges
                .iter()
                .any(|e| (e.node1 == "spoke1" && e.node2 == "spoke2")
                    || (e.node1 == "spoke2" && e.node2 == "spoke1"))
        );
    }
}
