//! Unified VRF/EVPN/overlay-aware [`FleetRoutingSkeleton`] v2, lightweight
//! [`DeviceGraphSummary`], zero-hydration [`CohortEdgeSummary`], and
//! [`DemandBatchPlanner`] for demand-driven lazy snapshots (`I-03`..`I-05`,
//! `I-12`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    IpPrefix, Ipv4Prefix, Ipv6Prefix, NatDirection, NatKind, NeutralConfig, NeutralDeviceConfig,
    SdWanTopologyMode, StaticRouteNextHop, SwitchportMode, VlanSet,
};
use hier_config_topology::{HostEndpoint, Layer1Topology};
use serde::{Deserialize, Serialize};

use crate::discovery::{DetectedSourceKind, LazyDeviceSource};
/// Demand classification describing the minimal artifact scope a question needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionDemand {
    /// Tier 0: Only the named device(s) need to be parsed; zero topology or dataplane.
    NodeLocal {
        /// Target device names. Empty means all devices (escalates to Tier 3).
        nodes: Vec<String>,
        /// Whether unbound/dormant structures must be hydrated (`LoweringMode::Full`).
        need_dormant: bool,
    },
    /// Tier 1: Target device(s) plus their 1-hop L1/L3/BGP neighbors.
    Neighborhood {
        /// Target device names. Empty means all devices (escalates to Tier 3).
        nodes: Vec<String>,
    },
    /// Tier 2: Connected routing component / Cone of Influence for a scoped flow.
    FlowEndpoints {
        /// Optional starting device name.
        start_node: Option<String>,
        /// Optional source IP address.
        src_ip: Option<IpAddr>,
        /// Optional destination IP address.
        dst_ip: Option<IpAddr>,
    },
    /// Tier 3: Full fleet snapshot required.
    FleetWide,
}
use crate::sandbox::MAX_CONFIG_FILE_BYTES;

/// Protocol bitmask flag: explicit Layer 1 physical link.
pub const PROTO_L1: u32 = 1 << 0;
/// Protocol bitmask flag: Layer 2 VLAN trunk / MLAG adjacency.
pub const PROTO_L2: u32 = 1 << 1;
/// Protocol bitmask flag: Layer 3 connected subnet / static / FHRP adjacency.
pub const PROTO_L3: u32 = 1 << 2;
/// Protocol bitmask flag: BGP / VRF Route-Target overlay peering.
pub const PROTO_BGP: u32 = 1 << 3;
/// Protocol bitmask flag: VXLAN / EVPN VNI overlay peering.
pub const PROTO_VXLAN: u32 = 1 << 4;
/// Protocol bitmask flag: `IPsec` / GRE / MPLS / `SRv6` / SD-WAN tunnel overlay peering.
pub const PROTO_TUNNEL: u32 = 1 << 5;

/// Default maximum device count for a merged assertion cone batch.
pub const DEFAULT_MAX_MERGED_CONE_DEVICES: usize = 64;

/// Default minimum Jaccard similarity threshold (`0.5`) for merging overlapping cones.
pub const DEFAULT_JACCARD_MERGE_THRESHOLD: f64 = 0.5;

/// Maximum fan-out for linking shared L3 subnets, VXLAN VNIs, RTs, or SD-WAN colors.
const MAX_SHARED_GROUP_FANOUT: usize = 256;

/// Maximum fan-out for linking pure-L2 switches sharing a `(site, vlan)` trunk.
const MAX_L2_VLAN_GROUP_FANOUT: usize = 64;

/// Maximum fan-out for linking co-VIP FHRP peers.
const MAX_FHRP_VIP_FANOUT: usize = 16;

/// Lightweight per-device topology summary cached alongside [`FleetRoutingSkeleton`]
/// so graph projections and metadata lookups avoid re-parsing configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGraphSummary {
    /// Canonical device hostname.
    pub id: String,
    /// Detected platform name.
    pub platform: Option<String>,
    /// Primary BGP Autonomous System Number, if configured.
    pub bgp_as: Option<u32>,
    /// MLAG / vPC / VSX domain identifier, if configured.
    pub mlag_domain: Option<String>,
    /// Configured non-default VRF names.
    pub vrfs: Vec<String>,
    /// Interface count on this device.
    pub interface_count: usize,
    /// Number of unmodeled residual leaf lines on this device.
    pub residual_leaf_count: usize,
}

impl DeviceGraphSummary {
    /// Builds a [`DeviceGraphSummary`] from a hydrated [`NeutralDeviceConfig`].
    #[must_use]
    pub fn from_neutral(id: impl Into<String>, dev: &NeutralDeviceConfig) -> Self {
        let bgp_as = dev
            .neutral
            .routing
            .bgp_processes
            .first()
            .map(|p| p.local_as);
        let mlag_domain = dev
            .neutral
            .mlag()
            .map(|m| m.domain_id.clone())
            .filter(|s| !s.trim().is_empty());
        let vrfs: Vec<String> = dev.neutral.vrfs.keys().cloned().collect();
        let residual_leaf_count = dev
            .residual
            .tree
            .arena
            .iter()
            .filter(|(_, n)| n.parent.is_some() && n.is_leaf())
            .count();
        Self {
            id: id.into(),
            platform: Some(format!("{:?}", dev.residual.tree.driver.platform)),
            bgp_as,
            mlag_domain,
            vrfs,
            interface_count: dev.neutral.interfaces.len(),
            residual_leaf_count,
        }
    }

    /// Builds a zero-hydration [`DeviceGraphSummary`] from a [`DeviceRoutingSkeleton`].
    #[must_use]
    pub fn from_skeleton(
        id: impl Into<String>,
        platform: Option<String>,
        skel: &DeviceRoutingSkeleton,
    ) -> Self {
        Self {
            id: id.into(),
            platform,
            bgp_as: skel.bgp_asn,
            mlag_domain: skel.mlag_domain.clone(),
            vrfs: skel.vrfs.clone(),
            interface_count: skel.interface_count,
            residual_leaf_count: 0,
        }
    }
}

/// Zero-hydration inter-cohort edge summary for `hier_config_viz` overview graphs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohortEdgeSummary {
    /// Canonical source cohort identifier (`source_cohort < target_cohort`).
    pub source_cohort: String,
    /// Canonical target cohort identifier.
    pub target_cohort: String,
    /// Number of distinct device-to-device links crossing between the two cohorts.
    pub edge_count: usize,
    /// Bitwise OR of `PROTO_*` flags observed on edges between the two cohorts.
    pub protocol_mask: u32,
}

/// Per-device lightweight routing, VRF, EVPN, overlay, NAT, and L2 skeleton.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRoutingSkeleton {
    /// Owned interface IPv4 and IPv6 addresses.
    pub owned_ips: Vec<IpAddr>,
    /// Connected non-host subnets (`/0..=31` IPv4, `/0..=127` IPv6).
    pub connected_subnets: Vec<IpPrefix>,
    /// Configured VRRP / HSRP / GLBP / Active-Gateway / `VirtualServer` virtual IPs.
    pub vips: Vec<IpAddr>,
    /// External DNAT VIPs / matched destination prefixes.
    pub dnat_prefixes: Vec<IpPrefix>,
    /// Translated inside DNAT pool / target prefixes.
    pub dnat_translated_prefixes: Vec<IpPrefix>,
    /// Referenced static next-hops, BGP neighbors, PBR next-hops, tunnel/SD-WAN endpoints, and VTEPs.
    pub peer_ips: Vec<IpAddr>,
    /// Subset of `peer_ips` representing explicit IPsec/GRE/MPLS/SRv6/SD-WAN tunnel remote endpoints.
    pub tunnel_peer_ips: Vec<IpAddr>,
    /// Configured VRF names on this device.
    pub vrfs: Vec<String>,
    /// Imported VRF / EVPN route targets.
    pub route_targets_import: Vec<String>,
    /// Exported VRF / EVPN route targets.
    pub route_targets_export: Vec<String>,
    /// `true` when this device configures inter-VRF route leaking or cross-VRF forwarding.
    pub has_inter_vrf_leak: bool,
    /// Configured L2/L3 VXLAN VNI identifiers.
    pub vxlan_vnis: Vec<u32>,
    /// Configured Layer 2 trunk / access VLAN IDs.
    pub l2_vlans: VlanSet,
    /// Configured MLAG / vPC / VSX domain identifier.
    pub mlag_domain: Option<String>,
    /// Primary BGP Autonomous System Number, if configured.
    pub bgp_asn: Option<u32>,
    /// Whether this device originates or configures a `0.0.0.0/0` or `::/0` default route.
    pub has_default_route: bool,
    /// Whether this device configures multicast routing (PIM/IGMP/MLD/MSDP/MVPN/VXLAN mcast).
    pub has_multicast: bool,
    /// Approximate interface count for zero-hydration graph summaries.
    pub interface_count: usize,
    /// SD-WAN transport tunnel colors configured on this device.
    pub sdwan_colors: Vec<String>,
    /// Explicit SD-WAN hub device names (for Hub-and-Spoke overlays).
    pub sdwan_hubs: Vec<String>,
}

impl DeviceRoutingSkeleton {
    /// Returns `true` when this device has Layer 2 VLANs configured and no Layer 3 addresses.
    #[must_use]
    pub const fn is_pure_l2(&self) -> bool {
        self.owned_ips.is_empty() && self.connected_subnets.is_empty() && !self.l2_vlans.is_empty()
    }
}

/// Fleet-wide VRF/EVPN/overlay-aware routing index and transit-cone closure.
#[derive(Debug, Clone, Default)]
pub struct FleetRoutingSkeleton {
    /// Per-device skeleton keyed by canonical device name.
    pub devices: BTreeMap<String, DeviceRoutingSkeleton>,
    /// Exact IP (owned interface IP or FHRP/LB VIP) -> owning device names.
    pub ip_to_devices: BTreeMap<IpAddr, Vec<String>>,
    /// Canonical connected network prefix -> attached device names.
    pub subnet_to_devices: BTreeMap<IpPrefix, Vec<String>>,
    /// External DNAT VIP / prefix -> owning DNAT device names.
    pub dnat_prefix_to_devices: BTreeMap<IpPrefix, Vec<String>>,
    /// Physical L1 + L2 VLAN trunk / MLAG + shared L3 subnet + FHRP adjacency graph.
    pub underlay_adj: BTreeMap<String, BTreeSet<String>>,
    /// Combined L1 + L2 + L3 + BGP + VRF RT + VXLAN/EVPN + Tunnel/SD-WAN adjacency graph.
    pub full_adj: BTreeMap<String, BTreeSet<String>>,
    /// Overlay peer pairs `(device_a, device_b)` formed by multihop BGP, VRF RTs, VXLAN, or tunnels.
    pub overlay_edges: Vec<(String, String)>,
    /// Canonical undirected edge `(a, b)` -> `PROTO_*` bitmask for cohort summaries.
    pub edge_protocols: BTreeMap<(String, String), u32>,
    /// Devices advertising or holding default routes (`0.0.0.0/0` / `::/0`) or WAN/edge roles.
    pub default_exit_devices: Vec<String>,
    /// Devices configured with inter-VRF route leaking or cross-VRF forwarding.
    pub inter_vrf_leak_devices: Vec<String>,
    /// VXLAN VNI -> participating VTEP device names.
    pub vni_to_devices: BTreeMap<u32, Vec<String>>,
    /// MLAG / vPC / VSX peer groups (`device -> peer devices`).
    pub mlag_peers: BTreeMap<String, BTreeSet<String>>,
    /// Co-VIP FHRP sibling routers (`device -> sibling devices sharing a VIP`).
    pub fhrp_peers: BTreeMap<String, BTreeSet<String>>,
}

struct PeerSnapshotEntry {
    src_node: String,
    peers: Vec<IpAddr>,
    tunnel_set: BTreeSet<IpAddr>,
    has_bgp: bool,
    sdwan_hubs: Vec<String>,
}

impl FleetRoutingSkeleton {
    /// Builds a [`FleetRoutingSkeleton`] across lazy sources, pre-lowered neutral devices,
    /// hosts, and optional Layer 1 sidecar topology using parallel scanning.
    #[must_use]
    pub fn build(
        sources: &BTreeMap<String, LazyDeviceSource>,
        prelowered: &BTreeMap<String, NeutralConfig>,
        hosts: &[HostEndpoint],
        layer1: Option<&Layer1Topology>,
    ) -> Self {
        let mut devices: BTreeMap<String, DeviceRoutingSkeleton> = BTreeMap::new();
        let mut sites: BTreeMap<String, String> = BTreeMap::new();

        for (name, src) in sources {
            sites.insert(name.clone(), src.site.clone());
        }

        // 1. Parallel scan of lazy sources (zero AST allocation for disk/inline CLI configs).
        if !sources.is_empty() {
            let items: Vec<(&String, &LazyDeviceSource)> = sources.iter().collect();
            let workers = std::thread::available_parallelism()
                .map_or(4, std::num::NonZeroUsize::get)
                .clamp(1, 16)
                .min(items.len());
            let chunk_size = items.len().div_ceil(workers);
            let scanned: Vec<Vec<(String, DeviceRoutingSkeleton)>> = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in items.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::with_capacity(chunk.len());
                        for &(name, entry) in chunk {
                            let skel = scan_lazy_device_source(entry);
                            local.push((name.clone(), skel));
                        }
                        local
                    }));
                }
                let mut out = Vec::with_capacity(handles.len());
                for h in handles {
                    if let Ok(b) = h.join() {
                        out.push(b);
                    }
                }
                out
            });
            for batch in scanned {
                for (name, skel) in batch {
                    devices.insert(name, skel);
                }
            }
        }

        // 2. Pre-lowered / eager NeutralConfig overrides.
        for (name, neutral) in prelowered {
            devices.insert(name.clone(), skeleton_from_neutral(neutral));
        }

        // 3. Enabled end-host endpoints.
        for host in hosts {
            if !host.enabled {
                continue;
            }
            let mut skel = DeviceRoutingSkeleton::default();
            for p in &host.ipv4_addresses {
                skel.owned_ips.push(IpAddr::V4(p.addr()));
                if p.prefix_len() < 32 {
                    skel.connected_subnets.push(canonical_v4(*p));
                }
            }
            for p in &host.ipv6_addresses {
                skel.owned_ips.push(IpAddr::V6(p.addr()));
                if p.prefix_len() < 128 {
                    skel.connected_subnets.push(canonical_v6(*p));
                }
            }
            if let Some(gw4) = host.gateway_ipv4 {
                skel.peer_ips.push(IpAddr::V4(gw4));
            }
            if let Some(gw6) = host.gateway_ipv6 {
                skel.peer_ips.push(IpAddr::V6(gw6));
            }
            dedup_skeleton(&mut skel);
            devices.insert(host.name.clone(), skel);
        }

        Self::assemble(devices, &sites, layer1)
    }

    /// Assembles a [`FleetRoutingSkeleton`] directly from pre-scanned per-device skeletons,
    /// optional per-device site hints, and optional Layer 1 topology.
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn assemble(
        devices: BTreeMap<String, DeviceRoutingSkeleton>,
        sites: &BTreeMap<String, String>,
        layer1: Option<&Layer1Topology>,
    ) -> Self {
        let mut ip_to_devices: BTreeMap<IpAddr, Vec<String>> = BTreeMap::new();
        let mut subnet_to_devices: BTreeMap<IpPrefix, Vec<String>> = BTreeMap::new();
        let mut dnat_prefix_to_devices: BTreeMap<IpPrefix, Vec<String>> = BTreeMap::new();
        let mut underlay_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut full_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut edge_protocols: BTreeMap<(String, String), u32> = BTreeMap::new();
        let mut default_exit_set: BTreeSet<String> = BTreeSet::new();
        let mut inter_vrf_leak_set: BTreeSet<String> = BTreeSet::new();
        let mut vni_to_devices: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let mut vip_to_devices: BTreeMap<IpAddr, Vec<String>> = BTreeMap::new();
        let mut mlag_global_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut rt_export_to_devices: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut rt_import_to_devices: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut l2_site_vlan_to_devices: BTreeMap<(String, u16), Vec<String>> = BTreeMap::new();
        let mut sdwan_color_to_devices: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for (name, skel) in &devices {
            underlay_adj.entry(name.clone()).or_default();
            full_adj.entry(name.clone()).or_default();

            for &ip in skel.owned_ips.iter().chain(skel.vips.iter()) {
                push_unique(&mut ip_to_devices, ip, name);
            }
            for &vip in &skel.vips {
                push_unique(&mut vip_to_devices, vip, name);
            }
            for &sub in &skel.connected_subnets {
                push_unique(&mut subnet_to_devices, sub, name);
            }
            for &dnat in &skel.dnat_prefixes {
                push_unique(&mut dnat_prefix_to_devices, dnat, name);
            }
            for &vni in &skel.vxlan_vnis {
                push_unique(&mut vni_to_devices, vni, name);
            }
            for rt in &skel.route_targets_export {
                push_unique(&mut rt_export_to_devices, rt.clone(), name);
            }
            for rt in &skel.route_targets_import {
                push_unique(&mut rt_import_to_devices, rt.clone(), name);
            }
            if let Some(domain) = &skel.mlag_domain
                && !domain.is_empty()
            {
                push_unique(&mut mlag_global_groups, domain.clone(), name);
            }
            if !skel.l2_vlans.is_empty() {
                let site = sites
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "default".to_string());
                for vid in &skel.l2_vlans {
                    push_unique(&mut l2_site_vlan_to_devices, (site.clone(), vid), name);
                }
            }
            if skel.sdwan_hubs.is_empty() {
                for color in &skel.sdwan_colors {
                    push_unique(&mut sdwan_color_to_devices, color.clone(), name);
                }
            }
            if skel.has_inter_vrf_leak {
                inter_vrf_leak_set.insert(name.clone());
            }
            if skel.has_default_route {
                default_exit_set.insert(name.clone());
            }
            let lower = name.to_ascii_lowercase();
            let is_wan_edge = lower.contains("wan")
                || lower.contains("isp")
                || lower.contains("edge")
                || lower.contains("border")
                || sites.get(name).is_some_and(|s| {
                    let sl = s.to_ascii_lowercase();
                    sl.contains("wan") || sl.contains("edge")
                });
            if is_wan_edge {
                default_exit_set.insert(name.clone());
            }
        }

        // 1. Explicit Layer 1 topology edges.
        if let Some(l1) = layer1 {
            for edge in l1.edges() {
                if devices.contains_key(&edge.node1.node)
                    && devices.contains_key(&edge.node2.node)
                    && edge.node1.node != edge.node2.node
                {
                    link_undirected(&mut underlay_adj, &edge.node1.node, &edge.node2.node);
                    link_undirected(&mut full_adj, &edge.node1.node, &edge.node2.node);
                    mark_protocol(
                        &mut edge_protocols,
                        &edge.node1.node,
                        &edge.node2.node,
                        PROTO_L1,
                    );
                }
            }
        }

        // 2. Shared connected L3 subnets.
        for (sub, members) in &subnet_to_devices {
            let pfx_len = match sub {
                IpPrefix::V4(v4) => v4.prefix_len(),
                IpPrefix::V6(v6) => v6.prefix_len(),
            };
            if pfx_len < 8 || members.len() < 2 || members.len() > MAX_SHARED_GROUP_FANOUT {
                continue;
            }
            for i in 0..members.len() {
                for j in (i + 1)..members.len() {
                    link_undirected(&mut underlay_adj, &members[i], &members[j]);
                    link_undirected(&mut full_adj, &members[i], &members[j]);
                    mark_protocol(&mut edge_protocols, &members[i], &members[j], PROTO_L3);
                }
            }
        }

        // 3. Co-VIP FHRP sibling pairs.
        let mut fhrp_peers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for members in vip_to_devices.values() {
            if members.len() < 2 || members.len() > MAX_FHRP_VIP_FANOUT {
                continue;
            }
            for i in 0..members.len() {
                for j in (i + 1)..members.len() {
                    link_undirected(&mut underlay_adj, &members[i], &members[j]);
                    link_undirected(&mut full_adj, &members[i], &members[j]);
                    link_undirected(&mut fhrp_peers, &members[i], &members[j]);
                    mark_protocol(&mut edge_protocols, &members[i], &members[j], PROTO_L3);
                }
            }
        }

        // 4. MLAG / vPC / VSX peer pairs.
        let mut mlag_peers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for members in mlag_global_groups.values() {
            if members.len() < 2 {
                continue;
            }
            if members.len() <= 4 {
                for i in 0..members.len() {
                    for j in (i + 1)..members.len() {
                        link_undirected(&mut underlay_adj, &members[i], &members[j]);
                        link_undirected(&mut full_adj, &members[i], &members[j]);
                        link_undirected(&mut mlag_peers, &members[i], &members[j]);
                        mark_protocol(&mut edge_protocols, &members[i], &members[j], PROTO_L2);
                    }
                }
            } else {
                // Scope by site when many sites reuse generic domain IDs like `vpc domain 1`.
                let mut by_site: BTreeMap<String, Vec<&String>> = BTreeMap::new();
                for m in members {
                    let s = sites
                        .get(m)
                        .cloned()
                        .unwrap_or_else(|| "default".to_string());
                    by_site.entry(s).or_default().push(m);
                }
                for group in by_site.values() {
                    if group.len() < 2 || group.len() > 8 {
                        continue;
                    }
                    for i in 0..group.len() {
                        for j in (i + 1)..group.len() {
                            link_undirected(&mut underlay_adj, group[i], group[j]);
                            link_undirected(&mut full_adj, group[i], group[j]);
                            link_undirected(&mut mlag_peers, group[i], group[j]);
                            mark_protocol(&mut edge_protocols, group[i], group[j], PROTO_L2);
                        }
                    }
                }
            }
        }

        // 5. Pure-L2 trunk switch closure via shared `(site, vlan)` membership.
        for members in l2_site_vlan_to_devices.values() {
            if members.len() < 2 || members.len() > MAX_L2_VLAN_GROUP_FANOUT {
                continue;
            }
            let pure_l2_members: Vec<&String> = members
                .iter()
                .filter(|m| {
                    devices
                        .get(*m)
                        .is_some_and(DeviceRoutingSkeleton::is_pure_l2)
                })
                .collect();
            if pure_l2_members.is_empty() {
                continue;
            }
            for &sw in &pure_l2_members {
                for other in members {
                    if sw != other {
                        link_undirected(&mut underlay_adj, sw, other);
                        link_undirected(&mut full_adj, sw, other);
                        mark_protocol(&mut edge_protocols, sw, other, PROTO_L2);
                    }
                }
            }
        }

        let mut skel_out = Self {
            devices,
            ip_to_devices,
            subnet_to_devices,
            dnat_prefix_to_devices,
            underlay_adj,
            full_adj,
            overlay_edges: Vec::new(),
            edge_protocols,
            default_exit_devices: default_exit_set.into_iter().collect(),
            inter_vrf_leak_devices: inter_vrf_leak_set.into_iter().collect(),
            vni_to_devices,
            mlag_peers,
            fhrp_peers,
        };

        let mut overlay_pairs: BTreeSet<(String, String)> = BTreeSet::new();

        // 6. Static next-hop, BGP neighbor, PBR, GRE/IPsec/MPLS/SRv6 tunnel, and VTEP peer resolution.
        let peer_snapshot: Vec<PeerSnapshotEntry> = skel_out
            .devices
            .iter()
            .map(|(n, s)| PeerSnapshotEntry {
                src_node: n.clone(),
                peers: s.peer_ips.clone(),
                tunnel_set: s.tunnel_peer_ips.iter().copied().collect(),
                has_bgp: s.bgp_asn.is_some(),
                sdwan_hubs: s.sdwan_hubs.clone(),
            })
            .collect();

        for PeerSnapshotEntry {
            src_node,
            peers,
            tunnel_set,
            has_bgp,
            sdwan_hubs,
        } in peer_snapshot
        {
            for peer_ip in peers {
                let targets = skel_out.resolve_ip_devices(peer_ip);
                let is_tunnel = tunnel_set.contains(&peer_ip);
                for dst_node in targets {
                    if dst_node == src_node {
                        continue;
                    }
                    let already_underlay = skel_out
                        .underlay_adj
                        .get(&src_node)
                        .is_some_and(|s| s.contains(&dst_node));
                    link_undirected(&mut skel_out.full_adj, &src_node, &dst_node);
                    let proto = if is_tunnel {
                        PROTO_TUNNEL
                    } else if has_bgp && !already_underlay {
                        PROTO_BGP
                    } else {
                        PROTO_L3
                    };
                    mark_protocol(&mut skel_out.edge_protocols, &src_node, &dst_node, proto);
                    if !already_underlay || is_tunnel {
                        overlay_pairs.insert(canonical_pair(&src_node, &dst_node));
                    }
                }
            }
            for hub in sdwan_hubs {
                if hub != src_node && skel_out.devices.contains_key(&hub) {
                    link_undirected(&mut skel_out.full_adj, &src_node, &hub);
                    mark_protocol(&mut skel_out.edge_protocols, &src_node, &hub, PROTO_TUNNEL);
                    overlay_pairs.insert(canonical_pair(&src_node, &hub));
                }
            }
        }

        // 7. VRF Route-Target export <-> import overlay closure.
        for (rt, exporters) in &rt_export_to_devices {
            let Some(importers) = rt_import_to_devices.get(rt) else {
                continue;
            };
            if exporters.len() > MAX_SHARED_GROUP_FANOUT
                || importers.len() > MAX_SHARED_GROUP_FANOUT
            {
                continue;
            }
            for a in exporters {
                for b in importers {
                    if a != b {
                        link_undirected(&mut skel_out.full_adj, a, b);
                        mark_protocol(&mut skel_out.edge_protocols, a, b, PROTO_BGP);
                        overlay_pairs.insert(canonical_pair(a, b));
                    }
                }
            }
        }

        // 8. Dynamic BGP/EVPN VNI overlay closure (even when `flood_vteps` is empty).
        for vteps in skel_out.vni_to_devices.values() {
            if vteps.len() < 2 || vteps.len() > MAX_SHARED_GROUP_FANOUT {
                continue;
            }
            for i in 0..vteps.len() {
                for j in (i + 1)..vteps.len() {
                    link_undirected(&mut skel_out.full_adj, &vteps[i], &vteps[j]);
                    mark_protocol(
                        &mut skel_out.edge_protocols,
                        &vteps[i],
                        &vteps[j],
                        PROTO_VXLAN,
                    );
                    overlay_pairs.insert(canonical_pair(&vteps[i], &vteps[j]));
                }
            }
        }

        // 9. SD-WAN full-mesh shared transport color overlay closure.
        for members in sdwan_color_to_devices.values() {
            if members.len() < 2 || members.len() > MAX_SHARED_GROUP_FANOUT {
                continue;
            }
            for i in 0..members.len() {
                for j in (i + 1)..members.len() {
                    link_undirected(&mut skel_out.full_adj, &members[i], &members[j]);
                    mark_protocol(
                        &mut skel_out.edge_protocols,
                        &members[i],
                        &members[j],
                        PROTO_TUNNEL,
                    );
                    overlay_pairs.insert(canonical_pair(&members[i], &members[j]));
                }
            }
        }

        skel_out.overlay_edges = overlay_pairs.into_iter().collect();
        skel_out
    }

    /// Resolves a concrete IPv4 or IPv6 address to owning, DNAT, or LPM connected
    /// gateway device names.
    #[must_use]
    pub fn resolve_ip_devices(&self, ip: IpAddr) -> Vec<String> {
        let mut out = BTreeSet::new();
        if let Some(owners) = self.ip_to_devices.get(&ip) {
            out.extend(owners.iter().cloned());
        }
        // Check external DNAT VIPs / prefixes.
        for (&dnat_pfx, devs) in &self.dnat_prefix_to_devices {
            if prefix_matches_ip(dnat_pfx, ip).is_some() {
                out.extend(devs.iter().cloned());
            }
        }
        // Also find LPM connected subnet so VRRP/SVI peers on the same LAN are included.
        let mut best_len: Option<u8> = None;
        let mut lpm_devs: Vec<&String> = Vec::new();
        for (sub, devs) in &self.subnet_to_devices {
            if let Some(plen) = prefix_matches_ip(*sub, ip) {
                if plen == 0 {
                    continue;
                }
                match best_len {
                    None => {
                        best_len = Some(plen);
                        lpm_devs.extend(devs.iter());
                    }
                    Some(cur) if plen > cur => {
                        best_len = Some(plen);
                        lpm_devs.clear();
                        lpm_devs.extend(devs.iter());
                    }
                    Some(cur) if plen == cur => {
                        lpm_devs.extend(devs.iter());
                    }
                    Some(_) => {}
                }
            }
        }
        if out.is_empty() || best_len.is_some_and(|l| l >= 16) {
            for d in lpm_devs {
                out.insert(d.clone());
            }
        }
        out.into_iter().collect()
    }

    /// Resolves an IPv4 or IPv6 CIDR prefix to devices owning an address inside `target`
    /// or holding an overlapping connected subnet or DNAT prefix.
    #[must_use]
    pub fn resolve_prefix_devices(&self, target: IpPrefix) -> Vec<String> {
        let mut out = BTreeSet::new();
        for (&ip, devs) in &self.ip_to_devices {
            if prefix_matches_ip(target, ip).is_some() {
                out.extend(devs.iter().cloned());
            }
        }
        for (&sub, devs) in &self.subnet_to_devices {
            if prefixes_overlap(target, sub) {
                out.extend(devs.iter().cloned());
            }
        }
        for (&dnat, devs) in &self.dnat_prefix_to_devices {
            if prefixes_overlap(target, dnat) {
                out.extend(devs.iter().cloned());
            }
        }
        if out.is_empty() {
            for d in self.resolve_ip_devices(target.addr()) {
                out.insert(d);
            }
        }
        out.into_iter().collect()
    }

    /// Expands `seeds` up to `max_hops` across the combined L1/L2/L3/BGP/overlay graph
    /// with zero artificial device cap.
    #[must_use]
    pub fn expand_neighborhood_uncapped(&self, seeds: &[String], max_hops: usize) -> Vec<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for s in seeds {
            if self.devices.contains_key(s) && visited.insert(s.clone()) {
                queue.push_back((s.clone(), 0usize));
            }
        }
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_hops {
                continue;
            }
            if let Some(nbrs) = self.full_adj.get(&cur) {
                for nbr in nbrs {
                    if visited.insert(nbr.clone()) {
                        queue.push_back((nbr.clone(), depth + 1));
                    }
                }
            }
        }
        visited.into_iter().collect()
    }

    /// Computes the sound L1/L2/L3/VRF/EVPN/tunnel/FHRP/MLAG transit cone between
    /// `src_seeds` and `dst_seeds` / `target_ips`.
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn expand_transit_cone(
        &self,
        src_seeds: &[String],
        dst_seeds: &[String],
        target_ips: &[IpAddr],
    ) -> Vec<String> {
        let mut src_set: BTreeSet<String> = src_seeds
            .iter()
            .filter(|n| self.devices.contains_key(*n))
            .cloned()
            .collect();
        let mut dst_set: BTreeSet<String> = dst_seeds
            .iter()
            .filter(|n| self.devices.contains_key(*n))
            .cloned()
            .collect();

        // Closure 5a: Resolve target_ips against owned IPs, connected subnets, AND DNAT prefixes
        // (seeding both the DNAT firewall/LB and its translated inside pool owners).
        let mut has_external_target = false;
        for &ip in target_ips {
            let owners = self.resolve_ip_devices(ip);
            let mut dnat_inside_owners = BTreeSet::new();
            for (&dnat_pfx, dnat_devs) in &self.dnat_prefix_to_devices {
                if prefix_matches_ip(dnat_pfx, ip).is_some() {
                    for fw in dnat_devs {
                        if let Some(fw_skel) = self.devices.get(fw) {
                            for &inside_pfx in &fw_skel.dnat_translated_prefixes {
                                dnat_inside_owners.extend(self.resolve_prefix_devices(inside_pfx));
                            }
                        }
                    }
                }
            }
            if owners.is_empty() && dnat_inside_owners.is_empty() {
                has_external_target = true;
            } else {
                dst_set.extend(owners);
                dst_set.extend(dnat_inside_owners);
            }
        }

        if src_set.is_empty() && !dst_set.is_empty() {
            src_set.clone_from(&dst_set);
        }
        if src_set.is_empty() {
            return Vec::new();
        }

        let dist_src_full = bfs_distances(&self.full_adj, &src_set);
        let dist_src_underlay = bfs_distances(&self.underlay_adj, &src_set);

        if has_external_target || dst_set.is_empty() {
            for exit in &self.default_exit_devices {
                if dist_src_full.contains_key(exit) {
                    dst_set.insert(exit.clone());
                }
            }
        }

        let mut selected: BTreeSet<String> = BTreeSet::new();
        selected.extend(src_set.iter().cloned());
        selected.extend(dst_set.iter().cloned());

        // Closure 5b: Decoupled overlay (`full_adj`) vs. underlay (`underlay_adj`) hop budgets.
        let dist_dst_full = if dst_set.is_empty() {
            BTreeMap::new()
        } else {
            bfs_distances(&self.full_adj, &dst_set)
        };
        let dist_dst_underlay = if dst_set.is_empty() {
            BTreeMap::new()
        } else {
            bfs_distances(&self.underlay_adj, &dst_set)
        };

        if dst_set.is_empty() {
            self.select_disconnected_fallback(&dist_src_full, &mut selected);
        } else {
            let min_dist_full = dst_set
                .iter()
                .filter_map(|d| dist_src_full.get(d).copied())
                .min();
            if let Some(best) = min_dist_full {
                let budget = best.saturating_add(6);
                for (node, &ds) in &dist_src_full {
                    if let Some(&dd) = dist_dst_full.get(node)
                        && ds.saturating_add(dd) <= budget
                    {
                        selected.insert(node.clone());
                    }
                }
            } else {
                // Disconnected dst: route via reachable default exits without `ds <= 3` cliff.
                self.select_disconnected_fallback(&dist_src_full, &mut selected);
            }

            // Independently expand on `underlay_adj` so a 1-hop overlay shortcut never starves
            // multi-hop underlay chains or inter-VRF firewall hairpins.
            let min_dist_underlay = dst_set
                .iter()
                .filter_map(|d| dist_src_underlay.get(d).copied())
                .min();
            if let Some(best_u) = min_dist_underlay {
                let u_budget = best_u.saturating_add(6);
                for (node, &ds) in &dist_src_underlay {
                    if let Some(&dd) = dist_dst_underlay.get(node)
                        && ds.saturating_add(dd) <= u_budget
                    {
                        selected.insert(node.clone());
                    }
                }
            }
        }

        // Closure 1: Inter-VRF leak router / firewall hairpin closure when src & dst span VRFs.
        if !self.inter_vrf_leak_devices.is_empty() && !dst_set.is_empty() {
            let src_vrfs: BTreeSet<&str> = src_set
                .iter()
                .filter_map(|n| self.devices.get(n))
                .flat_map(|s| s.vrfs.iter().map(String::as_str))
                .collect();
            let dst_vrfs: BTreeSet<&str> = dst_set
                .iter()
                .filter_map(|n| self.devices.get(n))
                .flat_map(|s| s.vrfs.iter().map(String::as_str))
                .collect();
            let spans_distinct_vrfs =
                !src_vrfs.is_empty() && !dst_vrfs.is_empty() && src_vrfs != dst_vrfs;
            if spans_distinct_vrfs {
                for leak_dev in &self.inter_vrf_leak_devices {
                    if dist_src_full.contains_key(leak_dev) && dist_dst_full.contains_key(leak_dev)
                    {
                        selected.insert(leak_dev.clone());
                        expand_corridor_between(
                            &self.underlay_adj,
                            &src_set,
                            &BTreeSet::from([leak_dev.clone()]),
                            4,
                            &mut selected,
                        );
                        expand_corridor_between(
                            &self.underlay_adj,
                            &BTreeSet::from([leak_dev.clone()]),
                            &dst_set,
                            4,
                            &mut selected,
                        );
                    }
                }
            }
        }

        // Closure 2 & 3: Dynamic BGP/EVPN VNI, Route-Reflector, IPsec, GRE, MPLS/SRv6, & SD-WAN
        // underlay expansion for all active overlay pairs inside `selected`.
        let mut active_overlay_endpoints: BTreeSet<(String, String)> = BTreeSet::new();
        for (a, b) in &self.overlay_edges {
            if selected.contains(a) && selected.contains(b) {
                active_overlay_endpoints.insert((a.clone(), b.clone()));
            }
        }

        // Attach out-of-path BGP Route Reflectors for any EVPN VTEP pair in `selected`.
        let mut evpn_vteps_in_cone: BTreeSet<String> = BTreeSet::new();
        for vteps in self.vni_to_devices.values() {
            let active: Vec<&String> = vteps.iter().filter(|v| selected.contains(*v)).collect();
            if active.len() >= 2 {
                for i in 0..active.len() {
                    evpn_vteps_in_cone.insert(active[i].clone());
                    for j in (i + 1)..active.len() {
                        active_overlay_endpoints.insert(canonical_pair(active[i], active[j]));
                    }
                }
            }
        }
        for vtep in &evpn_vteps_in_cone {
            if let Some(nbrs) = self.full_adj.get(vtep) {
                for nbr in nbrs {
                    let pair = canonical_pair(vtep, nbr);
                    let proto = self.edge_protocols.get(&pair).copied().unwrap_or(0);
                    if (proto & PROTO_BGP) != 0 {
                        selected.insert(nbr.clone());
                        active_overlay_endpoints.insert(pair);
                    }
                }
            }
        }

        for (a, b) in active_overlay_endpoints {
            let a_seeds = BTreeSet::from([a]);
            let b_seeds = BTreeSet::from([b]);
            expand_corridor_between(&self.underlay_adj, &a_seeds, &b_seeds, 4, &mut selected);
        }

        // Closure 4: Pure-L2 trunk switch & intermediate FHRP/MLAG pair closure for EVERY node
        // in `selected` (not only `src_set` / `dst_set`).
        let core_nodes: Vec<String> = selected.iter().cloned().collect();
        for node in core_nodes {
            if let Some(peers) = self.mlag_peers.get(&node) {
                selected.extend(peers.iter().cloned());
            }
            if let Some(peers) = self.fhrp_peers.get(&node) {
                selected.extend(peers.iter().cloned());
            }
            if let Some(nbrs) = self.underlay_adj.get(&node) {
                let is_endpoint = src_set.contains(&node) || dst_set.contains(&node);
                for nbr in nbrs {
                    if is_endpoint
                        || self
                            .devices
                            .get(nbr)
                            .is_some_and(DeviceRoutingSkeleton::is_pure_l2)
                    {
                        selected.insert(nbr.clone());
                    }
                }
            }
        }

        selected.into_iter().collect()
    }

    fn select_disconnected_fallback(
        &self,
        dist_src_full: &BTreeMap<String, usize>,
        selected: &mut BTreeSet<String>,
    ) {
        if dist_src_full.len() <= 256 {
            selected.extend(dist_src_full.keys().cloned());
            return;
        }
        // Include shortest paths to all reachable default exit devices instead of truncating at ds <= 3.
        let reachable_exits: BTreeSet<String> = self
            .default_exit_devices
            .iter()
            .filter(|e| dist_src_full.contains_key(*e))
            .cloned()
            .collect();
        if !reachable_exits.is_empty() {
            let dist_exits = bfs_distances(&self.full_adj, &reachable_exits);
            if let Some(best) = reachable_exits
                .iter()
                .filter_map(|e| dist_src_full.get(e).copied())
                .min()
            {
                let budget = best.saturating_add(4);
                for (node, &ds) in dist_src_full {
                    if let Some(&dd) = dist_exits.get(node)
                        && ds.saturating_add(dd) <= budget
                    {
                        selected.insert(node.clone());
                    }
                }
                return;
            }
        }
        for (node, &ds) in dist_src_full {
            if ds <= 4 {
                selected.insert(node.clone());
            }
        }
    }

    /// Computes zero-hydration inter-cohort summary edges for `hier_config_viz`.
    #[must_use]
    pub fn inter_cohort_edges<F>(&self, group_fn: F) -> Vec<CohortEdgeSummary>
    where
        F: Fn(&str) -> String,
    {
        let mut agg: BTreeMap<(String, String), (usize, u32)> = BTreeMap::new();
        for ((a, b), &mask) in &self.edge_protocols {
            let ca = group_fn(a);
            let cb = group_fn(b);
            if ca == cb {
                continue;
            }
            let key = if ca < cb { (ca, cb) } else { (cb, ca) };
            let entry = agg.entry(key).or_insert((0, 0));
            entry.0 += 1;
            entry.1 |= mask;
        }
        agg.into_iter()
            .map(
                |((source_cohort, target_cohort), (edge_count, protocol_mask))| CohortEdgeSummary {
                    source_cohort,
                    target_cohort,
                    edge_count,
                    protocol_mask,
                },
            )
            .collect()
    }

    /// Partitions `filter_nodes` (or all fleet devices when `None`) into connected-component /
    /// site-cohort batches of roughly `target_batch` devices for bounded-RAM fleet assertions.
    #[must_use]
    #[allow(clippy::cognitive_complexity)]
    pub fn partition_connected_batches(
        &self,
        filter_nodes: Option<&BTreeSet<String>>,
        sites: &BTreeMap<String, String>,
        target_batch: usize,
    ) -> Vec<Vec<String>> {
        let step = target_batch.max(32);
        let candidates: BTreeSet<String> = match filter_nodes {
            Some(f) => f
                .iter()
                .filter(|n| self.devices.contains_key(*n))
                .cloned()
                .collect(),
            None => self.devices.keys().cloned().collect(),
        };
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut unvisited = candidates;
        let mut small_accum: Vec<String> = Vec::new();
        let mut batches: Vec<Vec<String>> = Vec::new();

        while let Some(seed) = unvisited.iter().next().cloned() {
            let mut comp = Vec::new();
            let mut queue = VecDeque::new();
            unvisited.remove(&seed);
            queue.push_back(seed);
            while let Some(cur) = queue.pop_front() {
                comp.push(cur.clone());
                if let Some(nbrs) = self.full_adj.get(&cur) {
                    for nbr in nbrs {
                        if unvisited.remove(nbr) {
                            queue.push_back(nbr.clone());
                        }
                    }
                }
            }
            comp.sort();

            if comp.len() <= step {
                if !small_accum.is_empty() && small_accum.len() + comp.len() > step {
                    batches.push(std::mem::take(&mut small_accum));
                }
                small_accum.extend(comp);
            } else {
                if !small_accum.is_empty() {
                    batches.push(std::mem::take(&mut small_accum));
                }
                let mut hubs: Vec<String> = comp
                    .iter()
                    .filter(|n| {
                        let deg = self.full_adj.get(*n).map_or(0, BTreeSet::len);
                        let lower = n.to_ascii_lowercase();
                        deg >= 6
                            || lower.contains("core")
                            || lower.contains("spine")
                            || lower.contains("wan")
                            || lower.contains("fw")
                    })
                    .take(48)
                    .cloned()
                    .collect();
                hubs.sort();
                let hub_set: BTreeSet<String> = hubs.iter().cloned().collect();

                let mut by_site: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for n in comp {
                    if hub_set.contains(&n) {
                        continue;
                    }
                    let site = sites
                        .get(&n)
                        .cloned()
                        .unwrap_or_else(|| "default".to_string());
                    by_site.entry(site).or_default().push(n);
                }

                let leaf_budget = step.saturating_sub(hubs.len()).max(32);
                let mut cur_chunk: Vec<String> = Vec::new();
                for members in by_site.into_values() {
                    for m in members {
                        cur_chunk.push(m);
                        if cur_chunk.len() >= leaf_budget {
                            let mut batch = hubs.clone();
                            batch.append(&mut cur_chunk);
                            batch.sort();
                            batch.dedup();
                            batches.push(batch);
                        }
                    }
                }
                if !cur_chunk.is_empty() || batches.is_empty() {
                    let mut batch = hubs;
                    batch.append(&mut cur_chunk);
                    batch.sort();
                    batch.dedup();
                    batches.push(batch);
                }
            }
        }

        if !small_accum.is_empty() {
            batches.push(small_accum);
        }
        batches
    }
}

fn scan_lazy_device_source(entry: &LazyDeviceSource) -> DeviceRoutingSkeleton {
    match &entry.kind {
        DetectedSourceKind::PreLowered(dev) => skeleton_from_neutral(&dev.neutral),
        DetectedSourceKind::InlineCli { text, .. } => scan_config_text_skeleton(text),
        DetectedSourceKind::StructuredJson => {
            let Some(path) = &entry.path else {
                return DeviceRoutingSkeleton::default();
            };
            if entry.byte_len > MAX_CONFIG_FILE_BYTES {
                return DeviceRoutingSkeleton::default();
            }
            let Ok(txt) = fs::read_to_string(path) else {
                return DeviceRoutingSkeleton::default();
            };
            if let Ok(dev) = serde_json::from_str::<NeutralDeviceConfig>(&txt) {
                return skeleton_from_neutral(&dev.neutral);
            }
            if let Ok(neutral) = serde_json::from_str::<NeutralConfig>(&txt) {
                return skeleton_from_neutral(&neutral);
            }
            scan_config_text_skeleton(&txt)
        }
        DetectedSourceKind::CoreCli(_) | DetectedSourceKind::StandaloneCli(_) => {
            let Some(path) = &entry.path else {
                return DeviceRoutingSkeleton::default();
            };
            if entry.byte_len > MAX_CONFIG_FILE_BYTES {
                return DeviceRoutingSkeleton::default();
            }
            fs::read_to_string(path).map_or_default(|txt| scan_config_text_skeleton(&txt))
        }
    }
}

fn push_unique<K: Ord>(map: &mut BTreeMap<K, Vec<String>>, key: K, name: &str) {
    let vec = map.entry(key).or_default();
    if !vec.iter().any(|existing| existing == name) {
        vec.push(name.to_string());
    }
}

fn canonical_pair(a: &str, b: &str) -> (String, String) {
    if a < b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn mark_protocol(map: &mut BTreeMap<(String, String), u32>, a: &str, b: &str, flag: u32) {
    *map.entry(canonical_pair(a, b)).or_insert(0) |= flag;
}

fn link_undirected(adj: &mut BTreeMap<String, BTreeSet<String>>, a: &str, b: &str) {
    adj.entry(a.to_string()).or_default().insert(b.to_string());
    adj.entry(b.to_string()).or_default().insert(a.to_string());
}

fn bfs_distances(
    adj: &BTreeMap<String, BTreeSet<String>>,
    seeds: &BTreeSet<String>,
) -> BTreeMap<String, usize> {
    let mut dist = BTreeMap::new();
    let mut queue = VecDeque::new();
    for s in seeds {
        dist.insert(s.clone(), 0usize);
        queue.push_back((s.clone(), 0usize));
    }
    while let Some((cur, d)) = queue.pop_front() {
        if let Some(nbrs) = adj.get(&cur) {
            for nbr in nbrs {
                if !dist.contains_key(nbr) {
                    dist.insert(nbr.clone(), d + 1);
                    queue.push_back((nbr.clone(), d + 1));
                }
            }
        }
    }
    dist
}

fn expand_corridor_between(
    adj: &BTreeMap<String, BTreeSet<String>>,
    a_seeds: &BTreeSet<String>,
    b_seeds: &BTreeSet<String>,
    slack: usize,
    selected: &mut BTreeSet<String>,
) {
    let da = bfs_distances(adj, a_seeds);
    let min_dist = b_seeds.iter().filter_map(|b| da.get(b).copied()).min();
    if let Some(best) = min_dist {
        let db = bfs_distances(adj, b_seeds);
        let budget = best.saturating_add(slack);
        for (node, &d1) in &da {
            if let Some(&d2) = db.get(node)
                && d1.saturating_add(d2) <= budget
            {
                selected.insert(node.clone());
            }
        }
    }
}

const fn canonical_v4(p: Ipv4Prefix) -> IpPrefix {
    match Ipv4Prefix::new(p.network(), p.prefix_len()) {
        Ok(c) => IpPrefix::V4(c),
        Err(_) => IpPrefix::V4(p),
    }
}

const fn canonical_v6(p: Ipv6Prefix) -> IpPrefix {
    match Ipv6Prefix::new(p.network(), p.prefix_len()) {
        Ok(c) => IpPrefix::V6(c),
        Err(_) => IpPrefix::V6(p),
    }
}

fn host_prefix(ip: IpAddr) -> Option<IpPrefix> {
    match ip {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
    }
}

fn prefix_matches_ip(prefix: IpPrefix, ip: IpAddr) -> Option<u8> {
    match (prefix, ip) {
        (IpPrefix::V4(p), IpAddr::V4(a)) => {
            let plen = p.prefix_len();
            let mask = if plen == 0 {
                0
            } else {
                u32::MAX << (32 - plen)
            };
            ((a.to_bits() & mask) == (p.network().to_bits() & mask)).then_some(plen)
        }
        (IpPrefix::V6(p), IpAddr::V6(a)) => {
            let plen = p.prefix_len();
            let mask = if plen == 0 {
                0
            } else {
                u128::MAX << (128 - plen)
            };
            ((a.to_bits() & mask) == (p.network().to_bits() & mask)).then_some(plen)
        }
        _ => None,
    }
}

fn prefixes_overlap(a: IpPrefix, b: IpPrefix) -> bool {
    prefix_matches_ip(a, b.addr()).is_some() || prefix_matches_ip(b, a.addr()).is_some()
}

/// Extracts a [`DeviceRoutingSkeleton`] from a lowered Ring 1 [`NeutralConfig`].
#[must_use]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn skeleton_from_neutral(neutral: &NeutralConfig) -> DeviceRoutingSkeleton {
    let mut skel = DeviceRoutingSkeleton {
        vrfs: neutral.vrfs.keys().cloned().collect(),
        interface_count: neutral.interfaces.len(),
        ..DeviceRoutingSkeleton::default()
    };

    // 1. VRFs, Route-Targets, and inter-VRF leak policies.
    let mut local_export_rts = BTreeSet::new();
    let mut local_import_rts = BTreeSet::new();
    for vrf in neutral.vrfs.values() {
        for rt in &vrf.import_route_targets {
            skel.route_targets_import.push(normalize_rt(rt));
            local_import_rts.insert(normalize_rt(rt));
        }
        for rt in &vrf.export_route_targets {
            skel.route_targets_export.push(normalize_rt(rt));
            local_export_rts.insert(normalize_rt(rt));
        }
        if let Some(leak) = &vrf.leak_policy {
            skel.has_inter_vrf_leak = true;
            for rt in &leak.import_route_targets {
                skel.route_targets_import.push(normalize_rt(rt));
                local_import_rts.insert(normalize_rt(rt));
            }
            for rt in &leak.export_route_targets {
                skel.route_targets_export.push(normalize_rt(rt));
                local_export_rts.insert(normalize_rt(rt));
            }
        }
    }
    if neutral.vrfs.len() >= 2 && !local_export_rts.is_disjoint(&local_import_rts) {
        skel.has_inter_vrf_leak = true;
    }

    // 2. Interfaces (L3 addresses, L2 VLANs, FHRP VIPs, GRE/IPsec tunnels).
    for iface in neutral.interfaces.values() {
        if !iface.is_enabled() {
            continue;
        }
        let is_l2 = matches!(
            iface.switchport_mode(),
            Some(SwitchportMode::Access | SwitchportMode::Trunk | SwitchportMode::Dot1qTunnel)
        );
        if is_l2 {
            if let Some(l2) = &iface.l2 {
                if let Some(vid) = l2.access_vlan {
                    skel.l2_vlans.insert(vid);
                }
                if let Some(vid) = l2.native_vlan {
                    skel.l2_vlans.insert(vid);
                }
                for vid in &l2.allowed_vlans {
                    skel.l2_vlans.insert(vid);
                }
            }
        } else {
            for p in iface.ipv4_addresses() {
                skel.owned_ips.push(IpAddr::V4(p.addr()));
                if p.prefix_len() < 32 {
                    skel.connected_subnets.push(canonical_v4(*p));
                }
            }
            for p in iface.ipv6_addresses() {
                skel.owned_ips.push(IpAddr::V6(p.addr()));
                if p.prefix_len() < 128 {
                    skel.connected_subnets.push(canonical_v6(*p));
                }
            }
        }
        if let Some(protos) = &iface.protocols {
            for fhrp in &protos.fhrp_groups {
                skel.vips.push(fhrp.virtual_ip);
            }
        }
        if let Some(tun) = &iface.tunnel
            && let Some(dst) = tun.destination_ip
        {
            skel.peer_ips.push(dst);
            skel.tunnel_peer_ips.push(dst);
        }
    }

    // 3. Switching domain (MLAG, VLANs).
    if let Some(sw) = &neutral.switching {
        if let Some(mlag) = &sw.mlag {
            if !mlag.domain_id.trim().is_empty() {
                skel.mlag_domain = Some(mlag.domain_id.trim().to_string());
            }
            if let Some(peer) = mlag.peer_address {
                skel.peer_ips.push(peer);
            }
        }
        if skel.owned_ips.is_empty() && skel.connected_subnets.is_empty() {
            for (&vid, vlan) in &sw.vlans {
                if vlan.is_active() {
                    skel.l2_vlans.insert(vid);
                }
            }
        }
    }

    // 4. Routing domain (static routes, BGP, OSPF, multicast).
    for sr in &neutral.routing.static_routes {
        if match sr.prefix {
            IpPrefix::V4(p) => p.prefix_len() == 0,
            IpPrefix::V6(p) => p.prefix_len() == 0,
        } {
            skel.has_default_route = true;
        }
        match &sr.next_hop {
            StaticRouteNextHop::Ip { address }
            | StaticRouteNextHop::InterfaceAndIp { address, .. } => {
                skel.peer_ips.push(*address);
            }
            StaticRouteNextHop::NextVrf { .. } => {
                skel.has_inter_vrf_leak = true;
            }
            StaticRouteNextHop::Interface { .. } | StaticRouteNextHop::Discard => {}
        }
    }

    if let Some(first_bgp) = neutral.routing.bgp_processes.first() {
        skel.bgp_asn = Some(first_bgp.local_as);
    }
    for bgp in &neutral.routing.bgp_processes {
        for nbr in bgp.neighbors.values() {
            skel.peer_ips.push(nbr.peer_ip);
        }
        if let Some(v6u) = &bgp.ipv6_unicast {
            for nbr6 in &v6u.activated_neighbors {
                skel.peer_ips.push(IpAddr::V6(nbr6.peer_ip));
            }
        }
    }

    for ospf in &neutral.routing.ospf_processes {
        if let Some(adv) = &ospf.advanced {
            if adv.default_information_originate.is_some() {
                skel.has_default_route = true;
            }
            for vl in &adv.virtual_links {
                skel.peer_ips.push(IpAddr::V4(vl.peer_router_id));
            }
        }
    }

    if neutral
        .routing
        .multicast
        .as_deref()
        .is_some_and(|m| !m.is_empty())
    {
        skel.has_multicast = true;
    }

    // 5. Overlays (VXLAN/EVPN, MPLS, SRv6, SD-WAN, PBR).
    if let Some(ov) = &neutral.overlays {
        for vni in ov.vxlan_vnis.values() {
            skel.vxlan_vnis.push(vni.vni);
            if let Some(vtep_ip) = vni.vtep_ip {
                skel.owned_ips.push(vtep_ip);
            }
            for &vtep in &vni.flood_vteps {
                skel.peer_ips.push(vtep);
            }
            if vni.multicast_group.is_some() {
                skel.has_multicast = true;
            }
            for rt in &vni.import_rts {
                skel.route_targets_import.push(normalize_rt(rt));
            }
            for rt in &vni.export_rts {
                skel.route_targets_export.push(normalize_rt(rt));
            }
        }
        if let Some(mpls) = &ov.mpls {
            for rsvp in &mpls.rsvp_tunnels {
                skel.peer_ips.push(rsvp.destination);
                skel.tunnel_peer_ips.push(rsvp.destination);
            }
            for pol in &mpls.sr_policies {
                skel.peer_ips.push(pol.endpoint);
                skel.tunnel_peer_ips.push(pol.endpoint);
            }
        }
        if let Some(srv6) = &ov.srv6 {
            if let Some(src6) = srv6.encap_source_address {
                skel.owned_ips.push(IpAddr::V6(src6));
            }
            for pol in &srv6.te_policies {
                skel.peer_ips.push(pol.endpoint);
                skel.tunnel_peer_ips.push(pol.endpoint);
            }
        }
        if let Some(sdwan) = &ov.sdwan_overlay {
            skel.owned_ips.push(sdwan.system_ip);
            for color in sdwan.tunnel_colors.values() {
                skel.sdwan_colors.push(color.clone());
            }
            if let SdWanTopologyMode::HubAndSpoke { hubs } = &sdwan.topology_mode {
                skel.sdwan_hubs.extend(hubs.iter().cloned());
            }
        }
        for pbr in ov.pbr_policies.values() {
            for entry in &pbr.entries {
                for nh in entry.effective_next_hops().iter() {
                    skel.peer_ips.push(nh.address);
                }
                if entry.set_next_vrf.is_some() {
                    skel.has_inter_vrf_leak = true;
                }
            }
        }
    }

    // 6. Security (DNAT rules & pools, multi-VRF zone firewalls).
    if let Some(sec) = &neutral.security {
        for rule in &sec.nat_rules {
            let is_dnat = rule.direction == NatDirection::Destination
                || rule.kind == NatKind::Static
                || rule.reversible;
            if !is_dnat {
                continue;
            }
            if let Some(mp) = rule.match_prefix {
                if rule.direction == NatDirection::Destination {
                    skel.dnat_prefixes.push(mp);
                } else {
                    skel.dnat_translated_prefixes.push(mp);
                }
            }
            if let Some(tp) = rule.translated_prefix {
                if rule.direction == NatDirection::Destination {
                    skel.dnat_translated_prefixes.push(tp);
                } else {
                    skel.dnat_prefixes.push(tp);
                }
            }
            if let Some(pool_name) = &rule.pool_name
                && let Some(pool) = sec.nat_pools.get(pool_name)
                && let Ok(pfx) = Ipv4Prefix::new(pool.start_ip, pool.prefix_len)
            {
                let canon = canonical_v4(pfx);
                if rule.direction == NatDirection::Destination {
                    skel.dnat_translated_prefixes.push(canon);
                } else {
                    skel.dnat_prefixes.push(canon);
                }
            }
        }
        if !sec.zone_policies.is_empty() && neutral.vrfs.len() >= 2 {
            skel.has_inter_vrf_leak = true;
        }
    }

    // 7. Services (LoadBalancer VIPs and backend pool members).
    if let Some(svc) = &neutral.services {
        for vs in svc.virtual_servers.values() {
            skel.vips.push(vs.vip);
            if let Some(pool) = svc.lb_pools.get(&vs.pool_name) {
                for member in &pool.members {
                    skel.peer_ips.push(member.address);
                }
            }
        }
    }

    dedup_skeleton(&mut skel);
    skel
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StanzaContext {
    Ignored,
    Interface,
    Fhrp,
    RouterBgp,
    Vrf,
    EvpnVxlan,
    TunnelCrypto,
    Nat,
    RouteMapPbr,
    Mlag,
    Vlan,
    Multicast,
}

fn leading_indent(raw: &str) -> usize {
    let mut cols = 0usize;
    for b in raw.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 4,
            _ => break,
        }
    }
    cols
}

fn is_ignored_line(lower: &str) -> bool {
    const IGNORED_PREFIXES: &[&str] = &[
        "ntp ",
        "ntp\t",
        "sntp ",
        "logging ",
        "syslog ",
        "snmp-server ",
        "snmp ",
        "tacacs ",
        "tacacs-server ",
        "radius ",
        "radius-server ",
        "ip name-server ",
        "ipv6 name-server ",
        "name-server ",
        "ip domain",
        "aaa group server ",
        "ip host ",
        "description ",
        "remark ",
        "banner ",
        "username ",
        "clock ",
        "crypto pki ",
        "access-list ",
        "ip access-list ",
        "ipv6 access-list ",
        "mac access-list ",
        "ip prefix-list ",
        "ipv6 prefix-list ",
        "prefix-set ",
        "object-group ",
        "firewall filter ",
        "set firewall ",
        "set policy-options prefix-list ",
        "set system ntp ",
        "set system syslog ",
        "set system name-server ",
        "set snmp ",
    ];
    IGNORED_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_ignored_stanza_header(lower: &str) -> bool {
    lower.starts_with("ip access-list ")
        || lower.starts_with("ipv6 access-list ")
        || lower.starts_with("mac access-list ")
        || lower.starts_with("object-group ")
        || lower.starts_with("prefix-set ")
        || lower.starts_with("aaa group server ")
        || lower.starts_with("firewall filter ")
        || lower.starts_with("snmp-server group ")
        || lower == "ntp"
        || lower == "logging"
}

fn netmask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let expected = if ones == 0 {
        0
    } else {
        u32::MAX << (32 - ones)
    };
    (bits == expected).then_some(u8::try_from(ones).unwrap_or(32))
}

fn strip_punct(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            ';' | ',' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}'
        )
    })
}

fn normalize_rt(raw: &str) -> String {
    let trimmed = strip_punct(raw.trim());
    trimmed
        .strip_prefix("target:")
        .or_else(|| trimmed.strip_prefix("TARGET:"))
        .unwrap_or(trimmed)
        .to_string()
}

const DEFAULT_ROUTE_TARGETS: &[&str] = &[
    "0.0.0.0/0",
    "0.0.0.0 0.0.0.0",
    "::/0",
    "default-information originate",
];
const DEFAULT_ROUTE_VERBS: &[&str] = &["route", "originate", "dst"];
const MULTICAST_PREFIXES: &[&str] = &[
    "ip pim",
    "ipv6 pim",
    "ip igmp",
    "ipv6 mld",
    "ip mroute",
    "ipv6 mroute",
    "ip msdp",
];
const MULTICAST_KEYWORDS: &[&str] = &[
    "multicast-routing",
    "multicast-group",
    "multicast group",
    "protocols pim",
    "protocols igmp",
    "protocols mvpn",
];
const VRF_SUBKEYWORDS: &[&str] = &["forwarding", "definition", "context", "member", "instance"];
const INTER_VRF_LEAK_PREFIXES: &[&str] = &["import vrf ", "export vrf "];
const INTER_VRF_LEAK_KEYWORDS: &[&str] = &["rib-groups", "auto-export"];
const TUNNEL_CTX_PEER_PREFIXES: &[&str] = &[
    "tunnel destination ",
    "destination ",
    "set peer ",
    "remote-address ",
    "remote-gw ",
    "peer ",
];
const TUNNEL_PEER_KEYWORDS: &[&str] = &["tunnel destination ", "remote-gw ", "set remote-gw "];
const VIP_LINE_KEYWORDS: &[&str] = &[
    "standby ",
    "vrrp ",
    "glbp ",
    "active-gateway ip ",
    "virtual-router address ",
    "virtual-address",
    "virtual_address",
];
const ADDR_LINE_PREFIXES: &[&str] = &["inet ", "inet6 "];
const PEER_LINE_KEYWORDS: &[&str] = &[
    "neighbor ",
    "route ",
    "next-hop",
    "remote-ip",
    "vtep",
    "gateway ",
];

const fn is_nat_stanza_header(tokens: &[&str]) -> bool {
    let is_forti_vip = tokens.len() >= 3
        && tokens[0].eq_ignore_ascii_case("config")
        && tokens[1].eq_ignore_ascii_case("firewall")
        && tokens[2].eq_ignore_ascii_case("vip");
    let is_junos_nat = tokens.len() >= 2
        && tokens[0].eq_ignore_ascii_case("security")
        && tokens[1].eq_ignore_ascii_case("nat");
    is_forti_vip || is_junos_nat
}

fn parse_vlan_list(raw: &str, out: &mut VlanSet) {
    const IGNORED_VLAN_TOKENS: &[&str] = &["all", "none", "add", "remove", "except"];
    for part in raw.split(',') {
        let p = strip_punct(part.trim());
        if p.is_empty()
            || IGNORED_VLAN_TOKENS
                .iter()
                .any(|kw| p.eq_ignore_ascii_case(kw))
        {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>())
                && start <= end
                && end <= 4094
            {
                for vid in start..=end {
                    out.insert(vid);
                }
            }
        } else if let Ok(vid) = p.parse::<u16>()
            && (1..=4094).contains(&vid)
        {
            out.insert(vid);
        }
    }
}

/// Scans raw vendor CLI text with indentation-aware multi-line stanza tracking
/// to produce a [`DeviceRoutingSkeleton`] without allocating an AST.
#[must_use]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn scan_config_text_skeleton(text: &str) -> DeviceRoutingSkeleton {
    let mut skel = DeviceRoutingSkeleton::default();
    let mut stack: Vec<(usize, StanzaContext)> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            if line == "!" {
                stack.clear();
            }
            continue;
        }
        if line == "}" || line.eq_ignore_ascii_case("exit") || line.eq_ignore_ascii_case("end") {
            stack.pop();
            continue;
        }

        let indent = leading_indent(raw_line);
        while let Some(&(top_indent, _)) = stack.last() {
            if indent <= top_indent {
                stack.pop();
            } else {
                break;
            }
        }

        let lower = line.to_ascii_lowercase();

        // Explicitly ignore management servers and ACL/prefix-list match literals (`I-03`).
        if is_ignored_stanza_header(&lower) {
            stack.push((indent, StanzaContext::Ignored));
            continue;
        }
        if stack.iter().any(|(_, ctx)| *ctx == StanzaContext::Ignored) || is_ignored_line(&lower) {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().map(strip_punct).collect();
        if tokens.is_empty() {
            continue;
        }

        // Update parent stanza stack for structured multi-line blocks.
        if tokens[0].eq_ignore_ascii_case("interface") && tokens.len() >= 2 {
            skel.interface_count += 1;
            let if_lower = tokens[1].to_ascii_lowercase();
            if if_lower.starts_with("nve") || if_lower.starts_with("vxlan") {
                stack.push((indent, StanzaContext::EvpnVxlan));
            } else if if_lower.starts_with("tunnel") {
                stack.push((indent, StanzaContext::TunnelCrypto));
            } else {
                stack.push((indent, StanzaContext::Interface));
            }
            continue;
        } else if (tokens[0].eq_ignore_ascii_case("hsrp")
            || tokens[0].eq_ignore_ascii_case("vrrp")
            || tokens[0].eq_ignore_ascii_case("glbp")
            || tokens[0].eq_ignore_ascii_case("vrrp-group"))
            && tokens.len() == 2
        {
            stack.push((indent, StanzaContext::Fhrp));
            continue;
        } else if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("router")
            && tokens[1].eq_ignore_ascii_case("bgp")
        {
            if let Ok(asn) = tokens[2].parse::<u32>()
                && skel.bgp_asn.is_none()
            {
                skel.bgp_asn = Some(asn);
            }
            stack.push((indent, StanzaContext::RouterBgp));
            continue;
        } else if tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("router")
            && (tokens[1].eq_ignore_ascii_case("pim") || tokens[1].eq_ignore_ascii_case("igmp"))
        {
            skel.has_multicast = true;
            stack.push((indent, StanzaContext::Multicast));
            continue;
        } else if tokens.len() >= 2
            && (tokens[0].eq_ignore_ascii_case("evpn")
                || (tokens[0].eq_ignore_ascii_case("vxlan") && tokens.len() == 2))
        {
            stack.push((indent, StanzaContext::EvpnVxlan));
        } else if tokens[0].eq_ignore_ascii_case("evpn") {
            stack.push((indent, StanzaContext::EvpnVxlan));
            continue;
        } else if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("route-map") {
            stack.push((indent, StanzaContext::RouteMapPbr));
            continue;
        } else if tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("mlag")
            && tokens[1].eq_ignore_ascii_case("configuration")
        {
            stack.push((indent, StanzaContext::Mlag));
            continue;
        } else if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("vpc")
            && tokens[1].eq_ignore_ascii_case("domain")
        {
            skel.mlag_domain = Some(tokens[2].to_string());
            stack.push((indent, StanzaContext::Mlag));
            continue;
        } else if tokens[0].eq_ignore_ascii_case("vsx") {
            if skel.mlag_domain.is_none() {
                skel.mlag_domain = Some("vsx".to_string());
            }
            stack.push((indent, StanzaContext::Mlag));
            continue;
        } else if tokens[0].eq_ignore_ascii_case("crypto")
            || tokens[0].eq_ignore_ascii_case("sdwan")
        {
            stack.push((indent, StanzaContext::TunnelCrypto));
        } else if tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("vlan")
            && !stack
                .iter()
                .any(|(_, c)| matches!(c, StanzaContext::RouterBgp | StanzaContext::EvpnVxlan))
        {
            parse_vlan_list(tokens[1], &mut skel.l2_vlans);
            stack.push((indent, StanzaContext::Vlan));
            continue;
        } else if is_nat_stanza_header(&tokens) {
            stack.push((indent, StanzaContext::Nat));
            continue;
        }

        let current_ctx = stack.last().map(|(_, c)| *c);

        // Default route detection.
        if DEFAULT_ROUTE_TARGETS.iter().any(|k| lower.contains(k))
            && DEFAULT_ROUTE_VERBS.iter().any(|k| lower.contains(k))
        {
            skel.has_default_route = true;
        }

        // Multicast detection.
        if MULTICAST_PREFIXES.iter().any(|p| lower.starts_with(p))
            || MULTICAST_KEYWORDS.iter().any(|k| lower.contains(k))
        {
            skel.has_multicast = true;
        }

        // VRF declarations.
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("vrf")
            && VRF_SUBKEYWORDS
                .iter()
                .any(|kw| tokens[1].eq_ignore_ascii_case(kw))
        {
            skel.vrfs.push(tokens[2].to_string());
            if !tokens[1].eq_ignore_ascii_case("forwarding")
                && !tokens[1].eq_ignore_ascii_case("member")
            {
                stack.push((indent, StanzaContext::Vrf));
            }
        } else if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("ip")
            && tokens[1].eq_ignore_ascii_case("vrf")
        {
            let idx = if tokens[2].eq_ignore_ascii_case("forwarding") {
                3
            } else {
                2
            };
            if let Some(&v) = tokens.get(idx) {
                skel.vrfs.push(v.to_string());
                if idx == 2 {
                    stack.push((indent, StanzaContext::Vrf));
                }
            }
        } else if tokens.len() >= 2
            && (tokens[0].eq_ignore_ascii_case("routing-instances")
                || tokens[0].eq_ignore_ascii_case("network-instance"))
        {
            skel.vrfs.push(tokens[1].to_string());
            stack.push((indent, StanzaContext::Vrf));
        }

        // Route targets & inter-VRF leaks.
        if tokens.len() >= 3
            && (tokens[0].eq_ignore_ascii_case("route-target")
                || tokens[0].eq_ignore_ascii_case("vrf-target"))
        {
            if tokens[1].eq_ignore_ascii_case("import") {
                skel.route_targets_import.push(normalize_rt(tokens[2]));
            } else if tokens[1].eq_ignore_ascii_case("export") {
                skel.route_targets_export.push(normalize_rt(tokens[2]));
            } else if tokens[1].eq_ignore_ascii_case("both") {
                let rt = normalize_rt(tokens[2]);
                skel.route_targets_import.push(rt.clone());
                skel.route_targets_export.push(rt);
            }
        } else if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("vrf-target") {
            let rt = normalize_rt(tokens[1]);
            skel.route_targets_import.push(rt.clone());
            skel.route_targets_export.push(rt);
        }

        let is_pbr_vrf_leak =
            current_ctx == Some(StanzaContext::RouteMapPbr) && lower.starts_with("set vrf ");
        let is_static_global_leak = lower.starts_with("ip route vrf ") && lower.contains(" global");
        if INTER_VRF_LEAK_PREFIXES.iter().any(|p| lower.starts_with(p))
            || INTER_VRF_LEAK_KEYWORDS.iter().any(|k| lower.contains(k))
            || is_pbr_vrf_leak
            || is_static_global_leak
        {
            skel.has_inter_vrf_leak = true;
        }

        // VXLAN / EVPN VNI IDs.
        if let Some(pos) = tokens
            .iter()
            .position(|t| t.eq_ignore_ascii_case("vni") || t.eq_ignore_ascii_case("evi"))
            && let Some(val) = tokens.get(pos + 1)
            && let Ok(vni_id) = val.parse::<u32>()
            && (1..=16_777_215).contains(&vni_id)
        {
            skel.vxlan_vnis.push(vni_id);
        }

        // L2 switchport VLANs.
        if lower.starts_with("switchport trunk allowed vlan") {
            if let Some(last) = tokens.last() {
                parse_vlan_list(last, &mut skel.l2_vlans);
            }
            continue;
        } else if (lower.starts_with("switchport access vlan ")
            || lower.starts_with("switchport trunk native vlan "))
            && let Some(last) = tokens.last()
        {
            parse_vlan_list(last, &mut skel.l2_vlans);
            continue;
        }

        // MLAG domain-id / peer-address / keepalive.
        if current_ctx == Some(StanzaContext::Mlag) {
            if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("domain-id") {
                skel.mlag_domain = Some(tokens[1].to_string());
                continue;
            }
            if lower.contains("peer-address") || lower.contains("peer-keepalive") {
                for &tok in &tokens {
                    if let Ok(ip) = tok.parse::<IpAddr>()
                        && !ip.is_unspecified()
                    {
                        skel.peer_ips.push(ip);
                    }
                }
                continue;
            }
        }

        // SD-WAN color / system-ip.
        if current_ctx == Some(StanzaContext::TunnelCrypto) {
            if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("color") {
                skel.sdwan_colors.push(tokens[1].to_string());
                continue;
            }
            if tokens.len() >= 2
                && tokens[0].eq_ignore_ascii_case("system-ip")
                && let Ok(ip) = tokens[1].parse::<IpAddr>()
            {
                skel.owned_ips.push(ip);
                continue;
            }
        }

        // NAT / DNAT rules (IOS/NX-OS/ASA/FortiOS/Junos).
        if lower.starts_with("ip nat inside source static ")
            || lower.starts_with("ip nat outside source static ")
        {
            let ips: Vec<IpAddr> = tokens
                .iter()
                .filter_map(|t| t.parse::<IpAddr>().ok())
                .filter(|ip| !ip.is_unspecified())
                .collect();
            if ips.len() >= 2 {
                if lower.starts_with("ip nat inside") {
                    if let Some(in_pfx) = host_prefix(ips[0]) {
                        skel.dnat_translated_prefixes.push(in_pfx);
                    }
                    if let Some(ext_pfx) = host_prefix(ips[1]) {
                        skel.dnat_prefixes.push(ext_pfx);
                    }
                } else {
                    if let Some(ext_pfx) = host_prefix(ips[0]) {
                        skel.dnat_prefixes.push(ext_pfx);
                    }
                    if let Some(in_pfx) = host_prefix(ips[1]) {
                        skel.dnat_translated_prefixes.push(in_pfx);
                    }
                }
            }
            continue;
        } else if current_ctx == Some(StanzaContext::Nat) {
            if lower.starts_with("set extip ") {
                for &tok in &tokens[2..] {
                    if let Ok(ip) = tok.parse::<IpAddr>()
                        && let Some(pfx) = host_prefix(ip)
                    {
                        skel.dnat_prefixes.push(pfx);
                    }
                }
                continue;
            }
            if lower.starts_with("set mappedip ") {
                for &tok in &tokens[2..] {
                    if let Ok(ip) = tok.parse::<IpAddr>()
                        && let Some(pfx) = host_prefix(ip)
                    {
                        skel.dnat_translated_prefixes.push(pfx);
                    }
                }
                continue;
            }
        }

        // Multi-line FHRP child lines (`hsrp 10` -> `ip 10.1.0.254` or `vrrp 20` -> `address 10.2.0.254`).
        if current_ctx == Some(StanzaContext::Fhrp) {
            let is_fhrp_ip = tokens[0].eq_ignore_ascii_case("ip")
                || tokens[0].eq_ignore_ascii_case("ipv6")
                || tokens[0].eq_ignore_ascii_case("address")
                || tokens[0].eq_ignore_ascii_case("virtual-address");
            if is_fhrp_ip {
                for &tok in &tokens[1..] {
                    let ip_str = tok.split('/').next().unwrap_or(tok);
                    if let Ok(ip) = ip_str.parse::<IpAddr>()
                        && !ip.is_unspecified()
                    {
                        skel.vips.push(ip);
                    }
                }
            }
            continue;
        }

        let is_tunnel_peer_line = (current_ctx == Some(StanzaContext::TunnelCrypto)
            && TUNNEL_CTX_PEER_PREFIXES
                .iter()
                .any(|p| lower.starts_with(p)))
            || TUNNEL_PEER_KEYWORDS.iter().any(|k| lower.contains(k));

        let is_vip_line = VIP_LINE_KEYWORDS.iter().any(|k| lower.contains(k));

        let is_forti_set_ip = lower.starts_with("set ip ") && tokens.len() >= 4;
        let is_addr_line = !is_vip_line
            && (lower.contains("address")
                || is_forti_set_ip
                || ADDR_LINE_PREFIXES.iter().any(|p| lower.starts_with(p)));

        let is_peer_line =
            is_tunnel_peer_line || PEER_LINE_KEYWORDS.iter().any(|k| lower.contains(k));

        if !is_addr_line && !is_vip_line && !is_peer_line {
            continue;
        }

        let mut i = 0usize;
        while i < tokens.len() {
            let tok = tokens[i];
            if let Some((ip_part, len_part)) = tok.split_once('/') {
                if let (Ok(ip), Ok(plen)) = (ip_part.parse::<IpAddr>(), len_part.parse::<u8>()) {
                    if is_addr_line {
                        skel.owned_ips.push(ip);
                        match ip {
                            IpAddr::V4(v4) if plen < 32 => {
                                if let Ok(p) = Ipv4Prefix::new(v4, plen) {
                                    skel.connected_subnets.push(canonical_v4(p));
                                }
                            }
                            IpAddr::V6(v6) if plen < 128 => {
                                if let Ok(p) = Ipv6Prefix::new(v6, plen) {
                                    skel.connected_subnets.push(canonical_v6(p));
                                }
                            }
                            _ => {}
                        }
                    } else if is_vip_line {
                        skel.vips.push(ip);
                    }
                }
            } else if let Ok(v4) = tok.parse::<Ipv4Addr>() {
                let next_mask = tokens
                    .get(i + 1)
                    .and_then(|m| m.parse::<Ipv4Addr>().ok())
                    .and_then(netmask_to_prefix_len);
                if is_addr_line && let Some(plen) = next_mask {
                    skel.owned_ips.push(IpAddr::V4(v4));
                    if plen < 32
                        && let Ok(p) = Ipv4Prefix::new(v4, plen)
                    {
                        skel.connected_subnets.push(canonical_v4(p));
                    }
                    i += 2;
                    continue;
                }
                if is_vip_line && !v4.is_unspecified() && !v4.is_broadcast() {
                    skel.vips.push(IpAddr::V4(v4));
                } else if is_peer_line
                    && next_mask.is_none()
                    && !v4.is_unspecified()
                    && !v4.is_broadcast()
                {
                    let ip = IpAddr::V4(v4);
                    skel.peer_ips.push(ip);
                    if is_tunnel_peer_line {
                        skel.tunnel_peer_ips.push(ip);
                    }
                }
            } else if let Ok(v6) = tok.parse::<Ipv6Addr>() {
                if is_vip_line && !v6.is_unspecified() {
                    skel.vips.push(IpAddr::V6(v6));
                } else if is_peer_line && !v6.is_unspecified() {
                    let ip = IpAddr::V6(v6);
                    skel.peer_ips.push(ip);
                    if is_tunnel_peer_line {
                        skel.tunnel_peer_ips.push(ip);
                    }
                }
            }
            i += 1;
        }
    }

    dedup_skeleton(&mut skel);
    skel
}

fn dedup_skeleton(skel: &mut DeviceRoutingSkeleton) {
    skel.owned_ips.sort();
    skel.owned_ips.dedup();
    skel.connected_subnets.sort();
    skel.connected_subnets.dedup();
    skel.vips.sort();
    skel.vips.dedup();
    skel.dnat_prefixes.sort();
    skel.dnat_prefixes.dedup();
    skel.dnat_translated_prefixes.sort();
    skel.dnat_translated_prefixes.dedup();
    skel.peer_ips.sort();
    skel.peer_ips.dedup();
    skel.tunnel_peer_ips.sort();
    skel.tunnel_peer_ips.dedup();
    skel.vrfs.sort();
    skel.vrfs.dedup();
    skel.route_targets_import.sort();
    skel.route_targets_import.dedup();
    skel.route_targets_export.sort();
    skel.route_targets_export.dedup();
    skel.vxlan_vnis.sort_unstable();
    skel.vxlan_vnis.dedup();
    skel.sdwan_colors.sort();
    skel.sdwan_colors.dedup();
    skel.sdwan_hubs.sort();
    skel.sdwan_hubs.dedup();
}

/// Coalesced execution batch pairing a deterministic sorted device cone with
/// the original ordinals of all [`QuestionDemand`] items served by this batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDemandBatch {
    /// Sorted, deduplicated device names to hydrate for this batch.
    pub devices: Vec<String>,
    /// Original indices into the input `demands` slice, sorted ascending.
    pub demand_indices: Vec<usize>,
    /// `true` when any demand in this batch requires `LoweringMode::Full`.
    pub need_dormant: bool,
    /// `true` when this batch represents a fleet-wide demand.
    pub is_fleet_wide: bool,
}

/// Coalesces overlapping [`QuestionDemand`] cones into memory-bounded deterministic batches.
#[derive(Debug, Clone, Copy)]
pub struct DemandBatchPlanner {
    /// Maximum device count allowed when merging two cones.
    pub max_merged_cone: usize,
    /// Minimum Jaccard similarity (`|A ∩ B| / |A ∪ B|`) required to merge non-subset cones.
    pub jaccard_threshold: f64,
}

impl Default for DemandBatchPlanner {
    fn default() -> Self {
        Self {
            max_merged_cone: DEFAULT_MAX_MERGED_CONE_DEVICES,
            jaccard_threshold: DEFAULT_JACCARD_MERGE_THRESHOLD,
        }
    }
}

struct MutableBatch {
    devices: BTreeSet<String>,
    demand_indices: Vec<usize>,
    need_dormant: bool,
    is_fleet_wide: bool,
}

impl DemandBatchPlanner {
    /// Creates a planner with an explicit merged-cone device cap and default Jaccard threshold.
    #[must_use]
    pub const fn with_max_merged_cone(max_merged_cone: usize) -> Self {
        Self {
            max_merged_cone,
            jaccard_threshold: DEFAULT_JACCARD_MERGE_THRESHOLD,
        }
    }

    /// Resolves a single [`QuestionDemand`] into its sorted device set, `need_dormant`,
    /// and `is_fleet_wide` flags against `skeleton`.
    #[must_use]
    pub fn resolve_demand_devices(
        skeleton: &FleetRoutingSkeleton,
        demand: &QuestionDemand,
    ) -> (BTreeSet<String>, bool, bool) {
        match demand {
            QuestionDemand::NodeLocal {
                nodes,
                need_dormant,
            } => {
                if nodes.is_empty() {
                    (
                        skeleton.devices.keys().cloned().collect(),
                        *need_dormant,
                        true,
                    )
                } else {
                    let set: BTreeSet<String> = nodes
                        .iter()
                        .filter(|n| skeleton.devices.contains_key(*n))
                        .cloned()
                        .collect();
                    (set, *need_dormant, false)
                }
            }
            QuestionDemand::Neighborhood { nodes } => {
                if nodes.is_empty() {
                    (skeleton.devices.keys().cloned().collect(), false, true)
                } else {
                    let expanded = skeleton.expand_neighborhood_uncapped(nodes, 1);
                    (expanded.into_iter().collect(), false, false)
                }
            }
            QuestionDemand::FlowEndpoints {
                start_node,
                src_ip,
                dst_ip,
            } => {
                let mut src_seeds = Vec::new();
                if let Some(node) = start_node {
                    src_seeds.push(node.clone());
                }
                if let Some(ip) = src_ip {
                    src_seeds.extend(skeleton.resolve_ip_devices(*ip));
                }
                let target_ips: Vec<IpAddr> = dst_ip.iter().copied().collect();
                let cone = skeleton.expand_transit_cone(&src_seeds, &[], &target_ips);
                (cone.into_iter().collect(), false, false)
            }
            QuestionDemand::FleetWide => (skeleton.devices.keys().cloned().collect(), false, true),
        }
    }

    /// Plans deterministic, memory-bounded batches covering every demand ordinal in `demands`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn plan(
        &self,
        skeleton: &FleetRoutingSkeleton,
        demands: &[QuestionDemand],
    ) -> Vec<PlannedDemandBatch> {
        if demands.is_empty() {
            return Vec::new();
        }

        // Step 1: Resolve each demand and deduplicate identical device sets.
        let mut exact_map: BTreeMap<(bool, Vec<String>), usize> = BTreeMap::new();
        let mut batches: Vec<MutableBatch> = Vec::new();

        for (idx, demand) in demands.iter().enumerate() {
            let (devices, need_dormant, is_fleet_wide) =
                Self::resolve_demand_devices(skeleton, demand);
            let key_vec: Vec<String> = devices.iter().cloned().collect();
            let key = (is_fleet_wide, key_vec);
            if let Some(&existing) = exact_map.get(&key) {
                batches[existing].demand_indices.push(idx);
                batches[existing].need_dormant |= need_dormant;
            } else {
                let pos = batches.len();
                exact_map.insert(key, pos);
                batches.push(MutableBatch {
                    devices,
                    demand_indices: vec![idx],
                    need_dormant,
                    is_fleet_wide,
                });
            }
        }

        // Step 2: Greedy deterministic merge of overlapping non-fleet-wide cones within cap.
        let cap = self.max_merged_cone.max(1);
        loop {
            let mut best_pair: Option<(usize, usize, f64)> = None;
            for i in 0..batches.len() {
                if batches[i].is_fleet_wide || batches[i].devices.len() > cap {
                    continue;
                }
                for j in (i + 1)..batches.len() {
                    if batches[j].is_fleet_wide || batches[j].devices.len() > cap {
                        continue;
                    }
                    let inter = batches[i].devices.intersection(&batches[j].devices).count();
                    if inter == 0 {
                        continue;
                    }
                    let union = batches[i].devices.len() + batches[j].devices.len() - inter;
                    if union > cap {
                        continue;
                    }
                    let is_subset =
                        inter == batches[i].devices.len() || inter == batches[j].devices.len();
                    let jaccard = (inter as f64) / (union as f64);
                    if !is_subset && jaccard < self.jaccard_threshold {
                        continue;
                    }
                    let better = match best_pair {
                        None => true,
                        Some((_, _, best_j)) => jaccard > best_j + f64::EPSILON,
                    };
                    if better {
                        best_pair = Some((i, j, jaccard));
                    }
                }
            }
            let Some((i, j, _)) = best_pair else {
                break;
            };
            let removed = batches.remove(j);
            batches[i].devices.extend(removed.devices);
            batches[i].demand_indices.extend(removed.demand_indices);
            batches[i].need_dormant |= removed.need_dormant;
        }

        // Step 3: Canonical deterministic ordering by smallest demand ordinal.
        let mut planned: Vec<PlannedDemandBatch> = batches
            .into_iter()
            .map(|mut b| {
                b.demand_indices.sort_unstable();
                PlannedDemandBatch {
                    devices: b.devices.into_iter().collect(),
                    demand_indices: b.demand_indices,
                    need_dormant: b.need_dormant,
                    is_fleet_wide: b.is_fleet_wide,
                }
            })
            .collect();
        planned.sort_by_key(|b| b.demand_indices.first().copied().unwrap_or(usize::MAX));
        planned
    }
}

/// Convenience helper invoking [`DemandBatchPlanner::with_max_merged_cone`].
#[must_use]
pub fn plan_demand_batches(
    skeleton: &FleetRoutingSkeleton,
    demands: &[QuestionDemand],
    max_merged_cone: usize,
) -> Vec<PlannedDemandBatch> {
    DemandBatchPlanner::with_max_merged_cone(max_merged_cone).plan(skeleton, demands)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_core::Platform;
    use hier_config_ir::{
        BgpNeighbor, BgpProcess, FhrpProtocol, FirstHopRedundancyGroup, InterfaceConfig,
        Ipv4Prefix, MlagDomain, NatDirection, NatKind, NatPool, NatRule, NeutralVrf, PbrEntry,
        PbrPolicy, SdWanOverlayConfig, SdWanTopologyMode, StaticRoute, StaticRouteNextHop,
        SwitchportMode, TunnelConfig, TunnelMode, VxlanVniConfig,
    };
    use hier_config_topology::{Layer1Edge, NodeInterface};
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn pfx4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
    }

    #[test]
    fn management_and_acl_literals_never_link_isolated_sites() {
        let east_cfg = "\
hostname site-a-r1
ntp server 198.51.100.10
logging host 198.51.100.20
snmp-server host 198.51.100.30 public
tacacs-server host 198.51.100.40
radius-server host 198.51.100.50
ip name-server 198.51.100.60
ip prefix-list CORP_FILTER seq 10 permit 10.0.0.0/8 le 24
ip access-list extended INGRESS_ACL
 permit ip 10.0.0.0 0.255.255.255 172.16.0.0 0.15.255.255
 permit tcp host 198.51.100.10 any eq 443
!
interface GigabitEthernet0/0
 ip address 10.1.1.1 255.255.255.0
";
        let west_cfg = "\
hostname site-b-r1
ntp server 198.51.100.10
logging host 198.51.100.20
snmp-server host 198.51.100.30 public
tacacs-server host 198.51.100.40
radius-server host 198.51.100.50
ip name-server 198.51.100.60
ip prefix-list CORP_FILTER seq 10 permit 10.0.0.0/8 le 24
ip access-list extended INGRESS_ACL
 permit ip 10.0.0.0 0.255.255.255 172.16.0.0 0.15.255.255
!
interface GigabitEthernet0/0
 ip address 10.2.2.1 255.255.255.0
";
        let mut devices = BTreeMap::new();
        devices.insert("site-a-r1".to_string(), scan_config_text_skeleton(east_cfg));
        devices.insert("site-b-r1".to_string(), scan_config_text_skeleton(west_cfg));
        let sites = BTreeMap::from([
            ("site-a-r1".to_string(), "site-a".to_string()),
            ("site-b-r1".to_string(), "site-b".to_string()),
        ]);
        let skel = FleetRoutingSkeleton::assemble(devices, &sites, None);

        assert!(
            !skel.devices["site-a-r1"]
                .peer_ips
                .contains(&v4(198, 51, 100, 10)),
            "NTP server must not be recorded as a routing peer"
        );
        assert!(
            !skel.devices["site-a-r1"]
                .connected_subnets
                .contains(&pfx4(10, 0, 0, 0, 8)),
            "prefix-list 10.0.0.0/8 must not be recorded as a connected subnet"
        );
        assert!(
            skel.devices["site-a-r1"]
                .owned_ips
                .contains(&v4(10, 1, 1, 1)),
            "interface IP must be recorded"
        );
        assert!(
            !skel.full_adj["site-a-r1"].contains("site-b-r1"),
            "isolated sites sharing NTP/syslog/ACL literals must not be linked"
        );
    }

    #[test]
    fn evpn_dynamic_vteps_via_out_of_path_rr_hydrate_spine_underlay() {
        let leaf1 = "\
interface Loopback0
 ip address 10.255.0.1/32
interface Ethernet1
 ip address 10.0.1.1/30
interface Ethernet2
 ip address 10.0.10.1/30
interface Vlan10
 ip address 192.168.10.1/24
interface nve1
 member vni 10010
router bgp 65001
 neighbor 10.255.0.100 remote-as 65001
";
        let leaf2 = "\
interface Loopback0
 ip address 10.255.0.2/32
interface Ethernet1
 ip address 10.0.2.1/30
interface Ethernet2
 ip address 10.0.20.1/30
interface Vlan10
 ip address 192.168.20.1/24
interface nve1
 member vni 10010
router bgp 65001
 neighbor 10.255.0.100 remote-as 65001
";
        let spine1 = "\
interface Loopback0
 ip address 10.255.0.10/32
interface Ethernet1
 ip address 10.0.1.2/30
interface Ethernet2
 ip address 10.0.2.2/30
";
        let rr1 = "\
interface Loopback0
 ip address 10.255.0.100/32
interface Ethernet1
 ip address 10.0.10.2/30
interface Ethernet2
 ip address 10.0.20.2/30
router bgp 65001
 neighbor 10.255.0.1 remote-as 65001
 neighbor 10.255.0.2 remote-as 65001
";
        let mut devices = BTreeMap::new();
        devices.insert("leaf1".to_string(), scan_config_text_skeleton(leaf1));
        devices.insert("leaf2".to_string(), scan_config_text_skeleton(leaf2));
        devices.insert("spine1".to_string(), scan_config_text_skeleton(spine1));
        devices.insert("rr1".to_string(), scan_config_text_skeleton(rr1));
        let skel = FleetRoutingSkeleton::assemble(devices, &BTreeMap::new(), None);

        let cone = skel.expand_transit_cone(&["leaf1".to_string()], &[], &[v4(192, 168, 20, 1)]);
        assert!(cone.contains(&"leaf1".to_string()));
        assert!(cone.contains(&"leaf2".to_string()));
        assert!(
            cone.contains(&"spine1".to_string()),
            "spine1 underlay router between dynamic EVPN VTEPs must be hydrated: {cone:?}"
        );
        assert!(
            cone.contains(&"rr1".to_string()),
            "out-of-path EVPN route reflector rr1 must be hydrated: {cone:?}"
        );
    }

    #[test]
    fn vrf_rt_leak_and_long_firewall_hairpin_not_starved_by_1hop_overlay() {
        let mut devices = BTreeMap::new();

        let mut pe1 = DeviceRoutingSkeleton::default();
        pe1.owned_ips.push(v4(10, 255, 0, 1));
        pe1.connected_subnets.push(pfx4(10, 10, 0, 0, 30));
        pe1.peer_ips.push(v4(10, 255, 0, 2));
        pe1.vrfs.push("VRF_A".to_string());
        pe1.route_targets_export.push("65000:100".to_string());
        devices.insert("pe1".to_string(), pe1);

        let mut pe2 = DeviceRoutingSkeleton::default();
        pe2.owned_ips.push(v4(10, 255, 0, 2));
        pe2.connected_subnets.push(pfx4(10, 10, 9, 0, 30));
        pe2.peer_ips.push(v4(10, 255, 0, 1));
        pe2.vrfs.push("VRF_B".to_string());
        pe2.route_targets_import.push("65000:100".to_string());
        devices.insert("pe2".to_string(), pe2);

        // 10-hop underlay chain (> 1+6 = 7 overlay budget):
        // pe1 -0- u1 -1- u2 -2- u3 -3- u4 -4- fw1 -5- u5 -6- u6 -7- u7 -8- u8 -9- pe2
        let chain = ["u1", "u2", "u3", "u4", "fw1", "u5", "u6", "u7", "u8"];
        for (idx, &name) in chain.iter().enumerate() {
            let mut s = DeviceRoutingSkeleton::default();
            let left = u8::try_from(idx).expect("small");
            let right = u8::try_from(idx + 1).expect("small");
            s.connected_subnets.push(pfx4(10, 10, left, 0, 30));
            s.connected_subnets.push(pfx4(10, 10, right, 0, 30));
            if name == "fw1" {
                s.vrfs.push("VRF_A".to_string());
                s.vrfs.push("VRF_B".to_string());
                s.has_inter_vrf_leak = true;
            }
            devices.insert(name.to_string(), s);
        }

        let skel = FleetRoutingSkeleton::assemble(devices, &BTreeMap::new(), None);
        let cone = skel.expand_transit_cone(&["pe1".to_string()], &["pe2".to_string()], &[]);
        for hop in [
            "pe1", "u1", "u2", "u3", "u4", "fw1", "u5", "u6", "u7", "u8", "pe2",
        ] {
            assert!(
                cone.contains(&hop.to_string()),
                "10-hop underlay / inter-VRF firewall hairpin hop {hop} must not be pruned by 1-hop overlay: {cone:?}"
            );
        }
    }

    #[test]
    fn multiline_hsrp_vrrp_and_intermediate_mlag_fhrp_pair_closure() {
        let r1 = "\
interface Ethernet1
 ip address 10.1.0.1/24
ip route 10.2.0.0 255.255.255.0 10.1.0.254
";
        let agg1 = "\
vpc domain 42
  peer-keepalive destination 10.99.0.2
interface Vlan10
  ip address 10.1.0.2/24
  hsrp 10
    ip 10.1.0.254
interface Vlan20
  ip address 10.2.0.2/24
  vrrp 20
    address 10.2.0.254
";
        let agg2 = "\
vpc domain 42
  peer-keepalive destination 10.99.0.1
interface Vlan10
  ip address 10.1.0.3/24
  hsrp 10
    ip 10.1.0.254
interface Vlan20
  ip address 10.2.0.3/24
  vrrp 20
    address 10.2.0.254
";
        let r2 = "\
interface Ethernet1
 ip address 10.2.0.1/24
";
        let agg1_skel = scan_config_text_skeleton(agg1);
        assert!(
            agg1_skel.vips.contains(&v4(10, 1, 0, 254)),
            "indented HSRP child `ip 10.1.0.254` must be extracted as VIP: {:?}",
            agg1_skel.vips
        );
        assert!(
            agg1_skel.vips.contains(&v4(10, 2, 0, 254)),
            "indented VRRP child `address 10.2.0.254` must be extracted as VIP: {:?}",
            agg1_skel.vips
        );
        assert!(
            !agg1_skel.owned_ips.contains(&v4(10, 1, 0, 254)),
            "HSRP VIP must not be misclassified as owned_ip"
        );
        assert_eq!(agg1_skel.mlag_domain.as_deref(), Some("42"));

        let mut devices = BTreeMap::new();
        devices.insert("r1".to_string(), scan_config_text_skeleton(r1));
        devices.insert("agg1".to_string(), agg1_skel);
        devices.insert("agg2".to_string(), scan_config_text_skeleton(agg2));
        devices.insert("r2".to_string(), scan_config_text_skeleton(r2));
        let skel = FleetRoutingSkeleton::assemble(devices, &BTreeMap::new(), None);

        let cone = skel.expand_transit_cone(&["r1".to_string()], &["r2".to_string()], &[]);
        assert!(
            cone.contains(&"agg1".to_string()) && cone.contains(&"agg2".to_string()),
            "both intermediate MLAG/FHRP peers must be hydrated: {cone:?}"
        );
    }

    #[test]
    fn ipsec_sdwan_underlay_dnat_pure_l2_and_multicast_flag() {
        let mut devices = BTreeMap::new();

        let branch1 = "\
interface GigabitEthernet0/0
 ip address 192.0.2.1/30
interface Tunnel0
 ip address 169.254.0.1/30
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.2
 tunnel mode ipsec ipv4
";
        let wan1 = "\
interface GigabitEthernet0/0
 ip address 192.0.2.2/30
interface GigabitEthernet0/1
 ip address 198.51.100.1/30
";
        let fw_dnat = "\
interface GigabitEthernet0/0
 ip address 198.51.100.2/30
interface Tunnel0
 ip address 169.254.0.2/30
 tunnel source 198.51.100.2
 tunnel destination 192.0.2.1
 tunnel mode ipsec ipv4
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 50
ip nat inside source static 172.16.50.10 203.0.113.10
";
        let pure_l2_sw = "\
vlan 50
interface Ethernet1
 switchport mode trunk
 switchport trunk allowed vlan 50
interface Ethernet2
 switchport mode trunk
 switchport trunk allowed vlan 50
";
        let app_gw = "\
ip multicast-routing
interface GigabitEthernet0/0
 switchport mode trunk
 switchport trunk allowed vlan 50
interface Vlan50
 ip address 172.16.50.1/24
 ip pim sparse-mode
";

        devices.insert("branch1".to_string(), scan_config_text_skeleton(branch1));
        devices.insert("wan1".to_string(), scan_config_text_skeleton(wan1));
        devices.insert("fw_dnat".to_string(), scan_config_text_skeleton(fw_dnat));
        devices.insert(
            "pure_l2_sw".to_string(),
            scan_config_text_skeleton(pure_l2_sw),
        );
        devices.insert("app_gw".to_string(), scan_config_text_skeleton(app_gw));

        assert!(devices["app_gw"].has_multicast);
        assert!(!devices["branch1"].has_multicast);
        assert!(
            devices["fw_dnat"]
                .dnat_prefixes
                .contains(&pfx4(203, 0, 113, 10, 32))
        );
        assert!(devices["pure_l2_sw"].l2_vlans.contains(&50));

        let sites = BTreeMap::from([
            ("branch1".to_string(), "branch".to_string()),
            ("wan1".to_string(), "wan".to_string()),
            ("fw_dnat".to_string(), "dc1".to_string()),
            ("pure_l2_sw".to_string(), "dc1".to_string()),
            ("app_gw".to_string(), "dc1".to_string()),
        ]);
        let skel = FleetRoutingSkeleton::assemble(devices, &sites, None);

        let cone = skel.expand_transit_cone(&["branch1".to_string()], &[], &[v4(203, 0, 113, 10)]);
        for expected in ["branch1", "wan1", "fw_dnat", "pure_l2_sw", "app_gw"] {
            assert!(
                cone.contains(&expected.to_string()),
                "expected {expected} in DNAT+IPsec+L2 transit cone: {cone:?}"
            );
        }

        let cohort_edges = skel.inter_cohort_edges(|dev| {
            sites
                .get(dev)
                .cloned()
                .unwrap_or_else(|| "default".to_string())
        });
        assert!(
            cohort_edges.iter().any(|e| e.source_cohort == "branch"
                && e.target_cohort == "dc1"
                && (e.protocol_mask & PROTO_TUNNEL) != 0),
            "expected branch<->dc1 tunnel cohort edge: {cohort_edges:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn neutral_config_extraction_and_graph_summary_parity() {
        let mut cfg = NeutralConfig::new().with_hostname("pe-neutral");
        let mut vrf = NeutralVrf::new("CORP");
        vrf.import_route_targets.insert("65001:10".to_string());
        vrf.export_route_targets.insert("65001:20".to_string());
        vrf.leak_policy_mut()
            .import_route_targets
            .insert("65001:30".to_string());
        cfg = cfg.with_vrf(vrf);

        let mut eth0 = InterfaceConfig::new("Ethernet0");
        eth0.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 1, 1), 24).expect("v4"));
        eth0.protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Hsrp,
                group_id: 1,
                virtual_ip: v4(10, 1, 1, 254),
                virtual_mac: None,
                priority: 110,
                preempt: true,
                auth: None,
            });
        cfg = cfg.with_interface(eth0);

        let mut tun = InterfaceConfig::new("Tunnel0");
        tun.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some(v4(10, 1, 1, 1)),
            destination_ip: Some(v4(198, 51, 100, 9)),
            mode: Some(TunnelMode::IpsecIpv4),
            tunnel_key: None,
            ipsec_profile: Some("PROF".to_string()),
            pre_shared_key: None,
        }));
        cfg = cfg.with_interface(tun);

        let mut sw = InterfaceConfig::new("Ethernet1");
        sw.l2_mut().mode = Some(SwitchportMode::Trunk);
        sw.l2_mut().allowed_vlans.insert(100);
        cfg = cfg.with_interface(sw);

        cfg.switching_mut().mlag = Some(MlagDomain {
            domain_id: "MLAG-1".to_string(),
            peer_address: Some(v4(10, 99, 99, 2)),
            ..MlagDomain::default()
        });

        let mut bgp = BgpProcess::new(65100);
        bgp.neighbors
            .insert(v4(10, 255, 0, 2), BgpNeighbor::new(v4(10, 255, 0, 2)));
        cfg = cfg.with_bgp_process(bgp);
        cfg = cfg.with_static_route(StaticRoute::new(
            pfx4(0, 0, 0, 0, 0),
            StaticRouteNextHop::Ip {
                address: v4(10, 1, 1, 253),
            },
        ));

        cfg.overlays_mut()
            .vxlan_vnis
            .insert(5000, VxlanVniConfig::l3(5000, "CORP"));
        cfg.overlays_mut().sdwan_overlay = Some(
            SdWanOverlayConfig::new(1, v4(172, 31, 0, 1))
                .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                    hubs: BTreeSet::from(["hub1".to_string()]),
                })
                .with_tunnel_color("Ethernet0", "mpls"),
        );
        let mut pbr = PbrPolicy::new("PBR_CORP");
        pbr.entries.push(PbrEntry {
            sequence: Some(10),
            set_next_hop: Some(v4(10, 1, 1, 250)),
            ..PbrEntry::default()
        });
        cfg.overlays_mut()
            .pbr_policies
            .insert("PBR_CORP".to_string(), pbr);

        cfg.security_mut().nat_pools.insert(
            "INSIDE_POOL".to_string(),
            NatPool {
                name: "INSIDE_POOL".to_string(),
                start_ip: Ipv4Addr::new(10, 50, 0, 1),
                end_ip: Ipv4Addr::new(10, 50, 0, 10),
                prefix_len: 24,
            },
        );
        cfg.security_mut().nat_rules.push(NatRule {
            name: "dnat-1".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::DynamicPool,
            match_acl: None,
            match_prefix: Some(pfx4(203, 0, 113, 50, 32)),
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: Some("INSIDE_POOL".to_string()),
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        });

        let skel = skeleton_from_neutral(&cfg);
        assert!(skel.owned_ips.contains(&v4(10, 1, 1, 1)));
        assert!(skel.owned_ips.contains(&v4(172, 31, 0, 1)));
        assert!(skel.vips.contains(&v4(10, 1, 1, 254)));
        assert!(skel.tunnel_peer_ips.contains(&v4(198, 51, 100, 9)));
        assert!(skel.peer_ips.contains(&v4(10, 255, 0, 2)));
        assert!(skel.peer_ips.contains(&v4(10, 1, 1, 250)));
        assert!(skel.peer_ips.contains(&v4(10, 99, 99, 2)));
        assert!(skel.vxlan_vnis.contains(&5000));
        assert!(skel.l2_vlans.contains(&100));
        assert_eq!(skel.mlag_domain.as_deref(), Some("MLAG-1"));
        assert_eq!(skel.bgp_asn, Some(65100));
        assert!(skel.has_default_route);
        assert!(skel.has_inter_vrf_leak);
        assert!(skel.route_targets_import.contains(&"65001:10".to_string()));
        assert!(skel.route_targets_import.contains(&"65001:30".to_string()));
        assert!(skel.route_targets_export.contains(&"65001:20".to_string()));
        assert!(skel.dnat_prefixes.contains(&pfx4(203, 0, 113, 50, 32)));
        assert!(
            skel.dnat_translated_prefixes
                .contains(&pfx4(10, 50, 0, 0, 24))
        );
        assert!(skel.sdwan_colors.contains(&"mpls".to_string()));
        assert!(skel.sdwan_hubs.contains(&"hub1".to_string()));

        let dev = NeutralDeviceConfig::from_neutral(cfg);
        let sum_neutral = DeviceGraphSummary::from_neutral("pe-neutral", &dev);
        let sum_skel =
            DeviceGraphSummary::from_skeleton("pe-neutral", sum_neutral.platform.clone(), &skel);
        assert_eq!(sum_neutral.bgp_as, Some(65100));
        assert_eq!(sum_neutral.mlag_domain.as_deref(), Some("MLAG-1"));
        assert_eq!(sum_neutral.interface_count, 3);
        assert_eq!(sum_skel.bgp_as, sum_neutral.bgp_as);
        assert_eq!(sum_skel.mlag_domain, sum_neutral.mlag_domain);
        assert_eq!(sum_skel.vrfs, sum_neutral.vrfs);
        assert_eq!(sum_skel.interface_count, sum_neutral.interface_count);
    }

    #[test]
    fn demand_batch_planner_coalesces_overlapping_cones_and_preserves_ordinals() {
        let mut devices = BTreeMap::new();
        for name in ["a1", "a2", "a3", "a4", "b1", "b2"] {
            devices.insert(name.to_string(), DeviceRoutingSkeleton::default());
        }
        let skel = FleetRoutingSkeleton::assemble(devices, &BTreeMap::new(), None);

        let demands = vec![
            QuestionDemand::NodeLocal {
                nodes: vec!["a1".into(), "a2".into(), "a3".into()],
                need_dormant: false,
            },
            QuestionDemand::NodeLocal {
                nodes: vec!["b1".into(), "b2".into()],
                need_dormant: false,
            },
            QuestionDemand::NodeLocal {
                nodes: vec!["a1".into(), "a2".into(), "a3".into(), "a4".into()],
                need_dormant: true,
            },
            QuestionDemand::NodeLocal {
                nodes: vec!["b1".into(), "b2".into()],
                need_dormant: false,
            },
        ];

        let batches = plan_demand_batches(&skel, &demands, 64);
        assert_eq!(
            batches.len(),
            2,
            "expected 2 coalesced batches: {batches:?}"
        );
        assert_eq!(batches[0].demand_indices, vec![0, 2]);
        assert_eq!(batches[0].devices, vec!["a1", "a2", "a3", "a4"]);
        assert!(batches[0].need_dormant);
        assert_eq!(batches[1].demand_indices, vec![1, 3]);
        assert_eq!(batches[1].devices, vec!["b1", "b2"]);
        assert!(!batches[1].need_dormant);

        let capped = plan_demand_batches(&skel, &demands, 3);
        assert_eq!(
            capped.len(),
            3,
            "cap=3 must keep #0 and #2 separate: {capped:?}"
        );
        let mut all_ordinals: Vec<usize> = capped
            .iter()
            .flat_map(|b| b.demand_indices.iter().copied())
            .collect();
        all_ordinals.sort_unstable();
        assert_eq!(all_ordinals, vec![0, 1, 2, 3]);
    }

    #[test]
    fn build_from_inline_sources_and_layer1_links_pure_l2_and_plans_flow_demands() {
        let mut sources = BTreeMap::new();
        sources.insert(
            "r1".to_string(),
            LazyDeviceSource::inline_cli(
                "r1",
                Platform::CiscoIos,
                Arc::from("interface Gi0/0\n ip address 10.0.0.1 255.255.255.252\n"),
            ),
        );
        sources.insert(
            "sw1".to_string(),
            LazyDeviceSource::inline_cli(
                "sw1",
                Platform::CiscoIos,
                Arc::from("vlan 10\ninterface Gi0/1\n switchport mode trunk\n switchport trunk allowed vlan 10\n"),
            ),
        );
        sources.insert(
            "r2".to_string(),
            LazyDeviceSource::inline_cli(
                "r2",
                Platform::CiscoIos,
                Arc::from("interface Gi0/0\n ip address 10.0.0.2 255.255.255.252\n"),
            ),
        );
        let l1 = Layer1Topology::from_edges([
            Layer1Edge::new(
                NodeInterface::new("r1", "Gi0/0"),
                NodeInterface::new("sw1", "Gi0/1"),
            ),
            Layer1Edge::new(
                NodeInterface::new("sw1", "Gi0/2"),
                NodeInterface::new("r2", "Gi0/0"),
            ),
        ]);
        let skel = FleetRoutingSkeleton::build(&sources, &BTreeMap::new(), &[], Some(&l1));

        let demands = vec![
            QuestionDemand::FlowEndpoints {
                start_node: Some("r1".to_string()),
                src_ip: None,
                dst_ip: Some(v4(10, 0, 0, 2)),
            },
            QuestionDemand::Neighborhood {
                nodes: vec!["r1".to_string()],
            },
            QuestionDemand::FleetWide,
        ];
        let batches = plan_demand_batches(&skel, &demands, 64);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].demand_indices, vec![0, 1]);
        assert!(batches[0].devices.contains(&"sw1".to_string()));
        assert_eq!(batches[1].demand_indices, vec![2]);
        assert!(batches[1].is_fleet_wide);
    }

    #[test]
    fn sdwan_and_vrf_rt_overlays_expand_underlay_transit_routers() {
        let mut devices = BTreeMap::new();

        let mut spoke = DeviceRoutingSkeleton::default();
        spoke.owned_ips.push(v4(172, 20, 0, 1));
        spoke.connected_subnets.push(pfx4(10, 200, 1, 0, 30));
        spoke.sdwan_colors.push("mpls".to_string());
        devices.insert("spoke1".to_string(), spoke);

        let mut transport = DeviceRoutingSkeleton::default();
        transport.connected_subnets.push(pfx4(10, 200, 1, 0, 30));
        transport.connected_subnets.push(pfx4(10, 200, 2, 0, 30));
        devices.insert("mpls-p1".to_string(), transport);

        let mut hub = DeviceRoutingSkeleton::default();
        hub.owned_ips.push(v4(172, 20, 0, 2));
        hub.connected_subnets.push(pfx4(10, 200, 2, 0, 30));
        hub.sdwan_colors.push("mpls".to_string());
        devices.insert("hub1".to_string(), hub);

        let skel = FleetRoutingSkeleton::assemble(devices, &BTreeMap::new(), None);
        let cone = skel.expand_transit_cone(&["spoke1".to_string()], &["hub1".to_string()], &[]);
        assert!(
            cone.contains(&"mpls-p1".to_string()),
            "SD-WAN underlay transit router mpls-p1 must be hydrated: {cone:?}"
        );
    }

    #[test]
    fn demand_batch_planner_keeps_oversized_single_cone_intact() {
        let mut devices = BTreeMap::new();
        for idx in 0..5 {
            devices.insert(format!("d{idx}"), DeviceRoutingSkeleton::default());
        }
        let skel = FleetRoutingSkeleton::assemble(devices, &BTreeMap::new(), None);

        let demands = vec![
            QuestionDemand::NodeLocal {
                nodes: vec![
                    "d0".into(),
                    "d1".into(),
                    "d2".into(),
                    "d3".into(),
                    "d4".into(),
                ],
                need_dormant: false,
            },
            QuestionDemand::NodeLocal {
                nodes: vec!["d0".into(), "d1".into()],
                need_dormant: false,
            },
        ];
        // Cap = 3: demand #0 has 5 devices (> 3), must NOT be truncated or merged with #1.
        let batches = plan_demand_batches(&skel, &demands, 3);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].demand_indices, vec![0]);
        assert_eq!(batches[0].devices.len(), 5);
        assert_eq!(batches[1].demand_indices, vec![1]);
        assert_eq!(batches[1].devices, vec!["d0", "d1"]);
    }
}
