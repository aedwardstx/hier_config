//! Batfish-compatible ISP Auto-Modeling (`batfish/isp_config.json`).
//!
//! Synthesizes virtual ISP border routers (`isp_<asn>`), inter-ISP peerings
//! (`ispPeerings`), and an `internet` transit node directly into a
//! [`NetworkSnapshot`] from Batfish's `isp_config.json` schema.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{
    DEFAULT_VRF, NeutralConfig, NeutralDeviceConfig, NeutralInterface, StaticRoute,
    StaticRouteNextHop,
};
use serde::{Deserialize, Serialize};

use crate::layer1::Layer1Edge;
use crate::snapshot::{NetworkSnapshot, NodeInterface};

/// Parsed representation of Batfish's `batfish/isp_config.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IspConfiguration {
    /// Explicit border interfaces connected to external ISPs.
    #[serde(default)]
    pub border_interfaces: Vec<BorderInterfaceInfo>,
    /// Explicit BGP peer attachments to external ISPs.
    #[serde(default)]
    pub bgp_peers: Vec<BgpPeerInfo>,
    /// Optional metadata overrides (role, name, announcements) per ISP ASN.
    #[serde(default)]
    pub isp_node_info: Vec<IspNodeInfo>,
    /// Optional direct eBGP peerings between two modeled ISP ASNs.
    #[serde(default)]
    pub isp_peerings: Vec<IspPeeringInfo>,
    /// Optional ASN/IP filters restricting which remote peers become modeled ISPs.
    #[serde(default)]
    pub filter: IspFilter,
}

/// Wrapper for a single border interface entry in `isp_config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BorderInterfaceInfo {
    /// Border device and interface pair.
    pub border_interface: NodeInterfacePair,
}

/// Device hostname and interface name pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInterfacePair {
    /// Border device hostname.
    pub hostname: String,
    /// Border interface name.
    pub interface: String,
}

/// Explicit BGP peer entry in `isp_config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BgpPeerInfo {
    /// Local border router hostname.
    pub hostname: String,
    /// Remote ISP peer IP address.
    pub peer_address: String,
    /// Optional physical interface / VLAN attachment override.
    #[serde(default)]
    pub isp_attachment: Option<IspAttachment>,
}

/// Attachment details for a [`BgpPeerInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IspAttachment {
    /// Optional border hostname override.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Border interface name.
    #[serde(default)]
    pub interface: Option<String>,
    /// Optional 802.1Q VLAN tag.
    #[serde(default)]
    pub vlan_tag: Option<u16>,
}

/// Metadata override for a synthesized ISP node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IspNodeInfo {
    /// Autonomous System Number of the ISP.
    pub asn: u32,
    /// Optional custom node name (defaults to `isp_<asn>`).
    #[serde(default)]
    pub name: Option<String>,
    /// `"TRANSIT"` (connects to `internet`) or `"PRIVATE_BACKBONE"`.
    #[serde(default)]
    pub role: Option<String>,
    /// Optional additional IPv4 prefixes originated by this ISP.
    #[serde(default)]
    pub isp_announcements: Vec<IspAnnouncement>,
}

/// Extra prefix originated by a modeled ISP node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IspAnnouncement {
    /// IPv4 CIDR prefix announced by the ISP.
    pub prefix: String,
}

/// Inter-ISP peering between two modeled ISP ASNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IspPeeringInfo {
    /// First ISP endpoint.
    pub peer1: IspPeerEndpoint,
    /// Second ISP endpoint.
    pub peer2: IspPeerEndpoint,
}

/// Single ASN endpoint in an [`IspPeeringInfo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IspPeerEndpoint {
    /// ISP ASN.
    pub asn: u32,
}

/// Filter restricting which remote ASNs or IPs are modeled as ISPs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IspFilter {
    /// If non-empty, only remote ASNs in this list are modeled.
    #[serde(default)]
    pub only_remote_asns: Vec<u32>,
    /// If non-empty, only remote peer IPs in this list are modeled.
    #[serde(default)]
    pub only_remote_ips: Vec<String>,
}

/// Summary of synthetic nodes and links added by [`apply_isp_configuration`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IspModelingSummary {
    /// Names of synthesized ISP nodes (e.g. `isp_65500`).
    pub isp_nodes: Vec<String>,
    /// Whether an `internet` transit node was synthesized.
    pub internet_created: bool,
    /// Number of synthetic L1/eBGP links wired.
    pub links_added: usize,
}

struct DiscoveredAttachment {
    border_node: String,
    border_iface: String,
    border_ip: Ipv4Addr,
    border_prefix_len: u8,
    border_asn: u32,
    remote_ip: Ipv4Addr,
    remote_asn: u32,
}

/// Parses a `batfish/isp_config.json` string and synthesizes virtual ISP routers,
/// inter-ISP peerings, and the `internet` node into `snapshot`.
///
/// # Errors
///
/// Returns a [`serde_json::Error`] if `json_str` is not valid JSON matching
/// [`IspConfiguration`].
pub fn apply_isp_configuration_json(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<IspModelingSummary, serde_json::Error> {
    let cfg: IspConfiguration = serde_json::from_str(json_str)?;
    Ok(apply_isp_configuration(snapshot, &cfg))
}

/// Synthesizes virtual ISP routers, inter-ISP peerings, and an `internet` node
/// into `snapshot` according to `config`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn apply_isp_configuration(
    snapshot: &mut NetworkSnapshot,
    config: &IspConfiguration,
) -> IspModelingSummary {
    let mut attachments: Vec<DiscoveredAttachment> = Vec::new();
    let allowed_asns: BTreeSet<u32> = config.filter.only_remote_asns.iter().copied().collect();
    let allowed_ips: BTreeSet<String> = config.filter.only_remote_ips.iter().cloned().collect();

    // 1. Discover ISP peers via `borderInterfaces`.
    for bi in &config.border_interfaces {
        discover_border_interface_peers(
            snapshot,
            &bi.border_interface.hostname,
            &bi.border_interface.interface,
            &allowed_asns,
            &allowed_ips,
            &mut attachments,
        );
    }

    // 2. Discover ISP peers via explicit `bgpPeers`.
    for peer in &config.bgp_peers {
        if let Ok(remote_ip) = peer.peer_address.parse::<Ipv4Addr>() {
            let iface_hint = peer
                .isp_attachment
                .as_ref()
                .and_then(|a| a.interface.as_deref());
            discover_explicit_bgp_peer(
                snapshot,
                &peer.hostname,
                remote_ip,
                iface_hint,
                &allowed_asns,
                &allowed_ips,
                &mut attachments,
            );
        }
    }

    let node_info_by_asn: BTreeMap<u32, &IspNodeInfo> =
        config.isp_node_info.iter().map(|i| (i.asn, i)).collect();

    let mut isp_models: BTreeMap<u32, (String, NeutralConfig)> = BTreeMap::new();
    let mut extra_l1_edges: Vec<Layer1Edge> = Vec::new();

    for (idx, att) in attachments.iter().enumerate() {
        let isp_name = node_info_by_asn
            .get(&att.remote_asn)
            .and_then(|i| i.name.clone())
            .unwrap_or_else(|| format!("isp_{}", att.remote_asn));

        let (_, model) = isp_models.entry(att.remote_asn).or_insert_with(|| {
            let mut m = NeutralConfig::new();
            m.system.hostname = Some(isp_name.clone());
            m.routing
                .bgp_processes
                .push(BgpProcess::new(att.remote_asn));
            (isp_name.clone(), m)
        });

        let isp_iface_name = format!("To-{}-{}", att.border_node, idx);
        let mut isp_iface = NeutralInterface::new(isp_iface_name.clone());
        if let Ok(pfx) = Ipv4Prefix::new(att.remote_ip, att.border_prefix_len) {
            isp_iface.l3_mut().ipv4_addresses.push(pfx);
        }
        model.interfaces.insert(isp_iface_name.clone(), isp_iface);

        let proc = &mut model.routing.bgp_processes[0];
        if proc.router_id.is_none() {
            proc.router_id = Some(att.remote_ip);
        }
        let mut nbr = BgpNeighbor::new(IpAddr::V4(att.border_ip));
        nbr.remote_as = Some(att.border_asn);
        proc.neighbors.insert(IpAddr::V4(att.border_ip), nbr);

        extra_l1_edges.push(Layer1Edge::new(
            NodeInterface::new(att.border_node.clone(), att.border_iface.clone()),
            NodeInterface::new(isp_name, isp_iface_name),
        ));
    }

    // Apply custom announcements from `ispNodeInfo`.
    for (asn, (_, model)) in &mut isp_models {
        if let Some(info) = node_info_by_asn.get(asn) {
            for ann in &info.isp_announcements {
                if let Ok(pfx) = ann.prefix.parse::<Ipv4Prefix>() {
                    model.routing.bgp_processes[0]
                        .networks
                        .push(IpPrefix::V4(pfx));
                    model.routing.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(pfx),
                        next_hop: StaticRouteNextHop::Discard,
                        admin_distance: Some(250),
                        tag: None,
                        track_id: None,
                        as_path: Vec::new(),
                        color: None,
                        color2: None,
                        no_resolve: false,
                    });
                }
            }
        }
    }

    // 3. Wire direct `ispPeerings` between modeled ISPs.
    let mut link_octet = 0_u8;
    for peering in &config.isp_peerings {
        let asn1 = peering.peer1.asn;
        let asn2 = peering.peer2.asn;
        if !isp_models.contains_key(&asn1) || !isp_models.contains_key(&asn2) {
            continue;
        }
        let ip1 = Ipv4Addr::new(240, 253, link_octet, 0);
        let ip2 = Ipv4Addr::new(240, 253, link_octet, 1);
        link_octet = link_octet.saturating_add(1);

        let name1 = isp_models[&asn1].0.clone();
        let name2 = isp_models[&asn2].0.clone();
        let if1 = format!("To-{name2}");
        let if2 = format!("To-{name1}");

        if let Some((_, m1)) = isp_models.get_mut(&asn1) {
            wire_p2p_bgp(m1, &if1, ip1, ip2, asn2);
        }
        if let Some((_, m2)) = isp_models.get_mut(&asn2) {
            wire_p2p_bgp(m2, &if2, ip2, ip1, asn1);
        }
        extra_l1_edges.push(Layer1Edge::new(
            NodeInterface::new(name1, if1),
            NodeInterface::new(name2, if2),
        ));
    }

    // 4. Synthesize `internet` transit node for all non-PRIVATE_BACKBONE ISPs.
    let transit_asns: Vec<u32> = isp_models
        .keys()
        .copied()
        .filter(|asn| {
            node_info_by_asn
                .get(asn)
                .and_then(|i| i.role.as_deref())
                .is_none_or(|r| !r.eq_ignore_ascii_case("PRIVATE_BACKBONE"))
        })
        .collect();

    let mut internet_created = false;
    if !transit_asns.is_empty() {
        const INTERNET_ASN: u32 = 65_535;
        let mut inet = NeutralConfig::new();
        inet.system.hostname = Some("internet".to_string());
        let mut inet_bgp = BgpProcess::new(INTERNET_ASN);
        inet_bgp.router_id = Some(Ipv4Addr::new(240, 254, 254, 254));
        if let Ok(default_pfx) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) {
            inet_bgp.networks.push(IpPrefix::V4(default_pfx));
            inet.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(default_pfx),
                next_hop: StaticRouteNextHop::Discard,
                admin_distance: Some(250),
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }
        inet.routing.bgp_processes.push(inet_bgp);

        for (idx, asn) in transit_asns.iter().enumerate() {
            let octet = u8::try_from(idx % 250).unwrap_or(0);
            let inet_ip = Ipv4Addr::new(240, 254, octet, 0);
            let isp_ip = Ipv4Addr::new(240, 254, octet, 1);
            let isp_name = isp_models[asn].0.clone();
            let inet_iface = format!("To-{isp_name}");
            let isp_iface = "To-internet".to_string();

            wire_p2p_bgp(&mut inet, &inet_iface, inet_ip, isp_ip, *asn);
            if let Some((_, isp_model)) = isp_models.get_mut(asn) {
                wire_p2p_bgp(isp_model, &isp_iface, isp_ip, inet_ip, INTERNET_ASN);
            }
            extra_l1_edges.push(Layer1Edge::new(
                NodeInterface::new("internet", inet_iface),
                NodeInterface::new(isp_name, isp_iface),
            ));
        }

        snapshot.devices_mut().insert(
            "internet".to_string(),
            NeutralDeviceConfig::from_model(inet),
        );
        internet_created = true;
    }

    let mut isp_nodes = Vec::new();
    for (_, (name, model)) in isp_models {
        isp_nodes.push(name.clone());
        snapshot
            .devices_mut()
            .insert(name, NeutralDeviceConfig::from_model(model));
    }

    let links_added = extra_l1_edges.len();
    if !extra_l1_edges.is_empty() {
        let mut l1 = snapshot.raw_layer1().cloned().unwrap_or_default();
        for edge in extra_l1_edges {
            l1.add_edge(edge);
        }
        *snapshot = std::mem::take(snapshot).with_layer1(l1);
    }

    IspModelingSummary {
        isp_nodes,
        internet_created,
        links_added,
    }
}

fn wire_p2p_bgp(
    model: &mut NeutralConfig,
    iface_name: &str,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    remote_asn: u32,
) {
    let mut iface = NeutralInterface::new(iface_name);
    if let Ok(pfx) = Ipv4Prefix::new(local_ip, 31) {
        iface.l3_mut().ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(iface_name.to_string(), iface);
    if let Some(proc) = model.routing.bgp_processes.first_mut() {
        let mut nbr = BgpNeighbor::new(IpAddr::V4(remote_ip));
        nbr.remote_as = Some(remote_asn);
        proc.neighbors.insert(IpAddr::V4(remote_ip), nbr);
    }
}

fn discover_border_interface_peers(
    snapshot: &NetworkSnapshot,
    hostname: &str,
    iface_name: &str,
    allowed_asns: &BTreeSet<u32>,
    allowed_ips: &BTreeSet<String>,
    out: &mut Vec<DiscoveredAttachment>,
) {
    let Some(dev) = find_device_ci(snapshot, hostname) else {
        return;
    };
    let (actual_host, dev_cfg) = dev;
    let Some((actual_iface, iface_cfg)) = find_iface_ci(&dev_cfg.neutral, iface_name) else {
        return;
    };

    for &local_pfx in iface_cfg.ipv4_addresses() {
        for proc in &dev_cfg.neutral.routing.bgp_processes {
            for (&peer_ip, nbr) in &proc.neighbors {
                let IpAddr::V4(remote_ip) = peer_ip else {
                    continue;
                };
                if !local_pfx.contains(remote_ip) {
                    continue;
                }
                let Some(remote_asn) = nbr.remote_as else {
                    continue;
                };
                if remote_asn == proc.local_as {
                    continue;
                }
                if !allowed_asns.is_empty() && !allowed_asns.contains(&remote_asn) {
                    continue;
                }
                if !allowed_ips.is_empty() && !allowed_ips.contains(&remote_ip.to_string()) {
                    continue;
                }
                out.push(DiscoveredAttachment {
                    border_node: actual_host.clone(),
                    border_iface: actual_iface.clone(),
                    border_ip: local_pfx.addr(),
                    border_prefix_len: local_pfx.prefix_len(),
                    border_asn: proc.local_as,
                    remote_ip,
                    remote_asn,
                });
            }
        }
    }
}

fn discover_explicit_bgp_peer(
    snapshot: &NetworkSnapshot,
    hostname: &str,
    remote_ip: Ipv4Addr,
    iface_hint: Option<&str>,
    allowed_asns: &BTreeSet<u32>,
    allowed_ips: &BTreeSet<String>,
    out: &mut Vec<DiscoveredAttachment>,
) {
    let Some((actual_host, dev_cfg)) = find_device_ci(snapshot, hostname) else {
        return;
    };
    let mut found_proc_and_asn = None;
    for proc in &dev_cfg.neutral.routing.bgp_processes {
        if let Some(nbr) = proc.neighbors.get(&IpAddr::V4(remote_ip))
            && let Some(remote_asn) = nbr.remote_as
        {
            found_proc_and_asn = Some((proc.local_as, remote_asn));
            break;
        }
    }
    let Some((border_asn, remote_asn)) = found_proc_and_asn else {
        return;
    };
    if !allowed_asns.is_empty() && !allowed_asns.contains(&remote_asn) {
        return;
    }
    if !allowed_ips.is_empty() && !allowed_ips.contains(&remote_ip.to_string()) {
        return;
    }

    // Locate the border interface containing `remote_ip` (or matching `iface_hint`).
    let matched_iface = dev_cfg
        .neutral
        .interfaces
        .iter()
        .find_map(|(name, cfg)| {
            cfg.ipv4_addresses()
                .iter()
                .find(|pfx| pfx.contains(remote_ip))
                .map(|pfx| (name.clone(), pfx.addr(), pfx.prefix_len()))
        })
        .or_else(|| {
            iface_hint
                .and_then(|h| find_iface_ci(&dev_cfg.neutral, h))
                .and_then(|(name, cfg)| {
                    cfg.ipv4_addresses()
                        .first()
                        .map(|pfx| (name, pfx.addr(), pfx.prefix_len()))
                })
        });

    if let Some((border_iface, border_ip, border_prefix_len)) = matched_iface {
        out.push(DiscoveredAttachment {
            border_node: actual_host,
            border_iface,
            border_ip,
            border_prefix_len,
            border_asn,
            remote_ip,
            remote_asn,
        });
    }
}

fn find_device_ci<'a>(
    snapshot: &'a NetworkSnapshot,
    name: &str,
) -> Option<(String, &'a NeutralDeviceConfig)> {
    snapshot.devices().iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(name) {
            Some((k.clone(), v))
        } else {
            None
        }
    })
}

fn find_iface_ci<'a>(
    model: &'a NeutralConfig,
    name: &str,
) -> Option<(String, &'a NeutralInterface)> {
    model.interfaces.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(name) {
            Some((k.clone(), v))
        } else {
            None
        }
    })
}
