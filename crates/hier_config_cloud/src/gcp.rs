//! Google Cloud Platform (GCP) VPC networking model lowering into
//! [`NeutralDeviceConfig`] & [`NetworkSnapshot`].
//!
//! Lowers GCP VPC `Networks`, `Subnetworks` (including secondary ranges),
//! `Firewalls` (priority-ordered ingress/egress allow/deny rules with CIDR and
//! network-tag scoping plus GCP's implied rules), custom `Routes` (internet
//! gateway, next-hop IP, next-hop instance, VPN tunnel, ILB, blackhole),
//! `VPC Network Peerings` (automatic subnet route exchange and optional custom
//! route export/import), `Cloud Routers` (BGP peers + Cloud NAT SNAT),
//! `Cloud VPN Tunnels`, `Forwarding Rules` (Cloud Load Balancing VIPs), and
//! Compute Engine `Instances` into vendor-neutral IR devices and
//! [`HostEndpoint`]s.
//!
//! Resource references accept either short names (e.g. `"vpc-prod"`) or full
//! `gcloud` / Compute Engine REST URLs (e.g.
//! `"projects/my-proj/global/networks/vpc-prod"`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::load_balancer::{
    LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};
use serde::{Deserialize, Serialize};

const fn default_firewall_priority() -> u32 {
    1000
}

const fn default_route_priority() -> u32 {
    1000
}

fn default_ingress_direction() -> String {
    "INGRESS".to_string()
}

/// Top-level GCP VPC networking JSON snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpSnapshot {
    /// GCP VPC networks.
    #[serde(default)]
    pub networks: Vec<GcpNetwork>,
    /// GCP regional subnetworks.
    #[serde(default)]
    pub subnetworks: Vec<GcpSubnetwork>,
    /// GCP VPC firewall rules.
    #[serde(default)]
    pub firewalls: Vec<GcpFirewallRule>,
    /// GCP custom VPC routes.
    #[serde(default)]
    pub routes: Vec<GcpRoute>,
    /// Top-level VPC network peerings (in addition to any inline `network.peerings`).
    #[serde(default)]
    pub peerings: Vec<GcpNetworkPeering>,
    /// GCP Cloud Routers (BGP peering & Cloud NAT).
    #[serde(default)]
    pub routers: Vec<GcpCloudRouter>,
    /// GCP Cloud VPN tunnels.
    #[serde(default)]
    pub vpn_tunnels: Vec<GcpVpnTunnel>,
    /// GCP Cloud Load Balancing forwarding rules.
    #[serde(default)]
    pub forwarding_rules: Vec<GcpForwardingRule>,
    /// Compute Engine VM instances.
    #[serde(default)]
    pub instances: Vec<GcpInstance>,
}

/// GCP VPC network definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpNetwork {
    /// VPC network name (or selfLink URL).
    pub name: String,
    /// Dynamic routing mode (`"REGIONAL"` or `"GLOBAL"`).
    #[serde(default)]
    pub routing_mode: Option<String>,
    /// Inline VPC peerings (as returned by `gcloud compute networks list --format=json`).
    #[serde(default)]
    pub peerings: Vec<GcpNetworkPeering>,
}

/// Secondary IPv4 alias range on a [`GcpSubnetwork`] (e.g. GKE pods/services).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpSecondaryIpRange {
    /// Secondary range name.
    pub range_name: String,
    /// Secondary IPv4 CIDR block.
    pub ip_cidr_range: String,
}

/// GCP regional subnetwork definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpSubnetwork {
    /// Subnetwork name.
    pub name: String,
    /// Owning VPC network name or resource URL.
    pub network: String,
    /// GCP region (e.g. `"us-central1"`).
    #[serde(default)]
    pub region: Option<String>,
    /// Primary IPv4 CIDR block.
    pub ip_cidr_range: String,
    /// Optional explicit gateway IPv4 address (defaults to network address + 1).
    #[serde(default)]
    pub gateway_address: Option<String>,
    /// Optional secondary IPv4 CIDR ranges.
    #[serde(default)]
    pub secondary_ip_ranges: Vec<GcpSecondaryIpRange>,
}

/// Protocol and port selector inside a [`GcpFirewallRule`]'s `allowed` or `denied` list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpFirewallRuleSpec {
    /// IP protocol (`"tcp"`, `"udp"`, `"icmp"`, `"all"`, `"esp"`, `"ah"`, `"sctp"`, `"ipip"`, or number).
    #[serde(alias = "IPProtocol")]
    pub ip_protocol: String,
    /// Optional destination ports or port ranges (e.g. `["80", "443", "8000-8080"]`).
    #[serde(default)]
    pub ports: Vec<String>,
}

/// GCP VPC firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpFirewallRule {
    /// Firewall rule name.
    pub name: String,
    /// Owning VPC network name or resource URL.
    pub network: String,
    /// Evaluation priority (`0..=65535`; lower evaluated first; defaults to `1000`).
    #[serde(default = "default_firewall_priority")]
    pub priority: u32,
    /// `"INGRESS"` or `"EGRESS"` (defaults to `"INGRESS"`).
    #[serde(default = "default_ingress_direction")]
    pub direction: String,
    /// Whether this firewall rule is disabled.
    #[serde(default)]
    pub disabled: bool,
    /// Allowed protocol/port specs (mutually exclusive with `denied` in GCP).
    #[serde(default)]
    pub allowed: Vec<GcpFirewallRuleSpec>,
    /// Denied protocol/port specs.
    #[serde(default)]
    pub denied: Vec<GcpFirewallRuleSpec>,
    /// Source IPv4 CIDR ranges (ingress rules).
    #[serde(default)]
    pub source_ranges: Vec<String>,
    /// Destination IPv4 CIDR ranges (egress rules).
    #[serde(default)]
    pub destination_ranges: Vec<String>,
    /// Source VM network tags (resolved to matching instance `/32` IPs).
    #[serde(default)]
    pub source_tags: Vec<String>,
    /// Target VM network tags (empty = applies to all VMs in the VPC).
    #[serde(default)]
    pub target_tags: Vec<String>,
}

/// GCP VPC custom route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpRoute {
    /// Route name.
    pub name: String,
    /// Owning VPC network name or resource URL.
    pub network: String,
    /// Destination IPv4 CIDR prefix.
    pub dest_range: String,
    /// Route priority (lower preferred; defaults to `1000`).
    #[serde(default = "default_route_priority")]
    pub priority: u32,
    /// Optional gateway URL or name (e.g. `"default-internet-gateway"`).
    #[serde(default)]
    pub next_hop_gateway: Option<String>,
    /// Optional next-hop IPv4 address.
    #[serde(default)]
    pub next_hop_ip: Option<String>,
    /// Optional next-hop VM instance name or URL.
    #[serde(default)]
    pub next_hop_instance: Option<String>,
    /// Optional next-hop Cloud VPN tunnel name or URL.
    #[serde(default)]
    pub next_hop_vpn_tunnel: Option<String>,
    /// Optional next-hop Internal Load Balancer forwarding rule name or IP.
    #[serde(default)]
    pub next_hop_ilb: Option<String>,
    /// Optional VM instance tags to which this route applies.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// GCP VPC Network Peering connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpNetworkPeering {
    /// Peering name.
    pub name: String,
    /// Local VPC network name or URL (optional when nested inside [`GcpNetwork::peerings`]).
    #[serde(default)]
    pub network: String,
    /// Peer VPC network name or URL.
    pub peer_network: String,
    /// Whether custom static routes are exported to the peer VPC.
    #[serde(default)]
    pub export_custom_routes: bool,
    /// Whether custom static routes are imported from the peer VPC.
    #[serde(default)]
    pub import_custom_routes: bool,
    /// Optional peering state (`"ACTIVE"` or `"INACTIVE"`).
    #[serde(default)]
    pub state: Option<String>,
}

/// BGP peer session configured on a [`GcpCloudRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpBgpPeer {
    /// BGP peer name.
    pub name: String,
    /// Local Cloud Router link-local BGP interface IPv4 address (e.g. `"169.254.1.1"`).
    pub ip_address: String,
    /// Remote on-prem / peer router BGP IPv4 address (e.g. `"169.254.1.2"`).
    pub peer_ip_address: String,
    /// Remote peer autonomous system number.
    pub peer_asn: u32,
    /// Optional interface prefix length (defaults to `30`).
    #[serde(default)]
    pub prefix_len: Option<u8>,
    /// Optional remote device + interface name to attach an L1 edge automatically.
    #[serde(default)]
    pub remote_device: Option<String>,
    /// Optional remote interface name (used with `remote_device`).
    #[serde(default)]
    pub remote_interface: Option<String>,
}

/// Cloud NAT gateway configured on a [`GcpCloudRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpCloudNat {
    /// Cloud NAT name.
    pub name: String,
    /// Public NAT IPv4 addresses (first IP is used for SNAT overload).
    #[serde(default)]
    pub nat_ips: Vec<String>,
    /// Optional subnetwork names covered by this Cloud NAT (empty = all subnets in VPC).
    #[serde(default)]
    pub subnetworks: Vec<String>,
}

/// GCP Cloud Router (dynamic BGP routing & Cloud NAT).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpCloudRouter {
    /// Cloud Router name.
    pub name: String,
    /// Owning VPC network name or URL.
    pub network: String,
    /// GCP region.
    #[serde(default)]
    pub region: Option<String>,
    /// Local BGP ASN (typically `64512..=65534` or `16550` for Partner Interconnect).
    pub asn: u32,
    /// Configured BGP peers (Cloud Interconnect / HA VPN).
    #[serde(default)]
    pub bgp_peers: Vec<GcpBgpPeer>,
    /// Configured Cloud NAT gateways on this router.
    #[serde(default)]
    pub nats: Vec<GcpCloudNat>,
}

/// GCP Cloud VPN Tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpVpnTunnel {
    /// VPN tunnel name.
    pub name: String,
    /// Owning VPC network name or URL.
    pub network: String,
    /// GCP region.
    #[serde(default)]
    pub region: Option<String>,
    /// Remote VPN gateway public IPv4 address.
    #[serde(default)]
    pub peer_ip: Option<String>,
    /// Optional peer VPC network name (for VPC-to-VPC Cloud VPN in the same snapshot).
    #[serde(default)]
    pub peer_network: Option<String>,
    /// Remote traffic selector IPv4 CIDRs reachable over this tunnel.
    #[serde(default)]
    pub remote_traffic_selectors: Vec<String>,
}

/// GCP Cloud Load Balancing Forwarding Rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpForwardingRule {
    /// Forwarding rule name.
    pub name: String,
    /// Owning VPC network name or URL.
    pub network: String,
    /// Virtual IPv4 address (`IPAddress`).
    #[serde(alias = "IPAddress")]
    pub ip_address: String,
    /// IP protocol (`"TCP"`, `"UDP"`, etc.; defaults to `"TCP"`).
    #[serde(default, alias = "IPProtocol")]
    pub ip_protocol: Option<String>,
    /// Optional port range (e.g. `"443"` or `"80-80"`).
    #[serde(default)]
    pub port_range: Option<String>,
    /// Optional list of ports (e.g. `["80", "443"]`).
    #[serde(default)]
    pub ports: Vec<String>,
    /// Backend target IPv4 addresses.
    #[serde(default)]
    pub backend_targets: Vec<String>,
    /// Optional backend target port (defaults to listener port).
    #[serde(default)]
    pub target_port: Option<u16>,
    /// Optional scheme (`"INTERNAL"`, `"EXTERNAL"`, `"INTERNAL_MANAGED"`, `"EXTERNAL_MANAGED"`).
    #[serde(default)]
    pub load_balancing_scheme: Option<String>,
}

/// Single network interface on a [`GcpInstance`] (matches `gcloud compute instances list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpNetworkInterface {
    /// Optional NIC name (defaults to `"nic0"`).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional VPC network name or URL.
    #[serde(default)]
    pub network: Option<String>,
    /// Subnetwork name or URL.
    pub subnetwork: String,
    /// Private IPv4 address (`networkIP` in `gcloud` JSON).
    #[serde(alias = "networkIP")]
    pub network_ip: String,
}

/// GCP Compute Engine VM instance tags (accepts either `["web"]` or `{"items": ["web"]}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GcpTags {
    /// Flat list of tag strings (`["web", "prod"]`).
    List(Vec<String>),
    /// `gcloud` REST object form (`{"items": ["web", "prod"]}`).
    Object {
        /// Tag strings.
        #[serde(default)]
        items: Vec<String>,
    },
    /// Empty default.
    #[default]
    Empty,
}

impl GcpTags {
    /// Returns the tag strings as a slice.
    #[must_use]
    pub const fn as_slice(&self) -> &[String] {
        match self {
            Self::List(items) | Self::Object { items } => items.as_slice(),
            Self::Empty => &[],
        }
    }
}

/// GCP Compute Engine VM instance endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpInstance {
    /// Instance name.
    pub name: String,
    /// Optional GCP zone (e.g. `"us-central1-a"`).
    #[serde(default)]
    pub zone: Option<String>,
    /// Full `gcloud`-style network interfaces array.
    #[serde(default)]
    pub network_interfaces: Vec<GcpNetworkInterface>,
    /// Shorthand single-NIC subnetwork name or URL (used when `network_interfaces` is empty).
    #[serde(default)]
    pub subnetwork: Option<String>,
    /// Shorthand single-NIC private IPv4 address (used when `network_interfaces` is empty).
    #[serde(default, alias = "networkIP")]
    pub network_ip: Option<String>,
    /// Network tags attached to this VM (`["web"]` or `{"items": ["web"]}`).
    #[serde(default)]
    pub tags: GcpTags,
}

/// Parses a GCP JSON document into a [`GcpSnapshot`].
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn parse_gcp_snapshot_json(json_str: &str) -> Result<GcpSnapshot, serde_json::Error> {
    serde_json::from_str(json_str)
}

/// Lowers a GCP JSON document directly into `snapshot`, recording a `"GCP"`
/// [`hier_config_topology::SnapshotFileParseStatus`] entry under
/// `"gcp_configs/gcp.json"`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed (after recording a
/// `"FAILED"` parse-status entry on `snapshot`).
pub fn load_gcp_json_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    load_gcp_json_with_source_into_snapshot(snapshot, "gcp_configs/gcp.json", json_str)
}

/// Lowers a GCP JSON document into `snapshot` and records a `"GCP"`
/// [`hier_config_topology::SnapshotFileParseStatus`] entry under `file_name`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed (after recording a
/// `"FAILED"` parse-status entry on `snapshot`).
pub fn load_gcp_json_with_source_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    file_name: &str,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    crate::record_cloud_parse_result(
        snapshot,
        file_name,
        "GCP",
        parse_gcp_snapshot_json(json_str),
        lower_gcp_into_snapshot,
    )
}

/// Extracts the short resource name from either a plain name or a full GCP
/// Compute Engine selfLink / resource path.
fn short_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

/// Lowers a [`GcpSnapshot`] into vendor-neutral VPC routers, Cloud Routers,
/// VPN/Internet gateways, Load Balancers, and Compute Engine [`HostEndpoint`]s
/// inside `snapshot`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn lower_gcp_into_snapshot(snapshot: &mut NetworkSnapshot, gcp: &GcpSnapshot) {
    let mut vpc_models: BTreeMap<String, NeutralConfig> = BTreeMap::new();
    // subnetwork short name -> (vpc_name, gw_ip, prefix_len, primary_prefix)
    let mut subnet_info: BTreeMap<String, (String, Ipv4Addr, u8, Ipv4Prefix)> = BTreeMap::new();
    // vpc_name -> list of subnet primary + secondary prefixes (for peering & Cloud Router BGP)
    let mut vpc_subnets: BTreeMap<String, Vec<Ipv4Prefix>> = BTreeMap::new();
    let mut extra_l1: Vec<Layer1Edge> = Vec::new();

    // 1. Networks -> VPC router models.
    for net in &gcp.networks {
        let name = short_name(&net.name).to_string();
        let mut model = NeutralConfig::new();
        model.system.hostname = Some(name.clone());
        vpc_models.insert(name, model);
    }

    // 2. Subnetworks -> SVI interfaces on owning VPC router.
    for sub in &gcp.subnetworks {
        let Ok(pfx) = sub.ip_cidr_range.parse::<Ipv4Prefix>() else {
            continue;
        };
        let sub_name = short_name(&sub.name).to_string();
        let vpc_name = short_name(&sub.network).to_string();
        let gw_ip = sub
            .gateway_address
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or_else(|| Ipv4Addr::from(u32::from(pfx.network()) + 1));
        let Ok(gw_pfx) = Ipv4Prefix::new(gw_ip, pfx.prefix_len()) else {
            continue;
        };

        let vpc = vpc_models.entry(vpc_name.clone()).or_insert_with(|| {
            let mut m = NeutralConfig::new();
            m.system.hostname = Some(vpc_name.clone());
            m
        });

        let mut iface = NeutralInterface::new(sub_name.clone());
        iface.l3_mut().ipv4_addresses.push(gw_pfx);
        vpc_subnets.entry(vpc_name.clone()).or_default().push(pfx);

        for sec in &sub.secondary_ip_ranges {
            if let Ok(sec_pfx) = sec.ip_cidr_range.parse::<Ipv4Prefix>() {
                let sec_gw = Ipv4Addr::from(u32::from(sec_pfx.network()) + 1);
                if let Ok(sec_gw_pfx) = Ipv4Prefix::new(sec_gw, sec_pfx.prefix_len()) {
                    iface.l3_mut().ipv4_addresses.push(sec_gw_pfx);
                }
                vpc_subnets
                    .entry(vpc_name.clone())
                    .or_default()
                    .push(sec_pfx);
            }
        }

        vpc.interfaces.insert(sub_name.clone(), iface);
        subnet_info.insert(sub_name, (vpc_name, gw_ip, pfx.prefix_len(), pfx));
    }

    // Index VM instances by name and network tags (used by firewall tag resolution & nextHopInstance).
    let mut instance_primary_ip: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    // (vpc_name, tag) -> list of /32 IPs of instances carrying that tag in that VPC
    let mut tag_to_ips: BTreeMap<(String, String), Vec<Ipv4Prefix>> = BTreeMap::new();
    // (vpc_name, sub_name) -> set of tags present on instances in that subnet
    let mut subnet_tags: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

    for inst in &gcp.instances {
        let inst_name = short_name(&inst.name).to_string();
        let nics = resolve_instance_nics(inst);
        for nic in &nics {
            let sub_name = short_name(&nic.subnetwork).to_string();
            let Ok(ip) = nic.network_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            instance_primary_ip.entry(inst_name.clone()).or_insert(ip);
            if let Some((vpc_name, _, _, _)) = subnet_info.get(&sub_name)
                && let Ok(host_32) = Ipv4Prefix::new(ip, 32)
            {
                for tag in inst.tags.as_slice() {
                    tag_to_ips
                        .entry((vpc_name.clone(), tag.clone()))
                        .or_default()
                        .push(host_32);
                    subnet_tags
                        .entry((vpc_name.clone(), sub_name.clone()))
                        .or_default()
                        .insert(tag.clone());
                }
            }
        }
    }

    // 3. Firewalls -> priority-ordered IPv4 ACLs attached to VPC subnetwork interfaces.
    // On a VPC router interface facing VMs:
    //   - GCP INGRESS rules (traffic destined TO VMs) -> egress_ipv4_acl on subnet interface
    //   - GCP EGRESS rules (traffic originating FROM VMs) -> ingress_ipv4_acl on subnet interface
    lower_gcp_firewalls(
        gcp,
        &mut vpc_models,
        &subnet_info,
        &tag_to_ips,
        &subnet_tags,
    );

    // 4. Cloud Load Balancing Forwarding Rules -> VirtualServer + LoadBalancerPool on owning VPC.
    let mut ilb_vip_by_name: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    for fr in &gcp.forwarding_rules {
        let vpc_name = short_name(&fr.network);
        let Ok(vip) = fr.ip_address.parse::<Ipv4Addr>() else {
            continue;
        };
        let fr_name = short_name(&fr.name).to_string();
        ilb_vip_by_name.insert(fr_name.clone(), vip);

        let Some(vpc) = vpc_models.get_mut(vpc_name) else {
            continue;
        };
        let vip_port = parse_forwarding_rule_port(fr);
        let target_port = fr.target_port.or(vip_port).unwrap_or(80);
        let proto_num = match fr
            .ip_protocol
            .as_deref()
            .unwrap_or("TCP")
            .to_ascii_lowercase()
            .as_str()
        {
            "udp" | "17" => 17,
            "icmp" | "1" => 1,
            _ => 6,
        };
        let pool_name = format!("{fr_name}-pool");
        let members: Vec<PoolMember> = fr
            .backend_targets
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .map(|ip| PoolMember {
                address: IpAddr::V4(ip),
                port: target_port,
                weight: 1,
                enabled: true,
                track_id: None,
            })
            .collect();
        vpc.services_mut().lb_pools.insert(
            pool_name.clone(),
            LoadBalancerPool {
                name: pool_name.clone(),
                algorithm: LbAlgorithm::RoundRobin,
                members,
                health_monitor: Some("http".to_string()),
            },
        );
        vpc.services_mut().virtual_servers.insert(
            fr_name.clone(),
            VirtualServer {
                name: fr_name,
                vrf: DEFAULT_VRF.to_string(),
                vip: IpAddr::V4(vip),
                vip_port,
                protocol: Some(proto_num),
                pool_name,
                snat: SnatMode::Automap,
                enabled: true,
                source_filter_acl: None,
                deny_self_hairpin: false,
                snat_pool_ips: Vec::new(),
            },
        );
    }

    // 5. P2P link allocator (uses 169.254.128.0/17 block to avoid colliding with AWS/Azure links).
    let mut p2p_idx = 0_u16;

    // 6. VPC Network Peerings -> P2P link between peered VPCs + automatic subnet route exchange.
    let mut all_peerings: Vec<GcpNetworkPeering> = gcp.peerings.clone();
    for net in &gcp.networks {
        let local_net = short_name(&net.name).to_string();
        for mut p in net.peerings.clone() {
            if p.network.is_empty() {
                p.network.clone_from(&local_net);
            }
            all_peerings.push(p);
        }
    }
    let mut peering_next_hop: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();
    let mut created_peering_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for p in &all_peerings {
        if p.state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("INACTIVE"))
        {
            continue;
        }
        let a = short_name(&p.network).to_string();
        let b = short_name(&p.peer_network).to_string();
        if a.is_empty() || b.is_empty() || a == b {
            continue;
        }
        if !vpc_models.contains_key(&a) || !vpc_models.contains_key(&b) {
            continue;
        }
        let pair_key = if a < b {
            (a.clone(), b.clone())
        } else {
            (b.clone(), a.clone())
        };
        if created_peering_pairs.insert(pair_key) {
            let (ip_a, ip_b) = alloc_gcp_p2p(&mut p2p_idx);
            let iface_a = format!("peer-{b}");
            let iface_b = format!("peer-{a}");
            if let Some(vpc_a) = vpc_models.get_mut(&a) {
                add_p2p_iface(vpc_a, &iface_a, ip_a, 31);
            }
            if let Some(vpc_b) = vpc_models.get_mut(&b) {
                add_p2p_iface(vpc_b, &iface_b, ip_b, 31);
            }
            peering_next_hop.insert((a.clone(), b.clone()), ip_b);
            peering_next_hop.insert((b.clone(), a.clone()), ip_a);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(a.clone(), iface_a),
                NodeInterface::new(b.clone(), iface_b),
            ));
        }

        // Automatic subnet route exchange from b -> a (and a -> b if reciprocal).
        if let Some(&nh_b) = peering_next_hop.get(&(a.clone(), b.clone()))
            && let Some(b_subs) = vpc_subnets.get(&b)
            && let Some(vpc_a) = vpc_models.get_mut(&a)
        {
            for &pfx in b_subs {
                push_unique_static_route(
                    vpc_a,
                    pfx,
                    StaticRouteNextHop::Ip {
                        address: IpAddr::V4(nh_b),
                    },
                );
            }
        }
        if let Some(&nh_a) = peering_next_hop.get(&(b.clone(), a.clone()))
            && let Some(a_subs) = vpc_subnets.get(&a)
            && let Some(vpc_b) = vpc_models.get_mut(&b)
        {
            for &pfx in a_subs {
                push_unique_static_route(
                    vpc_b,
                    pfx,
                    StaticRouteNextHop::Ip {
                        address: IpAddr::V4(nh_a),
                    },
                );
            }
        }
    }

    // 7. Cloud VPN Tunnels -> P2P tunnel gateway (or VPC-to-VPC link) + traffic selector routes.
    let mut vpn_next_hop: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();
    for vpn in &gcp.vpn_tunnels {
        let vpc_name = short_name(&vpn.network).to_string();
        let tunnel_name = short_name(&vpn.name).to_string();
        if !vpc_models.contains_key(&vpc_name) {
            continue;
        }
        let (vpc_ip, peer_ip) = alloc_gcp_p2p(&mut p2p_idx);
        let vpc_iface = format!("vpn-{tunnel_name}");
        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            add_p2p_iface(vpc, &vpc_iface, vpc_ip, 31);
        }
        vpn_next_hop.insert((vpc_name.clone(), tunnel_name.clone()), peer_ip);

        if let Some(peer_vpc_raw) = &vpn.peer_network {
            let peer_vpc = short_name(peer_vpc_raw).to_string();
            let peer_iface = format!("vpn-{tunnel_name}");
            if let Some(pv) = vpc_models.get_mut(&peer_vpc) {
                add_p2p_iface(pv, &peer_iface, peer_ip, 31);
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_name.clone(), vpc_iface),
                    NodeInterface::new(peer_vpc.clone(), peer_iface),
                ));
            }
        } else {
            let gw_name = format!("gcp-vpn-{tunnel_name}");
            let mut gw_m = NeutralConfig::new();
            gw_m.system.hostname = Some(gw_name.clone());
            add_p2p_iface(&mut gw_m, &vpc_name, peer_ip, 31);
            snapshot
                .devices_mut()
                .insert(gw_name.clone(), NeutralDeviceConfig::from_model(gw_m));
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(vpc_name.clone(), vpc_iface),
                NodeInterface::new(gw_name, vpc_name.clone()),
            ));
        }

        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            for sel in &vpn.remote_traffic_selectors {
                if let Ok(pfx) = sel.parse::<Ipv4Prefix>() {
                    push_unique_static_route(
                        vpc,
                        pfx,
                        StaticRouteNextHop::Ip {
                            address: IpAddr::V4(peer_ip),
                        },
                    );
                }
            }
        }
    }

    // 8. Cloud Routers -> BGP router node linked to VPC + Cloud NAT SNAT rules.
    for router in &gcp.routers {
        let vpc_name = short_name(&router.network).to_string();
        let router_name = short_name(&router.name).to_string();
        if !vpc_models.contains_key(&vpc_name) {
            continue;
        }

        // Cloud NAT -> SNAT overload rules on the owning VPC.
        for nat in &router.nats {
            if let Some(pub_ip_str) = nat.nat_ips.first()
                && let Ok(pub_ip) = pub_ip_str.parse::<Ipv4Addr>()
                && let Ok(pub_pfx) = Ipv4Prefix::new(pub_ip, 32)
                && let Some(vpc) = vpc_models.get_mut(&vpc_name)
            {
                let target_subs: Vec<Option<String>> = if nat.subnetworks.is_empty() {
                    vec![None]
                } else {
                    nat.subnetworks
                        .iter()
                        .map(|s| Some(short_name(s).to_string()))
                        .collect()
                };
                for sub_opt in target_subs {
                    vpc.security_mut().nat_rules.push(NatRule {
                        name: nat.name.clone(),
                        direction: NatDirection::Source,
                        kind: NatKind::DynamicPool,
                        match_acl: None,
                        match_prefix: None,
                        translated_prefix: Some(IpPrefix::V4(pub_pfx)),
                        ip_protocol: None,
                        match_port: None,
                        translated_port: None,
                        pool_name: None,
                        interface: sub_opt,
                        vrf: None,
                        overload: true,
                        match_route_map: None,
                        reversible: false,
                    });
                }
            }
        }

        // Cloud Router BGP node connected to its VPC via a /31 internal interconnect.
        let mut cr_model = NeutralConfig::new();
        cr_model.system.hostname = Some(router_name.clone());
        let (vpc_ip, cr_ip) = alloc_gcp_p2p(&mut p2p_idx);
        let vpc_cr_iface = format!("cr-{router_name}");
        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            add_p2p_iface(vpc, &vpc_cr_iface, vpc_ip, 31);
        }
        add_p2p_iface(&mut cr_model, &vpc_name, cr_ip, 31);
        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(vpc_name.clone(), vpc_cr_iface),
            NodeInterface::new(router_name.clone(), vpc_name.clone()),
        ));

        // Route VPC subnets from Cloud Router back to VPC router.
        let mut bgp = BgpProcess::new(router.asn);
        bgp.router_id = Some(cr_ip);
        if let Some(subs) = vpc_subnets.get(&vpc_name) {
            for &pfx in subs {
                push_unique_static_route(
                    &mut cr_model,
                    pfx,
                    StaticRouteNextHop::Ip {
                        address: IpAddr::V4(vpc_ip),
                    },
                );
                bgp.networks.push(IpPrefix::V4(pfx));
            }
        }

        // Configure eBGP peers on Cloud Router (for hybrid on-prem Interconnect / HA VPN).
        for peer in &router.bgp_peers {
            let Ok(local_ip) = peer.ip_address.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(remote_ip) = peer.peer_ip_address.parse::<Ipv4Addr>() else {
                continue;
            };
            let plen = peer.prefix_len.unwrap_or(30);
            let iface_name = format!("bgp-{}", peer.name);
            add_p2p_iface(&mut cr_model, &iface_name, local_ip, plen);

            let mut nbr = BgpNeighbor::new(IpAddr::V4(remote_ip));
            nbr.remote_as = Some(peer.peer_asn);
            nbr.description = Some(peer.name.clone());
            bgp.neighbors.insert(IpAddr::V4(remote_ip), nbr);

            if let (Some(rem_dev), Some(rem_if)) = (&peer.remote_device, &peer.remote_interface) {
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(router_name.clone(), iface_name),
                    NodeInterface::new(rem_dev.clone(), rem_if.clone()),
                ));
            }
        }

        // Also run an internal eBGP/static handoff: VPC router learns dynamic routes
        // from Cloud Router via BGP (using a synthetic private ASN 65534 on VPC) so
        // prefixes advertised by on-prem peers automatically populate the VPC RIB!
        if !router.bgp_peers.is_empty() {
            let vpc_internal_asn = if router.asn == 65_534 { 65_533 } else { 65_534 };
            let mut to_vpc_nbr = BgpNeighbor::new(IpAddr::V4(vpc_ip));
            to_vpc_nbr.remote_as = Some(vpc_internal_asn);
            to_vpc_nbr.next_hop_self = true;
            bgp.neighbors.insert(IpAddr::V4(vpc_ip), to_vpc_nbr);

            if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
                let mut to_cr_nbr = BgpNeighbor::new(IpAddr::V4(cr_ip));
                to_cr_nbr.remote_as = Some(router.asn);
                if let Some(existing) = vpc
                    .routing
                    .bgp_processes
                    .iter_mut()
                    .find(|p| p.vrf == DEFAULT_VRF)
                {
                    existing.neighbors.insert(IpAddr::V4(cr_ip), to_cr_nbr);
                } else {
                    let mut vpc_bgp = BgpProcess::new(vpc_internal_asn);
                    vpc_bgp.neighbors.insert(IpAddr::V4(cr_ip), to_cr_nbr);
                    vpc.routing.bgp_processes.push(vpc_bgp);
                }
            }
        }

        cr_model.routing.bgp_processes.push(bgp);
        snapshot
            .devices_mut()
            .insert(router_name, NeutralDeviceConfig::from_model(cr_model));
    }

    // 9. Custom VPC Static Routes (sorted by priority so lower-priority routes win).
    let mut sorted_routes: Vec<&GcpRoute> = gcp.routes.iter().collect();
    sorted_routes.sort_by_key(|r| r.priority);
    let mut igw_next_hop: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    // Track custom routes per VPC for peering custom-route export/import.
    let mut vpc_custom_routes: BTreeMap<String, Vec<Ipv4Prefix>> = BTreeMap::new();

    for route in sorted_routes {
        let vpc_name = short_name(&route.network).to_string();
        let Ok(dest_pfx) = route.dest_range.parse::<Ipv4Prefix>() else {
            continue;
        };
        if !vpc_models.contains_key(&vpc_name) {
            continue;
        }

        let next_hop = if let Some(ip_str) = &route.next_hop_ip
            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
        {
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(ip),
            }
        } else if let Some(inst_raw) = &route.next_hop_instance
            && let Some(&ip) = instance_primary_ip.get(short_name(inst_raw))
        {
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(ip),
            }
        } else if let Some(vpn_raw) = &route.next_hop_vpn_tunnel
            && let Some(&ip) =
                vpn_next_hop.get(&(vpc_name.clone(), short_name(vpn_raw).to_string()))
        {
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(ip),
            }
        } else if let Some(ilb_raw) = &route.next_hop_ilb {
            if let Ok(ip) = ilb_raw.parse::<Ipv4Addr>() {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                }
            } else if let Some(&ip) = ilb_vip_by_name.get(short_name(ilb_raw)) {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                }
            } else {
                continue;
            }
        } else if let Some(gw_raw) = &route.next_hop_gateway {
            let gw_short = short_name(gw_raw);
            if gw_short.eq_ignore_ascii_case("none")
                || gw_short.eq_ignore_ascii_case("discard")
                || gw_short.eq_ignore_ascii_case("blackhole")
            {
                StaticRouteNextHop::Discard
            } else {
                let nh_ip = *igw_next_hop.entry(vpc_name.clone()).or_insert_with(|| {
                    let igw_name = format!("gcp-igw-{vpc_name}");
                    let (vpc_ip, igw_ip) = alloc_gcp_p2p(&mut p2p_idx);
                    if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
                        add_p2p_iface(vpc, &igw_name, vpc_ip, 31);
                    }
                    let mut igw_m = NeutralConfig::new();
                    igw_m.system.hostname = Some(igw_name.clone());
                    add_p2p_iface(&mut igw_m, &vpc_name, igw_ip, 31);
                    snapshot
                        .devices_mut()
                        .insert(igw_name.clone(), NeutralDeviceConfig::from_model(igw_m));
                    extra_l1.push(Layer1Edge::new(
                        NodeInterface::new(vpc_name.clone(), igw_name.clone()),
                        NodeInterface::new(igw_name, vpc_name.clone()),
                    ));
                    igw_ip
                });
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(nh_ip),
                }
            }
        } else {
            StaticRouteNextHop::Discard
        };

        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            // Map GCP route priority (0..65535) to a monotonically increasing AD (1..=254)
            // so lower-priority routes always beat higher-priority routes on the same prefix.
            let ad = u8::try_from((route.priority / 256).clamp(1, 254)).unwrap_or(254);
            vpc.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(dest_pfx),
                next_hop,
                admin_distance: Some(ad),
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
            vpc_custom_routes
                .entry(vpc_name)
                .or_default()
                .push(dest_pfx);
        }
    }

    // 10. Custom route export/import across VPC Network Peerings (non-transitive).
    let peering_flags: BTreeMap<(String, String), (bool, bool)> = all_peerings
        .iter()
        .filter(|p| {
            !p.state
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("INACTIVE"))
        })
        .map(|p| {
            (
                (
                    short_name(&p.network).to_string(),
                    short_name(&p.peer_network).to_string(),
                ),
                (p.export_custom_routes, p.import_custom_routes),
            )
        })
        .collect();

    for ((src_vpc, dst_vpc), (src_export, _)) in &peering_flags {
        let dst_import = peering_flags
            .get(&(dst_vpc.clone(), src_vpc.clone()))
            .is_some_and(|(_, imp)| *imp);
        if *src_export
            && dst_import
            && let Some(&nh_ip) = peering_next_hop.get(&(dst_vpc.clone(), src_vpc.clone()))
            && let Some(custom_pfxs) = vpc_custom_routes.get(src_vpc)
            && let Some(dst_model) = vpc_models.get_mut(dst_vpc)
        {
            for &pfx in custom_pfxs {
                push_unique_static_route(
                    dst_model,
                    pfx,
                    StaticRouteNextHop::Ip {
                        address: IpAddr::V4(nh_ip),
                    },
                );
            }
        }
    }

    // Insert all VPC router devices into the snapshot.
    for (vpc_name, model) in vpc_models {
        snapshot
            .devices_mut()
            .insert(vpc_name, NeutralDeviceConfig::from_model(model));
    }

    // 11. Compute Engine VM Instances -> HostEndpoints wired to their Subnetwork interface.
    for inst in &gcp.instances {
        let inst_name = short_name(&inst.name).to_string();
        let nics = resolve_instance_nics(inst);
        for (idx, nic) in nics.iter().enumerate() {
            let sub_name = short_name(&nic.subnetwork).to_string();
            let iface_name = nic.name.clone().unwrap_or_else(|| format!("nic{idx}"));
            if let Some((vpc_name, gw_ip, plen, _)) = subnet_info.get(&sub_name)
                && let Ok(ip) = nic.network_ip.parse::<Ipv4Addr>()
                && let Ok(host_pfx) = Ipv4Prefix::new(ip, *plen)
            {
                let host_id = if idx == 0 {
                    inst_name.clone()
                } else {
                    format!("{inst_name}-{iface_name}")
                };
                let mut host =
                    HostEndpoint::new(host_id.clone(), iface_name.clone()).with_ipv4(host_pfx);
                host.gateway_ipv4 = Some(*gw_ip);
                *snapshot = std::mem::take(snapshot).with_host(host);
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(host_id, iface_name),
                    NodeInterface::new(vpc_name.clone(), sub_name),
                ));
            }
        }
    }

    if !extra_l1.is_empty() {
        let mut l1 = snapshot
            .raw_layer1()
            .cloned()
            .unwrap_or_else(Layer1Topology::new);
        for e in extra_l1 {
            l1.add_edge(e);
        }
        *snapshot = std::mem::take(snapshot).with_layer1(l1);
    }
}

fn resolve_instance_nics(inst: &GcpInstance) -> Vec<GcpNetworkInterface> {
    if !inst.network_interfaces.is_empty() {
        return inst.network_interfaces.clone();
    }
    if let (Some(sub), Some(ip)) = (&inst.subnetwork, &inst.network_ip) {
        return vec![GcpNetworkInterface {
            name: Some("nic0".to_string()),
            network: None,
            subnetwork: sub.clone(),
            network_ip: ip.clone(),
        }];
    }
    Vec::new()
}

#[allow(clippy::cognitive_complexity)]
fn lower_gcp_firewalls(
    gcp: &GcpSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    subnet_info: &BTreeMap<String, (String, Ipv4Addr, u8, Ipv4Prefix)>,
    tag_to_ips: &BTreeMap<(String, String), Vec<Ipv4Prefix>>,
    subnet_tags: &BTreeMap<(String, String), BTreeSet<String>>,
) {
    // Group active firewall rules by (vpc_name, is_egress).
    let mut vpc_ingress: BTreeMap<String, Vec<&GcpFirewallRule>> = BTreeMap::new();
    let mut vpc_egress: BTreeMap<String, Vec<&GcpFirewallRule>> = BTreeMap::new();

    for fw in &gcp.firewalls {
        if fw.disabled {
            continue;
        }
        let vpc_name = short_name(&fw.network).to_string();
        if fw.direction.eq_ignore_ascii_case("EGRESS") {
            vpc_egress.entry(vpc_name).or_default().push(fw);
        } else {
            vpc_ingress.entry(vpc_name).or_default().push(fw);
        }
    }

    for rules in vpc_ingress.values_mut() {
        rules.sort_by_key(|r| r.priority);
    }
    for rules in vpc_egress.values_mut() {
        rules.sort_by_key(|r| r.priority);
    }

    for (sub_name, (vpc_name, _, _, _)) in subnet_info {
        let Some(vpc) = vpc_models.get_mut(vpc_name) else {
            continue;
        };
        let tags_in_sub = subnet_tags.get(&(vpc_name.clone(), sub_name.clone()));

        // GCP INGRESS rules -> VPC router egress_ipv4_acl on subnetwork interface.
        if let Some(rules) = vpc_ingress.get(vpc_name) {
            let mut lines = Vec::new();
            for rule in rules {
                if !rule.target_tags.is_empty()
                    && !tags_in_sub
                        .is_some_and(|st| rule.target_tags.iter().any(|t| st.contains(t)))
                {
                    continue;
                }
                let target_dst_pfxs =
                    resolve_target_tag_prefixes(vpc_name, &rule.target_tags, tag_to_ips);
                let src_pfxs = resolve_source_prefixes(vpc_name, rule, tag_to_ips);
                expand_firewall_rule_lines(rule, &src_pfxs, &target_dst_pfxs, &mut lines);
            }
            // GCP implied priority-65535 deny-ingress rule.
            lines.push(implied_acl_line(
                "gcp-implied-deny-ingress",
                65_535,
                AclAction::Deny,
            ));
            let acl_name = format!("gcp-fw-{sub_name}-ingress");
            vpc.security_mut().ipv4_acls.insert(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name.clone(),
                    lines,
                },
            );
            if let Some(iface) = vpc.interfaces.get_mut(sub_name) {
                iface.security_mut().egress_ipv4_acl = Some(acl_name);
            }
        }

        // GCP EGRESS rules -> VPC router ingress_ipv4_acl on subnetwork interface.
        if let Some(rules) = vpc_egress.get(vpc_name) {
            let mut lines = Vec::new();
            for rule in rules {
                if !rule.target_tags.is_empty()
                    && !tags_in_sub
                        .is_some_and(|st| rule.target_tags.iter().any(|t| st.contains(t)))
                {
                    continue;
                }
                let src_pfxs = resolve_target_tag_prefixes(vpc_name, &rule.target_tags, tag_to_ips);
                let dst_pfxs: Vec<Option<Ipv4Prefix>> = if rule.destination_ranges.is_empty() {
                    vec![None]
                } else {
                    rule.destination_ranges
                        .iter()
                        .filter_map(|s| s.parse::<Ipv4Prefix>().ok())
                        .map(Some)
                        .collect()
                };
                expand_firewall_rule_lines(rule, &src_pfxs, &dst_pfxs, &mut lines);
            }
            // GCP implied priority-65535 allow-egress rule.
            lines.push(implied_acl_line(
                "gcp-implied-allow-egress",
                65_535,
                AclAction::Permit,
            ));
            let acl_name = format!("gcp-fw-{sub_name}-egress");
            vpc.security_mut().ipv4_acls.insert(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name.clone(),
                    lines,
                },
            );
            if let Some(iface) = vpc.interfaces.get_mut(sub_name) {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name);
            }
        }
    }
}

fn resolve_target_tag_prefixes(
    vpc_name: &str,
    target_tags: &[String],
    tag_to_ips: &BTreeMap<(String, String), Vec<Ipv4Prefix>>,
) -> Vec<Option<Ipv4Prefix>> {
    if target_tags.is_empty() {
        return vec![None];
    }
    let mut out = Vec::new();
    for tag in target_tags {
        if let Some(ips) = tag_to_ips.get(&(vpc_name.to_string(), tag.clone())) {
            for &pfx in ips {
                out.push(Some(pfx));
            }
        }
    }
    out
}

fn resolve_source_prefixes(
    vpc_name: &str,
    rule: &GcpFirewallRule,
    tag_to_ips: &BTreeMap<(String, String), Vec<Ipv4Prefix>>,
) -> Vec<Option<Ipv4Prefix>> {
    if rule.source_ranges.is_empty() && rule.source_tags.is_empty() {
        return vec![None];
    }
    let mut out = Vec::new();
    for range in &rule.source_ranges {
        if let Ok(pfx) = range.parse::<Ipv4Prefix>() {
            out.push(Some(pfx));
        }
    }
    for tag in &rule.source_tags {
        if let Some(ips) = tag_to_ips.get(&(vpc_name.to_string(), tag.clone())) {
            for &pfx in ips {
                out.push(Some(pfx));
            }
        }
    }
    out
}

fn expand_firewall_rule_lines(
    rule: &GcpFirewallRule,
    src_pfxs: &[Option<Ipv4Prefix>],
    dst_pfxs: &[Option<Ipv4Prefix>],
    out: &mut Vec<AclLine>,
) {
    let (action, specs) = if rule.denied.is_empty() {
        (AclAction::Permit, &rule.allowed)
    } else {
        (AclAction::Deny, &rule.denied)
    };
    for spec in specs {
        let protocol = parse_gcp_proto(&spec.ip_protocol);
        let dst_ports = parse_gcp_ports(&spec.ports);
        for &src_prefix in src_pfxs {
            for &dst_prefix in dst_pfxs {
                out.push(AclLine {
                    name: Some(rule.name.clone()),
                    sequence: Some(rule.priority),
                    action,
                    protocol,
                    src_prefix,
                    dst_prefix,
                    src_ports: Vec::new(),
                    dst_ports: dst_ports.clone(),
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                });
            }
        }
    }
}

fn implied_acl_line(name: &str, sequence: u32, action: AclAction) -> AclLine {
    AclLine {
        name: Some(name.to_string()),
        sequence: Some(sequence),
        action,
        protocol: IpProtocol::Any,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    }
}

fn parse_gcp_proto(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => IpProtocol::Tcp,
        "udp" | "17" => IpProtocol::Udp,
        "icmp" | "1" => IpProtocol::Icmp,
        "all" | "ip" | "-1" => IpProtocol::Any,
        other => other
            .parse::<u8>()
            .map_or(IpProtocol::Any, IpProtocol::Number),
    }
}

fn parse_gcp_ports(ports: &[String]) -> Vec<PortRange> {
    let mut out = Vec::new();
    for entry in ports {
        let trimmed = entry.trim();
        if let Some((a, b)) = trimmed.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                && let Ok(range) = PortRange::new(s, e)
            {
                out.push(range);
            }
        } else if let Ok(p) = trimmed.parse::<u16>()
            && let Ok(range) = PortRange::new(p, p)
        {
            out.push(range);
        }
    }
    out
}

fn parse_forwarding_rule_port(fr: &GcpForwardingRule) -> Option<u16> {
    if let Some(pr) = &fr.port_range {
        let first = pr.split('-').next().unwrap_or(pr).trim();
        if let Ok(p) = first.parse::<u16>() {
            return Some(p);
        }
    }
    fr.ports.first().and_then(|p| p.trim().parse::<u16>().ok())
}

const fn alloc_gcp_p2p(counter: &mut u16) -> (Ipv4Addr, Ipv4Addr) {
    let idx = *counter;
    *counter = counter.saturating_add(1);
    let third = 128_u8.saturating_add(((idx / 128) & 0x7f) as u8);
    let fourth = ((idx % 128) as u8) * 2;
    (
        Ipv4Addr::new(169, 254, third, fourth),
        Ipv4Addr::new(169, 254, third, fourth + 1),
    )
}

fn add_p2p_iface(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr, prefix_len: u8) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, prefix_len) {
        iface.l3_mut().ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

fn push_unique_static_route(
    model: &mut NeutralConfig,
    prefix: Ipv4Prefix,
    next_hop: StaticRouteNextHop,
) {
    let ip_pfx = IpPrefix::V4(prefix);
    if model
        .routing
        .static_routes
        .iter()
        .any(|r| r.vrf == DEFAULT_VRF && r.prefix == ip_pfx && r.next_hop == next_hop)
    {
        return;
    }
    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: ip_pfx,
        next_hop,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
}
