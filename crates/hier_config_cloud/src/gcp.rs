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

use crate::cloud_common::{
    CloudLbSpec, EbgpPeerSpec, acl_named as implied_acl_line, acl_rule, add_ebgp_peer_iface,
    add_p2p_iface as add_p2p_31, attach_host_endpoint, bgp_neighbor, build_cloud_lb_pair,
    cloud_models, define_cloud_json_loaders, exchange_peering_prefixes, flush_l1_edges,
    insert_ipv4_acl, insert_lb_pair, link_p2p_devices, link_peered_vpcs, new_cloud_router, nh_v4,
    parse_cloud_proto as parse_gcp_proto, parse_lb_proto_num, parse_port_range_token, push_l1_edge,
    push_unique_static_route, register_cloud_device, snat_overload_rule, static_route_v4_with_ad,
    upsert_default_bgp_neighbor,
};
use hier_config_ir::load_balancer::SnatMode;
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::routing::BgpProcess;
use hier_config_ir::schema::{
    AclAction, AclLine, NeutralConfig, NeutralInterface, StaticRouteNextHop,
};
use hier_config_topology::{Layer1Edge, NetworkSnapshot};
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

cloud_models! {
    "camelCase";

    /// Top-level GCP VPC networking JSON snapshot.
    #[derive(Default)]
    pub struct GcpSnapshot {
        /// GCP VPC networks.
        pub networks: Vec<GcpNetwork> = default,
        /// GCP regional subnetworks.
        pub subnetworks: Vec<GcpSubnetwork> = default,
        /// GCP VPC firewall rules.
        pub firewalls: Vec<GcpFirewallRule> = default,
        /// GCP custom VPC routes.
        pub routes: Vec<GcpRoute> = default,
        /// Top-level VPC network peerings (in addition to any inline `network.peerings`).
        pub peerings: Vec<GcpNetworkPeering> = default,
        /// GCP Cloud Routers (BGP peering & Cloud NAT).
        pub routers: Vec<GcpCloudRouter> = default,
        /// GCP Cloud VPN tunnels.
        pub vpn_tunnels: Vec<GcpVpnTunnel> = default,
        /// GCP Cloud Load Balancing forwarding rules.
        pub forwarding_rules: Vec<GcpForwardingRule> = default,
        /// Compute Engine VM instances.
        pub instances: Vec<GcpInstance> = default,
    }

    /// GCP VPC network definition.
    pub struct GcpNetwork {
        /// VPC network name (or selfLink URL).
        pub name: String,
        /// Dynamic routing mode (`"REGIONAL"` or `"GLOBAL"`).
        pub routing_mode: Option<String> = default,
        /// Inline VPC peerings (as returned by `gcloud compute networks list --format=json`).
        pub peerings: Vec<GcpNetworkPeering> = default,
    }

    /// Secondary IPv4 alias range on a [`GcpSubnetwork`] (e.g. GKE pods/services).
    pub struct GcpSecondaryIpRange {
        /// Secondary range name.
        pub range_name: String,
        /// Secondary IPv4 CIDR block.
        pub ip_cidr_range: String,
    }

    /// GCP regional subnetwork definition.
    pub struct GcpSubnetwork {
        /// Subnetwork name.
        pub name: String,
        /// Owning VPC network name or resource URL.
        pub network: String,
        /// GCP region (e.g. `"us-central1"`).
        pub region: Option<String> = default,
        /// Primary IPv4 CIDR block.
        pub ip_cidr_range: String,
        /// Optional explicit gateway IPv4 address (defaults to network address + 1).
        pub gateway_address: Option<String> = default,
        /// Optional secondary IPv4 CIDR ranges.
        pub secondary_ip_ranges: Vec<GcpSecondaryIpRange> = default,
    }

    /// Protocol and port selector inside a [`GcpFirewallRule`]'s `allowed` or `denied` list.
    pub struct GcpFirewallRuleSpec {
        /// IP protocol (`"tcp"`, `"udp"`, `"icmp"`, `"all"`, `"esp"`, `"ah"`, `"sctp"`, `"ipip"`, or number).
        #[serde(alias = "IPProtocol")]
        pub ip_protocol: String,
        /// Optional destination ports or port ranges (e.g. `["80", "443", "8000-8080"]`).
        pub ports: Vec<String> = default,
    }

    /// GCP VPC firewall rule.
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
        pub disabled: bool = default,
        /// Allowed protocol/port specs (mutually exclusive with `denied` in GCP).
        pub allowed: Vec<GcpFirewallRuleSpec> = default,
        /// Denied protocol/port specs.
        pub denied: Vec<GcpFirewallRuleSpec> = default,
        /// Source IPv4 CIDR ranges (ingress rules).
        pub source_ranges: Vec<String> = default,
        /// Destination IPv4 CIDR ranges (egress rules).
        pub destination_ranges: Vec<String> = default,
        /// Source VM network tags (resolved to matching instance `/32` IPs).
        pub source_tags: Vec<String> = default,
        /// Target VM network tags (empty = applies to all VMs in the VPC).
        pub target_tags: Vec<String> = default,
    }

    /// GCP VPC custom route.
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
        pub next_hop_gateway: Option<String> = default,
        /// Optional next-hop IPv4 address.
        pub next_hop_ip: Option<String> = default,
        /// Optional next-hop VM instance name or URL.
        pub next_hop_instance: Option<String> = default,
        /// Optional next-hop Cloud VPN tunnel name or URL.
        pub next_hop_vpn_tunnel: Option<String> = default,
        /// Optional next-hop Internal Load Balancer forwarding rule name or IP.
        pub next_hop_ilb: Option<String> = default,
        /// Optional VM instance tags to which this route applies.
        pub tags: Vec<String> = default,
    }

    /// GCP VPC Network Peering connection.
    pub struct GcpNetworkPeering {
        /// Peering name.
        pub name: String,
        /// Local VPC network name or URL (optional when nested inside [`GcpNetwork::peerings`]).
        pub network: String = default,
        /// Peer VPC network name or URL.
        pub peer_network: String,
        /// Whether custom static routes are exported to the peer VPC.
        pub export_custom_routes: bool = default,
        /// Whether custom static routes are imported from the peer VPC.
        pub import_custom_routes: bool = default,
        /// Optional peering state (`"ACTIVE"` or `"INACTIVE"`).
        pub state: Option<String> = default,
    }

    /// BGP peer session configured on a [`GcpCloudRouter`].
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
        pub prefix_len: Option<u8> = default,
        /// Optional remote device + interface name to attach an L1 edge automatically.
        pub remote_device: Option<String> = default,
        /// Optional remote interface name (used with `remote_device`).
        pub remote_interface: Option<String> = default,
    }

    /// Cloud NAT gateway configured on a [`GcpCloudRouter`].
    pub struct GcpCloudNat {
        /// Cloud NAT name.
        pub name: String,
        /// Public NAT IPv4 addresses (first IP is used for SNAT overload).
        pub nat_ips: Vec<String> = default,
        /// Optional subnetwork names covered by this Cloud NAT (empty = all subnets in VPC).
        pub subnetworks: Vec<String> = default,
    }

    /// GCP Cloud Router (dynamic BGP routing & Cloud NAT).
    pub struct GcpCloudRouter {
        /// Cloud Router name.
        pub name: String,
        /// Owning VPC network name or URL.
        pub network: String,
        /// GCP region.
        pub region: Option<String> = default,
        /// Local BGP ASN (typically `64512..=65534` or `16550` for Partner Interconnect).
        pub asn: u32,
        /// Configured BGP peers (Cloud Interconnect / HA VPN).
        pub bgp_peers: Vec<GcpBgpPeer> = default,
        /// Configured Cloud NAT gateways on this router.
        pub nats: Vec<GcpCloudNat> = default,
    }

    /// GCP Cloud VPN Tunnel.
    pub struct GcpVpnTunnel {
        /// VPN tunnel name.
        pub name: String,
        /// Owning VPC network name or URL.
        pub network: String,
        /// GCP region.
        pub region: Option<String> = default,
        /// Remote VPN gateway public IPv4 address.
        pub peer_ip: Option<String> = default,
        /// Optional peer VPC network name (for VPC-to-VPC Cloud VPN in the same snapshot).
        pub peer_network: Option<String> = default,
        /// Remote traffic selector IPv4 CIDRs reachable over this tunnel.
        pub remote_traffic_selectors: Vec<String> = default,
    }

    /// GCP Cloud Load Balancing Forwarding Rule.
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
        pub port_range: Option<String> = default,
        /// Optional list of ports (e.g. `["80", "443"]`).
        pub ports: Vec<String> = default,
        /// Backend target IPv4 addresses.
        pub backend_targets: Vec<String> = default,
        /// Optional backend target port (defaults to listener port).
        pub target_port: Option<u16> = default,
        /// Optional scheme (`"INTERNAL"`, `"EXTERNAL"`, `"INTERNAL_MANAGED"`, `"EXTERNAL_MANAGED"`).
        pub load_balancing_scheme: Option<String> = default,
    }

    /// Single network interface on a [`GcpInstance`] (matches `gcloud compute instances list`).
    pub struct GcpNetworkInterface {
        /// Optional NIC name (defaults to `"nic0"`).
        pub name: Option<String> = default,
        /// Optional VPC network name or URL.
        pub network: Option<String> = default,
        /// Subnetwork name or URL.
        pub subnetwork: String,
        /// Private IPv4 address (`networkIP` in `gcloud` JSON).
        #[serde(alias = "networkIP")]
        pub network_ip: String,
    }

    /// GCP Compute Engine VM instance endpoint.
    pub struct GcpInstance {
        /// Instance name.
        pub name: String,
        /// Optional GCP zone (e.g. `"us-central1-a"`).
        pub zone: Option<String> = default,
        /// Full `gcloud`-style network interfaces array.
        pub network_interfaces: Vec<GcpNetworkInterface> = default,
        /// Shorthand single-NIC subnetwork name or URL (used when `network_interfaces` is empty).
        pub subnetwork: Option<String> = default,
        /// Shorthand single-NIC private IPv4 address (used when `network_interfaces` is empty).
        #[serde(default, alias = "networkIP")]
        pub network_ip: Option<String>,
        /// Network tags attached to this VM (`["web"]` or `{"items": ["web"]}`).
        pub tags: GcpTags = default,
    }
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

define_cloud_json_loaders!(
    snapshot_ty = GcpSnapshot,
    parse_fn = parse_gcp_snapshot_json,
    load_fn = load_gcp_json_into_snapshot,
    load_with_source_fn = load_gcp_json_with_source_into_snapshot,
    lower_fn = lower_gcp_into_snapshot,
    format = "GCP",
    default_path = "gcp_configs/gcp.json",
    label = "a GCP"
);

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
        vpc_models.insert(name.clone(), new_cloud_router(name));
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

        let vpc = vpc_models
            .entry(vpc_name.clone())
            .or_insert_with(|| new_cloud_router(&vpc_name));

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
        let (pool, vs) = build_cloud_lb_pair(&CloudLbSpec {
            name: &fr_name,
            vip,
            vip_port,
            protocol: parse_lb_proto_num(fr.ip_protocol.as_deref()),
            backend_ips: &fr.backend_targets,
            backend_port: fr.target_port.or(vip_port).unwrap_or(80),
            health_monitor: "http",
            snat: SnatMode::Automap,
            deny_self_hairpin: false,
        });
        insert_lb_pair(vpc, pool, vs);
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
            link_peered_vpcs(
                &mut vpc_models,
                &a,
                &b,
                ip_a,
                ip_b,
                &mut peering_next_hop,
                &mut extra_l1,
            );
        }

        // Automatic subnet route exchange from b -> a (and a -> b if reciprocal).
        exchange_peering_prefixes(&mut vpc_models, &vpc_subnets, &peering_next_hop, &a, &b);
        exchange_peering_prefixes(&mut vpc_models, &vpc_subnets, &peering_next_hop, &b, &a);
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
            add_p2p_31(vpc, &vpc_iface, vpc_ip);
        }
        vpn_next_hop.insert((vpc_name.clone(), tunnel_name.clone()), peer_ip);

        if let Some(peer_vpc_raw) = &vpn.peer_network {
            let peer_vpc = short_name(peer_vpc_raw).to_string();
            let peer_iface = format!("vpn-{tunnel_name}");
            if let Some(pv) = vpc_models.get_mut(&peer_vpc) {
                add_p2p_31(pv, &peer_iface, peer_ip);
                push_l1_edge(&mut extra_l1, &vpc_name, vpc_iface, &peer_vpc, peer_iface);
            }
        } else {
            let gw_name = format!("gcp-vpn-{tunnel_name}");
            let mut gw_m = new_cloud_router(&gw_name);
            add_p2p_31(&mut gw_m, &vpc_name, peer_ip);
            register_cloud_device(snapshot, &gw_name, gw_m);
            push_l1_edge(&mut extra_l1, &vpc_name, vpc_iface, gw_name, &vpc_name);
        }

        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            for sel in &vpn.remote_traffic_selectors {
                if let Ok(pfx) = sel.parse::<Ipv4Prefix>() {
                    push_unique_static_route(vpc, pfx, nh_v4(peer_ip));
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
                    vpc.security_mut().nat_rules.push(snat_overload_rule(
                        nat.name.clone(),
                        None,
                        pub_pfx,
                        sub_opt,
                    ));
                }
            }
        }

        // Cloud Router BGP node connected to its VPC via a /31 internal interconnect.
        let mut cr_model = new_cloud_router(&router_name);
        let (vpc_ip, cr_ip) = alloc_gcp_p2p(&mut p2p_idx);
        let vpc_cr_iface = format!("cr-{router_name}");
        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            add_p2p_31(vpc, &vpc_cr_iface, vpc_ip);
        }
        add_p2p_31(&mut cr_model, &vpc_name, cr_ip);
        push_l1_edge(
            &mut extra_l1,
            &vpc_name,
            vpc_cr_iface,
            &router_name,
            &vpc_name,
        );

        // Route VPC subnets from Cloud Router back to VPC router.
        let mut bgp = BgpProcess::new(router.asn);
        bgp.router_id = Some(cr_ip);
        if let Some(subs) = vpc_subnets.get(&vpc_name) {
            for &pfx in subs {
                push_unique_static_route(&mut cr_model, pfx, nh_v4(vpc_ip));
                bgp.networks.push(IpPrefix::V4(pfx));
            }
        }

        // Configure eBGP peers on Cloud Router (for hybrid on-prem Interconnect / HA VPN).
        for peer in &router.bgp_peers {
            let iface_name = format!("bgp-{}", peer.name);
            let _ = add_ebgp_peer_iface(
                &mut cr_model,
                &mut bgp,
                &EbgpPeerSpec {
                    device_name: &router_name,
                    iface_name: &iface_name,
                    local_ip: &peer.ip_address,
                    remote_ip: &peer.peer_ip_address,
                    peer_asn: peer.peer_asn,
                    plen: peer.prefix_len.unwrap_or(30),
                    next_hop_self: false,
                    remote_device: peer.remote_device.as_deref(),
                    remote_interface: peer.remote_interface.as_deref(),
                },
                &mut extra_l1,
                |nbr| nbr.description = Some(peer.name.clone()),
            );
        }

        // Also run an internal eBGP/static handoff: VPC router learns dynamic routes
        // from Cloud Router via BGP (using a synthetic private ASN 65534 on VPC) so
        // prefixes advertised by on-prem peers automatically populate the VPC RIB!
        if !router.bgp_peers.is_empty() {
            let vpc_internal_asn = if router.asn == 65_534 { 65_533 } else { 65_534 };
            bgp.neighbors.insert(
                IpAddr::V4(vpc_ip),
                bgp_neighbor(vpc_ip, vpc_internal_asn, true),
            );
            if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
                upsert_default_bgp_neighbor(
                    vpc,
                    vpc_internal_asn,
                    vpc_ip,
                    cr_ip,
                    bgp_neighbor(cr_ip, router.asn, false),
                );
            }
        }

        cr_model.routing.bgp_processes.push(bgp);
        register_cloud_device(snapshot, router_name, cr_model);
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
            nh_v4(ip)
        } else if let Some(inst_raw) = &route.next_hop_instance
            && let Some(&ip) = instance_primary_ip.get(short_name(inst_raw))
        {
            nh_v4(ip)
        } else if let Some(vpn_raw) = &route.next_hop_vpn_tunnel
            && let Some(&ip) =
                vpn_next_hop.get(&(vpc_name.clone(), short_name(vpn_raw).to_string()))
        {
            nh_v4(ip)
        } else if let Some(ilb_raw) = &route.next_hop_ilb {
            if let Ok(ip) = ilb_raw.parse::<Ipv4Addr>() {
                nh_v4(ip)
            } else if let Some(&ip) = ilb_vip_by_name.get(short_name(ilb_raw)) {
                nh_v4(ip)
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
                    let mut igw_m = new_cloud_router(&igw_name);
                    if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
                        link_p2p_devices(
                            vpc,
                            (&vpc_name, vpc_ip),
                            &mut igw_m,
                            (&igw_name, igw_ip),
                            &mut extra_l1,
                        );
                    } else {
                        add_p2p_31(&mut igw_m, &vpc_name, igw_ip);
                        push_l1_edge(&mut extra_l1, &vpc_name, &igw_name, &igw_name, &vpc_name);
                    }
                    register_cloud_device(snapshot, igw_name, igw_m);
                    igw_ip
                });
                nh_v4(nh_ip)
            }
        } else {
            StaticRouteNextHop::Discard
        };

        if let Some(vpc) = vpc_models.get_mut(&vpc_name) {
            // Map GCP route priority (0..65535) to a monotonically increasing AD (1..=254)
            // so lower-priority routes always beat higher-priority routes on the same prefix.
            let ad = u8::try_from((route.priority / 256).clamp(1, 254)).unwrap_or(254);
            vpc.routing
                .static_routes
                .push(static_route_v4_with_ad(dest_pfx, next_hop, Some(ad)));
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
                push_unique_static_route(dst_model, pfx, nh_v4(nh_ip));
            }
        }
    }

    // Insert all VPC router devices into the snapshot.
    for (vpc_name, model) in vpc_models {
        register_cloud_device(snapshot, vpc_name, model);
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
            {
                let host_id = if idx == 0 {
                    inst_name.clone()
                } else {
                    format!("{inst_name}-{iface_name}")
                };
                attach_host_endpoint(
                    snapshot,
                    &mut extra_l1,
                    (&host_id, &iface_name),
                    (ip, *plen, *gw_ip),
                    (vpc_name, &sub_name),
                    None,
                );
            }
        }
    }

    flush_l1_edges(snapshot, extra_l1);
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

    for rules in vpc_ingress.values_mut().chain(vpc_egress.values_mut()) {
        rules.sort_by_key(|r| r.priority);
    }

    for (sub_name, (vpc_name, _, _, _)) in subnet_info {
        let Some(vpc) = vpc_models.get_mut(vpc_name) else {
            continue;
        };
        let tags_in_sub = subnet_tags.get(&(vpc_name.clone(), sub_name.clone()));

        // GCP INGRESS -> VPC router egress_ipv4_acl; GCP EGRESS -> VPC router ingress_ipv4_acl.
        for (is_egress, rules_map) in [(false, &vpc_ingress), (true, &vpc_egress)] {
            let Some(rules) = rules_map.get(vpc_name) else {
                continue;
            };
            let mut lines = Vec::new();
            for rule in rules {
                if !rule.target_tags.is_empty()
                    && !tags_in_sub
                        .is_some_and(|st| rule.target_tags.iter().any(|t| st.contains(t)))
                {
                    continue;
                }
                let target_pfxs =
                    resolve_target_tag_prefixes(vpc_name, &rule.target_tags, tag_to_ips);
                if is_egress {
                    let dst_pfxs: Vec<Option<Ipv4Prefix>> = if rule.destination_ranges.is_empty() {
                        vec![None]
                    } else {
                        rule.destination_ranges
                            .iter()
                            .filter_map(|s| s.parse::<Ipv4Prefix>().ok())
                            .map(Some)
                            .collect()
                    };
                    expand_firewall_rule_lines(rule, &target_pfxs, &dst_pfxs, &mut lines);
                } else {
                    let src_pfxs = resolve_source_prefixes(vpc_name, rule, tag_to_ips);
                    expand_firewall_rule_lines(rule, &src_pfxs, &target_pfxs, &mut lines);
                }
            }
            let (implied_name, implied_action, suffix) = if is_egress {
                ("gcp-implied-allow-egress", AclAction::Permit, "egress")
            } else {
                ("gcp-implied-deny-ingress", AclAction::Deny, "ingress")
            };
            lines.push(implied_acl_line(implied_name, 65_535, implied_action));
            let acl_name = format!("gcp-fw-{sub_name}-{suffix}");
            insert_ipv4_acl(vpc, acl_name.clone(), lines);
            if let Some(iface) = vpc.interfaces.get_mut(sub_name) {
                if is_egress {
                    iface.security_mut().ingress_ipv4_acl = Some(acl_name);
                } else {
                    iface.security_mut().egress_ipv4_acl = Some(acl_name);
                }
            }
        }
    }
}

fn push_tag_prefixes(
    vpc_name: &str,
    tags: &[String],
    tag_to_ips: &BTreeMap<(String, String), Vec<Ipv4Prefix>>,
    out: &mut Vec<Option<Ipv4Prefix>>,
) {
    for tag in tags {
        if let Some(ips) = tag_to_ips.get(&(vpc_name.to_string(), tag.clone())) {
            out.extend(ips.iter().copied().map(Some));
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
    push_tag_prefixes(vpc_name, target_tags, tag_to_ips, &mut out);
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
    let mut out: Vec<Option<Ipv4Prefix>> = rule
        .source_ranges
        .iter()
        .filter_map(|r| r.parse::<Ipv4Prefix>().ok())
        .map(Some)
        .collect();
    push_tag_prefixes(vpc_name, &rule.source_tags, tag_to_ips, &mut out);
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
        let dst_ports: Vec<_> = spec
            .ports
            .iter()
            .filter_map(|e| parse_port_range_token(e))
            .collect();
        for &src_prefix in src_pfxs {
            for &dst_prefix in dst_pfxs {
                out.push(acl_rule(
                    Some(rule.name.clone()),
                    Some(rule.priority),
                    action,
                    protocol,
                    src_prefix,
                    dst_prefix,
                    dst_ports.clone(),
                ));
            }
        }
    }
}

fn parse_forwarding_rule_port(fr: &GcpForwardingRule) -> Option<u16> {
    fr.port_range
        .as_deref()
        .and_then(|pr| pr.split('-').next().unwrap_or(pr).trim().parse().ok())
        .or_else(|| fr.ports.first().and_then(|p| p.trim().parse().ok()))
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
