//! Azure networking model lowering (`VNets`, Subnets, NSGs, UDRs, VMs) into
//! [`NeutralDeviceConfig`] & [`NetworkSnapshot`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::load_balancer::{
    LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer,
};
use hier_config_ir::policy_fwd::{PbrEntry, PbrPolicy};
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

/// Top-level Azure JSON snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureSnapshot {
    /// Virtual Networks (`VNets`).
    #[serde(default)]
    pub vnets: Vec<AzureVnet>,
    /// Network Security Groups (NSGs).
    #[serde(default)]
    pub nsgs: Vec<AzureNsg>,
    /// User-Defined Route Tables (UDRs).
    #[serde(default)]
    pub route_tables: Vec<AzureRouteTable>,
    /// Top-level `VNet` Peerings (in addition to any inline `vnet.peerings`).
    #[serde(default)]
    pub vnet_peerings: Vec<AzureVnetPeering>,
    /// Azure Firewalls deployed as routed NVA nodes.
    #[serde(default)]
    pub firewalls: Vec<AzureFirewall>,
    /// Azure Application Gateways (L7/L4 load balancers).
    #[serde(default)]
    pub application_gateways: Vec<AzureApplicationGateway>,
    /// Azure `ExpressRoute` circuits / Virtual Network Gateways.
    #[serde(default)]
    pub express_route_circuits: Vec<AzureExpressRouteCircuit>,
    /// Virtual Machine endpoints.
    #[serde(default)]
    pub vms: Vec<AzureVm>,
}

/// Azure Virtual Network (`VNet`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureVnet {
    /// `VNet` name or resource ID.
    pub name: String,
    /// Address prefixes (CIDRs).
    #[serde(default)]
    pub address_prefixes: Vec<String>,
    /// Subnets inside this `VNet`.
    #[serde(default)]
    pub subnets: Vec<AzureSubnet>,
    /// Optional inline `VNet` peerings.
    #[serde(default)]
    pub peerings: Vec<AzureVnetPeering>,
}

/// Azure Subnet inside an [`AzureVnet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureSubnet {
    /// Subnet name.
    pub name: String,
    /// Subnet IPv4 CIDR prefix.
    pub address_prefix: String,
    /// Optional attached NSG name.
    #[serde(default)]
    pub nsg_name: Option<String>,
    /// Optional attached UDR Route Table name.
    #[serde(default)]
    pub route_table_name: Option<String>,
}

/// Single security rule inside an [`AzureNsg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureNsgRule {
    /// Rule name.
    pub name: String,
    /// Priority (100..=4096; lower evaluated first).
    pub priority: u32,
    /// `"Inbound"` or `"Outbound"`.
    pub direction: String,
    /// `"Allow"` or `"Deny"`.
    pub access: String,
    /// `"Tcp"`, `"Udp"`, `"Icmp"`, or `"*"`.
    pub protocol: String,
    /// Source CIDR or `"*"`.
    pub source_address_prefix: String,
    /// Destination CIDR or `"*"`.
    pub destination_address_prefix: String,
    /// Destination port (e.g. `"443"`, `"8000-8080"`, `"*"`).
    pub destination_port_range: String,
}

/// Azure Network Security Group (NSG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureNsg {
    /// NSG name.
    pub name: String,
    /// Ordered security rules.
    #[serde(default)]
    pub security_rules: Vec<AzureNsgRule>,
}

/// Single User-Defined Route (UDR) entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureRoute {
    /// Destination CIDR prefix.
    pub address_prefix: String,
    /// `"VirtualAppliance"`, `"Internet"`, `"None"`, or `"VnetLocal"`.
    pub next_hop_type: String,
    /// Optional NVA next-hop IPv4 address.
    #[serde(default)]
    pub next_hop_ip_address: Option<String>,
}

/// Azure UDR Route Table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureRouteTable {
    /// Route Table name.
    pub name: String,
    /// UDR entries.
    #[serde(default)]
    pub routes: Vec<AzureRoute>,
}

/// Azure Virtual Machine endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureVm {
    /// VM name.
    pub name: String,
    /// Hosting `VNet` name.
    pub vnet_name: String,
    /// Hosting Subnet name.
    pub subnet_name: String,
    /// Private IPv4 address.
    pub private_ip: String,
}

/// Azure `VNet` Peering connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureVnetPeering {
    /// Peering name.
    pub name: String,
    /// Local `VNet` name (optional when nested inside [`AzureVnet::peerings`]).
    #[serde(default)]
    pub local_vnet_name: String,
    /// Remote `VNet` name.
    pub remote_vnet_name: String,
    /// Allow forwarded traffic from outside the remote `VNet`.
    #[serde(default)]
    pub allow_forwarded_traffic: bool,
    /// Allow remote `VNet` to transit through this `VNet`'s gateway.
    #[serde(default)]
    pub allow_gateway_transit: bool,
    /// Use the remote `VNet`'s gateway for transit.
    #[serde(default)]
    pub use_remote_gateways: bool,
    /// Optional peering state (`"Connected"`, `"Disconnected"`, `"Initiated"`).
    #[serde(default)]
    pub peering_state: Option<String>,
}

/// Single policy rule inside an [`AzureFirewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureFirewallRule {
    /// Rule name.
    pub name: String,
    /// Priority (lower evaluated first).
    pub priority: u32,
    /// `"Allow"` or `"Deny"`.
    pub action: String,
    /// `"Tcp"`, `"Udp"`, `"Icmp"`, `"Any"`, or `"*"`.
    pub protocol: String,
    /// Source IPv4 CIDRs or `"*"`.
    #[serde(default)]
    pub source_addresses: Vec<String>,
    /// Destination IPv4 CIDRs or `"*"`.
    #[serde(default)]
    pub destination_addresses: Vec<String>,
    /// Destination ports or ranges (e.g. `["443"]`, `["8000-8080"]`, `["*"]`).
    #[serde(default)]
    pub destination_ports: Vec<String>,
}

/// Azure Firewall deployed in a `VNet`'s `AzureFirewallSubnet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureFirewall {
    /// Firewall name.
    pub name: String,
    /// Owning `VNet` name.
    pub vnet_name: String,
    /// Hosting subnet name (typically `"AzureFirewallSubnet"`).
    pub subnet_name: String,
    /// Private IPv4 address of the firewall.
    pub private_ip: String,
    /// Ordered firewall policy rules.
    #[serde(default)]
    pub rules: Vec<AzureFirewallRule>,
}

/// Azure Application Gateway (VIP + backend pool).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureApplicationGateway {
    /// Application Gateway name.
    pub name: String,
    /// Owning `VNet` name.
    pub vnet_name: String,
    /// Frontend Virtual IPv4 address.
    pub frontend_ip: String,
    /// Frontend listener port.
    pub frontend_port: u16,
    /// Protocol (`"Http"`, `"Https"`, `"Tcp"`, `"Udp"`).
    #[serde(default)]
    pub protocol: String,
    /// Backend pool target IPv4 addresses.
    #[serde(default)]
    pub backend_ips: Vec<String>,
    /// Backend target port.
    pub backend_port: u16,
}

const fn default_azure_gateway_asn() -> u32 {
    65_515
}

const fn default_azure_er_prefix_len() -> u8 {
    30
}

/// Azure `ExpressRoute` Circuit and associated Virtual Network Gateway eBGP peering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureExpressRouteCircuit {
    /// `ExpressRoute` circuit name (lowered gateway node is `er-gw-<name>`).
    pub name: String,
    /// Owning Azure `VNet` name.
    pub vnet_name: String,
    /// Azure Virtual Network Gateway BGP ASN (defaults to `65515`).
    #[serde(default = "default_azure_gateway_asn")]
    pub gateway_asn: u32,
    /// Local `ExpressRoute` gateway BGP interface IPv4 address.
    pub local_ip: String,
    /// Remote on-prem router BGP IPv4 address.
    pub peer_ip: String,
    /// Remote on-prem peer BGP ASN.
    pub peer_asn: u32,
    /// BGP interface IPv4 prefix length (defaults to `30`).
    #[serde(default = "default_azure_er_prefix_len")]
    pub prefix_len: u8,
    /// Optional remote on-prem device name for automatic L1 wiring.
    #[serde(default)]
    pub remote_device: Option<String>,
    /// Optional remote on-prem interface name for automatic L1 wiring.
    #[serde(default)]
    pub remote_interface: Option<String>,
}

/// Parses an Azure JSON document into an [`AzureSnapshot`].
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn parse_azure_snapshot_json(json_str: &str) -> Result<AzureSnapshot, serde_json::Error> {
    serde_json::from_str(json_str)
}

/// Lowers an Azure JSON document directly into `snapshot`, recording a
/// `"AZURE"` [`hier_config_topology::SnapshotFileParseStatus`] entry under
/// `"azure_configs/azure.json"`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed (after recording a
/// `"FAILED"` parse-status entry on `snapshot`).
pub fn load_azure_json_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    load_azure_json_with_source_into_snapshot(snapshot, "azure_configs/azure.json", json_str)
}

/// Lowers an Azure JSON document into `snapshot` and records a `"AZURE"`
/// [`hier_config_topology::SnapshotFileParseStatus`] entry under `file_name`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed (after recording a
/// `"FAILED"` parse-status entry on `snapshot`).
pub fn load_azure_json_with_source_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    file_name: &str,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    crate::record_cloud_parse_result(
        snapshot,
        file_name,
        "AZURE",
        parse_azure_snapshot_json(json_str),
        lower_azure_into_snapshot,
    )
}

/// Lowers an [`AzureSnapshot`] into vendor-neutral `VNet` routers, Azure Firewalls,
/// Application Gateways, and VM [`HostEndpoint`]s inside `snapshot`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn lower_azure_into_snapshot(snapshot: &mut NetworkSnapshot, az: &AzureSnapshot) {
    let nsg_by_name: BTreeMap<&str, &AzureNsg> =
        az.nsgs.iter().map(|n| (n.name.as_str(), n)).collect();
    let rt_by_name: BTreeMap<&str, &AzureRouteTable> = az
        .route_tables
        .iter()
        .map(|r| (r.name.as_str(), r))
        .collect();

    let mut vnet_models: BTreeMap<String, NeutralConfig> = BTreeMap::new();
    let mut vnet_prefixes: BTreeMap<String, Vec<Ipv4Prefix>> = BTreeMap::new();
    let mut subnet_gw: BTreeMap<(String, String), (Ipv4Addr, u8)> = BTreeMap::new();
    let mut extra_l1: Vec<Layer1Edge> = Vec::new();
    let mut p2p_idx = 0_u8;

    // 1. VNets, Subnets, and NSGs.
    for vnet in &az.vnets {
        let mut model = NeutralConfig::new();
        model.system.hostname = Some(vnet.name.clone());

        let mut prefixes: Vec<Ipv4Prefix> = vnet
            .address_prefixes
            .iter()
            .filter_map(|p| p.parse::<Ipv4Prefix>().ok())
            .collect();

        for sub in &vnet.subnets {
            let Ok(pfx) = sub.address_prefix.parse::<Ipv4Prefix>() else {
                continue;
            };
            if vnet.address_prefixes.is_empty() {
                prefixes.push(pfx);
            }
            let gw_ip = Ipv4Addr::from(u32::from(pfx.network()) + 1);
            let Ok(gw_pfx) = Ipv4Prefix::new(gw_ip, pfx.prefix_len()) else {
                continue;
            };
            let mut iface = NeutralInterface::new(sub.name.clone());
            iface.l3_mut().ipv4_addresses.push(gw_pfx);

            if let Some(nsg_name) = &sub.nsg_name
                && let Some(nsg) = nsg_by_name.get(nsg_name.as_str())
            {
                let (in_acl, out_acl) = lower_nsg(nsg);
                if !in_acl.lines.is_empty() {
                    iface.security_mut().ingress_ipv4_acl = Some(in_acl.name.clone());
                    model
                        .security_mut()
                        .ipv4_acls
                        .insert(in_acl.name.clone(), in_acl);
                }
                if !out_acl.lines.is_empty() {
                    iface.security_mut().egress_ipv4_acl = Some(out_acl.name.clone());
                    model
                        .security_mut()
                        .ipv4_acls
                        .insert(out_acl.name.clone(), out_acl);
                }
            }

            model.interfaces.insert(sub.name.clone(), iface);
            subnet_gw.insert(
                (vnet.name.clone(), sub.name.clone()),
                (gw_ip, pfx.prefix_len()),
            );
        }

        vnet_prefixes.insert(vnet.name.clone(), prefixes);
        vnet_models.insert(vnet.name.clone(), model);
    }

    // 2. VNet Peerings -> deduplicated /31 P2P links + non-transitive prefix exchange
    // (with optional gateway transit when allowGatewayTransit + useRemoteGateways are paired).
    let peering_next_hop = lower_azure_vnet_peerings(
        az,
        &mut vnet_models,
        &vnet_prefixes,
        &mut p2p_idx,
        &mut extra_l1,
    );

    // 3. Azure Firewalls -> routed NVA nodes attached to their hosting subnet.
    let mut fw_models: BTreeMap<String, NeutralConfig> = BTreeMap::new();
    // private_ip -> (fw_name, fw_vnet, fw_subnet, acl_name)
    let mut fw_by_ip: BTreeMap<Ipv4Addr, (String, String, String, Option<String>)> =
        BTreeMap::new();
    for fw in &az.firewalls {
        let Some(&(gw_ip, plen)) = subnet_gw.get(&(fw.vnet_name.clone(), fw.subnet_name.clone()))
        else {
            continue;
        };
        let Ok(priv_ip) = fw.private_ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(fw_pfx) = Ipv4Prefix::new(priv_ip, plen) else {
            continue;
        };

        let mut fw_m = NeutralConfig::new();
        fw_m.system.hostname = Some(fw.name.clone());

        let policy_acl = lower_azure_firewall_acl(fw);
        let acl_name_opt = if policy_acl.lines.is_empty() {
            None
        } else {
            let name = policy_acl.name.clone();
            fw_m.security_mut()
                .ipv4_acls
                .insert(name.clone(), policy_acl);
            Some(name)
        };

        let mut iface = NeutralInterface::new(fw.subnet_name.clone());
        iface.l3_mut().ipv4_addresses.push(fw_pfx);
        iface
            .security_mut()
            .ingress_ipv4_acl
            .clone_from(&acl_name_opt);
        fw_m.interfaces.insert(fw.subnet_name.clone(), iface);

        if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
            fw_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(default_pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(gw_ip),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }

        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(fw.name.clone(), fw.subnet_name.clone()),
            NodeInterface::new(fw.vnet_name.clone(), fw.subnet_name.clone()),
        ));
        fw_by_ip.insert(
            priv_ip,
            (
                fw.name.clone(),
                fw.vnet_name.clone(),
                fw.subnet_name.clone(),
                acl_name_opt,
            ),
        );
        fw_models.insert(fw.name.clone(), fw_m);
    }

    // 4. UDR Route Tables -> StaticRoutes on owning VNet (with NVA steering to Azure Firewalls).
    let mut spoke_fw_nh: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();
    for vnet in &az.vnets {
        for sub in &vnet.subnets {
            let Some(rt_name) = &sub.route_table_name else {
                continue;
            };
            let Some(rt) = rt_by_name.get(rt_name.as_str()) else {
                continue;
            };

            let mut same_vnet_pbr_entries: Vec<PbrEntry> = Vec::new();
            for (idx, r) in rt.routes.iter().enumerate() {
                let Ok(dst) = r.address_prefix.parse::<Ipv4Prefix>() else {
                    continue;
                };
                if r.next_hop_type.eq_ignore_ascii_case("VirtualAppliance")
                    && let Some(ip_s) = &r.next_hop_ip_address
                    && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                    && let Some((_, fw_vnet, fw_sub, _)) = fw_by_ip.get(&ip)
                    && *fw_vnet == vnet.name
                    && *fw_sub != sub.name
                {
                    if let Some(model) = vnet_models.get_mut(&vnet.name) {
                        let acl_name = format!("pbr-udr-{}-{}-{idx}", vnet.name, sub.name);
                        model.security_mut().ipv4_acls.insert(
                            acl_name.clone(),
                            IpAccessList {
                                name: acl_name.clone(),
                                lines: vec![AclLine {
                                    name: None,
                                    sequence: Some(10),
                                    action: AclAction::Permit,
                                    protocol: IpProtocol::Any,
                                    src_prefix: None,
                                    dst_prefix: Some(dst),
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
                                }],
                            },
                        );
                        let seq = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                        same_vnet_pbr_entries.push(PbrEntry {
                            sequence: Some(seq.saturating_mul(10)),
                            match_acl: Some(acl_name),
                            set_next_hop: Some(IpAddr::V4(ip)),
                            set_next_vrf: None,
                            drop: false,
                        });
                    }
                    continue;
                }

                let next_hop = if r.next_hop_type.eq_ignore_ascii_case("None") {
                    StaticRouteNextHop::Discard
                } else if let Some(ip_s) = &r.next_hop_ip_address
                    && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                {
                    if r.next_hop_type.eq_ignore_ascii_case("VirtualAppliance")
                        && let Some((fw_name, fw_vnet, _fw_sub, acl_opt)) = fw_by_ip.get(&ip)
                        && *fw_vnet != vnet.name
                        && peering_next_hop.contains_key(&(vnet.name.clone(), fw_vnet.clone()))
                    {
                        // Cross-VNet UDR steering from a peered spoke directly into hub Azure Firewall.
                        let fw_peer_ip = *spoke_fw_nh
                            .entry((vnet.name.clone(), fw_name.clone()))
                            .or_insert_with(|| {
                                let (spoke_ip, fw_ip) = alloc_azure_p2p(&mut p2p_idx);
                                let spoke_iface = format!("fw-{fw_name}");
                                let fw_iface = format!("from-{}", vnet.name);
                                if let Some(spoke_m) = vnet_models.get_mut(&vnet.name) {
                                    add_azure_p2p_iface(spoke_m, &spoke_iface, spoke_ip);
                                }
                                if let Some(fw_m) = fw_models.get_mut(fw_name) {
                                    add_azure_p2p_iface(fw_m, &fw_iface, fw_ip);
                                    if let Some(iface) = fw_m.interfaces.get_mut(&fw_iface) {
                                        iface.security_mut().ingress_ipv4_acl.clone_from(acl_opt);
                                    }
                                }
                                extra_l1.push(Layer1Edge::new(
                                    NodeInterface::new(vnet.name.clone(), spoke_iface),
                                    NodeInterface::new(fw_name.clone(), fw_iface),
                                ));
                                fw_ip
                            });
                        StaticRouteNextHop::Ip {
                            address: IpAddr::V4(fw_peer_ip),
                        }
                    } else {
                        StaticRouteNextHop::Ip {
                            address: IpAddr::V4(ip),
                        }
                    }
                } else {
                    continue;
                };

                if let Some(model) = vnet_models.get_mut(&vnet.name) {
                    model.routing.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(dst),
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
            }

            if !same_vnet_pbr_entries.is_empty()
                && let Some(model) = vnet_models.get_mut(&vnet.name)
            {
                let pbr_name = format!("pbr-udr-{}-{}", vnet.name, sub.name);
                model.overlays_mut().pbr_policies.insert(
                    pbr_name.clone(),
                    PbrPolicy {
                        name: pbr_name.clone(),
                        entries: same_vnet_pbr_entries,
                    },
                );
                if let Some(iface) = model.interfaces.get_mut(&sub.name) {
                    iface.security_mut().pbr_policy = Some(pbr_name);
                }
            }
        }
    }

    // 5. Azure Application Gateways -> VirtualServer + LoadBalancerPool on owning VNet.
    for appgw in &az.application_gateways {
        let Some(vnet) = vnet_models.get_mut(&appgw.vnet_name) else {
            continue;
        };
        let Ok(vip) = appgw.frontend_ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let proto_num = match appgw.protocol.trim().to_ascii_lowercase().as_str() {
            "udp" | "17" => 17,
            "icmp" | "1" => 1,
            _ => 6,
        };
        let pool_name = format!("{}-pool", appgw.name);
        let members: Vec<PoolMember> = appgw
            .backend_ips
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .map(|ip| PoolMember {
                address: IpAddr::V4(ip),
                port: appgw.backend_port,
                weight: 1,
                enabled: true,
                track_id: None,
            })
            .collect();
        vnet.services_mut().lb_pools.insert(
            pool_name.clone(),
            LoadBalancerPool {
                name: pool_name.clone(),
                algorithm: LbAlgorithm::RoundRobin,
                members,
                health_monitor: Some("http".to_string()),
            },
        );
        vnet.services_mut().virtual_servers.insert(
            appgw.name.clone(),
            VirtualServer {
                name: appgw.name.clone(),
                vrf: DEFAULT_VRF.to_string(),
                vip: IpAddr::V4(vip),
                vip_port: Some(appgw.frontend_port),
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

    // 6. Azure ExpressRoute Circuits -> BGP-speaking Virtual Network Gateway nodes (er-gw-<name>).
    lower_azure_express_route_circuits(
        snapshot,
        az,
        &mut vnet_models,
        &vnet_prefixes,
        &mut p2p_idx,
        &mut extra_l1,
    );

    for (name, model) in vnet_models {
        snapshot
            .devices_mut()
            .insert(name, NeutralDeviceConfig::from_model(model));
    }
    for (name, model) in fw_models {
        snapshot
            .devices_mut()
            .insert(name, NeutralDeviceConfig::from_model(model));
    }

    for vm in &az.vms {
        if let Some(&(gw_ip, plen)) = subnet_gw.get(&(vm.vnet_name.clone(), vm.subnet_name.clone()))
            && let Ok(ip) = vm.private_ip.parse::<Ipv4Addr>()
            && let Ok(host_pfx) = Ipv4Prefix::new(ip, plen)
        {
            let mut host = HostEndpoint::new(vm.name.clone(), "eth0").with_ipv4(host_pfx);
            host.gateway_ipv4 = Some(gw_ip);
            *snapshot = std::mem::take(snapshot).with_host(host);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(vm.name.clone(), "eth0"),
                NodeInterface::new(vm.vnet_name.clone(), vm.subnet_name.clone()),
            ));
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

const fn alloc_azure_p2p(counter: &mut u8) -> (Ipv4Addr, Ipv4Addr) {
    let idx = *counter;
    *counter = counter.saturating_add(1);
    (
        Ipv4Addr::new(169, 254, 64_u8.saturating_add(idx), 0),
        Ipv4Addr::new(169, 254, 64_u8.saturating_add(idx), 1),
    )
}

fn add_azure_p2p_iface(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr) {
    add_azure_p2p_iface_with_plen(model, name, ip, 31);
}

fn add_azure_p2p_iface_with_plen(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr, plen: u8) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, plen) {
        iface.l3_mut().ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

fn lower_azure_express_route_circuits(
    snapshot: &mut NetworkSnapshot,
    az: &AzureSnapshot,
    vnet_models: &mut BTreeMap<String, NeutralConfig>,
    vnet_prefixes: &BTreeMap<String, Vec<Ipv4Prefix>>,
    p2p_idx: &mut u8,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for circuit in &az.express_route_circuits {
        if !vnet_models.contains_key(&circuit.vnet_name) {
            continue;
        }
        let Ok(local_ip) = circuit.local_ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(peer_ip) = circuit.peer_ip.parse::<Ipv4Addr>() else {
            continue;
        };

        let gw_name = format!("er-gw-{}", circuit.name);
        let mut gw_m = NeutralConfig::new();
        gw_m.system.hostname = Some(gw_name.clone());

        let mut bgp = BgpProcess::new(circuit.gateway_asn);
        let default_vnet_asn = if circuit.gateway_asn == 65_534 {
            65_533
        } else {
            65_534
        };

        let (vnet_ip, gw_ip) = alloc_azure_p2p(p2p_idx);
        add_azure_p2p_iface(&mut gw_m, &circuit.vnet_name, gw_ip);
        bgp.router_id = Some(gw_ip);

        if let Some(vnet) = vnet_models.get_mut(&circuit.vnet_name) {
            add_azure_p2p_iface(vnet, &gw_name, vnet_ip);

            let effective_vnet_asn = vnet
                .routing
                .bgp_processes
                .iter()
                .find(|p| p.vrf == DEFAULT_VRF)
                .map_or(default_vnet_asn, |p| p.local_as);

            if let Some(prefixes) = vnet_prefixes.get(&circuit.vnet_name) {
                for &v_pfx in prefixes {
                    push_unique_azure_route(
                        &mut gw_m,
                        v_pfx,
                        StaticRouteNextHop::Ip {
                            address: IpAddr::V4(vnet_ip),
                        },
                    );
                    bgp.networks.push(IpPrefix::V4(v_pfx));
                }
            }

            // Internal eBGP handoff so dynamically learned on-prem BGP routes populate the VNet RIB.
            let mut to_vnet_nbr = BgpNeighbor::new(IpAddr::V4(vnet_ip));
            to_vnet_nbr.remote_as = Some(effective_vnet_asn);
            to_vnet_nbr.next_hop_self = true;
            bgp.neighbors.insert(IpAddr::V4(vnet_ip), to_vnet_nbr);

            let mut to_gw_nbr = BgpNeighbor::new(IpAddr::V4(gw_ip));
            to_gw_nbr.remote_as = Some(circuit.gateway_asn);
            if let Some(existing) = vnet
                .routing
                .bgp_processes
                .iter_mut()
                .find(|p| p.vrf == DEFAULT_VRF)
            {
                existing.neighbors.insert(IpAddr::V4(gw_ip), to_gw_nbr);
            } else {
                let mut vnet_bgp = BgpProcess::new(effective_vnet_asn);
                vnet_bgp.router_id = Some(vnet_ip);
                vnet_bgp.neighbors.insert(IpAddr::V4(gw_ip), to_gw_nbr);
                vnet.routing.bgp_processes.push(vnet_bgp);
            }

            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(circuit.vnet_name.clone(), gw_name.clone()),
                NodeInterface::new(gw_name.clone(), circuit.vnet_name.clone()),
            ));
        }

        // On-prem ExpressRoute eBGP peering interface & neighbor.
        let peer_iface = "er-peer".to_string();
        add_azure_p2p_iface_with_plen(&mut gw_m, &peer_iface, local_ip, circuit.prefix_len);

        let mut onprem_nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
        onprem_nbr.remote_as = Some(circuit.peer_asn);
        bgp.neighbors.insert(IpAddr::V4(peer_ip), onprem_nbr);

        if let (Some(rem_dev), Some(rem_if)) = (&circuit.remote_device, &circuit.remote_interface) {
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(gw_name.clone(), peer_iface),
                NodeInterface::new(rem_dev.clone(), rem_if.clone()),
            ));
        }

        gw_m.routing.bgp_processes.push(bgp);
        snapshot
            .devices_mut()
            .insert(gw_name, NeutralDeviceConfig::from_model(gw_m));
    }
}

fn push_unique_azure_route(
    model: &mut NeutralConfig,
    pfx: Ipv4Prefix,
    next_hop: StaticRouteNextHop,
) {
    let target = IpPrefix::V4(pfx);
    if !model
        .routing
        .static_routes
        .iter()
        .any(|r| r.vrf == DEFAULT_VRF && r.prefix == target && r.next_hop == next_hop)
    {
        model.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: target,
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
}

fn lower_azure_vnet_peerings(
    az: &AzureSnapshot,
    vnet_models: &mut BTreeMap<String, NeutralConfig>,
    vnet_prefixes: &BTreeMap<String, Vec<Ipv4Prefix>>,
    p2p_idx: &mut u8,
    extra_l1: &mut Vec<Layer1Edge>,
) -> BTreeMap<(String, String), Ipv4Addr> {
    let mut all_peerings: Vec<AzureVnetPeering> = az.vnet_peerings.clone();
    for vnet in &az.vnets {
        for mut p in vnet.peerings.clone() {
            if p.local_vnet_name.is_empty() {
                p.local_vnet_name.clone_from(&vnet.name);
            }
            all_peerings.push(p);
        }
    }

    let mut peering_next_hop: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();
    let mut created_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut active_peerings: Vec<AzureVnetPeering> = Vec::new();

    for p in all_peerings {
        if p.peering_state.as_deref().is_some_and(|s| {
            s.eq_ignore_ascii_case("Disconnected") || s.eq_ignore_ascii_case("Inactive")
        }) {
            continue;
        }
        let a = p.local_vnet_name.clone();
        let b = p.remote_vnet_name.clone();
        if a.is_empty() || b.is_empty() || a == b {
            continue;
        }
        if !vnet_models.contains_key(&a) || !vnet_models.contains_key(&b) {
            continue;
        }

        let pair_key = if a < b {
            (a.clone(), b.clone())
        } else {
            (b.clone(), a.clone())
        };
        if created_pairs.insert(pair_key) {
            let (ip_a, ip_b) = alloc_azure_p2p(p2p_idx);
            let iface_a = format!("peer-{b}");
            let iface_b = format!("peer-{a}");
            if let Some(vnet_a) = vnet_models.get_mut(&a) {
                add_azure_p2p_iface(vnet_a, &iface_a, ip_a);
            }
            if let Some(vnet_b) = vnet_models.get_mut(&b) {
                add_azure_p2p_iface(vnet_b, &iface_b, ip_b);
            }
            peering_next_hop.insert((a.clone(), b.clone()), ip_b);
            peering_next_hop.insert((b.clone(), a.clone()), ip_a);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(a.clone(), iface_a),
                NodeInterface::new(b.clone(), iface_b),
            ));
        }

        // Direct (non-transitive) address-prefix exchange between peered VNets.
        exchange_peering_prefixes(vnet_models, vnet_prefixes, &peering_next_hop, &a, &b);
        exchange_peering_prefixes(vnet_models, vnet_prefixes, &peering_next_hop, &b, &a);

        active_peerings.push(p);
    }

    apply_azure_gateway_transit(
        &active_peerings,
        &peering_next_hop,
        vnet_models,
        vnet_prefixes,
    );

    peering_next_hop
}

fn exchange_peering_prefixes(
    vnet_models: &mut BTreeMap<String, NeutralConfig>,
    vnet_prefixes: &BTreeMap<String, Vec<Ipv4Prefix>>,
    peering_next_hop: &BTreeMap<(String, String), Ipv4Addr>,
    local_vnet: &str,
    remote_vnet: &str,
) {
    if let Some(&nh) = peering_next_hop.get(&(local_vnet.to_string(), remote_vnet.to_string()))
        && let Some(remote_pfxs) = vnet_prefixes.get(remote_vnet)
        && let Some(local_m) = vnet_models.get_mut(local_vnet)
    {
        for &pfx in remote_pfxs {
            push_unique_azure_route(
                local_m,
                pfx,
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(nh),
                },
            );
        }
    }
}

fn apply_azure_gateway_transit(
    active_peerings: &[AzureVnetPeering],
    peering_next_hop: &BTreeMap<(String, String), Ipv4Addr>,
    vnet_models: &mut BTreeMap<String, NeutralConfig>,
    vnet_prefixes: &BTreeMap<String, Vec<Ipv4Prefix>>,
) {
    // Optional gateway transit: if (a -> b) sets useRemoteGateways and (b -> a) sets
    // allowGatewayTransit, propagate b's other peered VNet prefixes to a via b.
    for p in active_peerings {
        if !p.use_remote_gateways {
            continue;
        }
        let hub_allows = active_peerings.iter().any(|rev| {
            rev.local_vnet_name == p.remote_vnet_name
                && rev.remote_vnet_name == p.local_vnet_name
                && rev.allow_gateway_transit
        });
        if !hub_allows {
            continue;
        }
        let Some(&nh_hub) =
            peering_next_hop.get(&(p.local_vnet_name.clone(), p.remote_vnet_name.clone()))
        else {
            continue;
        };
        let other_hub_peers: Vec<String> = peering_next_hop
            .keys()
            .filter(|(src, dst)| *src == p.remote_vnet_name && *dst != p.local_vnet_name)
            .map(|(_, dst)| dst.clone())
            .collect();
        if let Some(local_m) = vnet_models.get_mut(&p.local_vnet_name) {
            for other in other_hub_peers {
                if let Some(other_pfxs) = vnet_prefixes.get(&other) {
                    for &pfx in other_pfxs {
                        push_unique_azure_route(
                            local_m,
                            pfx,
                            StaticRouteNextHop::Ip {
                                address: IpAddr::V4(nh_hub),
                            },
                        );
                    }
                }
            }
        }
    }
}

fn lower_azure_firewall_acl(fw: &AzureFirewall) -> IpAccessList {
    let mut rules: Vec<&AzureFirewallRule> = fw.rules.iter().collect();
    rules.sort_by_key(|r| r.priority);

    let mut lines = Vec::new();
    for rule in rules {
        let action = match rule.action.trim().to_ascii_lowercase().as_str() {
            "allow" | "permit" => AclAction::Permit,
            _ => AclAction::Deny,
        };
        let protocol = match rule.protocol.trim().to_ascii_lowercase().as_str() {
            "tcp" => IpProtocol::Tcp,
            "udp" => IpProtocol::Udp,
            "icmp" => IpProtocol::Icmp,
            _ => IpProtocol::Any,
        };
        let mut dst_ports = Vec::new();
        for port_spec in &rule.destination_ports {
            let trimmed = port_spec.trim();
            if trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
                dst_ports.clear();
                break;
            }
            if let Some((a, b)) = trimmed.split_once('-') {
                if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>())
                    && let Ok(range) = PortRange::new(s, e)
                {
                    dst_ports.push(range);
                }
            } else if let Ok(p) = trimmed.parse::<u16>()
                && let Ok(range) = PortRange::new(p, p)
            {
                dst_ports.push(range);
            }
        }

        let srcs: Vec<Option<Ipv4Prefix>> = if rule.source_addresses.is_empty() {
            vec![None]
        } else {
            rule.source_addresses
                .iter()
                .map(|s| {
                    let t = s.trim();
                    if t == "*" || t.eq_ignore_ascii_case("any") {
                        None
                    } else {
                        t.parse::<Ipv4Prefix>().ok()
                    }
                })
                .collect()
        };
        let dsts: Vec<Option<Ipv4Prefix>> = if rule.destination_addresses.is_empty() {
            vec![None]
        } else {
            rule.destination_addresses
                .iter()
                .map(|s| {
                    let t = s.trim();
                    if t == "*" || t.eq_ignore_ascii_case("any") {
                        None
                    } else {
                        t.parse::<Ipv4Prefix>().ok()
                    }
                })
                .collect()
        };

        for &src_prefix in &srcs {
            for &dst_prefix in &dsts {
                lines.push(AclLine {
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

    IpAccessList {
        name: format!("{}-policy", fw.name),
        lines,
    }
}

fn lower_nsg(nsg: &AzureNsg) -> (IpAccessList, IpAccessList) {
    let mut in_rules: Vec<&AzureNsgRule> = nsg
        .security_rules
        .iter()
        .filter(|r| r.direction.eq_ignore_ascii_case("Inbound"))
        .collect();
    let mut out_rules: Vec<&AzureNsgRule> = nsg
        .security_rules
        .iter()
        .filter(|r| r.direction.eq_ignore_ascii_case("Outbound"))
        .collect();
    in_rules.sort_by_key(|r| r.priority);
    out_rules.sort_by_key(|r| r.priority);

    (
        IpAccessList {
            name: format!("{}-in", nsg.name),
            lines: in_rules.iter().map(|r| lower_nsg_rule(r)).collect(),
        },
        IpAccessList {
            name: format!("{}-out", nsg.name),
            lines: out_rules.iter().map(|r| lower_nsg_rule(r)).collect(),
        },
    )
}

fn lower_nsg_rule(rule: &AzureNsgRule) -> AclLine {
    let action = if rule.access.eq_ignore_ascii_case("Allow") {
        AclAction::Permit
    } else {
        AclAction::Deny
    };
    let protocol = match rule.protocol.to_ascii_lowercase().as_str() {
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        "icmp" => IpProtocol::Icmp,
        _ => IpProtocol::Any,
    };
    let src_prefix = if rule.source_address_prefix == "*" {
        None
    } else {
        rule.source_address_prefix.parse::<Ipv4Prefix>().ok()
    };
    let dst_prefix = if rule.destination_address_prefix == "*" {
        None
    } else {
        rule.destination_address_prefix.parse::<Ipv4Prefix>().ok()
    };
    let mut dst_ports = Vec::new();
    if rule.destination_port_range != "*" {
        if let Some((a, b)) = rule.destination_port_range.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>())
                && let Ok(range) = PortRange::new(s, e)
            {
                dst_ports.push(range);
            }
        } else if let Ok(p) = rule.destination_port_range.parse::<u16>()
            && let Ok(range) = PortRange::new(p, p)
        {
            dst_ports.push(range);
        }
    }
    AclLine {
        name: Some(rule.name.clone()),
        sequence: Some(rule.priority),
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports: Vec::new(),
        dst_ports,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::load_aws_json_into_snapshot;
    use hier_config_dataplane::{
        Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags, TracerouteEngine,
    };

    fn tcp(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Flow {
        Flow {
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            ip_protocol: 6,
            src_port: 50_000,
            dst_port: port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        }
    }

    #[test]
    fn aws_tgw_and_nacl_end_to_end_reachability() {
        let aws_json = r#"{
            "Vpcs": [
                { "VpcId": "vpc-app", "CidrBlock": "192.0.2.0/24" },
                { "VpcId": "vpc-db", "CidrBlock": "198.51.100.0/24" }
            ],
            "Subnets": [
                { "SubnetId": "sub-app", "VpcId": "vpc-app", "CidrBlock": "192.0.2.0/25" },
                { "SubnetId": "sub-db", "VpcId": "vpc-db", "CidrBlock": "198.51.100.0/25" }
            ],
            "TransitGateways": [
                { "TransitGatewayId": "tgw-core", "AttachedVpcIds": ["vpc-app", "vpc-db"] }
            ],
            "RouteTables": [
                {
                    "RouteTableId": "rt-app",
                    "VpcId": "vpc-app",
                    "Routes": [{ "DestinationCidrBlock": "198.51.100.0/24", "TransitGatewayId": "tgw-core" }]
                },
                {
                    "RouteTableId": "rt-db",
                    "VpcId": "vpc-db",
                    "Routes": [{ "DestinationCidrBlock": "192.0.2.0/24", "TransitGatewayId": "tgw-core" }]
                }
            ],
            "NetworkAcls": [
                {
                    "NetworkAclId": "nacl-db",
                    "VpcId": "vpc-db",
                    "SubnetIds": ["sub-db"],
                    "Entries": [
                        { "RuleNumber": 100, "RuleAction": "allow", "Egress": false, "Protocol": "tcp", "CidrBlock": "192.0.2.0/25", "FromPort": 5432, "ToPort": 5432 },
                        { "RuleNumber": 200, "RuleAction": "deny", "Egress": false, "Protocol": "-1", "CidrBlock": "0.0.0.0/0" }
                    ]
                }
            ],
            "Instances": [
                { "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "192.0.2.10" },
                { "InstanceId": "i-db", "SubnetId": "sub-db", "PrivateIp": "198.51.100.10" }
            ]
        }"#;

        let mut snap = NetworkSnapshot::new();
        load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
        let dp = Dataplane::from_snapshot(&snap);
        let engine = TracerouteEngine::new(&dp);

        let pg_ok = engine.trace(
            &StartLocation::node_vrf("i-app", "default"),
            tcp(
                Ipv4Addr::new(192, 0, 2, 10),
                Ipv4Addr::new(198, 51, 100, 10),
                5432,
            ),
        );
        assert_eq!(pg_ok[0].disposition, FlowDisposition::Accepted);

        let ssh_denied = engine.trace(
            &StartLocation::node_vrf("i-app", "default"),
            tcp(
                Ipv4Addr::new(192, 0, 2, 10),
                Ipv4Addr::new(198, 51, 100, 10),
                22,
            ),
        );
        assert_eq!(ssh_denied[0].disposition, FlowDisposition::DeniedOut);
    }

    #[test]
    fn azure_vnet_nsg_and_udr_reachability() {
        let az_json = r#"{
            "vnets": [{
                "name": "vnet-prod",
                "addressPrefixes": ["192.0.2.0/24"],
                "subnets": [
                    { "name": "sub-web", "addressPrefix": "192.0.2.0/25", "nsgName": "nsg-web" },
                    { "name": "sub-app", "addressPrefix": "192.0.2.128/25" }
                ]
            }],
            "nsgs": [{
                "name": "nsg-web",
                "securityRules": [
                    { "name": "allow-https", "priority": 100, "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*", "destinationPortRange": "443" },
                    { "name": "deny-all", "priority": 200, "direction": "Inbound", "access": "Deny", "protocol": "*", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*", "destinationPortRange": "*" }
                ]
            }],
            "vms": [
                { "name": "vm-web", "vnetName": "vnet-prod", "subnetName": "sub-web", "privateIp": "192.0.2.10" },
                { "name": "vm-app", "vnetName": "vnet-prod", "subnetName": "sub-app", "privateIp": "192.0.2.140" }
            ]
        }"#;

        let mut snap = NetworkSnapshot::new();
        load_azure_json_into_snapshot(&mut snap, az_json).expect("load azure");
        let dp = Dataplane::from_snapshot(&snap);
        let engine = TracerouteEngine::new(&dp);

        let https = engine.trace(
            &StartLocation::node_vrf("vm-web", "default"),
            tcp(
                Ipv4Addr::new(192, 0, 2, 10),
                Ipv4Addr::new(192, 0, 2, 140),
                443,
            ),
        );
        assert_eq!(https[0].disposition, FlowDisposition::Accepted);

        let ssh = engine.trace(
            &StartLocation::node_vrf("vm-web", "default"),
            tcp(
                Ipv4Addr::new(192, 0, 2, 10),
                Ipv4Addr::new(192, 0, 2, 140),
                22,
            ),
        );
        assert_eq!(ssh[0].disposition, FlowDisposition::DeniedIn);
    }
}
