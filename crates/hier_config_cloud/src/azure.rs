//! Azure networking model lowering (`VNets`, Subnets, NSGs, UDRs, VMs) into
//! [`NeutralDeviceConfig`] & [`NetworkSnapshot`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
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

/// Parses an Azure JSON document into an [`AzureSnapshot`].
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn parse_azure_snapshot_json(json_str: &str) -> Result<AzureSnapshot, serde_json::Error> {
    serde_json::from_str(json_str)
}

/// Lowers an Azure JSON document directly into `snapshot`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn load_azure_json_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    let az = parse_azure_snapshot_json(json_str)?;
    lower_azure_into_snapshot(snapshot, &az);
    Ok(())
}

/// Lowers an [`AzureSnapshot`] into vendor-neutral `VNet` routers and VM
/// [`HostEndpoint`]s inside `snapshot`.
#[allow(clippy::cognitive_complexity)]
pub fn lower_azure_into_snapshot(snapshot: &mut NetworkSnapshot, az: &AzureSnapshot) {
    let nsg_by_name: BTreeMap<&str, &AzureNsg> =
        az.nsgs.iter().map(|n| (n.name.as_str(), n)).collect();
    let rt_by_name: BTreeMap<&str, &AzureRouteTable> = az
        .route_tables
        .iter()
        .map(|r| (r.name.as_str(), r))
        .collect();

    let mut subnet_gw: BTreeMap<(String, String), (Ipv4Addr, u8)> = BTreeMap::new();
    let mut extra_l1: Vec<Layer1Edge> = Vec::new();

    for vnet in &az.vnets {
        let mut model = NeutralConfig::new();
        model.hostname = Some(vnet.name.clone());

        for sub in &vnet.subnets {
            let Ok(pfx) = sub.address_prefix.parse::<Ipv4Prefix>() else {
                continue;
            };
            let gw_ip = Ipv4Addr::from(u32::from(pfx.network()) + 1);
            let Ok(gw_pfx) = Ipv4Prefix::new(gw_ip, pfx.prefix_len()) else {
                continue;
            };
            let mut iface = NeutralInterface::new(sub.name.clone());
            iface.ipv4_addresses.push(gw_pfx);

            if let Some(nsg_name) = &sub.nsg_name
                && let Some(nsg) = nsg_by_name.get(nsg_name.as_str())
            {
                let (in_acl, out_acl) = lower_nsg(nsg);
                if !in_acl.lines.is_empty() {
                    iface.ingress_ipv4_acl = Some(in_acl.name.clone());
                    model.ipv4_acls.insert(in_acl.name.clone(), in_acl);
                }
                if !out_acl.lines.is_empty() {
                    iface.egress_ipv4_acl = Some(out_acl.name.clone());
                    model.ipv4_acls.insert(out_acl.name.clone(), out_acl);
                }
            }

            if let Some(rt_name) = &sub.route_table_name
                && let Some(rt) = rt_by_name.get(rt_name.as_str())
            {
                for r in &rt.routes {
                    if let Ok(dst) = r.address_prefix.parse::<Ipv4Prefix>() {
                        let next_hop = if r.next_hop_type.eq_ignore_ascii_case("None") {
                            StaticRouteNextHop::Discard
                        } else if let Some(ip_s) = &r.next_hop_ip_address
                            && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                        {
                            StaticRouteNextHop::Ip {
                                address: IpAddr::V4(ip),
                            }
                        } else {
                            continue;
                        };
                        model.static_routes.push(StaticRoute {
                            vrf: DEFAULT_VRF.to_string(),
                            prefix: IpPrefix::V4(dst),
                            next_hop,
                            admin_distance: None,
                            tag: None,
                            track_id: None,
                        });
                    }
                }
            }

            model.interfaces.insert(sub.name.clone(), iface);
            subnet_gw.insert(
                (vnet.name.clone(), sub.name.clone()),
                (gw_ip, pfx.prefix_len()),
            );
        }

        snapshot
            .devices_mut()
            .insert(vnet.name.clone(), NeutralDeviceConfig::from_model(model));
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
                        { "RuleNumber": 100, "RuleAction": "allow", "Egress": true, "Protocol": "tcp", "CidrBlock": "198.51.100.0/25", "FromPort": 5432, "ToPort": 5432 },
                        { "RuleNumber": 200, "RuleAction": "deny", "Egress": true, "Protocol": "-1", "CidrBlock": "0.0.0.0/0" }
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
