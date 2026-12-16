//! AWS networking model lowering into [`NeutralDeviceConfig`] & [`NetworkSnapshot`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::{SecurityZone, ZonePolicyRule};
use hier_config_ir::load_balancer::{
    LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule, PbrEntry, PbrPolicy};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};
use serde::{Deserialize, Serialize};

/// Top-level AWS region/account JSON snapshot (compatible with Batfish `aws_configs/` JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSnapshot {
    /// AWS VPCs.
    #[serde(default)]
    pub vpcs: Vec<AwsVpc>,
    /// AWS Subnets.
    #[serde(default)]
    pub subnets: Vec<AwsSubnet>,
    /// AWS Route Tables.
    #[serde(default)]
    pub route_tables: Vec<AwsRouteTable>,
    /// AWS Internet Gateways.
    #[serde(default)]
    pub internet_gateways: Vec<AwsInternetGateway>,
    /// AWS NAT Gateways.
    #[serde(default)]
    pub nat_gateways: Vec<AwsNatGateway>,
    /// AWS Transit Gateways.
    #[serde(default)]
    pub transit_gateways: Vec<AwsTransitGateway>,
    /// AWS Transit Gateway per-attachment route tables.
    #[serde(default)]
    pub transit_gateway_route_tables: Vec<AwsTransitGatewayRouteTable>,
    /// AWS VPC Peering Connections.
    #[serde(default)]
    pub vpc_peering_connections: Vec<AwsVpcPeering>,
    /// AWS VPC Endpoints (Interface / `PrivateLink` and Gateway endpoints).
    #[serde(default)]
    pub vpc_endpoints: Vec<AwsVpcEndpoint>,
    /// AWS Network Firewalls.
    #[serde(default)]
    pub network_firewalls: Vec<AwsNetworkFirewall>,
    /// AWS Direct Connect Gateways.
    #[serde(default)]
    pub direct_connect_gateways: Vec<AwsDirectConnectGateway>,
    /// AWS Direct Connect Gateway Associations (DXGW <-> TGW).
    #[serde(default)]
    pub direct_connect_gateway_associations: Vec<AwsDirectConnectGatewayAssociation>,
    /// AWS Client VPN Endpoints.
    #[serde(default)]
    pub client_vpn_endpoints: Vec<AwsClientVpnEndpoint>,
    /// AWS stateless Network ACLs.
    #[serde(default)]
    pub network_acls: Vec<AwsNetworkAcl>,
    /// AWS stateful Security Groups.
    #[serde(default)]
    pub security_groups: Vec<AwsSecurityGroup>,
    /// AWS Application / Network Load Balancers.
    #[serde(default)]
    pub load_balancers: Vec<AwsLoadBalancer>,
    /// AWS Elastic Network Interfaces (ENIs).
    #[serde(default)]
    pub network_interfaces: Vec<AwsNetworkInterface>,
    /// AWS EC2 Instances.
    #[serde(default)]
    pub instances: Vec<AwsInstance>,
}

/// AWS VPC definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpc {
    /// VPC ID (e.g. `vpc-1234`).
    pub vpc_id: String,
    /// Primary IPv4 CIDR block.
    pub cidr_block: String,
}

/// AWS Subnet definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSubnet {
    /// Subnet ID (e.g. `subnet-1`).
    pub subnet_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Subnet IPv4 CIDR block.
    pub cidr_block: String,
}

/// AWS Route Table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsRoute {
    /// Destination IPv4 CIDR block.
    pub destination_cidr_block: String,
    /// Target Internet Gateway, NAT Gateway, Transit Gateway, or `local`.
    #[serde(default)]
    pub gateway_id: Option<String>,
    /// Target NAT Gateway ID.
    #[serde(default)]
    pub nat_gateway_id: Option<String>,
    /// Target Transit Gateway ID.
    #[serde(default)]
    pub transit_gateway_id: Option<String>,
    /// Target VPC Peering Connection ID.
    #[serde(default)]
    pub vpc_peering_connection_id: Option<String>,
    /// Target VPC Endpoint ID (Gateway endpoint or Network Firewall endpoint).
    #[serde(default)]
    pub vpc_endpoint_id: Option<String>,
    /// Target Network Interface ID.
    #[serde(default)]
    pub network_interface_id: Option<String>,
    /// Target next-hop IPv4 address (e.g. AWS Network Firewall `EndpointIp`).
    #[serde(default)]
    pub next_hop_ip: Option<String>,
    /// Target AWS Network Firewall name.
    #[serde(default)]
    pub firewall_name: Option<String>,
}

/// AWS Route Table definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsRouteTable {
    /// Route Table ID.
    pub route_table_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Associated Subnet IDs (empty = VPC main route table).
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    /// Routes installed in this table.
    #[serde(default)]
    pub routes: Vec<AwsRoute>,
}

/// AWS Internet Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsInternetGateway {
    /// IGW ID (e.g. `igw-1`).
    pub internet_gateway_id: String,
    /// Attached VPC IDs.
    #[serde(default)]
    pub vpc_ids: Vec<String>,
}

/// AWS NAT Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNatGateway {
    /// NAT Gateway ID.
    pub nat_gateway_id: String,
    /// Hosting Subnet ID.
    pub subnet_id: String,
    /// Public Elastic IPv4 address.
    pub public_ip: String,
    /// Private IPv4 address.
    pub private_ip: String,
}

/// AWS Transit Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsTransitGateway {
    /// TGW ID (e.g. `tgw-1`).
    pub transit_gateway_id: String,
    /// Attached VPC IDs.
    #[serde(default)]
    pub attached_vpc_ids: Vec<String>,
}

/// Single route entry inside an [`AwsTransitGatewayRouteTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsTransitGatewayRoute {
    /// Destination IPv4 CIDR block.
    pub destination_cidr_block: String,
    /// Target attached VPC ID (omitted for blackhole routes).
    #[serde(default)]
    pub target_vpc_id: Option<String>,
    /// When `true`, matching packets are dropped (`Null0`/blackhole).
    #[serde(default)]
    pub blackhole: bool,
}

/// AWS Transit Gateway per-attachment route table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsTransitGatewayRouteTable {
    /// TGW route table ID (e.g. `tgw-rtb-prod`).
    pub transit_gateway_route_table_id: String,
    /// Owning Transit Gateway ID.
    pub transit_gateway_id: String,
    /// Attached VPC IDs associated with this route table.
    #[serde(default)]
    pub associated_vpc_ids: Vec<String>,
    /// Explicit routes installed in this TGW route table.
    #[serde(default)]
    pub routes: Vec<AwsTransitGatewayRoute>,
}

/// AWS VPC Endpoint (Interface / `PrivateLink` or Gateway endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpcEndpoint {
    /// VPC Endpoint ID (e.g. `vpce-1234`).
    pub vpc_endpoint_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Hosting Subnet IDs (used for Interface endpoints).
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    /// AWS or `PrivateLink` service name (e.g. `com.amazonaws.us-east-1.s3`).
    pub service_name: String,
    /// `"Interface"` or `"Gateway"`.
    #[serde(default)]
    pub endpoint_type: String,
    /// Private IPv4 address allocated in the hosting subnet (Interface endpoints).
    #[serde(default)]
    pub private_ip: Option<String>,
    /// Optional provider/target VPC ID for `PrivateLink` service peering.
    #[serde(default)]
    pub target_vpc_id: Option<String>,
    /// Target service IPv4 CIDR blocks (Gateway endpoints or `PrivateLink` service CIDRs).
    #[serde(default)]
    pub target_service_cidrs: Vec<String>,
}

/// Single stateless or stateful rule inside an [`AwsNetworkFirewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkFirewallRule {
    /// Rule priority (lower evaluated first).
    pub priority: u32,
    /// Action (`"pass"`, `"allow"`, `"permit"`, `"drop"`, `"deny"`, `"reject"`, `"forward_to_sfe"`).
    pub action: String,
    /// Protocol (`"tcp"`, `"udp"`, `"icmp"`, `"ip"`, `"-1"`, `"*"`).
    pub protocol: String,
    /// Source IPv4 CIDR block or `"*"` / `"any"`.
    pub source_cidr: String,
    /// Destination IPv4 CIDR block or `"*"` / `"any"`.
    pub destination_cidr: String,
    /// Optional destination L4 port.
    #[serde(default)]
    pub destination_port: Option<u16>,
}

/// AWS Network Firewall deployed as an inline routed NVA inside a VPC subnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkFirewall {
    /// Firewall name (e.g. `nfw-prod`).
    pub firewall_name: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Dedicated firewall subnet ID.
    pub subnet_id: String,
    /// Firewall endpoint IPv4 address inside `subnet_id`.
    pub endpoint_ip: String,
    /// Stateless rules evaluated first by priority.
    #[serde(default)]
    pub stateless_rules: Vec<AwsNetworkFirewallRule>,
    /// Stateful rules evaluated after stateless rules by priority.
    #[serde(default)]
    pub stateful_rules: Vec<AwsNetworkFirewallRule>,
}

/// On-prem eBGP peer session on an [`AwsDirectConnectGateway`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsDirectConnectBgpPeer {
    /// Local DXGW BGP interface IPv4 address.
    pub local_ip: String,
    /// Remote on-prem router BGP IPv4 address.
    pub peer_ip: String,
    /// Remote peer ASN.
    pub peer_asn: u32,
    /// Optional BGP interface prefix length (defaults to `30`).
    #[serde(default)]
    pub prefix_len: Option<u8>,
    /// Optional remote on-prem device name for automatic L1 wiring.
    #[serde(default)]
    pub remote_device: Option<String>,
    /// Optional remote on-prem interface name for automatic L1 wiring.
    #[serde(default)]
    pub remote_interface: Option<String>,
}

/// AWS Direct Connect Gateway (DXGW) linking attached VPCs to on-prem eBGP peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsDirectConnectGateway {
    /// Direct Connect Gateway ID (e.g. `dxgw-1`).
    pub direct_connect_gateway_id: String,
    /// Amazon-side BGP ASN (e.g. `64512`).
    pub amazon_side_asn: u32,
    /// Attached VPC IDs.
    #[serde(default)]
    pub attached_vpc_ids: Vec<String>,
    /// On-prem BGP peer sessions.
    #[serde(default)]
    pub bgp_peers: Vec<AwsDirectConnectBgpPeer>,
}

/// AWS Direct Connect Gateway Association linking a DXGW to a Transit Gateway.
///
/// Per AWS Direct Connect semantics, `allowed_prefixes` governs **only** which
/// prefixes AWS (TGW) advertises to on-premises via the DXGW; it does **not**
/// filter prefixes advertised from on-premises into the TGW.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsDirectConnectGatewayAssociation {
    /// Direct Connect Gateway ID (e.g. `dxgw-1`).
    pub direct_connect_gateway_id: String,
    /// Associated Transit Gateway ID (e.g. `tgw-1`).
    #[serde(alias = "TransitGatewayId")]
    pub associated_gateway_id: String,
    /// Prefix CIDRs allowed to be advertised from TGW to on-premises via DXGW.
    /// Does NOT filter on-premises routes advertised into TGW.
    #[serde(default, alias = "AllowedPrefixesToDirectConnectGateway")]
    pub allowed_prefixes: Vec<String>,
}

/// Single authorization rule inside an [`AwsClientVpnEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsClientVpnAuthRule {
    /// Target network IPv4 CIDR block authorized for VPN clients.
    pub target_network_cidr: String,
    /// When `true`, authorizes all connected VPN client groups.
    #[serde(default)]
    pub authorize_all_groups: bool,
}

/// Single route entry inside an [`AwsClientVpnEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsClientVpnRoute {
    /// Destination IPv4 CIDR block routed through the Client VPN endpoint.
    pub destination_cidr_block: String,
    /// Target associated subnet ID.
    #[serde(default)]
    pub target_subnet_id: String,
}

/// AWS Client VPN Endpoint terminating remote-access VPN clients into a VPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsClientVpnEndpoint {
    /// Client VPN Endpoint ID (e.g. `cvpn-endpoint-1234`).
    pub client_vpn_endpoint_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Client IPv4 address pool CIDR block.
    pub client_cidr_block: String,
    /// Associated VPC Subnet IDs.
    #[serde(default)]
    pub associated_subnet_ids: Vec<String>,
    /// Authorization rules controlling which target CIDRs VPN clients may access.
    #[serde(default)]
    pub authorization_rules: Vec<AwsClientVpnAuthRule>,
    /// Additional explicit routes installed on the Client VPN endpoint.
    #[serde(default)]
    pub routes: Vec<AwsClientVpnRoute>,
    /// When `true`, only VPC/explicit routes traverse the VPN (split-tunnel);
    /// when `false`, a default `0.0.0.0/0` route is also installed toward the VPC.
    #[serde(default)]
    pub split_tunnel: bool,
}

/// AWS VPC Peering Connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpcPeering {
    /// Peering ID (e.g. `pcx-1`).
    pub vpc_peering_connection_id: String,
    /// Requester VPC ID.
    pub requester_vpc_id: String,
    /// Accepter VPC ID.
    pub accepter_vpc_id: String,
}

/// Single rule inside an [`AwsNetworkAcl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkAclEntry {
    /// Rule number (lower evaluated first).
    pub rule_number: u32,
    /// `"allow"` or `"deny"`.
    pub rule_action: String,
    /// `true` for egress, `false` for ingress.
    #[serde(default)]
    pub egress: bool,
    /// Protocol (`"-1"`, `"6"`, `"17"`, `"1"`, `"tcp"`, `"udp"`, `"icmp"`).
    pub protocol: String,
    /// Source (ingress) or destination (egress) CIDR block.
    pub cidr_block: String,
    /// Optional start port.
    #[serde(default)]
    pub from_port: Option<u16>,
    /// Optional end port.
    #[serde(default)]
    pub to_port: Option<u16>,
}

/// AWS stateless Network ACL attached to one or more subnets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkAcl {
    /// NACL ID.
    pub network_acl_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Associated Subnet IDs.
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    /// Ordered NACL entries.
    #[serde(default)]
    pub entries: Vec<AwsNetworkAclEntry>,
}

/// Single rule inside an [`AwsSecurityGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSecurityGroupRule {
    /// Protocol (`"-1"`, `"tcp"`, `"udp"`, `"icmp"`).
    pub ip_protocol: String,
    /// Optional start port.
    #[serde(default)]
    pub from_port: Option<u16>,
    /// Optional end port.
    #[serde(default)]
    pub to_port: Option<u16>,
    /// Matched IPv4 CIDR block.
    pub cidr_ip: String,
}

/// AWS stateful Security Group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSecurityGroup {
    /// Security Group ID.
    pub group_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Stateful inbound permit rules.
    #[serde(default)]
    pub ingress: Vec<AwsSecurityGroupRule>,
    /// Stateful outbound permit rules.
    #[serde(default)]
    pub egress: Vec<AwsSecurityGroupRule>,
}

/// AWS ALB/NLB Load Balancer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsLoadBalancer {
    /// Load balancer name.
    pub name: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Virtual IPv4 address.
    pub vip: String,
    /// Listener port.
    pub port: u16,
    /// Backend target IPv4 addresses.
    #[serde(default)]
    pub target_ips: Vec<String>,
    /// Target port.
    pub target_port: u16,
}

/// AWS Elastic Network Interface (ENI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkInterface {
    /// Network Interface ID (e.g. `eni-1234`).
    pub network_interface_id: String,
    /// Hosting Subnet ID.
    pub subnet_id: String,
    /// Primary private IPv4 address assigned to this ENI.
    #[serde(alias = "PrivateIpAddress")]
    pub private_ip: String,
    /// Optional owning VPC ID (inferred from `subnet_id` when omitted).
    #[serde(default)]
    pub vpc_id: Option<String>,
    /// Optional attached EC2 Instance ID.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Attached Security Group IDs.
    #[serde(default)]
    pub security_group_ids: Vec<String>,
}

/// AWS EC2 Instance endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsInstance {
    /// Instance ID (e.g. `i-web1`).
    pub instance_id: String,
    /// Hosting Subnet ID.
    pub subnet_id: String,
    /// Private IPv4 address.
    pub private_ip: String,
    /// Optional primary Network Interface ID (e.g. `eni-1234`).
    #[serde(default)]
    pub network_interface_id: Option<String>,
    /// Attached Security Group IDs.
    #[serde(default)]
    pub security_group_ids: Vec<String>,
}

/// Parses an AWS JSON document into an [`AwsSnapshot`].
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn parse_aws_snapshot_json(json_str: &str) -> Result<AwsSnapshot, serde_json::Error> {
    serde_json::from_str(json_str)
}

/// Lowers an [`AwsSnapshot`] JSON string directly into `snapshot`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn load_aws_json_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    let aws = parse_aws_snapshot_json(json_str)?;
    lower_aws_into_snapshot(snapshot, &aws);
    Ok(())
}

/// Lowers an [`AwsSnapshot`] into vendor-neutral router/firewall/LB devices and
/// EC2 [`HostEndpoint`]s inside `snapshot`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn lower_aws_into_snapshot(snapshot: &mut NetworkSnapshot, aws: &AwsSnapshot) {
    let mut vpc_models: BTreeMap<String, NeutralConfig> = BTreeMap::new();
    let mut subnet_gw_ip: BTreeMap<String, (String, Ipv4Addr, u8)> = BTreeMap::new();
    let mut extra_l1: Vec<Layer1Edge> = Vec::new();

    for vpc in &aws.vpcs {
        let mut m = NeutralConfig::new();
        m.hostname = Some(vpc.vpc_id.clone());
        vpc_models.insert(vpc.vpc_id.clone(), m);
    }

    // 1. Subnets -> SVI interfaces on owning VPC router (gateway = first usable IP).
    for subnet in &aws.subnets {
        let Ok(pfx) = subnet.cidr_block.parse::<Ipv4Prefix>() else {
            continue;
        };
        let gw_ip = Ipv4Addr::from(u32::from(pfx.network()) + 1);
        let Ok(gw_pfx) = Ipv4Prefix::new(gw_ip, pfx.prefix_len()) else {
            continue;
        };
        let vpc = vpc_models.entry(subnet.vpc_id.clone()).or_insert_with(|| {
            let mut m = NeutralConfig::new();
            m.hostname = Some(subnet.vpc_id.clone());
            m
        });
        let mut iface = NeutralInterface::new(subnet.subnet_id.clone());
        iface.ipv4_addresses.push(gw_pfx);
        vpc.interfaces.insert(subnet.subnet_id.clone(), iface);
        subnet_gw_ip.insert(
            subnet.subnet_id.clone(),
            (subnet.vpc_id.clone(), gw_ip, pfx.prefix_len()),
        );
    }

    // 2. Network ACLs -> stateless IPv4 ACLs attached to subnet interfaces.
    for nacl in &aws.network_acls {
        let Some(vpc) = vpc_models.get_mut(&nacl.vpc_id) else {
            continue;
        };
        let mut in_entries: Vec<&AwsNetworkAclEntry> =
            nacl.entries.iter().filter(|e| !e.egress).collect();
        let mut out_entries: Vec<&AwsNetworkAclEntry> =
            nacl.entries.iter().filter(|e| e.egress).collect();
        in_entries.sort_by_key(|e| e.rule_number);
        out_entries.sort_by_key(|e| e.rule_number);

        let in_name = format!("{}-in", nacl.network_acl_id);
        let out_name = format!("{}-out", nacl.network_acl_id);
        if !in_entries.is_empty() {
            vpc.ipv4_acls.insert(
                in_name.clone(),
                IpAccessList {
                    name: in_name.clone(),
                    lines: in_entries.iter().map(|e| lower_nacl_entry(e)).collect(),
                },
            );
        }
        if !out_entries.is_empty() {
            vpc.ipv4_acls.insert(
                out_name.clone(),
                IpAccessList {
                    name: out_name.clone(),
                    lines: out_entries.iter().map(|e| lower_nacl_entry(e)).collect(),
                },
            );
        }
        for sub_id in &nacl.subnet_ids {
            if let Some(iface) = vpc.interfaces.get_mut(sub_id) {
                if !in_entries.is_empty() {
                    iface.ingress_ipv4_acl = Some(in_name.clone());
                }
                if !out_entries.is_empty() {
                    iface.egress_ipv4_acl = Some(out_name.clone());
                }
            }
        }
    }

    // 3. Security Groups -> stateful ZonePolicyRules on owning VPC.
    for sg in &aws.security_groups {
        let Some(vpc) = vpc_models.get_mut(&sg.vpc_id) else {
            continue;
        };
        vpc.security_zones
            .entry(sg.group_id.clone())
            .or_insert_with(|| SecurityZone::new(sg.group_id.clone()));
        for (idx, r) in sg.ingress.iter().enumerate() {
            let mut zp =
                ZonePolicyRule::new(format!("{}-in-{idx}", sg.group_id), AclAction::Permit);
            zp.dst_zones.insert(sg.group_id.clone());
            if let Ok(pfx) = r.cidr_ip.parse::<Ipv4Prefix>() {
                zp.src_prefixes.push(IpPrefix::V4(pfx));
            }
            zp.ip_protocols.push(parse_cloud_proto(&r.ip_protocol));
            if let (Some(f), Some(t)) = (r.from_port, r.to_port)
                && let Ok(range) = PortRange::new(f, t)
            {
                zp.dst_ports.push(range);
            }
            vpc.zone_policies.push(std::sync::Arc::new(zp));
        }
    }

    // 4. NAT Gateways -> SNAT rules on hosting VPC.
    for nat in &aws.nat_gateways {
        if let Some((vpc_id, _, _)) = subnet_gw_ip.get(&nat.subnet_id)
            && let Some(vpc) = vpc_models.get_mut(vpc_id)
            && let Ok(pub_ip) = nat.public_ip.parse::<Ipv4Addr>()
            && let Ok(pub_pfx) = Ipv4Prefix::new(pub_ip, 32)
        {
            vpc.nat_rules.push(NatRule {
                name: nat.nat_gateway_id.clone(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: None,
                translated_prefix: Some(IpPrefix::V4(pub_pfx)),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: Some(nat.subnet_id.clone()),
                vrf: None,
                overload: true,
            });
        }
    }

    // 5. Load Balancers -> VirtualServer + LoadBalancerPool on owning VPC.
    for lb in &aws.load_balancers {
        let Some(vpc) = vpc_models.get_mut(&lb.vpc_id) else {
            continue;
        };
        let Ok(vip) = lb.vip.parse::<Ipv4Addr>() else {
            continue;
        };
        let pool_name = format!("{}-pool", lb.name);
        let members: Vec<PoolMember> = lb
            .target_ips
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .map(|ip| PoolMember {
                address: IpAddr::V4(ip),
                port: lb.target_port,
                weight: 1,
                enabled: true,
                track_id: None,
            })
            .collect();
        vpc.lb_pools.insert(
            pool_name.clone(),
            LoadBalancerPool {
                name: pool_name.clone(),
                algorithm: LbAlgorithm::RoundRobin,
                members,
                health_monitor: Some("http".to_string()),
            },
        );
        vpc.virtual_servers.insert(
            lb.name.clone(),
            VirtualServer {
                name: lb.name.clone(),
                vrf: DEFAULT_VRF.to_string(),
                vip: IpAddr::V4(vip),
                vip_port: Some(lb.port),
                protocol: Some(6),
                pool_name,
                snat: SnatMode::Automap,
                enabled: true,
                source_filter_acl: None,
            },
        );
    }

    // 6. Internet Gateways & Transit Gateways + VPC Peering links.
    let mut p2p_idx = 0_u8;
    let mut gw_next_hop: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();

    for igw in &aws.internet_gateways {
        let mut igw_m = NeutralConfig::new();
        igw_m.hostname = Some(igw.internet_gateway_id.clone());
        for vpc_id in &igw.vpc_ids {
            let (vpc_ip, igw_ip) = alloc_p2p(&mut p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &igw.internet_gateway_id, vpc_ip);
                add_p2p_iface(&mut igw_m, vpc_id, igw_ip);
                gw_next_hop.insert((vpc_id.clone(), igw.internet_gateway_id.clone()), igw_ip);
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), igw.internet_gateway_id.clone()),
                    NodeInterface::new(igw.internet_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }
        snapshot.devices_mut().insert(
            igw.internet_gateway_id.clone(),
            NeutralDeviceConfig::from_model(igw_m),
        );
    }

    for tgw in &aws.transit_gateways {
        let mut tgw_m = NeutralConfig::new();
        tgw_m.hostname = Some(tgw.transit_gateway_id.clone());
        let mut tgw_vpc_ip: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
        for vpc_id in &tgw.attached_vpc_ids {
            let (vpc_ip, tgw_ip) = alloc_p2p(&mut p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &tgw.transit_gateway_id, vpc_ip);
                add_p2p_iface(&mut tgw_m, vpc_id, tgw_ip);
                gw_next_hop.insert((vpc_id.clone(), tgw.transit_gateway_id.clone()), tgw_ip);
                tgw_vpc_ip.insert(vpc_id.clone(), vpc_ip);
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), tgw.transit_gateway_id.clone()),
                    NodeInterface::new(tgw.transit_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }

        let tgw_rts: Vec<&AwsTransitGatewayRouteTable> = aws
            .transit_gateway_route_tables
            .iter()
            .filter(|rt| rt.transit_gateway_id == tgw.transit_gateway_id)
            .collect();

        if tgw_rts.is_empty() {
            // Backward-compatible default full-mesh VPC propagation in DEFAULT_VRF.
            for (vpc_id, &vpc_ip) in &tgw_vpc_ip {
                if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id)
                    && let Ok(v_pfx) = vpc_def.cidr_block.parse::<Ipv4Prefix>()
                {
                    tgw_m.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(v_pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(vpc_ip),
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                    });
                }
            }
        } else {
            // Isolated per-route-table VRFs on the TGW router honoring explicit routes + blackholes.
            // Attachment interfaces stay in DEFAULT_VRF for L3 peering and enter their
            // associated TGW route-table VRF via an unconditional ingress PBR `set_next_vrf`.
            for rt in tgw_rts {
                let vrf_name = rt.transit_gateway_route_table_id.clone();
                tgw_m.vrfs.insert(
                    vrf_name.clone(),
                    NeutralVrf {
                        name: vrf_name.clone(),
                        ..Default::default()
                    },
                );
                let pbr_name = format!("pbr-{vrf_name}");
                tgw_m.pbr_policies.insert(
                    pbr_name.clone(),
                    PbrPolicy {
                        name: pbr_name.clone(),
                        entries: vec![PbrEntry {
                            sequence: Some(10),
                            match_acl: None,
                            set_next_hop: None,
                            set_next_vrf: Some(vrf_name.clone()),
                            drop: false,
                        }],
                    },
                );
                for assoc_vpc in &rt.associated_vpc_ids {
                    if let Some(iface) = tgw_m.interfaces.get_mut(assoc_vpc) {
                        iface.pbr_policy = Some(pbr_name.clone());
                    }
                }
                for r in &rt.routes {
                    let Ok(dst_pfx) = r.destination_cidr_block.parse::<Ipv4Prefix>() else {
                        continue;
                    };
                    let next_hop = if r.blackhole {
                        StaticRouteNextHop::Discard
                    } else if let Some(target_vpc) = &r.target_vpc_id
                        && let Some(&target_ip) = tgw_vpc_ip.get(target_vpc)
                    {
                        StaticRouteNextHop::InterfaceAndIp {
                            interface: target_vpc.clone(),
                            address: IpAddr::V4(target_ip),
                        }
                    } else {
                        continue;
                    };
                    tgw_m.static_routes.push(StaticRoute {
                        vrf: vrf_name.clone(),
                        prefix: IpPrefix::V4(dst_pfx),
                        next_hop,
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                    });
                }
            }
        }

        snapshot.devices_mut().insert(
            tgw.transit_gateway_id.clone(),
            NeutralDeviceConfig::from_model(tgw_m),
        );
    }

    for pcx in &aws.vpc_peering_connections {
        let (ip_a, ip_b) = alloc_p2p(&mut p2p_idx);
        if let Some(vpc_a) = vpc_models.get_mut(&pcx.requester_vpc_id) {
            add_p2p_iface(vpc_a, &pcx.vpc_peering_connection_id, ip_a);
            gw_next_hop.insert(
                (
                    pcx.requester_vpc_id.clone(),
                    pcx.vpc_peering_connection_id.clone(),
                ),
                ip_b,
            );
        }
        if let Some(vpc_b) = vpc_models.get_mut(&pcx.accepter_vpc_id) {
            add_p2p_iface(vpc_b, &pcx.vpc_peering_connection_id, ip_b);
            gw_next_hop.insert(
                (
                    pcx.accepter_vpc_id.clone(),
                    pcx.vpc_peering_connection_id.clone(),
                ),
                ip_a,
            );
        }
        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(
                pcx.requester_vpc_id.clone(),
                pcx.vpc_peering_connection_id.clone(),
            ),
            NodeInterface::new(
                pcx.accepter_vpc_id.clone(),
                pcx.vpc_peering_connection_id.clone(),
            ),
        ));
    }

    // 6b. VPC Endpoints / PrivateLink (Interface & Gateway).
    lower_aws_vpc_endpoints(
        snapshot,
        aws,
        &mut vpc_models,
        &subnet_gw_ip,
        &mut p2p_idx,
        &mut gw_next_hop,
        &mut extra_l1,
    );

    // 6c. AWS Network Firewalls -> routed NVA nodes inside their dedicated firewall subnets.
    // Index firewalls by (vpc_id, key) where key is either firewall_name or endpoint_ip.
    let mut fw_targets: BTreeMap<(String, String), (String, Ipv4Addr)> = BTreeMap::new();
    let mut fw_subnets: BTreeSet<(String, String)> = BTreeSet::new();
    lower_aws_network_firewalls(
        snapshot,
        aws,
        &subnet_gw_ip,
        &mut fw_targets,
        &mut fw_subnets,
        &mut extra_l1,
    );

    // 6d. Direct Connect Gateways -> BGP-speaking DXGW nodes linked to attached VPCs + on-prem.
    lower_aws_direct_connect_gateways(
        snapshot,
        aws,
        &mut vpc_models,
        &mut p2p_idx,
        &mut gw_next_hop,
        &mut extra_l1,
    );

    // 6e. Client VPN Endpoints -> VPN gateway nodes with client pool, VPC P2P link, and auth ACLs.
    lower_aws_client_vpn_endpoints(
        snapshot,
        aws,
        &mut vpc_models,
        &mut p2p_idx,
        &mut gw_next_hop,
        &mut extra_l1,
    );

    // 6f. Index Elastic Network Interfaces (ENIs) for VPC RouteTable `NetworkInterfaceId` targets.
    let mut eni_targets: BTreeMap<(String, String), (String, Ipv4Addr)> = BTreeMap::new();
    for eni in &aws.network_interfaces {
        let Some((sub_vpc, _, _)) = subnet_gw_ip.get(&eni.subnet_id) else {
            continue;
        };
        if let Some(explicit_vpc) = &eni.vpc_id
            && explicit_vpc != sub_vpc
        {
            continue;
        }
        let Ok(ip) = eni.private_ip.parse::<Ipv4Addr>() else {
            continue;
        };
        eni_targets.insert(
            (sub_vpc.clone(), eni.network_interface_id.clone()),
            (eni.subnet_id.clone(), ip),
        );
    }
    for inst in &aws.instances {
        if let Some(eni_id) = &inst.network_interface_id
            && let Some((sub_vpc, _, _)) = subnet_gw_ip.get(&inst.subnet_id)
            && let Ok(ip) = inst.private_ip.parse::<Ipv4Addr>()
        {
            eni_targets
                .entry((sub_vpc.clone(), eni_id.clone()))
                .or_insert_with(|| (inst.subnet_id.clone(), ip));
        }
    }

    // 7. Route Tables -> StaticRoutes on owning VPC router (with ingress PBR steering on
    // associated subnets when routing through an AWS Network Firewall or ENI target to prevent
    // return loops).
    let mut explicitly_associated_subs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rt in &aws.route_tables {
        for sub_id in &rt.subnet_ids {
            explicitly_associated_subs
                .entry(rt.vpc_id.clone())
                .or_default()
                .insert(sub_id.clone());
        }
    }

    for rt in &aws.route_tables {
        let Some(vpc) = vpc_models.get_mut(&rt.vpc_id) else {
            continue;
        };

        let mut pbr_entries: Vec<PbrEntry> = Vec::new();
        let mut rt_excluded_subs: BTreeSet<String> = BTreeSet::new();
        for (idx, r) in rt.routes.iter().enumerate() {
            let Ok(pfx) = r.destination_cidr_block.parse::<Ipv4Prefix>() else {
                continue;
            };
            let steered_next_hop =
                resolve_route_fw_target(&rt.vpc_id, r, &fw_targets).or_else(|| {
                    r.network_interface_id.as_deref().and_then(|eni_id| {
                        eni_targets
                            .get(&(rt.vpc_id.clone(), eni_id.to_string()))
                            .cloned()
                    })
                });
            if let Some((target_sub, next_hop_ip)) = steered_next_hop {
                rt_excluded_subs.insert(target_sub);
                let acl_name = format!("pbr-match-{}-{idx}", rt.route_table_id);
                vpc.ipv4_acls.insert(
                    acl_name.clone(),
                    IpAccessList {
                        name: acl_name.clone(),
                        lines: vec![AclLine {
                            name: None,
                            sequence: Some(10),
                            action: AclAction::Permit,
                            protocol: IpProtocol::Any,
                            src_prefix: None,
                            dst_prefix: Some(pfx),
                            src_ports: Vec::new(),
                            dst_ports: Vec::new(),
                            tcp_flags: None,
                            icmp_type: None,
                            icmp_code: None,
                            log: false,
                            src_object_group: None,
                            dst_object_group: None,
                            service_object_group: None,
                        }],
                    },
                );
                let seq = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                pbr_entries.push(PbrEntry {
                    sequence: Some(seq.saturating_mul(10)),
                    match_acl: Some(acl_name),
                    set_next_hop: Some(IpAddr::V4(next_hop_ip)),
                    set_next_vrf: None,
                    drop: false,
                });
                continue;
            }
            let target = r
                .gateway_id
                .as_deref()
                .or(r.transit_gateway_id.as_deref())
                .or(r.vpc_peering_connection_id.as_deref())
                .or(r.nat_gateway_id.as_deref())
                .or(r.vpc_endpoint_id.as_deref())
                .or(r.network_interface_id.as_deref())
                .or(r.next_hop_ip.as_deref());
            let Some(tgt) = target else {
                continue;
            };
            if tgt.eq_ignore_ascii_case("local") {
                continue;
            }
            let next_hop = if let Some(&ip) = gw_next_hop.get(&(rt.vpc_id.clone(), tgt.to_string()))
            {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                }
            } else if let Ok(ip) = tgt.parse::<Ipv4Addr>() {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                }
            } else {
                StaticRouteNextHop::Interface {
                    interface: tgt.to_string(),
                }
            };
            vpc.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop,
                admin_distance: None,
                tag: None,
                track_id: None,
            });
        }

        if !pbr_entries.is_empty() {
            let pbr_name = format!("pbr-{}", rt.route_table_id);
            vpc.pbr_policies.insert(
                pbr_name.clone(),
                PbrPolicy {
                    name: pbr_name.clone(),
                    entries: pbr_entries,
                },
            );
            let target_subs: Vec<String> = if rt.subnet_ids.is_empty() {
                aws.subnets
                    .iter()
                    .filter(|s| {
                        s.vpc_id == rt.vpc_id
                            && !fw_subnets.contains(&(rt.vpc_id.clone(), s.subnet_id.clone()))
                            && !rt_excluded_subs.contains(&s.subnet_id)
                            && !explicitly_associated_subs
                                .get(&rt.vpc_id)
                                .is_some_and(|set| set.contains(&s.subnet_id))
                    })
                    .map(|s| s.subnet_id.clone())
                    .collect()
            } else {
                rt.subnet_ids
                    .iter()
                    .filter(|sub_id| {
                        !fw_subnets.contains(&(rt.vpc_id.clone(), (*sub_id).clone()))
                            && !rt_excluded_subs.contains(*sub_id)
                    })
                    .cloned()
                    .collect()
            };
            for sub_id in target_subs {
                if let Some(iface) = vpc.interfaces.get_mut(&sub_id) {
                    iface.pbr_policy = Some(pbr_name.clone());
                }
            }
        }
    }

    for (vpc_id, model) in vpc_models {
        snapshot
            .devices_mut()
            .insert(vpc_id, NeutralDeviceConfig::from_model(model));
    }

    // 8. EC2 Instances & standalone ENIs -> HostEndpoints wired to their Subnet interface on the VPC.
    let mut materialized_subnet_ips: BTreeSet<(String, Ipv4Addr)> = BTreeSet::new();
    for inst in &aws.instances {
        if let Some((vpc_id, gw_ip, plen)) = subnet_gw_ip.get(&inst.subnet_id)
            && let Ok(ip) = inst.private_ip.parse::<Ipv4Addr>()
            && let Ok(host_pfx) = Ipv4Prefix::new(ip, *plen)
        {
            let mut host = HostEndpoint::new(inst.instance_id.clone(), "eth0").with_ipv4(host_pfx);
            host.gateway_ipv4 = Some(*gw_ip);
            *snapshot = std::mem::take(snapshot).with_host(host);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(inst.instance_id.clone(), "eth0"),
                NodeInterface::new(vpc_id.clone(), inst.subnet_id.clone()),
            ));
            materialized_subnet_ips.insert((inst.subnet_id.clone(), ip));
        }
    }
    for eni in &aws.network_interfaces {
        if let Some((vpc_id, gw_ip, plen)) = subnet_gw_ip.get(&eni.subnet_id)
            && let Ok(ip) = eni.private_ip.parse::<Ipv4Addr>()
            && !materialized_subnet_ips.contains(&(eni.subnet_id.clone(), ip))
            && !snapshot_device_owns_ipv4(snapshot, ip)
            && let Ok(host_pfx) = Ipv4Prefix::new(ip, *plen)
        {
            let host_name = eni
                .instance_id
                .clone()
                .unwrap_or_else(|| eni.network_interface_id.clone());
            let mut host = HostEndpoint::new(host_name.clone(), "eth0").with_ipv4(host_pfx);
            host.gateway_ipv4 = Some(*gw_ip);
            *snapshot = std::mem::take(snapshot).with_host(host);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(host_name, "eth0"),
                NodeInterface::new(vpc_id.clone(), eni.subnet_id.clone()),
            ));
            materialized_subnet_ips.insert((eni.subnet_id.clone(), ip));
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

const fn alloc_p2p(counter: &mut u8) -> (Ipv4Addr, Ipv4Addr) {
    let idx = *counter;
    *counter = counter.saturating_add(1);
    (
        Ipv4Addr::new(169, 254, idx, 0),
        Ipv4Addr::new(169, 254, idx, 1),
    )
}

fn add_p2p_iface(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, 31) {
        iface.ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

fn parse_cloud_proto(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => IpProtocol::Tcp,
        "udp" | "17" => IpProtocol::Udp,
        "icmp" | "1" => IpProtocol::Icmp,
        _ => IpProtocol::Any,
    }
}

fn lower_nacl_entry(entry: &AwsNetworkAclEntry) -> AclLine {
    let action = if entry.rule_action.eq_ignore_ascii_case("allow") {
        AclAction::Permit
    } else {
        AclAction::Deny
    };
    let pfx = entry.cidr_block.parse::<Ipv4Prefix>().ok();
    let mut dst_ports = Vec::new();
    if let (Some(f), Some(t)) = (entry.from_port, entry.to_port)
        && let Ok(range) = PortRange::new(f, t)
    {
        dst_ports.push(range);
    }
    AclLine {
        name: None,
        sequence: Some(entry.rule_number),
        action,
        protocol: parse_cloud_proto(&entry.protocol),
        src_prefix: if entry.egress { None } else { pfx },
        dst_prefix: if entry.egress { pfx } else { None },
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

fn add_p2p_iface_with_plen(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr, plen: u8) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, plen) {
        iface.ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn lower_aws_vpc_endpoints(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
    p2p_idx: &mut u8,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for vpce in &aws.vpc_endpoints {
        if !vpc_models.contains_key(&vpce.vpc_id) {
            continue;
        }
        if vpce.endpoint_type.eq_ignore_ascii_case("Gateway") {
            let (vpc_ip, ep_ip) = alloc_p2p(p2p_idx);
            let mut ep_m = NeutralConfig::new();
            ep_m.hostname = Some(vpce.vpc_endpoint_id.clone());
            add_p2p_iface(&mut ep_m, &vpce.vpc_id, ep_ip);
            if let Some(vpc) = vpc_models.get_mut(&vpce.vpc_id) {
                add_p2p_iface(vpc, &vpce.vpc_endpoint_id, vpc_ip);
                gw_next_hop.insert((vpce.vpc_id.clone(), vpce.vpc_endpoint_id.clone()), ep_ip);
                for (idx, cidr) in vpce.target_service_cidrs.iter().enumerate() {
                    if let Ok(svc_pfx) = cidr.parse::<Ipv4Prefix>() {
                        vpc.static_routes.push(StaticRoute {
                            vrf: DEFAULT_VRF.to_string(),
                            prefix: IpPrefix::V4(svc_pfx),
                            next_hop: StaticRouteNextHop::Ip {
                                address: IpAddr::V4(ep_ip),
                            },
                            admin_distance: None,
                            tag: None,
                            track_id: None,
                        });
                        let svc_ip = if svc_pfx.prefix_len() >= 31 {
                            svc_pfx.network()
                        } else {
                            Ipv4Addr::from(u32::from(svc_pfx.network()) + 1)
                        };
                        if let Ok(iface_pfx) = Ipv4Prefix::new(svc_ip, svc_pfx.prefix_len()) {
                            let mut svc_iface = NeutralInterface::new(format!("svc-{idx}"));
                            svc_iface.ipv4_addresses.push(iface_pfx);
                            ep_m.interfaces.insert(svc_iface.name.clone(), svc_iface);
                        }
                    }
                }
            }
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(vpce.vpc_id.clone(), vpce.vpc_endpoint_id.clone()),
                NodeInterface::new(vpce.vpc_endpoint_id.clone(), vpce.vpc_id.clone()),
            ));
            snapshot.devices_mut().insert(
                vpce.vpc_endpoint_id.clone(),
                NeutralDeviceConfig::from_model(ep_m),
            );
        } else {
            // Interface / PrivateLink endpoint: private service IP in hosting subnet.
            let hosting_sub = vpce
                .subnet_ids
                .iter()
                .find_map(|sid| {
                    subnet_gw_ip
                        .get(sid)
                        .map(|info| (sid.clone(), info.clone()))
                })
                .or_else(|| {
                    subnet_gw_ip
                        .iter()
                        .find(|(_, (vid, _, _))| *vid == vpce.vpc_id)
                        .map(|(sid, info)| (sid.clone(), info.clone()))
                });
            if let Some((sub_id, (vpc_id, gw_ip, plen))) = hosting_sub
                && let Some(priv_ip_s) = &vpce.private_ip
                && let Ok(priv_ip) = priv_ip_s.parse::<Ipv4Addr>()
                && let Ok(ep_pfx) = Ipv4Prefix::new(priv_ip, plen)
            {
                let mut host =
                    HostEndpoint::new(vpce.vpc_endpoint_id.clone(), "eth0").with_ipv4(ep_pfx);
                host.gateway_ipv4 = Some(gw_ip);
                *snapshot = std::mem::take(snapshot).with_host(host);
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpce.vpc_endpoint_id.clone(), "eth0"),
                    NodeInterface::new(vpc_id, sub_id),
                ));
            }
            // Optional PrivateLink link to a provider target VPC for explicit service CIDRs.
            if let Some(target_vpc) = &vpce.target_vpc_id
                && vpc_models.contains_key(target_vpc)
                && !vpce.target_service_cidrs.is_empty()
            {
                let (ip_a, ip_b) = alloc_p2p(p2p_idx);
                let iface_name = format!("pl-{}", vpce.vpc_endpoint_id);
                if let Some(src_vpc) = vpc_models.get_mut(&vpce.vpc_id) {
                    add_p2p_iface(src_vpc, &iface_name, ip_a);
                    for cidr in &vpce.target_service_cidrs {
                        if let Ok(svc_pfx) = cidr.parse::<Ipv4Prefix>() {
                            src_vpc.static_routes.push(StaticRoute {
                                vrf: DEFAULT_VRF.to_string(),
                                prefix: IpPrefix::V4(svc_pfx),
                                next_hop: StaticRouteNextHop::Ip {
                                    address: IpAddr::V4(ip_b),
                                },
                                admin_distance: None,
                                tag: None,
                                track_id: None,
                            });
                        }
                    }
                }
                if let Some(dst_vpc) = vpc_models.get_mut(target_vpc) {
                    add_p2p_iface(dst_vpc, &iface_name, ip_b);
                }
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpce.vpc_id.clone(), iface_name.clone()),
                    NodeInterface::new(target_vpc.clone(), iface_name),
                ));
            }
        }
    }
}

fn lower_aws_network_firewalls(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
    fw_targets: &mut BTreeMap<(String, String), (String, Ipv4Addr)>,
    fw_subnets: &mut BTreeSet<(String, String)>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for fw in &aws.network_firewalls {
        let Some((sub_vpc, gw_ip, plen)) = subnet_gw_ip.get(&fw.subnet_id) else {
            continue;
        };
        if *sub_vpc != fw.vpc_id {
            continue;
        }
        let Ok(ep_ip) = fw.endpoint_ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(ep_pfx) = Ipv4Prefix::new(ep_ip, *plen) else {
            continue;
        };

        let mut fw_m = NeutralConfig::new();
        fw_m.hostname = Some(fw.firewall_name.clone());

        let mut stateless: Vec<&AwsNetworkFirewallRule> = fw.stateless_rules.iter().collect();
        stateless.sort_by_key(|r| r.priority);
        let mut stateful: Vec<&AwsNetworkFirewallRule> = fw.stateful_rules.iter().collect();
        stateful.sort_by_key(|r| r.priority);

        let mut acl_lines: Vec<AclLine> = Vec::new();
        for r in stateless {
            if r.action.eq_ignore_ascii_case("forward_to_sfe") {
                continue;
            }
            acl_lines.push(lower_aws_nfw_rule(r));
        }
        for r in stateful {
            acl_lines.push(lower_aws_nfw_rule(r));
        }

        let acl_name = format!("{}-policy", fw.firewall_name);
        let mut iface = NeutralInterface::new(fw.subnet_id.clone());
        iface.ipv4_addresses.push(ep_pfx);
        if !acl_lines.is_empty() {
            iface.ingress_ipv4_acl = Some(acl_name.clone());
            fw_m.ipv4_acls.insert(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name,
                    lines: acl_lines,
                },
            );
        }
        fw_m.interfaces.insert(fw.subnet_id.clone(), iface);

        if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
            fw_m.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(default_pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(*gw_ip),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
            });
        }

        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(fw.firewall_name.clone(), fw.subnet_id.clone()),
            NodeInterface::new(fw.vpc_id.clone(), fw.subnet_id.clone()),
        ));
        fw_targets.insert(
            (fw.vpc_id.clone(), fw.firewall_name.clone()),
            (fw.subnet_id.clone(), ep_ip),
        );
        fw_targets.insert(
            (fw.vpc_id.clone(), fw.endpoint_ip.clone()),
            (fw.subnet_id.clone(), ep_ip),
        );
        fw_subnets.insert((fw.vpc_id.clone(), fw.subnet_id.clone()));

        snapshot.devices_mut().insert(
            fw.firewall_name.clone(),
            NeutralDeviceConfig::from_model(fw_m),
        );
    }
}

fn lower_aws_nfw_rule(rule: &AwsNetworkFirewallRule) -> AclLine {
    let action = match rule.action.trim().to_ascii_lowercase().as_str() {
        "pass" | "allow" | "permit" => AclAction::Permit,
        _ => AclAction::Deny,
    };
    let src_prefix = if rule.source_cidr == "*" || rule.source_cidr.eq_ignore_ascii_case("any") {
        None
    } else {
        rule.source_cidr.parse::<Ipv4Prefix>().ok()
    };
    let dst_prefix =
        if rule.destination_cidr == "*" || rule.destination_cidr.eq_ignore_ascii_case("any") {
            None
        } else {
            rule.destination_cidr.parse::<Ipv4Prefix>().ok()
        };
    let mut dst_ports = Vec::new();
    if let Some(p) = rule.destination_port
        && let Ok(range) = PortRange::new(p, p)
    {
        dst_ports.push(range);
    }
    AclLine {
        name: None,
        sequence: Some(rule.priority),
        action,
        protocol: parse_cloud_proto(&rule.protocol),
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

fn resolve_route_fw_target(
    vpc_id: &str,
    route: &AwsRoute,
    fw_targets: &BTreeMap<(String, String), (String, Ipv4Addr)>,
) -> Option<(String, Ipv4Addr)> {
    let candidates = [
        route.firewall_name.as_deref(),
        route.next_hop_ip.as_deref(),
        route.gateway_id.as_deref(),
        route.vpc_endpoint_id.as_deref(),
        route.network_interface_id.as_deref(),
    ];
    for cand in candidates.into_iter().flatten() {
        if let Some(found) = fw_targets.get(&(vpc_id.to_string(), cand.to_string())) {
            return Some(found.clone());
        }
    }
    None
}

fn snapshot_device_owns_ipv4(snapshot: &NetworkSnapshot, ip: Ipv4Addr) -> bool {
    snapshot.devices().values().any(|dev| {
        dev.model
            .interfaces
            .values()
            .any(|iface| iface.enabled && iface.ipv4_addresses.iter().any(|p| p.addr() == ip))
    })
}

#[allow(clippy::too_many_lines)]
fn lower_aws_direct_connect_gateways(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    p2p_idx: &mut u8,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for dxgw in &aws.direct_connect_gateways {
        let mut dxgw_m = NeutralConfig::new();
        dxgw_m.hostname = Some(dxgw.direct_connect_gateway_id.clone());
        let mut bgp = BgpProcess::new(dxgw.amazon_side_asn);
        let vpc_internal_asn = if dxgw.amazon_side_asn == 65_534 {
            65_533
        } else {
            65_534
        };
        let tgw_internal_asn = if dxgw.amazon_side_asn == 65_532 {
            65_531
        } else {
            65_532
        };

        for vpc_id in &dxgw.attached_vpc_ids {
            let (vpc_ip, dxgw_ip) = alloc_p2p(p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &dxgw.direct_connect_gateway_id, vpc_ip);
                add_p2p_iface(&mut dxgw_m, vpc_id, dxgw_ip);
                gw_next_hop.insert(
                    (vpc_id.clone(), dxgw.direct_connect_gateway_id.clone()),
                    dxgw_ip,
                );
                if bgp.router_id.is_none() {
                    bgp.router_id = Some(dxgw_ip);
                }
                if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id)
                    && let Ok(v_pfx) = vpc_def.cidr_block.parse::<Ipv4Prefix>()
                {
                    dxgw_m.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(v_pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(vpc_ip),
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                    });
                    bgp.networks.push(IpPrefix::V4(v_pfx));
                }

                // Internal BGP handoff so on-prem BGP prefixes propagate automatically into VPC RIBs.
                if !dxgw.bgp_peers.is_empty() {
                    let mut to_vpc_nbr = BgpNeighbor::new(IpAddr::V4(vpc_ip));
                    to_vpc_nbr.remote_as = Some(vpc_internal_asn);
                    to_vpc_nbr.next_hop_self = true;
                    bgp.neighbors.insert(IpAddr::V4(vpc_ip), to_vpc_nbr);

                    let mut to_dxgw_nbr = BgpNeighbor::new(IpAddr::V4(dxgw_ip));
                    to_dxgw_nbr.remote_as = Some(dxgw.amazon_side_asn);
                    if let Some(existing) =
                        vpc.bgp_processes.iter_mut().find(|p| p.vrf == DEFAULT_VRF)
                    {
                        existing.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
                    } else {
                        let mut vpc_bgp = BgpProcess::new(vpc_internal_asn);
                        vpc_bgp.router_id = Some(vpc_ip);
                        vpc_bgp.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
                        vpc.bgp_processes.push(vpc_bgp);
                    }
                }

                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), dxgw.direct_connect_gateway_id.clone()),
                    NodeInterface::new(dxgw.direct_connect_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }

        // Direct Connect Gateway <-> Transit Gateway associations.
        // `allowed_prefixes` governs ONLY TGW -> DXGW -> on-prem advertisements;
        // on-prem -> DXGW -> TGW advertisements MUST NOT be filtered.
        for assoc in aws
            .direct_connect_gateway_associations
            .iter()
            .filter(|a| a.direct_connect_gateway_id == dxgw.direct_connect_gateway_id)
        {
            lower_dxgw_tgw_association(
                snapshot,
                aws,
                dxgw,
                assoc,
                tgw_internal_asn,
                &mut dxgw_m,
                &mut bgp,
                p2p_idx,
                extra_l1,
            );
        }

        for (idx, peer) in dxgw.bgp_peers.iter().enumerate() {
            let Ok(local_ip) = peer.local_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(remote_ip) = peer.peer_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if bgp.router_id.is_none() {
                bgp.router_id = Some(local_ip);
            }
            let plen = peer.prefix_len.unwrap_or(30);
            let iface_name = format!("bgp-peer-{idx}");
            add_p2p_iface_with_plen(&mut dxgw_m, &iface_name, local_ip, plen);

            let mut nbr = BgpNeighbor::new(IpAddr::V4(remote_ip));
            nbr.remote_as = Some(peer.peer_asn);
            bgp.neighbors.insert(IpAddr::V4(remote_ip), nbr);

            if let (Some(rem_dev), Some(rem_if)) = (&peer.remote_device, &peer.remote_interface) {
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(dxgw.direct_connect_gateway_id.clone(), iface_name),
                    NodeInterface::new(rem_dev.clone(), rem_if.clone()),
                ));
            }
        }

        dxgw_m.bgp_processes.push(bgp);
        snapshot.devices_mut().insert(
            dxgw.direct_connect_gateway_id.clone(),
            NeutralDeviceConfig::from_model(dxgw_m),
        );
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn lower_dxgw_tgw_association(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    dxgw: &AwsDirectConnectGateway,
    assoc: &AwsDirectConnectGatewayAssociation,
    tgw_internal_asn: u32,
    dxgw_m: &mut NeutralConfig,
    bgp: &mut BgpProcess,
    p2p_idx: &mut u8,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    let Some(tgw_dev) = snapshot.devices_mut().get_mut(&assoc.associated_gateway_id) else {
        return;
    };
    let (tgw_ip, dxgw_ip) = alloc_p2p(p2p_idx);
    add_p2p_iface(&mut tgw_dev.model, &dxgw.direct_connect_gateway_id, tgw_ip);
    add_p2p_iface(dxgw_m, &assoc.associated_gateway_id, dxgw_ip);
    if bgp.router_id.is_none() {
        bgp.router_id = Some(dxgw_ip);
    }

    // DXGW -> TGW neighbor: NO export/import filter so all on-prem prefixes propagate into TGW.
    let mut to_tgw_nbr = BgpNeighbor::new(IpAddr::V4(tgw_ip));
    to_tgw_nbr.remote_as = Some(tgw_internal_asn);
    to_tgw_nbr.next_hop_self = true;
    bgp.neighbors.insert(IpAddr::V4(tgw_ip), to_tgw_nbr);

    // TGW -> DXGW neighbor: apply `allowed_prefixes` ONLY as export_policy (never import_policy).
    let mut to_dxgw_nbr = BgpNeighbor::new(IpAddr::V4(dxgw_ip));
    to_dxgw_nbr.remote_as = Some(dxgw.amazon_side_asn);
    to_dxgw_nbr.next_hop_self = true;

    if !assoc.allowed_prefixes.is_empty() {
        let pl_name = format!("dxgw-allowed-{}", dxgw.direct_connect_gateway_id);
        let rp_name = format!("dxgw-export-{}", dxgw.direct_connect_gateway_id);
        let mut entries = Vec::new();
        let mut seq = 10_u32;
        for cidr in &assoc.allowed_prefixes {
            if let Ok(pfx) = cidr.parse::<Ipv4Prefix>() {
                entries.push(PrefixListEntry {
                    sequence: Some(seq),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V4(pfx),
                    min_prefix_len: None,
                    max_prefix_len: Some(32),
                });
                seq = seq.saturating_add(10);
            }
        }
        tgw_dev.model.prefix_lists.insert(
            pl_name.clone(),
            PrefixList {
                name: pl_name.clone(),
                entries,
            },
        );
        let mut permit_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        permit_stmt.sequence = Some(10);
        permit_stmt.match_prefix_lists.push(pl_name);
        let mut deny_stmt = RoutePolicyStatement::new(RoutePolicyAction::Deny);
        deny_stmt.sequence = Some(20);
        tgw_dev.model.route_policies.insert(
            rp_name.clone(),
            RoutePolicy {
                name: rp_name.clone(),
                statements: vec![permit_stmt, deny_stmt],
            },
        );
        to_dxgw_nbr.export_policy = Some(rp_name);
    }

    let attached_vpc_prefixes: Vec<IpPrefix> = aws
        .transit_gateways
        .iter()
        .find(|t| t.transit_gateway_id == assoc.associated_gateway_id)
        .map_or_default(|tgw_def| {
            tgw_def
                .attached_vpc_ids
                .iter()
                .filter_map(|vid| aws.vpcs.iter().find(|v| v.vpc_id == *vid))
                .filter_map(|v| v.cidr_block.parse::<Ipv4Prefix>().ok())
                .map(IpPrefix::V4)
                .collect()
        });

    if let Some(existing) = tgw_dev
        .model
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == DEFAULT_VRF)
    {
        for pfx in attached_vpc_prefixes {
            if !existing.networks.contains(&pfx) {
                existing.networks.push(pfx);
            }
        }
        existing.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
    } else {
        let mut tgw_bgp = BgpProcess::new(tgw_internal_asn);
        tgw_bgp.router_id = Some(tgw_ip);
        tgw_bgp.networks = attached_vpc_prefixes;
        tgw_bgp.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
        tgw_dev.model.bgp_processes.push(tgw_bgp);
    }

    extra_l1.push(Layer1Edge::new(
        NodeInterface::new(
            assoc.associated_gateway_id.clone(),
            dxgw.direct_connect_gateway_id.clone(),
        ),
        NodeInterface::new(
            dxgw.direct_connect_gateway_id.clone(),
            assoc.associated_gateway_id.clone(),
        ),
    ));
}

#[allow(clippy::too_many_lines)]
fn lower_aws_client_vpn_endpoints(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    p2p_idx: &mut u8,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for cvpn in &aws.client_vpn_endpoints {
        if !vpc_models.contains_key(&cvpn.vpc_id) {
            continue;
        }
        let Ok(client_pfx) = cvpn.client_cidr_block.parse::<Ipv4Prefix>() else {
            continue;
        };

        let mut cvpn_m = NeutralConfig::new();
        cvpn_m.hostname = Some(cvpn.client_vpn_endpoint_id.clone());

        // Build authorization ACLs enforcing AuthorizationRules:
        // - outbound (client -> VPC): permit authorized TargetNetworkCidrs as dst_prefix, deny rest
        // - return (VPC -> client): permit authorized TargetNetworkCidrs as src_prefix to ClientCidrBlock, deny rest
        let out_acl_name = format!("{}-auth-out", cvpn.client_vpn_endpoint_id);
        let ret_acl_name = format!("{}-auth-ret", cvpn.client_vpn_endpoint_id);
        let mut out_lines: Vec<AclLine> = Vec::new();
        let mut ret_lines: Vec<AclLine> = Vec::new();
        let mut seq = 10_u32;

        for rule in &cvpn.authorization_rules {
            if !rule.authorize_all_groups {
                continue;
            }
            let Ok(target_pfx) = rule.target_network_cidr.parse::<Ipv4Prefix>() else {
                continue;
            };
            out_lines.push(AclLine {
                name: None,
                sequence: Some(seq),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: Some(target_pfx),
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
            });
            ret_lines.push(AclLine {
                name: None,
                sequence: Some(seq),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: Some(target_pfx),
                dst_prefix: Some(client_pfx),
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
            });
            seq = seq.saturating_add(10);
        }

        let deny_any = AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Deny,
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
        };
        out_lines.push(deny_any.clone());
        ret_lines.push(deny_any);

        cvpn_m.ipv4_acls.insert(
            out_acl_name.clone(),
            IpAccessList {
                name: out_acl_name.clone(),
                lines: out_lines,
            },
        );
        cvpn_m.ipv4_acls.insert(
            ret_acl_name.clone(),
            IpAccessList {
                name: ret_acl_name.clone(),
                lines: ret_lines,
            },
        );

        // Client-pool interface for VPN client addresses.
        let pool_ip = if client_pfx.prefix_len() >= 31 {
            client_pfx.network()
        } else {
            Ipv4Addr::from(u32::from(client_pfx.network()) + 1)
        };
        if let Ok(pool_iface_pfx) = Ipv4Prefix::new(pool_ip, client_pfx.prefix_len()) {
            let mut pool_iface = NeutralInterface::new("client-pool");
            pool_iface.ipv4_addresses.push(pool_iface_pfx);
            pool_iface.ingress_ipv4_acl = Some(out_acl_name.clone());
            cvpn_m
                .interfaces
                .insert(pool_iface.name.clone(), pool_iface);
        }

        // /31 P2P link between Client VPN endpoint and owning VPC.
        let (vpc_ip, cvpn_ip) = alloc_p2p(p2p_idx);
        add_p2p_iface(&mut cvpn_m, &cvpn.vpc_id, cvpn_ip);
        if let Some(p2p_iface) = cvpn_m.interfaces.get_mut(&cvpn.vpc_id) {
            p2p_iface.egress_ipv4_acl = Some(out_acl_name);
            p2p_iface.ingress_ipv4_acl = Some(ret_acl_name);
        }

        if let Some(vpc) = vpc_models.get_mut(&cvpn.vpc_id) {
            add_p2p_iface(vpc, &cvpn.client_vpn_endpoint_id, vpc_ip);
            gw_next_hop.insert(
                (cvpn.vpc_id.clone(), cvpn.client_vpn_endpoint_id.clone()),
                cvpn_ip,
            );
            vpc.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(client_pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(cvpn_ip),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
            });
        }

        // Forward routes on Client VPN endpoint toward the owning VPC.
        let mut routed_prefixes: BTreeSet<Ipv4Prefix> = BTreeSet::new();
        if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == cvpn.vpc_id)
            && let Ok(vpc_pfx) = vpc_def.cidr_block.parse::<Ipv4Prefix>()
        {
            routed_prefixes.insert(vpc_pfx);
        }
        for r in &cvpn.routes {
            if let Ok(dst_pfx) = r.destination_cidr_block.parse::<Ipv4Prefix>() {
                routed_prefixes.insert(dst_pfx);
            }
        }
        if !cvpn.split_tunnel
            && let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>()
        {
            routed_prefixes.insert(default_pfx);
        }
        for pfx in routed_prefixes {
            cvpn_m.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(vpc_ip),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
            });
        }

        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(cvpn.vpc_id.clone(), cvpn.client_vpn_endpoint_id.clone()),
            NodeInterface::new(cvpn.client_vpn_endpoint_id.clone(), cvpn.vpc_id.clone()),
        ));
        snapshot.devices_mut().insert(
            cvpn.client_vpn_endpoint_id.clone(),
            NeutralDeviceConfig::from_model(cvpn_m),
        );
    }
}
