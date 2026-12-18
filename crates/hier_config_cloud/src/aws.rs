//! AWS networking model lowering into [`NeutralDeviceConfig`] & [`NetworkSnapshot`].

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::firewall::{FirewallSessionConfig, SecurityZone, ZonePolicyRule};
use hier_config_ir::linux_tc::{LinuxPolicyRule, LinuxRuleAction};
use hier_config_ir::load_balancer::{
    LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule, PbrEntry, PbrPolicy};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange, TcpFlags};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess, CommunityList, CommunityListEntry};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};
use serde::{Deserialize, Serialize};

/// Per-account AWS resource snapshot inside a multi-account [`AwsSnapshot`] (`LV#28`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsAccountSnapshot {
    /// Optional 12-digit AWS account identifier (e.g. `"111122223333"`).
    #[serde(default)]
    pub account_id: Option<String>,
    /// Embedded AWS resource collections owned or visible in this account.
    #[serde(flatten)]
    pub snapshot: AwsSnapshot,
}

/// Top-level AWS region/account JSON snapshot (compatible with Batfish `aws_configs/` JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSnapshot {
    /// Optional per-account resource snapshots merged before lowering (`LV#28`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<AwsAccountSnapshot>,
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
    /// AWS Direct Connect Virtual Interfaces (Private / Transit VIFs).
    #[serde(default)]
    pub direct_connect_virtual_interfaces: Vec<AwsDirectConnectVirtualInterface>,
    /// AWS Direct Connect Gateway Associations (DXGW <-> TGW).
    #[serde(default)]
    pub direct_connect_gateway_associations: Vec<AwsDirectConnectGatewayAssociation>,
    /// AWS Virtual Private Gateways (VGWs).
    #[serde(default)]
    pub vpn_gateways: Vec<AwsVpnGateway>,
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
    /// When `true`, materializes an `"internet"` endpoint (`8.8.8.8/32`) wired to all IGWs
    /// so external-to-PublicIp and outbound `8.8.8.8` probes trace end-to-end.
    #[serde(default)]
    pub synthesize_internet: bool,
}

/// Secondary CIDR association entry inside [`AwsVpc::cidr_block_association_set`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpcCidrBlockAssociation {
    /// Associated IPv4 CIDR block.
    pub cidr_block: String,
}

/// AWS VPC definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpc {
    /// VPC ID (e.g. `vpc-1234`).
    pub vpc_id: String,
    /// Primary IPv4 CIDR block.
    #[serde(default)]
    pub cidr_block: String,
    /// Optional additional/secondary IPv4 CIDR blocks associated with this VPC.
    #[serde(default, alias = "CidrBlocks")]
    pub secondary_cidr_blocks: Vec<String>,
    /// Optional AWS `DescribeVpcs`-style `CidrBlockAssociationSet`.
    #[serde(default)]
    pub cidr_block_association_set: Vec<AwsVpcCidrBlockAssociation>,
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
    /// Optional owning VPC ID (inferred from `subnet_id` when omitted).
    #[serde(default)]
    pub vpc_id: Option<String>,
    /// Public Elastic IPv4 address.
    #[serde(default)]
    pub public_ip: String,
    /// Private IPv4 address.
    #[serde(default)]
    pub private_ip: String,
}

/// BGP ECMP AS-path matching mode for AWS Transit Gateways, Virtual Private
/// Gateways (VGWs), and Direct Connect Gateways.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AwsBgpMultipathAsPathMatchMode {
    /// ECMP requires identical AS-path sequences (`multipath_relax = false`).
    /// Matches AWS Virtual Private Gateway (VGW) strict AS-path matching.
    #[default]
    ExactPath,
    /// ECMP requires equal AS-path length regardless of ASN sequence (`multipath_relax = true`).
    /// Matches AWS Transit Gateway (`VpnEcmpSupport = "enable"`) and DXGW multipath behavior.
    PathLength,
}

const fn default_aws_asn() -> u32 {
    64_512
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
    /// Optional Amazon-side BGP ASN (defaults to `64512` when BGP peers are configured).
    #[serde(default)]
    pub amazon_side_asn: Option<u32>,
    /// VPN/BGP ECMP support (`"enable"` or `"disable"`, defaults to enabled).
    #[serde(default)]
    pub vpn_ecmp_support: Option<String>,
    /// BGP ECMP AS-path matching mode (defaults to [`AwsBgpMultipathAsPathMatchMode::PathLength`]).
    #[serde(default)]
    pub multipath_as_path_match_mode: Option<AwsBgpMultipathAsPathMatchMode>,
    /// Direct eBGP peers attached to this Transit Gateway (e.g. Site-to-Site VPN / Connect peers).
    #[serde(default)]
    pub bgp_peers: Vec<AwsDirectConnectBgpPeer>,
}

/// AWS Virtual Private Gateway (VGW) linking attached VPCs to on-prem eBGP peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpnGateway {
    /// VGW ID (e.g. `vgw-1`).
    pub vpn_gateway_id: String,
    /// Amazon-side BGP ASN (defaults to `64512`).
    #[serde(default = "default_aws_asn")]
    pub amazon_side_asn: u32,
    /// Attached VPC IDs.
    #[serde(default)]
    pub attached_vpc_ids: Vec<String>,
    /// On-prem BGP peer sessions.
    #[serde(default)]
    pub bgp_peers: Vec<AwsDirectConnectBgpPeer>,
    /// Whether BGP ECMP multipath is enabled (defaults to `true`).
    #[serde(default)]
    pub ecmp_enabled: Option<bool>,
    /// BGP ECMP AS-path matching mode (defaults to [`AwsBgpMultipathAsPathMatchMode::ExactPath`]).
    #[serde(default)]
    pub multipath_as_path_match_mode: Option<AwsBgpMultipathAsPathMatchMode>,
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
    /// Optional attached Security Group IDs (Interface endpoints).
    #[serde(default)]
    pub security_group_ids: Vec<String>,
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

/// On-prem eBGP peer session on an [`AwsDirectConnectGateway`], [`AwsTransitGateway`],
/// or [`AwsVpnGateway`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsDirectConnectBgpPeer {
    /// Local gateway BGP interface IPv4 address.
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
    /// Optional Direct Connect Virtual Interface ID (e.g. `dxvif-1`).
    #[serde(default)]
    pub virtual_interface_id: Option<String>,
    /// Whether AWS Direct Connect `SiteLink` is enabled on this VIF (`siteLinkEnabled`).
    #[serde(default, alias = "siteLinkEnabled")]
    pub site_link_enabled: bool,
}

/// AWS Direct Connect Virtual Interface (Private / Transit VIF) attached to a DXGW.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsDirectConnectVirtualInterface {
    /// Virtual Interface ID (e.g. `dxvif-site-a`).
    pub virtual_interface_id: String,
    /// Owning Direct Connect Gateway ID (e.g. `dxgw-1`).
    pub direct_connect_gateway_id: String,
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
    /// Whether AWS Direct Connect `SiteLink` is enabled on this VIF (`siteLinkEnabled`).
    #[serde(default, alias = "siteLinkEnabled")]
    pub site_link_enabled: bool,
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
    /// BGP ECMP AS-path matching mode (defaults to [`AwsBgpMultipathAsPathMatchMode::PathLength`]).
    #[serde(default)]
    pub multipath_as_path_match_mode: Option<AwsBgpMultipathAsPathMatchMode>,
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

fn deserialize_opt_port<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<i32>::deserialize(deserializer)?;
    Ok(opt.and_then(|v| u16::try_from(v).ok()))
}

fn default_aws_sg_egress() -> Vec<AwsSecurityGroupRule> {
    vec![AwsSecurityGroupRule {
        ip_protocol: "-1".to_string(),
        from_port: None,
        to_port: None,
        cidr_ip: "0.0.0.0/0".to_string(),
        source_security_group_id: None,
    }]
}

/// Single rule inside an [`AwsSecurityGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSecurityGroupRule {
    /// Protocol (`"-1"`, `"tcp"`, `"udp"`, `"icmp"`).
    pub ip_protocol: String,
    /// Optional start port.
    #[serde(default, deserialize_with = "deserialize_opt_port")]
    pub from_port: Option<u16>,
    /// Optional end port.
    #[serde(default, deserialize_with = "deserialize_opt_port")]
    pub to_port: Option<u16>,
    /// Matched IPv4 CIDR block.
    #[serde(default)]
    pub cidr_ip: String,
    /// Optional referenced peer Security Group ID (`LV#31` / `LV#28`).
    #[serde(default, alias = "ReferencedGroupId", alias = "GroupId")]
    pub source_security_group_id: Option<String>,
}

/// AWS stateful Security Group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSecurityGroup {
    /// Security Group ID.
    pub group_id: String,
    /// Owning VPC ID.
    #[serde(default)]
    pub vpc_id: String,
    /// Stateful inbound permit rules.
    #[serde(default)]
    pub ingress: Vec<AwsSecurityGroupRule>,
    /// Stateful outbound permit rules (defaults to AWS's `0.0.0.0/0` allow-all when omitted;
    /// an explicit `"Egress": []` revokes all outbound rules).
    #[serde(default = "default_aws_sg_egress")]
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
    /// Load balancer type (`"application"` for ALB, `"network"` for NLB; `LV#35`).
    #[serde(default, alias = "Type")]
    pub load_balancer_type: Option<String>,
    /// Deployment scheme (`"internet-facing"` or `"internal"`).
    #[serde(default)]
    pub scheme: Option<String>,
    /// Whether client source IP is preserved without SNAT (`true` by default on `"network"` NLBs).
    #[serde(default)]
    pub preserve_client_ip: Option<bool>,
    /// Optional listener IP protocol (`"tcp"` / `"udp"`, defaults to TCP `6`).
    #[serde(default)]
    pub protocol: Option<String>,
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
    /// Optional attachment device index (`0` = primary ENI).
    #[serde(default)]
    pub device_index: Option<u32>,
    /// Attached Security Group IDs.
    #[serde(default)]
    pub security_group_ids: Vec<String>,
    /// Optional associated public IPv4 address (`Association.PublicIp`).
    #[serde(default, alias = "PublicIpAddress")]
    pub public_ip: Option<String>,
}

/// AWS EC2 Instance endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsInstance {
    /// Instance ID (e.g. `i-web1`).
    pub instance_id: String,
    /// Hosting Subnet ID (optional when `network_interfaces` is populated).
    #[serde(default)]
    pub subnet_id: String,
    /// Private IPv4 address (optional when `network_interfaces` is populated).
    #[serde(default)]
    pub private_ip: String,
    /// Optional associated public IPv4 address.
    #[serde(default, alias = "PublicIpAddress")]
    pub public_ip: Option<String>,
    /// Optional primary Network Interface ID (e.g. `eni-1234`).
    #[serde(default)]
    pub network_interface_id: Option<String>,
    /// Optional inline attached Network Interfaces (multi-ENI EC2 instances).
    #[serde(default)]
    pub network_interfaces: Vec<AwsNetworkInterface>,
    /// Attached Security Group IDs.
    #[serde(default)]
    pub security_group_ids: Vec<String>,
}

impl AwsSnapshot {
    /// Merges all resources (and any nested `accounts`) from `other` into `self`,
    /// deduplicating shared VPCs, subnets, gateways, route tables, NACLs, SGs,
    /// VPC peerings, endpoints, load balancers, ENIs, and EC2 instances (`LV#28`).
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn merge(&mut self, mut other: Self) {
        let nested = std::mem::take(&mut other.accounts);

        for vpc in other.vpcs {
            if let Some(existing) = self.vpcs.iter_mut().find(|v| v.vpc_id == vpc.vpc_id) {
                if existing.cidr_block.is_empty() && !vpc.cidr_block.is_empty() {
                    existing.cidr_block = vpc.cidr_block;
                } else if !vpc.cidr_block.is_empty()
                    && vpc.cidr_block != existing.cidr_block
                    && !existing.secondary_cidr_blocks.contains(&vpc.cidr_block)
                {
                    existing.secondary_cidr_blocks.push(vpc.cidr_block);
                }
                for sec in vpc.secondary_cidr_blocks {
                    if sec != existing.cidr_block && !existing.secondary_cidr_blocks.contains(&sec)
                    {
                        existing.secondary_cidr_blocks.push(sec);
                    }
                }
                for assoc in vpc.cidr_block_association_set {
                    if !existing
                        .cidr_block_association_set
                        .iter()
                        .any(|a| a.cidr_block == assoc.cidr_block)
                    {
                        existing.cidr_block_association_set.push(assoc);
                    }
                }
            } else {
                self.vpcs.push(vpc);
            }
        }

        for sub in other.subnets {
            if !self.subnets.iter().any(|s| s.subnet_id == sub.subnet_id) {
                self.subnets.push(sub);
            }
        }

        for rt in other.route_tables {
            if let Some(existing) = self
                .route_tables
                .iter_mut()
                .find(|r| r.route_table_id == rt.route_table_id)
            {
                for sid in rt.subnet_ids {
                    if !existing.subnet_ids.contains(&sid) {
                        existing.subnet_ids.push(sid);
                    }
                }
                for route in rt.routes {
                    if !existing.routes.contains(&route) {
                        existing.routes.push(route);
                    }
                }
            } else {
                self.route_tables.push(rt);
            }
        }

        for igw in other.internet_gateways {
            if let Some(existing) = self
                .internet_gateways
                .iter_mut()
                .find(|g| g.internet_gateway_id == igw.internet_gateway_id)
            {
                for vid in igw.vpc_ids {
                    if !existing.vpc_ids.contains(&vid) {
                        existing.vpc_ids.push(vid);
                    }
                }
            } else {
                self.internet_gateways.push(igw);
            }
        }

        for nat in other.nat_gateways {
            if !self
                .nat_gateways
                .iter()
                .any(|n| n.nat_gateway_id == nat.nat_gateway_id)
            {
                self.nat_gateways.push(nat);
            }
        }

        for tgw in other.transit_gateways {
            if let Some(existing) = self
                .transit_gateways
                .iter_mut()
                .find(|t| t.transit_gateway_id == tgw.transit_gateway_id)
            {
                for vid in tgw.attached_vpc_ids {
                    if !existing.attached_vpc_ids.contains(&vid) {
                        existing.attached_vpc_ids.push(vid);
                    }
                }
                for peer in tgw.bgp_peers {
                    if !existing.bgp_peers.contains(&peer) {
                        existing.bgp_peers.push(peer);
                    }
                }
            } else {
                self.transit_gateways.push(tgw);
            }
        }

        for trt in other.transit_gateway_route_tables {
            if let Some(existing) = self
                .transit_gateway_route_tables
                .iter_mut()
                .find(|t| t.transit_gateway_route_table_id == trt.transit_gateway_route_table_id)
            {
                for vid in trt.associated_vpc_ids {
                    if !existing.associated_vpc_ids.contains(&vid) {
                        existing.associated_vpc_ids.push(vid);
                    }
                }
                for route in trt.routes {
                    if !existing.routes.contains(&route) {
                        existing.routes.push(route);
                    }
                }
            } else {
                self.transit_gateway_route_tables.push(trt);
            }
        }

        for pcx in other.vpc_peering_connections {
            if !self
                .vpc_peering_connections
                .iter()
                .any(|p| p.vpc_peering_connection_id == pcx.vpc_peering_connection_id)
            {
                self.vpc_peering_connections.push(pcx);
            }
        }

        for vpce in other.vpc_endpoints {
            if !self
                .vpc_endpoints
                .iter()
                .any(|e| e.vpc_endpoint_id == vpce.vpc_endpoint_id)
            {
                self.vpc_endpoints.push(vpce);
            }
        }

        for fw in other.network_firewalls {
            if !self
                .network_firewalls
                .iter()
                .any(|f| f.firewall_name == fw.firewall_name)
            {
                self.network_firewalls.push(fw);
            }
        }

        for dxgw in other.direct_connect_gateways {
            if let Some(existing) = self
                .direct_connect_gateways
                .iter_mut()
                .find(|d| d.direct_connect_gateway_id == dxgw.direct_connect_gateway_id)
            {
                for vid in dxgw.attached_vpc_ids {
                    if !existing.attached_vpc_ids.contains(&vid) {
                        existing.attached_vpc_ids.push(vid);
                    }
                }
                for peer in dxgw.bgp_peers {
                    if !existing.bgp_peers.contains(&peer) {
                        existing.bgp_peers.push(peer);
                    }
                }
            } else {
                self.direct_connect_gateways.push(dxgw);
            }
        }

        for vif in other.direct_connect_virtual_interfaces {
            if !self
                .direct_connect_virtual_interfaces
                .iter()
                .any(|v| v.virtual_interface_id == vif.virtual_interface_id)
            {
                self.direct_connect_virtual_interfaces.push(vif);
            }
        }

        for assoc in other.direct_connect_gateway_associations {
            if let Some(existing) = self
                .direct_connect_gateway_associations
                .iter_mut()
                .find(|a| {
                    a.direct_connect_gateway_id == assoc.direct_connect_gateway_id
                        && a.associated_gateway_id == assoc.associated_gateway_id
                })
            {
                for pfx in assoc.allowed_prefixes {
                    if !existing.allowed_prefixes.contains(&pfx) {
                        existing.allowed_prefixes.push(pfx);
                    }
                }
            } else {
                self.direct_connect_gateway_associations.push(assoc);
            }
        }

        for vgw in other.vpn_gateways {
            if let Some(existing) = self
                .vpn_gateways
                .iter_mut()
                .find(|v| v.vpn_gateway_id == vgw.vpn_gateway_id)
            {
                for vid in vgw.attached_vpc_ids {
                    if !existing.attached_vpc_ids.contains(&vid) {
                        existing.attached_vpc_ids.push(vid);
                    }
                }
                for peer in vgw.bgp_peers {
                    if !existing.bgp_peers.contains(&peer) {
                        existing.bgp_peers.push(peer);
                    }
                }
            } else {
                self.vpn_gateways.push(vgw);
            }
        }

        for cvpn in other.client_vpn_endpoints {
            if !self
                .client_vpn_endpoints
                .iter()
                .any(|c| c.client_vpn_endpoint_id == cvpn.client_vpn_endpoint_id)
            {
                self.client_vpn_endpoints.push(cvpn);
            }
        }

        for nacl in other.network_acls {
            if let Some(existing) = self
                .network_acls
                .iter_mut()
                .find(|n| n.network_acl_id == nacl.network_acl_id)
            {
                for sid in nacl.subnet_ids {
                    if !existing.subnet_ids.contains(&sid) {
                        existing.subnet_ids.push(sid);
                    }
                }
                for entry in nacl.entries {
                    if !existing.entries.contains(&entry) {
                        existing.entries.push(entry);
                    }
                }
            } else {
                self.network_acls.push(nacl);
            }
        }

        for sg in other.security_groups {
            if let Some(existing) = self
                .security_groups
                .iter_mut()
                .find(|s| s.group_id == sg.group_id)
            {
                for rule in sg.ingress {
                    if !existing.ingress.contains(&rule) {
                        existing.ingress.push(rule);
                    }
                }
                for rule in sg.egress {
                    if !existing.egress.contains(&rule) {
                        existing.egress.push(rule);
                    }
                }
            } else {
                self.security_groups.push(sg);
            }
        }

        for lb in other.load_balancers {
            if !self
                .load_balancers
                .iter()
                .any(|l| l.vpc_id == lb.vpc_id && l.name == lb.name)
            {
                self.load_balancers.push(lb);
            }
        }

        for eni in other.network_interfaces {
            if let Some(existing) = self
                .network_interfaces
                .iter_mut()
                .find(|e| e.network_interface_id == eni.network_interface_id)
            {
                if existing.instance_id.is_none() {
                    existing.instance_id = eni.instance_id;
                }
                if existing.device_index.is_none() {
                    existing.device_index = eni.device_index;
                }
                for sg_id in eni.security_group_ids {
                    if !existing.security_group_ids.contains(&sg_id) {
                        existing.security_group_ids.push(sg_id);
                    }
                }
            } else {
                self.network_interfaces.push(eni);
            }
        }

        for inst in other.instances {
            if let Some(existing) = self
                .instances
                .iter_mut()
                .find(|i| i.instance_id == inst.instance_id)
            {
                if existing.subnet_id.is_empty() {
                    existing.subnet_id = inst.subnet_id;
                }
                if existing.private_ip.is_empty() {
                    existing.private_ip = inst.private_ip;
                }
                if existing.network_interface_id.is_none() {
                    existing.network_interface_id = inst.network_interface_id;
                }
                for eni in inst.network_interfaces {
                    if !existing
                        .network_interfaces
                        .iter()
                        .any(|e| e.network_interface_id == eni.network_interface_id)
                    {
                        existing.network_interfaces.push(eni);
                    }
                }
                for sg_id in inst.security_group_ids {
                    if !existing.security_group_ids.contains(&sg_id) {
                        existing.security_group_ids.push(sg_id);
                    }
                }
            } else {
                self.instances.push(inst);
            }
        }

        if other.synthesize_internet {
            self.synthesize_internet = true;
        }
        for acct in nested {
            self.merge(acct.snapshot);
        }
    }

    /// Returns a flattened, deduplicated [`AwsSnapshot`] merging top-level resources
    /// and all entries in [`Self::accounts`] (`LV#28`).
    #[must_use]
    pub fn merged(&self) -> Self {
        let mut out = Self::default();
        out.merge(self.clone());
        out
    }
}

/// Parses an AWS JSON document into an [`AwsSnapshot`].
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn parse_aws_snapshot_json(json_str: &str) -> Result<AwsSnapshot, serde_json::Error> {
    serde_json::from_str(json_str)
}

/// Lowers an [`AwsSnapshot`] JSON string directly into `snapshot`, recording an
/// `"AWS"` [`hier_config_topology::SnapshotFileParseStatus`] entry under
/// `"aws_configs/aws.json"`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed (after recording a
/// `"FAILED"` parse-status entry on `snapshot`).
pub fn load_aws_json_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    load_aws_json_with_source_into_snapshot(snapshot, "aws_configs/aws.json", json_str)
}

/// Lowers an [`AwsSnapshot`] JSON string into `snapshot` and records an `"AWS"`
/// [`hier_config_topology::SnapshotFileParseStatus`] entry under `file_name`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed (after recording a
/// `"FAILED"` parse-status entry on `snapshot`).
pub fn load_aws_json_with_source_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    file_name: &str,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    crate::record_cloud_parse_result(
        snapshot,
        file_name,
        "AWS",
        parse_aws_snapshot_json(json_str),
        lower_aws_into_snapshot,
    )
}

/// Lowers an [`AwsSnapshot`] into vendor-neutral router/firewall/LB devices and
/// EC2 [`HostEndpoint`]s inside `snapshot`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn lower_aws_into_snapshot(snapshot: &mut NetworkSnapshot, raw_aws: &AwsSnapshot) {
    let merged = raw_aws.merged();
    let aws = &merged;

    let mut vpc_models: BTreeMap<String, NeutralConfig> = BTreeMap::new();
    let mut subnet_gw_ip: BTreeMap<String, (String, Ipv4Addr, u8)> = BTreeMap::new();
    let mut extra_l1: Vec<Layer1Edge> = Vec::new();

    for vpc in &aws.vpcs {
        let mut m = NeutralConfig::new();
        m.system.hostname = Some(vpc.vpc_id.clone());
        for v_pfx in vpc_def_prefixes(vpc) {
            m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(v_pfx),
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
            m.system.hostname = Some(subnet.vpc_id.clone());
            m
        });
        let mut iface = NeutralInterface::new(subnet.subnet_id.clone());
        iface.l3_mut().ipv4_addresses.push(gw_pfx);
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
            vpc.security_mut().ipv4_acls.insert(
                in_name.clone(),
                IpAccessList {
                    name: in_name.clone(),
                    lines: in_entries.iter().map(|e| lower_nacl_entry(e)).collect(),
                },
            );
        }
        if !out_entries.is_empty() {
            vpc.security_mut().ipv4_acls.insert(
                out_name.clone(),
                IpAccessList {
                    name: out_name.clone(),
                    lines: out_entries.iter().map(|e| lower_nacl_entry(e)).collect(),
                },
            );
        }
        for sub_id in &nacl.subnet_ids {
            if let Some(iface) = vpc.interfaces.get_mut(sub_id) {
                // On the VPC router's subnet-facing interface:
                // - Subnet inbound (`!e.egress`) filters packets exiting the router into the subnet.
                // - Subnet outbound (`e.egress`) filters packets entering the router from the subnet.
                if !in_entries.is_empty() {
                    iface.security_mut().egress_ipv4_acl = Some(in_name.clone());
                }
                if !out_entries.is_empty() {
                    iface.security_mut().ingress_ipv4_acl = Some(out_name.clone());
                }
            }
        }
    }

    // 3. Load Balancers -> VirtualServer + LoadBalancerPool on owning VPC (`LV#35`).
    for lb in &aws.load_balancers {
        let Some(vpc) = vpc_models.get_mut(&lb.vpc_id) else {
            continue;
        };
        let Ok(vip) = lb.vip.parse::<Ipv4Addr>() else {
            continue;
        };
        let is_nlb = lb.load_balancer_type.as_deref().is_some_and(|t| {
            let trimmed = t.trim();
            trimmed.eq_ignore_ascii_case("network") || trimmed.eq_ignore_ascii_case("nlb")
        });
        let preserve_client_ip = lb.preserve_client_ip.unwrap_or(is_nlb);
        let (snat, deny_self_hairpin) = if preserve_client_ip {
            (SnatMode::None, true)
        } else {
            (SnatMode::Automap, false)
        };
        let proto_num = lb
            .protocol
            .as_deref()
            .and_then(|p| parse_cloud_proto(p).to_number())
            .unwrap_or(6);
        let monitor = if is_nlb { "tcp" } else { "http" };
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
        let pool = LoadBalancerPool {
            name: pool_name.clone(),
            algorithm: LbAlgorithm::RoundRobin,
            members,
            health_monitor: Some(monitor.to_string()),
        };
        let vs = VirtualServer {
            name: lb.name.clone(),
            vrf: DEFAULT_VRF.to_string(),
            vip: IpAddr::V4(vip),
            vip_port: Some(lb.port),
            protocol: Some(proto_num),
            pool_name: pool_name.clone(),
            snat,
            enabled: true,
            source_filter_acl: None,
            deny_self_hairpin,
            snat_pool_ips: Vec::new(),
        };
        vpc.services_mut()
            .lb_pools
            .insert(pool_name.clone(), pool.clone());
        vpc.services_mut()
            .virtual_servers
            .insert(lb.name.clone(), vs.clone());

        // Materialize an in-subnet LB ENI node when `vip` resides in an existing VPC subnet so
        // same-subnet clients resolve L3 adjacency without multiplying subnet SVI edges (`LV#35`).
        if let Some((sub_id, (_, gw_ip, plen))) = subnet_gw_ip.iter().find(|(_, (vid, _, plen))| {
            *vid == lb.vpc_id
                && Ipv4Prefix::new(vip, *plen).is_ok_and(|cand| {
                    vpc.interfaces.values().any(|i| {
                        i.ipv4_addresses()
                            .first()
                            .is_some_and(|p| p.canonical() == cand.canonical())
                    })
                })
        }) && let Ok(vip_pfx) = Ipv4Prefix::new(vip, *plen)
        {
            let lb_node = format!("{}-eni", lb.name);
            let mut lb_m = NeutralConfig::new();
            lb_m.system.hostname = Some(lb_node.clone());
            let mut lb_if = NeutralInterface::new("eth0");
            lb_if.l3_mut().ipv4_addresses.push(vip_pfx);
            lb_m.interfaces.insert("eth0".to_string(), lb_if);
            if let Ok(def_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
                lb_m.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(def_pfx),
                    next_hop: StaticRouteNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V4(*gw_ip),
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
            lb_m.services_mut().lb_pools.insert(pool_name, pool);
            lb_m.services_mut()
                .virtual_servers
                .insert(lb.name.clone(), vs);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(lb_node.clone(), "eth0"),
                NodeInterface::new(lb.vpc_id.clone(), sub_id.clone()),
            ));
            snapshot
                .devices_mut()
                .insert(lb_node, NeutralDeviceConfig::from_model(lb_m));
        }
    }

    // 4. Internet Gateways, Stateful NAT Gateways (`LV#30`/`LV#36`), Transit Gateways & VPC Peering.
    let mut p2p_idx = 0_u16;
    let mut gw_next_hop: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();
    let vpc_public_ip_mappings = collect_vpc_public_ip_mappings(aws, &subnet_gw_ip);
    let has_any_public_ip = vpc_public_ip_mappings.values().any(|v| !v.is_empty());
    let mut igw_backbone_peers: Vec<(String, Ipv4Addr, Ipv4Addr, Vec<Ipv4Addr>)> = Vec::new();

    for igw in &aws.internet_gateways {
        let mut igw_m = NeutralConfig::new();
        igw_m.system.hostname = Some(igw.internet_gateway_id.clone());
        let mut igw_pub_ips: Vec<Ipv4Addr> = Vec::new();
        let mut igw_priv_pfxs: Vec<Ipv4Prefix> = Vec::new();
        if aws.synthesize_internet {
            let (inet_ip, igw_bb_ip) = alloc_p2p(&mut p2p_idx);
            add_p2p_iface(&mut igw_m, "backbone", igw_bb_ip);
            if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
                igw_m.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(default_pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(inet_ip),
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
            for vpc_id in &igw.vpc_ids {
                if let Some(pairs) = vpc_public_ip_mappings.get(vpc_id) {
                    for &(_, pub_ip) in pairs {
                        igw_pub_ips.push(pub_ip);
                    }
                }
                for nat in &aws.nat_gateways {
                    let nat_vpc = subnet_gw_ip
                        .get(&nat.subnet_id)
                        .map(|(v, _, _)| v.as_str())
                        .or(nat.vpc_id.as_deref());
                    if nat_vpc == Some(vpc_id.as_str())
                        && let Ok(npub) = nat.public_ip.parse::<Ipv4Addr>()
                    {
                        igw_pub_ips.push(npub);
                    }
                }
            }
            igw_backbone_peers.push((
                igw.internet_gateway_id.clone(),
                inet_ip,
                igw_bb_ip,
                igw_pub_ips.clone(),
            ));
        } else {
            igw_m
                .interfaces
                .insert("backbone".to_string(), NeutralInterface::new("backbone"));
            if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
                igw_m.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(default_pfx),
                    next_hop: StaticRouteNextHop::Interface {
                        interface: "backbone".to_string(),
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
        }
        for vpc_id in &igw.vpc_ids {
            let (vpc_ip, igw_ip) = alloc_p2p(&mut p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &igw.internet_gateway_id, vpc_ip);
                add_p2p_iface(&mut igw_m, vpc_id, igw_ip);
                gw_next_hop.insert((vpc_id.clone(), igw.internet_gateway_id.clone()), igw_ip);
                for v_pfx in vpc_all_prefixes(aws, vpc_id) {
                    igw_priv_pfxs.push(v_pfx);
                    igw_m.routing.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(v_pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(vpc_ip),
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
                if let Some(pairs) = vpc_public_ip_mappings.get(vpc_id) {
                    for &(priv_ip, pub_ip) in pairs {
                        if let (Ok(priv_pfx), Ok(pub_pfx)) =
                            (Ipv4Prefix::new(priv_ip, 32), Ipv4Prefix::new(pub_ip, 32))
                        {
                            igw_m.routing.static_routes.push(StaticRoute {
                                vrf: DEFAULT_VRF.to_string(),
                                prefix: IpPrefix::V4(pub_pfx),
                                next_hop: StaticRouteNextHop::Ip {
                                    address: IpAddr::V4(vpc_ip),
                                },
                                admin_distance: None,
                                tag: None,
                                track_id: None,
                                as_path: Vec::new(),
                                color: None,
                                color2: None,
                                no_resolve: false,
                            });
                            igw_m.security_mut().nat_rules.push(NatRule {
                                name: format!("igw-dnat-{pub_ip}"),
                                direction: NatDirection::Destination,
                                kind: NatKind::Static,
                                match_acl: None,
                                match_prefix: Some(IpPrefix::V4(pub_pfx)),
                                translated_prefix: Some(IpPrefix::V4(priv_pfx)),
                                ip_protocol: None,
                                match_port: None,
                                translated_port: None,
                                pool_name: None,
                                interface: None,
                                vrf: None,
                                overload: false,
                                match_route_map: None,
                                reversible: false,
                            });
                            igw_m.security_mut().nat_rules.push(NatRule {
                                name: format!("igw-snat-{priv_ip}"),
                                direction: NatDirection::Source,
                                kind: NatKind::Static,
                                match_acl: None,
                                match_prefix: Some(IpPrefix::V4(priv_pfx)),
                                translated_prefix: Some(IpPrefix::V4(pub_pfx)),
                                ip_protocol: None,
                                match_port: None,
                                translated_port: None,
                                pool_name: None,
                                interface: None,
                                vrf: None,
                                overload: false,
                                match_route_map: None,
                                reversible: false,
                            });
                        }
                    }
                }
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), igw.internet_gateway_id.clone()),
                    NodeInterface::new(igw.internet_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }
        if has_any_public_ip && !igw_priv_pfxs.is_empty() {
            let acl_name = format!("{}-public-ip-only", igw.internet_gateway_id);
            let mut lines = Vec::new();
            let mut seq = 10_u32;
            for pfx in &igw_priv_pfxs {
                lines.push(AclLine {
                    name: None,
                    sequence: Some(seq),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: Some(*pfx),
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
                });
                seq = seq.saturating_add(10);
            }
            lines.push(AclLine {
                name: None,
                sequence: Some(seq),
                action: AclAction::Permit,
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
            });
            igw_m.security_mut().ipv4_acls.insert(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name.clone(),
                    lines,
                },
            );
            if let Some(bb) = igw_m.interfaces.get_mut("backbone") {
                bb.security_mut().egress_ipv4_acl = Some(acl_name);
            }
        }
        snapshot.devices_mut().insert(
            igw.internet_gateway_id.clone(),
            NeutralDeviceConfig::from_model(igw_m),
        );
    }

    if aws.synthesize_internet && !igw_backbone_peers.is_empty() {
        let mut inet_m = NeutralConfig::new();
        inet_m.system.hostname = Some("internet".to_string());
        if let Ok(lo_pfx) = "8.8.8.8/32".parse::<Ipv4Prefix>() {
            let mut lo = NeutralInterface::new("lo0");
            lo.l3_mut().ipv4_addresses.push(lo_pfx);
            inet_m.interfaces.insert("lo0".to_string(), lo);
        }
        inet_m.interfaces.insert(
            "backbone-out".to_string(),
            NeutralInterface::new("backbone-out"),
        );
        if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
            inet_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(default_pfx),
                next_hop: StaticRouteNextHop::Interface {
                    interface: "backbone-out".to_string(),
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
        // RFC 1918 private destinations never traverse the public Internet.
        for rfc1918 in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            if let Ok(priv_pfx) = rfc1918.parse::<Ipv4Prefix>() {
                inet_m.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(priv_pfx),
                    next_hop: StaticRouteNextHop::Discard,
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
        let s3_pfxs: Vec<Ipv4Prefix> = aws
            .vpc_endpoints
            .iter()
            .filter(|ep| is_s3_endpoint_service(&ep.service_name))
            .flat_map(|ep| ep.target_service_cidrs.iter())
            .filter_map(|c| c.parse::<Ipv4Prefix>().ok())
            .collect();
        let inet_in_acl = if s3_pfxs.is_empty() {
            None
        } else {
            let acl_name = "internet-public-s3-filter".to_string();
            let mut lines = Vec::new();
            let mut seq = 10_u32;
            for spfx in s3_pfxs {
                lines.push(AclLine {
                    name: None,
                    sequence: Some(seq),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: Some(spfx),
                    src_ports: Vec::new(),
                    dst_ports: vec![PortRange::single(80), PortRange::single(443)],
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
                seq = seq.saturating_add(10);
                lines.push(AclLine {
                    name: None,
                    sequence: Some(seq),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Icmp,
                    src_prefix: None,
                    dst_prefix: Some(spfx),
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
                });
                seq = seq.saturating_add(10);
                lines.push(AclLine {
                    name: None,
                    sequence: Some(seq),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: Some(spfx),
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
                });
                seq = seq.saturating_add(10);
            }
            lines.push(AclLine {
                name: None,
                sequence: Some(seq),
                action: AclAction::Permit,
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
            });
            inet_m.security_mut().ipv4_acls.insert(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name.clone(),
                    lines,
                },
            );
            Some(acl_name)
        };
        for (igw_id, inet_ip, igw_bb_ip, pub_ips) in igw_backbone_peers {
            add_p2p_iface(&mut inet_m, &igw_id, inet_ip);
            if let Some(acl_name) = &inet_in_acl
                && let Some(iface) = inet_m.interfaces.get_mut(&igw_id)
            {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name.clone());
            }
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new("internet".to_string(), igw_id.clone()),
                NodeInterface::new(igw_id, "backbone".to_string()),
            ));
            for pub_ip in pub_ips {
                if let Ok(pub_pfx) = Ipv4Prefix::new(pub_ip, 32) {
                    inet_m.routing.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(pub_pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(igw_bb_ip),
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
            }
        }
        snapshot.devices_mut().insert(
            "internet".to_string(),
            NeutralDeviceConfig::from_model(inet_m),
        );
    }

    lower_aws_nat_gateways(
        snapshot,
        aws,
        &mut vpc_models,
        &subnet_gw_ip,
        &mut p2p_idx,
        &mut gw_next_hop,
        &mut extra_l1,
    );

    for tgw in &aws.transit_gateways {
        let mut tgw_m = NeutralConfig::new();
        tgw_m.system.hostname = Some(tgw.transit_gateway_id.clone());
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
                if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id) {
                    for v_pfx in vpc_def_prefixes(vpc_def) {
                        tgw_m.routing.static_routes.push(StaticRoute {
                            vrf: DEFAULT_VRF.to_string(),
                            prefix: IpPrefix::V4(v_pfx),
                            next_hop: StaticRouteNextHop::Ip {
                                address: IpAddr::V4(vpc_ip),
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
                tgw_m.overlays_mut().pbr_policies.insert(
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
                        iface.security_mut().pbr_policy = Some(pbr_name.clone());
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
                    tgw_m.routing.static_routes.push(StaticRoute {
                        vrf: vrf_name.clone(),
                        prefix: IpPrefix::V4(dst_pfx),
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
        }

        if !tgw.bgp_peers.is_empty() {
            lower_tgw_bgp_peers(tgw, aws, &mut tgw_m, &tgw_vpc_ip, &mut extra_l1);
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

    // 6d2. Virtual Private Gateways (VGWs) -> BGP-speaking VGW nodes with ExactPath ECMP default.
    lower_aws_vpn_gateways(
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
        for eni in &inst.network_interfaces {
            let Some((sub_vpc, _, _)) = subnet_gw_ip.get(&eni.subnet_id) else {
                continue;
            };
            if let Some(explicit_vpc) = &eni.vpc_id
                && explicit_vpc != sub_vpc
            {
                continue;
            }
            if let Ok(ip) = eni.private_ip.parse::<Ipv4Addr>() {
                eni_targets
                    .entry((sub_vpc.clone(), eni.network_interface_id.clone()))
                    .or_insert_with(|| (eni.subnet_id.clone(), ip));
            }
        }
    }

    // 7. Route Tables -> StaticRoutes on owning VPC router (with ingress PBR steering on
    // associated subnets when routing through an AWS Network Firewall, ENI target, or
    // subnet-scoped conflicting route tables such as public IGW vs. private NAT Gateway).
    let mut explicitly_associated_subs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut prefix_next_hops: BTreeMap<(String, Ipv4Prefix), BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for rt in &aws.route_tables {
        for sub_id in &rt.subnet_ids {
            explicitly_associated_subs
                .entry(rt.vpc_id.clone())
                .or_default()
                .insert(sub_id.clone());
        }
        for r in &rt.routes {
            let Ok(pfx) = r.destination_cidr_block.parse::<Ipv4Prefix>() else {
                continue;
            };
            let is_steered = resolve_route_fw_target(&rt.vpc_id, r, &fw_targets).is_some()
                || r.network_interface_id.as_deref().is_some_and(|eni_id| {
                    eni_targets.contains_key(&(rt.vpc_id.clone(), eni_id.to_string()))
                });
            if is_steered {
                continue;
            }
            if let Some(nh_ip) = resolve_route_gw_ip(&rt.vpc_id, r, &gw_next_hop) {
                prefix_next_hops
                    .entry((rt.vpc_id.clone(), pfx.canonical()))
                    .or_default()
                    .insert(nh_ip);
            }
        }
    }

    let mut vpc_rt_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut prefix_rt_counts: BTreeMap<(String, Ipv4Prefix), usize> = BTreeMap::new();
    for rt in &aws.route_tables {
        *vpc_rt_counts.entry(rt.vpc_id.clone()).or_default() += 1;
        let mut seen_in_rt: BTreeSet<Ipv4Prefix> = BTreeSet::new();
        for r in &rt.routes {
            let is_local = r
                .gateway_id
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case("local"));
            if !is_local && let Ok(pfx) = r.destination_cidr_block.parse::<Ipv4Prefix>() {
                seen_in_rt.insert(pfx.canonical());
            }
        }
        for pfx in seen_in_rt {
            *prefix_rt_counts
                .entry((rt.vpc_id.clone(), pfx))
                .or_default() += 1;
        }
    }

    let mut conflicting_prefixes: BTreeSet<(String, Ipv4Prefix)> = prefix_next_hops
        .into_iter()
        .filter_map(|(k, ips)| (ips.len() >= 2).then_some(k))
        .collect();
    let mut missing_rt_prefixes_by_vpc: BTreeMap<String, Vec<Ipv4Prefix>> = BTreeMap::new();
    for ((vpc_id, pfx), count) in prefix_rt_counts {
        if vpc_rt_counts.get(&vpc_id).copied().unwrap_or(0) > count {
            conflicting_prefixes.insert((vpc_id.clone(), pfx));
            missing_rt_prefixes_by_vpc
                .entry(vpc_id)
                .or_default()
                .push(pfx);
        }
    }

    for (rt_idx, rt) in aws.route_tables.iter().enumerate() {
        let Some(vpc) = vpc_models.get_mut(&rt.vpc_id) else {
            continue;
        };

        let mut raw_pbr_entries: Vec<(u8, usize, PbrEntry)> = Vec::new();
        let mut rt_excluded_subs: BTreeSet<String> = BTreeSet::new();
        let vpc_local_pfxs = vpc_all_prefixes(aws, &rt.vpc_id);
        let rt_more_specific_pfxs: Vec<Ipv4Prefix> = rt
            .routes
            .iter()
            .filter_map(|r| r.destination_cidr_block.parse::<Ipv4Prefix>().ok())
            .collect();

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
                let lines = build_pbr_route_acl_lines(
                    aws,
                    vpc,
                    &rt.vpc_id,
                    pfx,
                    &vpc_local_pfxs,
                    &rt_more_specific_pfxs,
                );
                vpc.security_mut().ipv4_acls.insert(
                    acl_name.clone(),
                    IpAccessList {
                        name: acl_name.clone(),
                        lines,
                    },
                );
                raw_pbr_entries.push((
                    pfx.prefix_len(),
                    idx,
                    PbrEntry {
                        sequence: None,
                        match_acl: Some(acl_name),
                        set_next_hop: Some(IpAddr::V4(next_hop_ip)),
                        set_next_vrf: None,
                        drop: false,
                    },
                ));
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
            let resolved_ip = gw_next_hop
                .get(&(rt.vpc_id.clone(), tgt.to_string()))
                .copied()
                .or_else(|| tgt.parse::<Ipv4Addr>().ok());
            let next_hop = if let Some(ip) = resolved_ip {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                }
            } else {
                StaticRouteNextHop::Interface {
                    interface: tgt.to_string(),
                }
            };

            let is_conflicting =
                conflicting_prefixes.contains(&(rt.vpc_id.clone(), pfx.canonical()));
            if is_conflicting && let Some(next_hop_ip) = resolved_ip {
                let acl_name = format!("pbr-match-{}-{idx}", rt.route_table_id);
                let lines = build_pbr_route_acl_lines(
                    aws,
                    vpc,
                    &rt.vpc_id,
                    pfx,
                    &vpc_local_pfxs,
                    &rt_more_specific_pfxs,
                );
                vpc.security_mut().ipv4_acls.insert(
                    acl_name.clone(),
                    IpAccessList {
                        name: acl_name.clone(),
                        lines,
                    },
                );
                raw_pbr_entries.push((
                    pfx.prefix_len(),
                    idx,
                    PbrEntry {
                        sequence: None,
                        match_acl: Some(acl_name),
                        set_next_hop: Some(IpAddr::V4(next_hop_ip)),
                        set_next_vrf: None,
                        drop: false,
                    },
                ));
            }

            let admin_distance = if is_conflicting {
                let offset = u8::try_from(rt_idx.min(40)).unwrap_or(40);
                Some(if rt.subnet_ids.is_empty() {
                    200
                } else {
                    210_u8.saturating_add(offset)
                })
            } else {
                None
            };

            vpc.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop,
                admin_distance,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }

        if let Some(missing_candidates) = missing_rt_prefixes_by_vpc.get(&rt.vpc_id) {
            for (m_idx, &mpfx) in missing_candidates.iter().enumerate() {
                let covered_by_rt = rt_more_specific_pfxs
                    .iter()
                    .any(|p| p.prefix_len() <= mpfx.prefix_len() && p.contains(mpfx.network()));
                if covered_by_rt {
                    continue;
                }
                let acl_name = format!("pbr-drop-{}-{m_idx}", rt.route_table_id);
                let lines = build_pbr_route_acl_lines(
                    aws,
                    vpc,
                    &rt.vpc_id,
                    mpfx,
                    &vpc_local_pfxs,
                    &rt_more_specific_pfxs,
                );
                vpc.security_mut().ipv4_acls.insert(
                    acl_name.clone(),
                    IpAccessList {
                        name: acl_name.clone(),
                        lines,
                    },
                );
                raw_pbr_entries.push((
                    mpfx.prefix_len(),
                    10_000 + m_idx,
                    PbrEntry {
                        sequence: None,
                        match_acl: Some(acl_name),
                        set_next_hop: None,
                        set_next_vrf: None,
                        drop: true,
                    },
                ));
            }
        }

        if !raw_pbr_entries.is_empty() {
            raw_pbr_entries.sort_by_key(|(plen, idx, _)| (Reverse(*plen), *idx));
            let pbr_entries: Vec<PbrEntry> = raw_pbr_entries
                .into_iter()
                .enumerate()
                .map(|(ord, (_, _, mut entry))| {
                    let seq = u32::try_from(ord.saturating_add(1)).unwrap_or(u32::MAX);
                    entry.sequence = Some(seq.saturating_mul(10));
                    entry
                })
                .collect();
            let pbr_name = format!("pbr-{}", rt.route_table_id);
            vpc.overlays_mut().pbr_policies.insert(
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
                    iface.security_mut().pbr_policy = Some(pbr_name.clone());
                }
            }
        }
    }

    for (vpc_id, model) in vpc_models {
        snapshot
            .devices_mut()
            .insert(vpc_id, NeutralDeviceConfig::from_model(model));
    }

    // 8. EC2 Instances & standalone ENIs -> single-ENI HostEndpoints or multi-ENI
    // NeutralDeviceConfig nodes with deterministic primary-ENI default route and source-based routing.
    lower_aws_instances_and_enis(snapshot, aws, &subnet_gw_ip, &mut extra_l1);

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

fn collect_vpc_public_ip_mappings(
    aws: &AwsSnapshot,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
) -> BTreeMap<String, Vec<(Ipv4Addr, Ipv4Addr)>> {
    let mut by_vpc: BTreeMap<String, Vec<(Ipv4Addr, Ipv4Addr)>> = BTreeMap::new();
    let mut seen: BTreeSet<(String, Ipv4Addr, Ipv4Addr)> = BTreeSet::new();
    let mut record = |sub_id: &str, priv_s: &str, pub_opt: Option<&str>| {
        let Some(pub_s) = pub_opt.filter(|s| !s.trim().is_empty()) else {
            return;
        };
        let Some((vpc_id, _, _)) = subnet_gw_ip.get(sub_id) else {
            return;
        };
        if let (Ok(priv_ip), Ok(pub_ip)) = (priv_s.parse::<Ipv4Addr>(), pub_s.parse::<Ipv4Addr>())
            && seen.insert((vpc_id.clone(), priv_ip, pub_ip))
        {
            by_vpc
                .entry(vpc_id.clone())
                .or_default()
                .push((priv_ip, pub_ip));
        }
    };
    for eni in &aws.network_interfaces {
        record(&eni.subnet_id, &eni.private_ip, eni.public_ip.as_deref());
    }
    for inst in &aws.instances {
        record(&inst.subnet_id, &inst.private_ip, inst.public_ip.as_deref());
        for eni in &inst.network_interfaces {
            record(
                &eni.subnet_id,
                &eni.private_ip,
                eni.public_ip.as_deref().or(inst.public_ip.as_deref()),
            );
        }
    }
    by_vpc
}

const fn alloc_p2p(counter: &mut u16) -> (Ipv4Addr, Ipv4Addr) {
    let idx = *counter;
    *counter = counter.saturating_add(1);
    if idx < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let b = idx as u8;
        (Ipv4Addr::new(169, 254, b, 0), Ipv4Addr::new(169, 254, b, 1))
    } else {
        let extra = idx - 256;
        #[allow(clippy::cast_possible_truncation)]
        let third = ((extra / 127) % 256) as u8;
        #[allow(clippy::cast_possible_truncation)]
        let fourth = (((extra % 127) * 2) + 2) as u8;
        (
            Ipv4Addr::new(169, 254, third, fourth),
            Ipv4Addr::new(169, 254, third, fourth.saturating_add(1)),
        )
    }
}

fn vpc_def_prefixes(vpc: &AwsVpc) -> Vec<Ipv4Prefix> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in std::iter::once(vpc.cidr_block.as_str())
        .chain(vpc.secondary_cidr_blocks.iter().map(String::as_str))
        .chain(
            vpc.cidr_block_association_set
                .iter()
                .map(|a| a.cidr_block.as_str()),
        )
    {
        if let Ok(pfx) = raw.parse::<Ipv4Prefix>()
            && seen.insert(pfx.canonical())
        {
            out.push(pfx);
        }
    }
    out
}

fn vpc_all_prefixes(aws: &AwsSnapshot, vpc_id: &str) -> Vec<Ipv4Prefix> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for vpc in aws.vpcs.iter().filter(|v| v.vpc_id == vpc_id) {
        for pfx in vpc_def_prefixes(vpc) {
            if seen.insert(pfx.canonical()) {
                out.push(pfx);
            }
        }
    }
    for sub in aws.subnets.iter().filter(|s| s.vpc_id == vpc_id) {
        if let Ok(sub_pfx) = sub.cidr_block.parse::<Ipv4Prefix>() {
            let covered = out.iter().any(|vp| {
                vp.prefix_len() <= sub_pfx.prefix_len() && vp.contains(sub_pfx.network())
            });
            if !covered && seen.insert(sub_pfx.canonical()) {
                out.push(sub_pfx);
            }
        }
    }
    out
}

fn resolve_route_gw_ip(
    vpc_id: &str,
    r: &AwsRoute,
    gw_next_hop: &BTreeMap<(String, String), Ipv4Addr>,
) -> Option<Ipv4Addr> {
    let target = r
        .gateway_id
        .as_deref()
        .or(r.transit_gateway_id.as_deref())
        .or(r.vpc_peering_connection_id.as_deref())
        .or(r.nat_gateway_id.as_deref())
        .or(r.vpc_endpoint_id.as_deref())
        .or(r.network_interface_id.as_deref())
        .or(r.next_hop_ip.as_deref())?;
    if target.eq_ignore_ascii_case("local") {
        return None;
    }
    gw_next_hop
        .get(&(vpc_id.to_string(), target.to_string()))
        .copied()
        .or_else(|| target.parse::<Ipv4Addr>().ok())
}

fn build_pbr_route_acl_lines(
    aws: &AwsSnapshot,
    vpc: &NeutralConfig,
    vpc_id: &str,
    pfx: Ipv4Prefix,
    vpc_local_pfxs: &[Ipv4Prefix],
    rt_pfxs: &[Ipv4Prefix],
) -> Vec<AclLine> {
    let mut exempt: BTreeSet<Ipv4Prefix> = BTreeSet::new();
    for &local_pfx in vpc_local_pfxs {
        if local_pfx.prefix_len() > pfx.prefix_len() && pfx.contains(local_pfx.network()) {
            exempt.insert(local_pfx.canonical());
        }
    }
    for &rt_pfx in rt_pfxs {
        if rt_pfx.prefix_len() > pfx.prefix_len() && pfx.contains(rt_pfx.network()) {
            exempt.insert(rt_pfx.canonical());
        }
    }
    if let Some(vss) = vpc.virtual_servers() {
        for vs in vss.values() {
            if let IpAddr::V4(vip) = vs.vip
                && pfx.prefix_len() < 32
                && pfx.contains(vip)
                && let Ok(vip_pfx) = Ipv4Prefix::new(vip, 32)
            {
                exempt.insert(vip_pfx);
            }
        }
    }
    for vpce in aws.vpc_endpoints.iter().filter(|e| e.vpc_id == vpc_id) {
        let has_explicit_rt_route = aws.route_tables.iter().any(|rt| {
            rt.vpc_id == vpc_id
                && rt.routes.iter().any(|r| {
                    r.vpc_endpoint_id.as_deref() == Some(vpce.vpc_endpoint_id.as_str())
                        || r.gateway_id.as_deref() == Some(vpce.vpc_endpoint_id.as_str())
                })
        });
        if !has_explicit_rt_route {
            for cidr in &vpce.target_service_cidrs {
                if let Ok(svc_pfx) = cidr.parse::<Ipv4Prefix>()
                    && svc_pfx.prefix_len() > pfx.prefix_len()
                    && pfx.contains(svc_pfx.network())
                {
                    exempt.insert(svc_pfx.canonical());
                }
            }
        }
    }

    let mut lines = Vec::with_capacity(exempt.len() + 1);
    let mut seq = 10_u32;
    for ex_pfx in exempt {
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Deny,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: Some(ex_pfx),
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
        });
        seq = seq.saturating_add(10);
    }
    lines.push(AclLine {
        name: None,
        sequence: Some(seq),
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
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });
    lines
}

#[allow(clippy::too_many_lines)]
fn lower_aws_nat_gateways(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
    p2p_idx: &mut u16,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for nat in &aws.nat_gateways {
        let Some(vpc_id) = subnet_gw_ip
            .get(&nat.subnet_id)
            .map(|(vid, _, _)| vid.clone())
            .or_else(|| nat.vpc_id.clone())
        else {
            continue;
        };
        let Some(vpc) = vpc_models.get_mut(&vpc_id) else {
            continue;
        };

        let mut nat_m = NeutralConfig::new();
        nat_m.system.hostname = Some(nat.nat_gateway_id.clone());
        nat_m.security_mut().firewall_sessions = FirewallSessionConfig {
            enabled: true,
            match_return_flows: true,
            ..Default::default()
        };

        // 1. Connect VPC <-> NAT Gateway via /31 P2P (`LV#30`).
        let (vpc_nat_ip, nat_vpc_ip) = alloc_p2p(p2p_idx);
        add_p2p_iface(vpc, &nat.nat_gateway_id, vpc_nat_ip);
        add_p2p_iface(&mut nat_m, &vpc_id, nat_vpc_ip);
        gw_next_hop.insert((vpc_id.clone(), nat.nat_gateway_id.clone()), nat_vpc_ip);
        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(vpc_id.clone(), nat.nat_gateway_id.clone()),
            NodeInterface::new(nat.nat_gateway_id.clone(), vpc_id.clone()),
        ));

        let parsed_pub_pfx = nat
            .public_ip
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(|ip| Ipv4Prefix::new(ip, 32).ok());
        let parsed_priv_pfx = nat
            .private_ip
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(|ip| Ipv4Prefix::new(ip, 32).ok());
        if let Some(priv_pfx) = parsed_priv_pfx {
            // AWS NAT Gateway owns `private_ip` in the snapshot and silently drops direct traffic to it.
            let mut priv_eni = NeutralInterface::new("private-eni");
            priv_eni.l3_mut().ipv4_addresses.push(priv_pfx);
            let deny_priv = format!("{}-deny-priv-ip", nat.nat_gateway_id);
            nat_m.security_mut().ipv4_acls.insert(
                deny_priv.clone(),
                IpAccessList {
                    name: deny_priv.clone(),
                    lines: vec![AclLine {
                        name: None,
                        sequence: Some(10),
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
                        dscps: Vec::new(),
                        ttl: None,
                        tracked: false,
                        interface_match: None,
                    }],
                },
            );
            priv_eni.security_mut().ingress_ipv4_acl = Some(deny_priv);
            nat_m.interfaces.insert("private-eni".to_string(), priv_eni);
            vpc.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(priv_pfx),
                next_hop: StaticRouteNextHop::Discard,
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }

        // Block mid-stream / asymmetric return TCP ACK/SYN-ACK/RST arriving on inside (`LV#36`),
        // unsolicited ICMP Echo Reply (`LV#30`), and direct traffic to NAT Gateway's own EIP.
        let conntrack_acl = format!("{}-conntrack-new", nat.nat_gateway_id);
        let mut conntrack_lines = vec![
            AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Deny,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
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
            },
            AclLine {
                name: None,
                sequence: Some(20),
                action: AclAction::Deny,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: Some(TcpFlags::require_all(TcpFlags::RST)),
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
            },
            AclLine {
                name: None,
                sequence: Some(25),
                action: AclAction::Deny,
                protocol: IpProtocol::Icmp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: Some(0),
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ];
        if let Some(pub_pfx) = parsed_pub_pfx {
            conntrack_lines.push(AclLine {
                name: None,
                sequence: Some(28),
                action: AclAction::Deny,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: Some(pub_pfx),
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
            });
        }
        conntrack_lines.push(AclLine {
            name: None,
            sequence: Some(30),
            action: AclAction::Permit,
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
        });
        nat_m.security_mut().ipv4_acls.insert(
            conntrack_acl.clone(),
            IpAccessList {
                name: conntrack_acl.clone(),
                lines: conntrack_lines,
            },
        );
        if let Some(vpc_iface) = nat_m.interfaces.get_mut(&vpc_id) {
            vpc_iface.security_mut().ingress_ipv4_acl = Some(conntrack_acl);
        }

        // Return routes on NAT Gateway for primary + secondary VPC CIDRs (and subnet CIDRs).
        for v_pfx in vpc_all_prefixes(aws, &vpc_id) {
            nat_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(v_pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(vpc_nat_ip),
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

        // Inside sink interface for unsolicited traffic targeting NAT's public Elastic IP.
        nat_m.interfaces.insert(
            "nat-pool-sink".to_string(),
            NeutralInterface::new("nat-pool-sink"),
        );
        if let Some(pub_pfx) = parsed_pub_pfx {
            nat_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pub_pfx),
                next_hop: StaticRouteNextHop::Interface {
                    interface: "nat-pool-sink".to_string(),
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

        let inside_zone = SecurityZone::new("inside")
            .with_interface(vpc_id.clone())
            .with_interface("nat-pool-sink");
        let mut outside_zone = SecurityZone::new("outside");

        // 2. Connect NAT Gateway <-> attached Internet Gateway (if present).
        if let Some(igw_spec) = aws
            .internet_gateways
            .iter()
            .find(|igw| igw.vpc_ids.contains(&vpc_id))
            && let Some(igw_dev) = snapshot
                .devices_mut()
                .get_mut(&igw_spec.internet_gateway_id)
        {
            let igw_id = &igw_spec.internet_gateway_id;
            let (nat_igw_ip, igw_nat_ip) = alloc_p2p(p2p_idx);
            add_p2p_iface(&mut nat_m, igw_id, nat_igw_ip);
            add_p2p_iface(&mut igw_dev.neutral, &nat.nat_gateway_id, igw_nat_ip);
            outside_zone.interfaces.insert(igw_id.clone());
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(nat.nat_gateway_id.clone(), igw_id.clone()),
                NodeInterface::new(igw_id.clone(), nat.nat_gateway_id.clone()),
            ));

            if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
                nat_m.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(default_pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(igw_nat_ip),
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

            if let Some(pub_pfx) = parsed_pub_pfx {
                igw_dev.neutral.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(pub_pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(nat_igw_ip),
                    },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
                nat_m.security_mut().nat_rules.push(NatRule {
                    name: nat.nat_gateway_id.clone(),
                    direction: NatDirection::Source,
                    kind: NatKind::DynamicPool,
                    match_acl: None,
                    match_prefix: "0.0.0.0/0".parse::<Ipv4Prefix>().ok().map(IpPrefix::V4),
                    translated_prefix: Some(IpPrefix::V4(pub_pfx)),
                    ip_protocol: None,
                    match_port: None,
                    translated_port: None,
                    pool_name: None,
                    interface: Some(igw_id.clone()),
                    vrf: None,
                    overload: true,
                    match_route_map: None,
                    reversible: false,
                });
            }
        }

        nat_m
            .security_mut()
            .security_zones
            .insert("inside".to_string(), inside_zone);
        nat_m
            .security_mut()
            .security_zones
            .insert("outside".to_string(), outside_zone);
        nat_m.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new(
                format!("{}-inside-to-outside", nat.nat_gateway_id),
                AclAction::Permit,
            )
            .with_src_zone("inside")
            .with_dst_zone("outside")
            .with_stateful(true),
        ));
        nat_m.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new(
                format!("{}-deny-outside-to-inside", nat.nat_gateway_id),
                AclAction::Deny,
            )
            .with_src_zone("outside")
            .with_dst_zone("inside")
            .with_stateful(false),
        ));

        snapshot.devices_mut().insert(
            nat.nat_gateway_id.clone(),
            NeutralDeviceConfig::from_model(nat_m),
        );
    }
}

fn add_p2p_iface(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, 31) {
        iface.l3_mut().ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

fn parse_cloud_proto(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "-1" | "*" | "all" | "any" | "ip" | "" => IpProtocol::Any,
        "tcp" | "6" => IpProtocol::Tcp,
        "udp" | "17" => IpProtocol::Udp,
        "icmp" | "1" => IpProtocol::Icmp,
        "esp" | "50" => IpProtocol::Esp,
        "ah" | "51" => IpProtocol::Ah,
        "gre" | "47" => IpProtocol::Gre,
        other => other
            .parse::<u8>()
            .map_or(IpProtocol::Any, IpProtocol::from_number),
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
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    }
}

fn add_p2p_iface_with_plen(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr, plen: u8) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, plen) {
        iface.l3_mut().ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

fn is_s3_endpoint_service(service_name: &str) -> bool {
    let trimmed = service_name.trim();
    trimmed.eq_ignore_ascii_case("s3")
        || (trimmed.contains('.')
            && trimmed
                .rsplit('.')
                .next()
                .is_some_and(|seg| seg.eq_ignore_ascii_case("s3")))
}

fn build_s3_endpoint_acl(name: String) -> IpAccessList {
    IpAccessList {
        name,
        lines: vec![
            AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(80), PortRange::single(443)],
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
            },
            AclLine {
                name: None,
                sequence: Some(20),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: vec![PortRange::single(80), PortRange::single(443)],
                dst_ports: Vec::new(),
                tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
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
            },
            AclLine {
                name: None,
                sequence: Some(30),
                action: AclAction::Permit,
                protocol: IpProtocol::Icmp,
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
            },
            AclLine {
                name: None,
                sequence: Some(40),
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
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    }
}

#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
fn lower_aws_vpc_endpoints(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
    p2p_idx: &mut u16,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for vpce in &aws.vpc_endpoints {
        if !vpc_models.contains_key(&vpce.vpc_id) {
            continue;
        }
        let is_s3 = is_s3_endpoint_service(&vpce.service_name);
        let is_gateway = vpce.endpoint_type.eq_ignore_ascii_case("Gateway")
            || (vpce.endpoint_type.is_empty()
                && vpce.private_ip.is_none()
                && !vpce.target_service_cidrs.is_empty());

        if is_gateway {
            let (vpc_ip, ep_ip) = alloc_p2p(p2p_idx);
            let mut ep_m = NeutralConfig::new();
            ep_m.system.hostname = Some(vpce.vpc_endpoint_id.clone());
            add_p2p_iface(&mut ep_m, &vpce.vpc_id, ep_ip);
            for v_pfx in vpc_all_prefixes(aws, &vpce.vpc_id) {
                ep_m.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(v_pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(vpc_ip),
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
            let has_explicit_rt_route = aws.route_tables.iter().any(|rt| {
                rt.vpc_id == vpce.vpc_id
                    && rt.routes.iter().any(|r| {
                        r.vpc_endpoint_id.as_deref() == Some(vpce.vpc_endpoint_id.as_str())
                            || r.gateway_id.as_deref() == Some(vpce.vpc_endpoint_id.as_str())
                    })
            });
            if let Some(vpc) = vpc_models.get_mut(&vpce.vpc_id) {
                add_p2p_iface(vpc, &vpce.vpc_endpoint_id, vpc_ip);
                gw_next_hop.insert((vpce.vpc_id.clone(), vpce.vpc_endpoint_id.clone()), ep_ip);
                for (idx, cidr) in vpce.target_service_cidrs.iter().enumerate() {
                    if let Ok(svc_pfx) = cidr.parse::<Ipv4Prefix>() {
                        if !has_explicit_rt_route {
                            vpc.routing.static_routes.push(StaticRoute {
                                vrf: DEFAULT_VRF.to_string(),
                                prefix: IpPrefix::V4(svc_pfx),
                                next_hop: StaticRouteNextHop::Ip {
                                    address: IpAddr::V4(ep_ip),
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
                        let svc_ip = if svc_pfx.prefix_len() >= 31 {
                            svc_pfx.network()
                        } else {
                            Ipv4Addr::from(u32::from(svc_pfx.network()) + 1)
                        };
                        if let Ok(iface_pfx) = Ipv4Prefix::new(svc_ip, svc_pfx.prefix_len()) {
                            let mut svc_iface = NeutralInterface::new(format!("svc-{idx}"));
                            svc_iface.l3_mut().ipv4_addresses.push(iface_pfx);
                            ep_m.interfaces.insert(svc_iface.name.clone(), svc_iface);
                        }
                    }
                }
            }
            if is_s3 {
                let acl_name = format!("{}-s3-ports", vpce.vpc_endpoint_id);
                ep_m.security_mut()
                    .ipv4_acls
                    .insert(acl_name.clone(), build_s3_endpoint_acl(acl_name.clone()));
                for iface in ep_m.interfaces.values_mut() {
                    iface.security_mut().ingress_ipv4_acl = Some(acl_name.clone());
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
                if is_s3 {
                    host.ingress_ipv4_acl = Some(build_s3_endpoint_acl(format!(
                        "{}-s3-ports",
                        vpce.vpc_endpoint_id
                    )));
                } else if !vpce.security_group_ids.is_empty()
                    && vpce.service_name.trim().starts_with("com.amazonaws.")
                {
                    host.ingress_ipv4_acl = Some(IpAccessList {
                        name: format!("{}-https-only", vpce.vpc_endpoint_id),
                        lines: vec![
                            AclLine {
                                name: None,
                                sequence: Some(10),
                                action: AclAction::Permit,
                                protocol: IpProtocol::Tcp,
                                src_prefix: None,
                                dst_prefix: None,
                                src_ports: Vec::new(),
                                dst_ports: vec![PortRange::single(443)],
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
                            },
                            AclLine {
                                name: None,
                                sequence: Some(20),
                                action: AclAction::Permit,
                                protocol: IpProtocol::Tcp,
                                src_prefix: None,
                                dst_prefix: None,
                                src_ports: vec![PortRange::single(443)],
                                dst_ports: Vec::new(),
                                tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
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
                            },
                            AclLine {
                                name: None,
                                sequence: Some(30),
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
                                dscps: Vec::new(),
                                ttl: None,
                                tracked: false,
                                interface_match: None,
                            },
                        ],
                    });
                }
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
                    if is_s3 {
                        let acl_name = format!("{}-s3-pl-ports", vpce.vpc_endpoint_id);
                        src_vpc
                            .security_mut()
                            .ipv4_acls
                            .insert(acl_name.clone(), build_s3_endpoint_acl(acl_name.clone()));
                        if let Some(pl_iface) = src_vpc.interfaces.get_mut(&iface_name) {
                            pl_iface.security_mut().egress_ipv4_acl = Some(acl_name);
                        }
                    }
                    for cidr in &vpce.target_service_cidrs {
                        if let Ok(svc_pfx) = cidr.parse::<Ipv4Prefix>() {
                            src_vpc.routing.static_routes.push(StaticRoute {
                                vrf: DEFAULT_VRF.to_string(),
                                prefix: IpPrefix::V4(svc_pfx),
                                next_hop: StaticRouteNextHop::Ip {
                                    address: IpAddr::V4(ip_b),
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
        fw_m.system.hostname = Some(fw.firewall_name.clone());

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
        iface.l3_mut().ipv4_addresses.push(ep_pfx);
        if !acl_lines.is_empty() {
            iface.security_mut().ingress_ipv4_acl = Some(acl_name.clone());
            fw_m.security_mut().ipv4_acls.insert(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name,
                    lines: acl_lines,
                },
            );
        }
        fw_m.interfaces.insert(fw.subnet_id.clone(), iface);

        if let Ok(default_pfx) = "0.0.0.0/0".parse::<Ipv4Prefix>() {
            fw_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(default_pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(*gw_ip),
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
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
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
        dev.neutral
            .interfaces
            .values()
            .any(|iface| iface.enabled && iface.ipv4_addresses().iter().any(|p| p.addr() == ip))
    })
}

const AWS_DEFAULT_ECMP_MAX_PATHS: u32 = 64;
const DXGW_VIF_NOSITELINK_COMM: &str = "65535:1001";
const DXGW_VIF_SITELINK_COMM: &str = "65535:1002";

const fn apply_aws_bgp_ecmp(
    bgp: &mut BgpProcess,
    ecmp_enabled: bool,
    mode: AwsBgpMultipathAsPathMatchMode,
) {
    if ecmp_enabled {
        bgp.maximum_paths = Some(AWS_DEFAULT_ECMP_MAX_PATHS);
        bgp.multipath_relax = matches!(mode, AwsBgpMultipathAsPathMatchMode::PathLength);
    } else {
        bgp.maximum_paths = Some(1);
        bgp.multipath_relax = false;
    }
}

fn tgw_ecmp_settings(tgw: &AwsTransitGateway) -> (bool, AwsBgpMultipathAsPathMatchMode) {
    let ecmp_enabled = tgw.vpn_ecmp_support.as_deref().is_none_or(|raw| {
        let lower = raw.trim().to_ascii_lowercase();
        lower != "disable" && lower != "disabled" && lower != "false"
    });
    let mode = tgw
        .multipath_as_path_match_mode
        .unwrap_or(AwsBgpMultipathAsPathMatchMode::PathLength);
    (ecmp_enabled, mode)
}

fn lower_tgw_bgp_peers(
    tgw: &AwsTransitGateway,
    aws: &AwsSnapshot,
    tgw_m: &mut NeutralConfig,
    tgw_vpc_ip: &BTreeMap<String, Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    let local_asn = tgw.amazon_side_asn.unwrap_or(default_aws_asn());
    let (ecmp_enabled, mode) = tgw_ecmp_settings(tgw);
    let mut bgp = BgpProcess::new(local_asn);
    apply_aws_bgp_ecmp(&mut bgp, ecmp_enabled, mode);

    for vpc_id in tgw_vpc_ip.keys() {
        if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id) {
            for v_pfx in vpc_def_prefixes(vpc_def) {
                let pfx = IpPrefix::V4(v_pfx);
                if !bgp.networks.contains(&pfx) {
                    bgp.networks.push(pfx);
                }
            }
        }
    }

    for (idx, peer) in tgw.bgp_peers.iter().enumerate() {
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
        add_p2p_iface_with_plen(tgw_m, &iface_name, local_ip, plen);

        let mut nbr = BgpNeighbor::new(IpAddr::V4(remote_ip));
        nbr.remote_as = Some(peer.peer_asn);
        nbr.next_hop_self = true;
        bgp.neighbors.insert(IpAddr::V4(remote_ip), nbr);

        if let (Some(rem_dev), Some(rem_if)) = (&peer.remote_device, &peer.remote_interface) {
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(tgw.transit_gateway_id.clone(), iface_name),
                NodeInterface::new(rem_dev.clone(), rem_if.clone()),
            ));
        }
    }

    tgw_m.routing.bgp_processes.push(bgp);
}

fn install_dxgw_sitelink_policies(dxgw_m: &mut NeutralConfig) {
    dxgw_m.policy_mut().community_lists.insert(
        "dxgw-vif-nositelink".to_string(),
        CommunityList {
            name: "dxgw-vif-nositelink".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec![DXGW_VIF_NOSITELINK_COMM.to_string()],
            }],
        },
    );
    dxgw_m.policy_mut().community_lists.insert(
        "dxgw-vif-any".to_string(),
        CommunityList {
            name: "dxgw-vif-any".to_string(),
            expanded: false,
            entries: vec![
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![DXGW_VIF_NOSITELINK_COMM.to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![DXGW_VIF_SITELINK_COMM.to_string()],
                },
            ],
        },
    );

    let mut in_nositelink = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    in_nositelink.sequence = Some(10);
    in_nositelink
        .add_communities
        .push(DXGW_VIF_NOSITELINK_COMM.to_string());
    dxgw_m.policy_mut().route_policies.insert(
        "dxgw-vif-in-nositelink".to_string(),
        RoutePolicy {
            name: "dxgw-vif-in-nositelink".to_string(),
            statements: vec![in_nositelink],
        },
    );

    let mut in_sitelink = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    in_sitelink.sequence = Some(10);
    in_sitelink
        .add_communities
        .push(DXGW_VIF_SITELINK_COMM.to_string());
    dxgw_m.policy_mut().route_policies.insert(
        "dxgw-vif-in-sitelink".to_string(),
        RoutePolicy {
            name: "dxgw-vif-in-sitelink".to_string(),
            statements: vec![in_sitelink],
        },
    );

    let mut out_nositelink_deny = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    out_nositelink_deny.sequence = Some(10);
    out_nositelink_deny
        .match_communities
        .push("dxgw-vif-any".to_string());
    let mut out_nositelink_permit = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    out_nositelink_permit.sequence = Some(20);
    dxgw_m.policy_mut().route_policies.insert(
        "dxgw-vif-out-nositelink".to_string(),
        RoutePolicy {
            name: "dxgw-vif-out-nositelink".to_string(),
            statements: vec![out_nositelink_deny, out_nositelink_permit],
        },
    );

    let mut out_sitelink_deny = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    out_sitelink_deny.sequence = Some(10);
    out_sitelink_deny
        .match_communities
        .push("dxgw-vif-nositelink".to_string());
    let mut out_sitelink_permit = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    out_sitelink_permit.sequence = Some(20);
    out_sitelink_permit
        .delete_communities
        .push(DXGW_VIF_SITELINK_COMM.to_string());
    dxgw_m.policy_mut().route_policies.insert(
        "dxgw-vif-out-sitelink".to_string(),
        RoutePolicy {
            name: "dxgw-vif-out-sitelink".to_string(),
            statements: vec![out_sitelink_deny, out_sitelink_permit],
        },
    );
}

fn collect_dxgw_vif_peers(
    aws: &AwsSnapshot,
    dxgw: &AwsDirectConnectGateway,
) -> Vec<AwsDirectConnectBgpPeer> {
    let mut all_vif_peers: Vec<AwsDirectConnectBgpPeer> = dxgw.bgp_peers.clone();
    for vif in aws
        .direct_connect_virtual_interfaces
        .iter()
        .filter(|v| v.direct_connect_gateway_id == dxgw.direct_connect_gateway_id)
    {
        all_vif_peers.push(AwsDirectConnectBgpPeer {
            local_ip: vif.local_ip.clone(),
            peer_ip: vif.peer_ip.clone(),
            peer_asn: vif.peer_asn,
            prefix_len: vif.prefix_len,
            remote_device: vif.remote_device.clone(),
            remote_interface: vif.remote_interface.clone(),
            virtual_interface_id: Some(vif.virtual_interface_id.clone()),
            site_link_enabled: vif.site_link_enabled,
        });
    }
    all_vif_peers
}

fn wire_dxgw_vif_peers(
    dxgw_id: &str,
    all_vif_peers: &[AwsDirectConnectBgpPeer],
    dxgw_m: &mut NeutralConfig,
    bgp: &mut BgpProcess,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    if all_vif_peers.is_empty() {
        return;
    }
    install_dxgw_sitelink_policies(dxgw_m);
    for (idx, peer) in all_vif_peers.iter().enumerate() {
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
        add_p2p_iface_with_plen(dxgw_m, &iface_name, local_ip, plen);

        let mut nbr = BgpNeighbor::new(IpAddr::V4(remote_ip));
        nbr.remote_as = Some(peer.peer_asn);
        nbr.next_hop_self = true;
        if peer.site_link_enabled {
            nbr.import_policy = Some("dxgw-vif-in-sitelink".to_string());
            nbr.export_policy = Some("dxgw-vif-out-sitelink".to_string());
        } else {
            nbr.import_policy = Some("dxgw-vif-in-nositelink".to_string());
            nbr.export_policy = Some("dxgw-vif-out-nositelink".to_string());
        }
        bgp.neighbors.insert(IpAddr::V4(remote_ip), nbr);

        if let (Some(rem_dev), Some(rem_if)) = (&peer.remote_device, &peer.remote_interface) {
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(dxgw_id.to_string(), iface_name),
                NodeInterface::new(rem_dev.clone(), rem_if.clone()),
            ));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn lower_aws_direct_connect_gateways(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    p2p_idx: &mut u16,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for dxgw in &aws.direct_connect_gateways {
        let mut dxgw_m = NeutralConfig::new();
        dxgw_m.system.hostname = Some(dxgw.direct_connect_gateway_id.clone());
        let mut bgp = BgpProcess::new(dxgw.amazon_side_asn);
        let mode = dxgw
            .multipath_as_path_match_mode
            .unwrap_or(AwsBgpMultipathAsPathMatchMode::PathLength);
        apply_aws_bgp_ecmp(&mut bgp, true, mode);

        let all_vif_peers = collect_dxgw_vif_peers(aws, dxgw);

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
                if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id) {
                    for v_pfx in vpc_def_prefixes(vpc_def) {
                        dxgw_m.routing.static_routes.push(StaticRoute {
                            vrf: DEFAULT_VRF.to_string(),
                            prefix: IpPrefix::V4(v_pfx),
                            next_hop: StaticRouteNextHop::Ip {
                                address: IpAddr::V4(vpc_ip),
                            },
                            admin_distance: None,
                            tag: None,
                            track_id: None,
                            as_path: Vec::new(),
                            color: None,
                            color2: None,
                            no_resolve: false,
                        });
                        let pfx = IpPrefix::V4(v_pfx);
                        if !bgp.networks.contains(&pfx) {
                            bgp.networks.push(pfx);
                        }
                    }
                }

                // Internal BGP handoff so on-prem BGP prefixes propagate automatically into VPC RIBs.
                if !all_vif_peers.is_empty() {
                    let mut to_vpc_nbr = BgpNeighbor::new(IpAddr::V4(vpc_ip));
                    to_vpc_nbr.remote_as = Some(vpc_internal_asn);
                    to_vpc_nbr.next_hop_self = true;
                    bgp.neighbors.insert(IpAddr::V4(vpc_ip), to_vpc_nbr);

                    let mut to_dxgw_nbr = BgpNeighbor::new(IpAddr::V4(dxgw_ip));
                    to_dxgw_nbr.remote_as = Some(dxgw.amazon_side_asn);
                    if let Some(existing) = vpc
                        .routing
                        .bgp_processes
                        .iter_mut()
                        .find(|p| p.vrf == DEFAULT_VRF)
                    {
                        existing.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
                    } else {
                        let mut vpc_bgp = BgpProcess::new(vpc_internal_asn);
                        vpc_bgp.router_id = Some(vpc_ip);
                        vpc_bgp.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
                        vpc.routing.bgp_processes.push(vpc_bgp);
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

        wire_dxgw_vif_peers(
            &dxgw.direct_connect_gateway_id,
            &all_vif_peers,
            &mut dxgw_m,
            &mut bgp,
            extra_l1,
        );

        dxgw_m.routing.bgp_processes.push(bgp);
        snapshot.devices_mut().insert(
            dxgw.direct_connect_gateway_id.clone(),
            NeutralDeviceConfig::from_model(dxgw_m),
        );
    }
}

#[allow(clippy::too_many_lines)]
fn build_vgw_endpoint_acl(name: String, peer_endpoints: &[(Ipv4Addr, Ipv4Addr)]) -> IpAccessList {
    let mut lines = Vec::new();
    let mut seq = 10_u32;

    for &(local_ip, remote_ip) in peer_endpoints {
        let (Ok(local_pfx), Ok(remote_pfx)) = (
            Ipv4Prefix::new(local_ip, 32),
            Ipv4Prefix::new(remote_ip, 32),
        ) else {
            continue;
        };
        // Permit BGP TCP/179 from configured remote peer IP (`LV#32`).
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: Some(remote_pfx),
            dst_prefix: Some(local_pfx),
            src_ports: Vec::new(),
            dst_ports: vec![PortRange::single(179)],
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
        seq = seq.saturating_add(10);

        // Permit BGP return TCP from remote_ip:179 (`ACK`).
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Permit,
            protocol: IpProtocol::Tcp,
            src_prefix: Some(remote_pfx),
            dst_prefix: Some(local_pfx),
            src_ports: vec![PortRange::single(179)],
            dst_ports: Vec::new(),
            tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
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
        seq = seq.saturating_add(10);

        // Permit ICMP to VGW endpoint IP.
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Permit,
            protocol: IpProtocol::Icmp,
            src_prefix: None,
            dst_prefix: Some(local_pfx),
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
        });
        seq = seq.saturating_add(10);

        // Permit IKE / IPsec NAT-T UDP 500 & 4500 to VGW endpoint IP.
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Permit,
            protocol: IpProtocol::Udp,
            src_prefix: None,
            dst_prefix: Some(local_pfx),
            src_ports: Vec::new(),
            dst_ports: vec![PortRange::single(500), PortRange::single(4500)],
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
        seq = seq.saturating_add(10);

        // Permit ESP (protocol 50) to VGW endpoint IP.
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Permit,
            protocol: IpProtocol::Esp,
            src_prefix: None,
            dst_prefix: Some(local_pfx),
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
        });
        seq = seq.saturating_add(10);

        // Deny all other TCP (and unauthorized traffic) destined to VGW's own endpoint IP.
        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Deny,
            protocol: IpProtocol::Tcp,
            src_prefix: None,
            dst_prefix: Some(local_pfx),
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
        });
        seq = seq.saturating_add(10);

        lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action: AclAction::Deny,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: Some(local_pfx),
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
        });
        seq = seq.saturating_add(10);
    }

    // Permit transit traffic to VPC and customer prefixes.
    lines.push(AclLine {
        name: None,
        sequence: Some(seq),
        action: AclAction::Permit,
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
    });

    IpAccessList { name, lines }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_aws_vpn_gateways(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    vpc_models: &mut BTreeMap<String, NeutralConfig>,
    p2p_idx: &mut u16,
    gw_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    for vgw in &aws.vpn_gateways {
        let mut vgw_m = NeutralConfig::new();
        vgw_m.system.hostname = Some(vgw.vpn_gateway_id.clone());
        let mut bgp = BgpProcess::new(vgw.amazon_side_asn);
        let ecmp_enabled = vgw.ecmp_enabled.unwrap_or(true);
        let mode = vgw
            .multipath_as_path_match_mode
            .unwrap_or(AwsBgpMultipathAsPathMatchMode::ExactPath);
        apply_aws_bgp_ecmp(&mut bgp, ecmp_enabled, mode);

        let vpc_internal_asn = if vgw.amazon_side_asn == 65_530 {
            65_529
        } else {
            65_530
        };

        for vpc_id in &vgw.attached_vpc_ids {
            let (vpc_ip, vgw_ip) = alloc_p2p(p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &vgw.vpn_gateway_id, vpc_ip);
                add_p2p_iface(&mut vgw_m, vpc_id, vgw_ip);
                gw_next_hop.insert((vpc_id.clone(), vgw.vpn_gateway_id.clone()), vgw_ip);
                if bgp.router_id.is_none() {
                    bgp.router_id = Some(vgw_ip);
                }
                if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id) {
                    for v_pfx in vpc_def_prefixes(vpc_def) {
                        vgw_m.routing.static_routes.push(StaticRoute {
                            vrf: DEFAULT_VRF.to_string(),
                            prefix: IpPrefix::V4(v_pfx),
                            next_hop: StaticRouteNextHop::Ip {
                                address: IpAddr::V4(vpc_ip),
                            },
                            admin_distance: None,
                            tag: None,
                            track_id: None,
                            as_path: Vec::new(),
                            color: None,
                            color2: None,
                            no_resolve: false,
                        });
                        let pfx = IpPrefix::V4(v_pfx);
                        if !bgp.networks.contains(&pfx) {
                            bgp.networks.push(pfx);
                        }
                    }
                }

                if !vgw.bgp_peers.is_empty() {
                    let mut to_vpc_nbr = BgpNeighbor::new(IpAddr::V4(vpc_ip));
                    to_vpc_nbr.remote_as = Some(vpc_internal_asn);
                    to_vpc_nbr.next_hop_self = true;
                    bgp.neighbors.insert(IpAddr::V4(vpc_ip), to_vpc_nbr);

                    let mut to_vgw_nbr = BgpNeighbor::new(IpAddr::V4(vgw_ip));
                    to_vgw_nbr.remote_as = Some(vgw.amazon_side_asn);
                    if let Some(existing) = vpc
                        .routing
                        .bgp_processes
                        .iter_mut()
                        .find(|p| p.vrf == DEFAULT_VRF)
                    {
                        existing.neighbors.insert(IpAddr::V4(vgw_ip), to_vgw_nbr);
                    } else {
                        let mut vpc_bgp = BgpProcess::new(vpc_internal_asn);
                        vpc_bgp.router_id = Some(vpc_ip);
                        vpc_bgp.neighbors.insert(IpAddr::V4(vgw_ip), to_vgw_nbr);
                        vpc.routing.bgp_processes.push(vpc_bgp);
                    }
                }

                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), vgw.vpn_gateway_id.clone()),
                    NodeInterface::new(vgw.vpn_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }

        let mut peer_endpoints: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
        for (idx, peer) in vgw.bgp_peers.iter().enumerate() {
            let Ok(local_ip) = peer.local_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(remote_ip) = peer.peer_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            peer_endpoints.push((local_ip, remote_ip));
            if bgp.router_id.is_none() {
                bgp.router_id = Some(local_ip);
            }
            let plen = peer.prefix_len.unwrap_or(30);
            let iface_name = format!("bgp-peer-{idx}");
            add_p2p_iface_with_plen(&mut vgw_m, &iface_name, local_ip, plen);

            let mut nbr = BgpNeighbor::new(IpAddr::V4(remote_ip));
            nbr.remote_as = Some(peer.peer_asn);
            nbr.next_hop_self = true;
            bgp.neighbors.insert(IpAddr::V4(remote_ip), nbr);

            if let (Some(rem_dev), Some(rem_if)) = (&peer.remote_device, &peer.remote_interface) {
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vgw.vpn_gateway_id.clone(), iface_name),
                    NodeInterface::new(rem_dev.clone(), rem_if.clone()),
                ));
            }
        }

        if !peer_endpoints.is_empty() {
            let acl_name = format!("{}-endpoint-protect", vgw.vpn_gateway_id);
            let acl = build_vgw_endpoint_acl(acl_name.clone(), &peer_endpoints);
            vgw_m.security_mut().ipv4_acls.insert(acl_name.clone(), acl);
            for iface in vgw_m.interfaces.values_mut() {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name.clone());
            }
        }

        vgw_m.routing.bgp_processes.push(bgp);
        snapshot.devices_mut().insert(
            vgw.vpn_gateway_id.clone(),
            NeutralDeviceConfig::from_model(vgw_m),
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
    p2p_idx: &mut u16,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    let Some(tgw_dev) = snapshot.devices_mut().get_mut(&assoc.associated_gateway_id) else {
        return;
    };
    let (tgw_ip, dxgw_ip) = alloc_p2p(p2p_idx);
    add_p2p_iface(
        &mut tgw_dev.neutral,
        &dxgw.direct_connect_gateway_id,
        tgw_ip,
    );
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
        tgw_dev.neutral.policy_mut().prefix_lists.insert(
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
        tgw_dev.neutral.policy_mut().route_policies.insert(
            rp_name.clone(),
            RoutePolicy {
                name: rp_name.clone(),
                statements: vec![permit_stmt, deny_stmt],
            },
        );
        to_dxgw_nbr.export_policy = Some(rp_name);
    }

    let tgw_spec = aws
        .transit_gateways
        .iter()
        .find(|t| t.transit_gateway_id == assoc.associated_gateway_id);
    let attached_vpc_prefixes: Vec<IpPrefix> = tgw_spec.map_or_default(|spec| {
        spec.attached_vpc_ids
            .iter()
            .filter_map(|vid| aws.vpcs.iter().find(|v| v.vpc_id == *vid))
            .flat_map(vpc_def_prefixes)
            .map(IpPrefix::V4)
            .collect()
    });
    let (ecmp_enabled, ecmp_mode) = tgw_spec.map_or(
        (true, AwsBgpMultipathAsPathMatchMode::PathLength),
        tgw_ecmp_settings,
    );

    if let Some(existing) = tgw_dev
        .neutral
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == DEFAULT_VRF)
    {
        apply_aws_bgp_ecmp(existing, ecmp_enabled, ecmp_mode);
        for pfx in attached_vpc_prefixes {
            if !existing.networks.contains(&pfx) {
                existing.networks.push(pfx);
            }
        }
        existing.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
    } else {
        let mut tgw_bgp = BgpProcess::new(tgw_internal_asn);
        apply_aws_bgp_ecmp(&mut tgw_bgp, ecmp_enabled, ecmp_mode);
        tgw_bgp.router_id = Some(tgw_ip);
        tgw_bgp.networks = attached_vpc_prefixes;
        tgw_bgp.neighbors.insert(IpAddr::V4(dxgw_ip), to_dxgw_nbr);
        tgw_dev.neutral.routing.bgp_processes.push(tgw_bgp);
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
    p2p_idx: &mut u16,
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
        cvpn_m.system.hostname = Some(cvpn.client_vpn_endpoint_id.clone());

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
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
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
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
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
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        };
        out_lines.push(deny_any.clone());
        ret_lines.push(deny_any);

        cvpn_m.security_mut().ipv4_acls.insert(
            out_acl_name.clone(),
            IpAccessList {
                name: out_acl_name.clone(),
                lines: out_lines,
            },
        );
        cvpn_m.security_mut().ipv4_acls.insert(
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
            pool_iface.l3_mut().ipv4_addresses.push(pool_iface_pfx);
            pool_iface.security_mut().ingress_ipv4_acl = Some(out_acl_name.clone());
            cvpn_m
                .interfaces
                .insert(pool_iface.name.clone(), pool_iface);
        }

        // /31 P2P link between Client VPN endpoint and owning VPC.
        let (vpc_ip, cvpn_ip) = alloc_p2p(p2p_idx);
        add_p2p_iface(&mut cvpn_m, &cvpn.vpc_id, cvpn_ip);
        if let Some(p2p_iface) = cvpn_m.interfaces.get_mut(&cvpn.vpc_id) {
            p2p_iface.security_mut().egress_ipv4_acl = Some(out_acl_name);
            p2p_iface.security_mut().ingress_ipv4_acl = Some(ret_acl_name);
        }

        if let Some(vpc) = vpc_models.get_mut(&cvpn.vpc_id) {
            add_p2p_iface(vpc, &cvpn.client_vpn_endpoint_id, vpc_ip);
            gw_next_hop.insert(
                (cvpn.vpc_id.clone(), cvpn.client_vpn_endpoint_id.clone()),
                cvpn_ip,
            );
            vpc.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(client_pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(cvpn_ip),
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

        // Forward routes on Client VPN endpoint toward the owning VPC.
        let mut routed_prefixes: BTreeSet<Ipv4Prefix> = BTreeSet::new();
        if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == cvpn.vpc_id) {
            for vpc_pfx in vpc_def_prefixes(vpc_def) {
                routed_prefixes.insert(vpc_pfx);
            }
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
            cvpn_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(vpc_ip),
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
            NodeInterface::new(cvpn.vpc_id.clone(), cvpn.client_vpn_endpoint_id.clone()),
            NodeInterface::new(cvpn.client_vpn_endpoint_id.clone(), cvpn.vpc_id.clone()),
        ));
        snapshot.devices_mut().insert(
            cvpn.client_vpn_endpoint_id.clone(),
            NeutralDeviceConfig::from_model(cvpn_m),
        );
    }
}

#[derive(Debug, Clone)]
struct ResolvedInstanceEni {
    device_index: Option<u32>,
    eni_id: String,
    subnet_id: String,
    vpc_id: String,
    ip: Ipv4Addr,
    gw_ip: Ipv4Addr,
    plen: u8,
    security_group_ids: Vec<String>,
}

fn build_sg_member_ip_map(aws: &AwsSnapshot) -> BTreeMap<String, BTreeSet<Ipv4Addr>> {
    let mut members: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for eni in &aws.network_interfaces {
        if let Ok(ip) = eni.private_ip.parse::<Ipv4Addr>() {
            for sg_id in &eni.security_group_ids {
                members.entry(sg_id.clone()).or_default().insert(ip);
            }
        }
    }
    for inst in &aws.instances {
        if let Ok(ip) = inst.private_ip.parse::<Ipv4Addr>() {
            for sg_id in &inst.security_group_ids {
                members.entry(sg_id.clone()).or_default().insert(ip);
            }
        }
        for eni in &inst.network_interfaces {
            if let Ok(ip) = eni.private_ip.parse::<Ipv4Addr>() {
                let sgs = if eni.security_group_ids.is_empty() {
                    &inst.security_group_ids
                } else {
                    &eni.security_group_ids
                };
                for sg_id in sgs {
                    members.entry(sg_id.clone()).or_default().insert(ip);
                }
            }
        }
    }
    members
}

fn sg_rule_prefixes(
    rule: &AwsSecurityGroupRule,
    sg_member_ips: &BTreeMap<String, BTreeSet<Ipv4Addr>>,
) -> Vec<Option<Ipv4Prefix>> {
    let mut out = Vec::new();
    if !rule.cidr_ip.trim().is_empty()
        && let Ok(pfx) = rule.cidr_ip.parse::<Ipv4Prefix>()
    {
        if pfx.prefix_len() == 0 {
            out.push(None);
        } else {
            out.push(Some(pfx));
        }
    }
    if let Some(ref_sg) = &rule.source_security_group_id
        && let Some(ips) = sg_member_ips.get(ref_sg)
    {
        for &ip in ips {
            if let Ok(host_pfx) = Ipv4Prefix::new(ip, 32) {
                out.push(Some(host_pfx));
            }
        }
    }
    out
}

fn sg_rule_l4_ports(proto: IpProtocol, rule: &AwsSecurityGroupRule) -> Vec<PortRange> {
    if !matches!(proto, IpProtocol::Tcp | IpProtocol::Udp) {
        return Vec::new();
    }
    let (Some(f), Some(t)) = (rule.from_port, rule.to_port) else {
        return Vec::new();
    };
    if f == 0 && t == u16::MAX {
        return Vec::new();
    }
    PortRange::new(f, t).map_or_else(|_| Vec::new(), |r| vec![r])
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn synthesize_eni_sg_acls(
    aws: &AwsSnapshot,
    sg_member_ips: &BTreeMap<String, BTreeSet<Ipv4Addr>>,
    node_name: &str,
    iface_name: &str,
    sg_ids: &[String],
) -> Option<(IpAccessList, IpAccessList)> {
    if sg_ids.is_empty() {
        return None;
    }
    let attached_sgs: Vec<&AwsSecurityGroup> = sg_ids
        .iter()
        .filter_map(|id| aws.security_groups.iter().find(|sg| sg.group_id == *id))
        .collect();
    if attached_sgs.is_empty() {
        return None;
    }

    let mut in_lines: Vec<AclLine> = Vec::new();
    let mut out_lines: Vec<AclLine> = Vec::new();
    let mut in_seq = 10_u32;
    let mut out_seq = 10_u32;

    // 1. Explicit inbound & outbound Security Group permit rules (union across attached SGs).
    for sg in &attached_sgs {
        for r in &sg.ingress {
            let proto = parse_cloud_proto(&r.ip_protocol);
            let dst_ports = sg_rule_l4_ports(proto, r);
            for src_pfx in sg_rule_prefixes(r, sg_member_ips) {
                in_lines.push(AclLine {
                    name: None,
                    sequence: Some(in_seq),
                    action: AclAction::Permit,
                    protocol: proto,
                    src_prefix: src_pfx,
                    dst_prefix: None,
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
                in_seq = in_seq.saturating_add(10);
            }
        }

        for r in &sg.egress {
            let proto = parse_cloud_proto(&r.ip_protocol);
            let dst_ports = sg_rule_l4_ports(proto, r);
            for dst_pfx in sg_rule_prefixes(r, sg_member_ips) {
                out_lines.push(AclLine {
                    name: None,
                    sequence: Some(out_seq),
                    action: AclAction::Permit,
                    protocol: proto,
                    src_prefix: None,
                    dst_prefix: dst_pfx,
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
                out_seq = out_seq.saturating_add(10);
            }
        }
    }

    // 2. Stateful return rules: outbound permits allow matching inbound return flows,
    // and inbound permits allow matching outbound return flows (`LV#31`).
    let ephemeral = PortRange::new(1024, u16::MAX).ok();
    for sg in &attached_sgs {
        for r in &sg.egress {
            let proto = parse_cloud_proto(&r.ip_protocol);
            let ports = sg_rule_l4_ports(proto, r);
            for peer_pfx in sg_rule_prefixes(r, sg_member_ips) {
                if matches!(proto, IpProtocol::Tcp | IpProtocol::Any) {
                    in_lines.push(AclLine {
                        name: None,
                        sequence: Some(in_seq),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Tcp,
                        src_prefix: peer_pfx,
                        dst_prefix: None,
                        src_ports: ports.clone(),
                        dst_ports: Vec::new(),
                        tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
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
                    in_seq = in_seq.saturating_add(10);
                }
                if matches!(proto, IpProtocol::Icmp | IpProtocol::Any) {
                    in_lines.push(AclLine {
                        name: None,
                        sequence: Some(in_seq),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Icmp,
                        src_prefix: peer_pfx,
                        dst_prefix: None,
                        src_ports: Vec::new(),
                        dst_ports: Vec::new(),
                        tcp_flags: None,
                        icmp_type: Some(0),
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
                    in_seq = in_seq.saturating_add(10);
                }
                if proto == IpProtocol::Udp {
                    in_lines.push(AclLine {
                        name: None,
                        sequence: Some(in_seq),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Udp,
                        src_prefix: peer_pfx,
                        dst_prefix: None,
                        src_ports: ports.clone(),
                        dst_ports: ephemeral.into_iter().collect(),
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
                    in_seq = in_seq.saturating_add(10);
                }
            }
        }

        for r in &sg.ingress {
            let proto = parse_cloud_proto(&r.ip_protocol);
            let ports = sg_rule_l4_ports(proto, r);
            for peer_pfx in sg_rule_prefixes(r, sg_member_ips) {
                if matches!(proto, IpProtocol::Tcp | IpProtocol::Any) {
                    out_lines.push(AclLine {
                        name: None,
                        sequence: Some(out_seq),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Tcp,
                        src_prefix: None,
                        dst_prefix: peer_pfx,
                        src_ports: ports.clone(),
                        dst_ports: Vec::new(),
                        tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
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
                    out_seq = out_seq.saturating_add(10);
                }
                if matches!(proto, IpProtocol::Icmp | IpProtocol::Any) {
                    out_lines.push(AclLine {
                        name: None,
                        sequence: Some(out_seq),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Icmp,
                        src_prefix: None,
                        dst_prefix: peer_pfx,
                        src_ports: Vec::new(),
                        dst_ports: Vec::new(),
                        tcp_flags: None,
                        icmp_type: Some(0),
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
                    out_seq = out_seq.saturating_add(10);
                }
                if proto == IpProtocol::Udp {
                    out_lines.push(AclLine {
                        name: None,
                        sequence: Some(out_seq),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Udp,
                        src_prefix: None,
                        dst_prefix: peer_pfx,
                        src_ports: ports.clone(),
                        dst_ports: ephemeral.into_iter().collect(),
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
                    out_seq = out_seq.saturating_add(10);
                }
            }
        }
    }

    // 3. Explicit trailing deny-all (AWS Security Groups default-deny unmatched traffic).
    in_lines.push(AclLine {
        name: None,
        sequence: Some(in_seq),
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
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });
    out_lines.push(AclLine {
        name: None,
        sequence: Some(out_seq),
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
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });

    Some((
        IpAccessList {
            name: format!("{node_name}-{iface_name}-sg-in"),
            lines: in_lines,
        },
        IpAccessList {
            name: format!("{node_name}-{iface_name}-sg-out"),
            lines: out_lines,
        },
    ))
}

fn push_resolved_eni(
    target: &mut Vec<ResolvedInstanceEni>,
    seen: &mut BTreeSet<(String, Ipv4Addr)>,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
    eni: &AwsNetworkInterface,
    fallback_sg_ids: &[String],
) {
    let Some((vpc_id, gw_ip, plen)) = subnet_gw_ip.get(&eni.subnet_id) else {
        return;
    };
    if let Some(explicit_vpc) = &eni.vpc_id
        && explicit_vpc != vpc_id
    {
        return;
    }
    let Ok(ip) = eni.private_ip.parse::<Ipv4Addr>() else {
        return;
    };
    let sg_ids = if eni.security_group_ids.is_empty() {
        fallback_sg_ids.to_vec()
    } else {
        eni.security_group_ids.clone()
    };
    if !seen.insert((eni.subnet_id.clone(), ip)) {
        if let Some(existing) = target
            .iter_mut()
            .find(|e| e.subnet_id == eni.subnet_id && e.ip == ip)
            && !eni.security_group_ids.is_empty()
        {
            existing
                .security_group_ids
                .clone_from(&eni.security_group_ids);
        }
        return;
    }
    target.push(ResolvedInstanceEni {
        device_index: eni.device_index,
        eni_id: eni.network_interface_id.clone(),
        subnet_id: eni.subnet_id.clone(),
        vpc_id: vpc_id.clone(),
        ip,
        gw_ip: *gw_ip,
        plen: *plen,
        security_group_ids: sg_ids,
    });
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn lower_multi_eni_instance(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    sg_member_ips: &BTreeMap<String, BTreeSet<Ipv4Addr>>,
    instance_id: &str,
    mut enis: Vec<ResolvedInstanceEni>,
    materialized_subnet_ips: &mut BTreeSet<(String, Ipv4Addr)>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    enis.sort_by(|a, b| {
        a.device_index
            .unwrap_or(u32::MAX)
            .cmp(&b.device_index.unwrap_or(u32::MAX))
            .then_with(|| a.eni_id.cmp(&b.eni_id))
            .then_with(|| a.subnet_id.cmp(&b.subnet_id))
            .then_with(|| a.ip.cmp(&b.ip))
    });

    let mut inst_m = NeutralConfig::new();
    inst_m.system.hostname = Some(instance_id.to_string());
    let mut linux_rules: Vec<LinuxPolicyRule> = Vec::new();
    let mut used_ifaces: BTreeSet<String> = BTreeSet::new();
    let default_pfx = "0.0.0.0/0".parse::<Ipv4Prefix>().ok();

    for (ordinal, eni) in enis.iter().enumerate() {
        let Ok(iface_pfx) = Ipv4Prefix::new(eni.ip, eni.plen) else {
            continue;
        };
        let preferred_idx = eni
            .device_index
            .unwrap_or_else(|| u32::try_from(ordinal).unwrap_or(u32::MAX));
        let mut iface_name = format!("eth{preferred_idx}");
        if !used_ifaces.insert(iface_name.clone()) {
            iface_name = format!("eth{ordinal}");
            used_ifaces.insert(iface_name.clone());
        }

        let mut iface = NeutralInterface::new(iface_name.clone());
        iface.l3_mut().ipv4_addresses.push(iface_pfx);
        if let Some((in_acl, out_acl)) = synthesize_eni_sg_acls(
            aws,
            sg_member_ips,
            instance_id,
            &iface_name,
            &eni.security_group_ids,
        ) {
            iface.security_mut().ingress_ipv4_acl = Some(in_acl.name.clone());
            iface.security_mut().egress_ipv4_acl = Some(out_acl.name.clone());
            inst_m
                .security_mut()
                .ipv4_acls
                .insert(in_acl.name.clone(), in_acl);
            inst_m
                .security_mut()
                .ipv4_acls
                .insert(out_acl.name.clone(), out_acl);
        }
        inst_m.interfaces.insert(iface_name.clone(), iface);

        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(instance_id.to_string(), iface_name.clone()),
            NodeInterface::new(eni.vpc_id.clone(), eni.subnet_id.clone()),
        ));
        materialized_subnet_ips.insert((eni.subnet_id.clone(), eni.ip));

        // Deterministic primary-ENI (`DeviceIndex == 0`, i.e., first sorted ENI) default route.
        if ordinal == 0
            && let Some(def_pfx) = default_pfx
        {
            inst_m.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(def_pfx),
                next_hop: StaticRouteNextHop::InterfaceAndIp {
                    interface: iface_name.clone(),
                    address: IpAddr::V4(eni.gw_ip),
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

        // Source-based routing table per ENI (`ip rule from <eni_ip>/32 lookup eni-table-<iface>`).
        if let (Some(def_pfx), Ok(src_host_pfx)) = (default_pfx, Ipv4Prefix::new(eni.ip, 32)) {
            let table_name = format!("eni-table-{iface_name}");
            inst_m.vrfs.insert(
                table_name.clone(),
                NeutralVrf {
                    name: table_name.clone(),
                    ..Default::default()
                },
            );
            inst_m.routing.static_routes.push(StaticRoute {
                vrf: table_name.clone(),
                prefix: IpPrefix::V4(def_pfx),
                next_hop: StaticRouteNextHop::InterfaceAndIp {
                    interface: iface_name,
                    address: IpAddr::V4(eni.gw_ip),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
            let prio_offset = u32::try_from(ordinal).unwrap_or(0);
            linux_rules.push(LinuxPolicyRule {
                priority: 1_000_u32.saturating_add(prio_offset),
                src_prefix: Some(IpPrefix::V4(src_host_pfx)),
                dst_prefix: None,
                fwmark: None,
                iif: None,
                action: LinuxRuleAction::Lookup { table: table_name },
            });
        }
    }

    let mut device = NeutralDeviceConfig::from_model(inst_m);
    if !linux_rules.is_empty() {
        let ext = hier_config_ir::PlatformExtensionData {
            linux_policy_rules: linux_rules,
            ..Default::default()
        };
        device.vendor_ext = Some(Box::new(hier_config_ir::VendorExtension::Linux(ext)));
    }
    snapshot
        .devices_mut()
        .insert(instance_id.to_string(), device);
}

fn collect_instance_enis(
    aws: &AwsSnapshot,
    inst: &AwsInstance,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
) -> Vec<ResolvedInstanceEni> {
    let mut enis: Vec<ResolvedInstanceEni> = Vec::new();
    let mut seen: BTreeSet<(String, Ipv4Addr)> = BTreeSet::new();

    for eni in &inst.network_interfaces {
        push_resolved_eni(
            &mut enis,
            &mut seen,
            subnet_gw_ip,
            eni,
            &inst.security_group_ids,
        );
    }
    for eni in aws
        .network_interfaces
        .iter()
        .filter(|e| e.instance_id.as_deref() == Some(inst.instance_id.as_str()))
    {
        push_resolved_eni(
            &mut enis,
            &mut seen,
            subnet_gw_ip,
            eni,
            &inst.security_group_ids,
        );
    }
    if !inst.subnet_id.is_empty()
        && !inst.private_ip.is_empty()
        && let Some((vpc_id, gw_ip, plen)) = subnet_gw_ip.get(&inst.subnet_id)
        && let Ok(ip) = inst.private_ip.parse::<Ipv4Addr>()
        && seen.insert((inst.subnet_id.clone(), ip))
    {
        let has_zero = enis.iter().any(|e| e.device_index == Some(0));
        let matched_eni_sgs = inst
            .network_interface_id
            .as_deref()
            .and_then(|eid| {
                aws.network_interfaces
                    .iter()
                    .find(|e| e.network_interface_id == eid)
            })
            .or_else(|| {
                aws.network_interfaces
                    .iter()
                    .find(|e| e.subnet_id == inst.subnet_id && e.private_ip == inst.private_ip)
            })
            .map_or(&[][..], |e| e.security_group_ids.as_slice());
        let sg_ids = if matched_eni_sgs.is_empty() {
            inst.security_group_ids.clone()
        } else {
            matched_eni_sgs.to_vec()
        };
        enis.push(ResolvedInstanceEni {
            device_index: if has_zero { None } else { Some(0) },
            eni_id: inst
                .network_interface_id
                .clone()
                .unwrap_or_else(|| format!("{}-eni-0", inst.instance_id)),
            subnet_id: inst.subnet_id.clone(),
            vpc_id: vpc_id.clone(),
            ip,
            gw_ip: *gw_ip,
            plen: *plen,
            security_group_ids: sg_ids,
        });
    }
    enis
}

#[allow(clippy::too_many_lines)]
fn lower_aws_instances_and_enis(
    snapshot: &mut NetworkSnapshot,
    aws: &AwsSnapshot,
    subnet_gw_ip: &BTreeMap<String, (String, Ipv4Addr, u8)>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    let mut materialized_subnet_ips: BTreeSet<(String, Ipv4Addr)> = BTreeSet::new();
    let mut handled_instances: BTreeSet<String> = BTreeSet::new();
    let sg_member_ips = build_sg_member_ip_map(aws);

    for inst in &aws.instances {
        handled_instances.insert(inst.instance_id.clone());
        let enis = collect_instance_enis(aws, inst, subnet_gw_ip);

        if enis.len() >= 2 {
            lower_multi_eni_instance(
                snapshot,
                aws,
                &sg_member_ips,
                &inst.instance_id,
                enis,
                &mut materialized_subnet_ips,
                extra_l1,
            );
        } else if let Some(eni) = enis.first()
            && let Ok(host_pfx) = Ipv4Prefix::new(eni.ip, eni.plen)
        {
            let mut host = HostEndpoint::new(inst.instance_id.clone(), "eth0").with_ipv4(host_pfx);
            host.gateway_ipv4 = Some(eni.gw_ip);
            if let Some((in_acl, out_acl)) = synthesize_eni_sg_acls(
                aws,
                &sg_member_ips,
                &inst.instance_id,
                "eth0",
                &eni.security_group_ids,
            ) {
                host.ingress_ipv4_acl = Some(in_acl);
                host.egress_ipv4_acl = Some(out_acl);
            }
            *snapshot = std::mem::take(snapshot).with_host(host);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(inst.instance_id.clone(), "eth0"),
                NodeInterface::new(eni.vpc_id.clone(), eni.subnet_id.clone()),
            ));
            materialized_subnet_ips.insert((eni.subnet_id.clone(), eni.ip));
        }
    }

    // Group standalone ENIs sharing an `InstanceId` not present in `aws.instances`.
    let mut grouped_enis: BTreeMap<String, Vec<&AwsNetworkInterface>> = BTreeMap::new();
    for eni in &aws.network_interfaces {
        if let Some(inst_id) = &eni.instance_id
            && !handled_instances.contains(inst_id)
        {
            grouped_enis.entry(inst_id.clone()).or_default().push(eni);
        }
    }
    for (inst_id, group) in grouped_enis {
        if group.len() < 2 {
            continue;
        }
        let mut enis: Vec<ResolvedInstanceEni> = Vec::new();
        let mut seen: BTreeSet<(String, Ipv4Addr)> = BTreeSet::new();
        for eni in group {
            push_resolved_eni(&mut enis, &mut seen, subnet_gw_ip, eni, &[]);
        }
        if enis.len() >= 2 {
            lower_multi_eni_instance(
                snapshot,
                aws,
                &sg_member_ips,
                &inst_id,
                enis,
                &mut materialized_subnet_ips,
                extra_l1,
            );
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
            if let Some((in_acl, out_acl)) = synthesize_eni_sg_acls(
                aws,
                &sg_member_ips,
                &host_name,
                "eth0",
                &eni.security_group_ids,
            ) {
                host.ingress_ipv4_acl = Some(in_acl);
                host.egress_ipv4_acl = Some(out_acl);
            }
            *snapshot = std::mem::take(snapshot).with_host(host);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(host_name, "eth0"),
                NodeInterface::new(vpc_id.clone(), eni.subnet_id.clone()),
            ));
            materialized_subnet_ips.insert((eni.subnet_id.clone(), ip));
        }
    }
}
