//! Public-cloud network modeling (AWS, Azure & GCP) layered on top of
//! [`hier_config_ir`] and [`hier_config_topology`].
//!
//! Lowers AWS (`Vpcs`, `Subnets`, `RouteTables`, `InternetGateways`,
//! `NatGateways`, `TransitGateways`, `VpcPeeringConnections`, `NetworkAcls`,
//! `SecurityGroups`, `LoadBalancers`, `Instances`), Azure (`VNets`,
//! `Subnets`, `NetworkSecurityGroups`, `RouteTables`/UDRs, `VMs`/`NICs`), and
//! GCP (`Networks`, `Subnetworks`, `Firewalls`, `Routes`, `Peerings`,
//! `Cloud Routers`/BGP/Cloud NAT, `Cloud VPN Tunnels`, `Forwarding Rules`,
//! `Instances`) JSON snapshots into vendor-neutral
//! [`hier_config_ir::NeutralDeviceConfig`] nodes and
//! [`hier_config_topology::HostEndpoint`]s inside a
//! [`hier_config_topology::NetworkSnapshot`], enabling unified on-prem + cloud
//! traceroute, ROBDD reachability, and audit verification with zero edits to
//! `hier_config_core`.

#![forbid(unsafe_code)]

pub mod aws;
pub mod azure;
pub mod gcp;

pub use aws::{
    AwsClientVpnAuthRule, AwsClientVpnEndpoint, AwsClientVpnRoute, AwsDirectConnectBgpPeer,
    AwsDirectConnectGateway, AwsDirectConnectGatewayAssociation, AwsInstance, AwsInternetGateway,
    AwsLoadBalancer, AwsNatGateway, AwsNetworkAcl, AwsNetworkAclEntry, AwsNetworkFirewall,
    AwsNetworkFirewallRule, AwsNetworkInterface, AwsRoute, AwsRouteTable, AwsSecurityGroup,
    AwsSecurityGroupRule, AwsSnapshot, AwsSubnet, AwsTransitGateway, AwsTransitGatewayRoute,
    AwsTransitGatewayRouteTable, AwsVpc, AwsVpcEndpoint, AwsVpcPeering,
    load_aws_json_into_snapshot, lower_aws_into_snapshot, parse_aws_snapshot_json,
};
pub use azure::{
    AzureApplicationGateway, AzureExpressRouteCircuit, AzureFirewall, AzureFirewallRule, AzureNsg,
    AzureNsgRule, AzureRoute, AzureRouteTable, AzureSnapshot, AzureSubnet, AzureVm, AzureVnet,
    AzureVnetPeering, load_azure_json_into_snapshot, lower_azure_into_snapshot,
    parse_azure_snapshot_json,
};
pub use gcp::{
    GcpBgpPeer, GcpCloudNat, GcpCloudRouter, GcpFirewallRule, GcpFirewallRuleSpec,
    GcpForwardingRule, GcpInstance, GcpNetwork, GcpNetworkInterface, GcpNetworkPeering, GcpRoute,
    GcpSecondaryIpRange, GcpSnapshot, GcpSubnetwork, GcpTags, GcpVpnTunnel,
    load_gcp_json_into_snapshot, lower_gcp_into_snapshot, parse_gcp_snapshot_json,
};
