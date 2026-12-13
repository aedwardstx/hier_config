//! Public-cloud network modeling (AWS & Azure) layered on top of
//! [`hier_config_ir`] and [`hier_config_topology`].
//!
//! Lowers AWS (`Vpcs`, `Subnets`, `RouteTables`, `InternetGateways`,
//! `NatGateways`, `TransitGateways`, `VpcPeeringConnections`, `NetworkAcls`,
//! `SecurityGroups`, `LoadBalancers`, `Instances`) and Azure (`VNets`,
//! `Subnets`, `NetworkSecurityGroups`, `RouteTables`/UDRs, `VMs`/`NICs`) JSON
//! snapshots into vendor-neutral [`hier_config_ir::NeutralDeviceConfig`] nodes
//! and [`hier_config_topology::HostEndpoint`]s inside a [`hier_config_topology::NetworkSnapshot`],
//! enabling unified on-prem + cloud traceroute, ROBDD reachability, and audit
//! verification with zero edits to `hier_config_core`.

#![forbid(unsafe_code)]

pub mod aws;
pub mod azure;

pub use aws::{
    AwsInstance, AwsInternetGateway, AwsLoadBalancer, AwsNatGateway, AwsNetworkAcl,
    AwsNetworkAclEntry, AwsRoute, AwsRouteTable, AwsSecurityGroup, AwsSecurityGroupRule,
    AwsSnapshot, AwsSubnet, AwsTransitGateway, AwsVpc, AwsVpcPeering, load_aws_json_into_snapshot,
    parse_aws_snapshot_json,
};
pub use azure::{
    AzureNsg, AzureNsgRule, AzureRoute, AzureRouteTable, AzureSnapshot, AzureSubnet, AzureVm,
    AzureVnet, load_azure_json_into_snapshot, parse_azure_snapshot_json,
};
