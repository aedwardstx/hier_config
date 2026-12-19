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

use std::collections::BTreeSet;

use hier_config_topology::{NetworkSnapshot, SnapshotFileParseStatus};

pub mod aws;
pub mod azure;
pub(crate) mod cloud_common;
pub mod gcp;

pub use aws::{
    AwsAccountSnapshot, AwsBgpMultipathAsPathMatchMode, AwsClientVpnAuthRule, AwsClientVpnEndpoint,
    AwsClientVpnRoute, AwsDirectConnectBgpPeer, AwsDirectConnectGateway,
    AwsDirectConnectGatewayAssociation, AwsDirectConnectVirtualInterface, AwsInstance,
    AwsInternetGateway, AwsLoadBalancer, AwsNatGateway, AwsNetworkAcl, AwsNetworkAclEntry,
    AwsNetworkFirewall, AwsNetworkFirewallRule, AwsNetworkInterface, AwsRoute, AwsRouteTable,
    AwsSecurityGroup, AwsSecurityGroupRule, AwsSnapshot, AwsSubnet, AwsTransitGateway,
    AwsTransitGatewayRoute, AwsTransitGatewayRouteTable, AwsVpc, AwsVpcCidrBlockAssociation,
    AwsVpcEndpoint, AwsVpcPeering, AwsVpnGateway, load_aws_json_into_snapshot,
    load_aws_json_with_source_into_snapshot, lower_aws_into_snapshot, parse_aws_snapshot_json,
};
pub use azure::{
    AzureApplicationGateway, AzureExpressRouteCircuit, AzureFirewall, AzureFirewallRule, AzureNsg,
    AzureNsgRule, AzureRoute, AzureRouteTable, AzureSnapshot, AzureSubnet, AzureVm, AzureVnet,
    AzureVnetPeering, load_azure_json_into_snapshot, load_azure_json_with_source_into_snapshot,
    lower_azure_into_snapshot, parse_azure_snapshot_json,
};
pub use gcp::{
    GcpBgpPeer, GcpCloudNat, GcpCloudRouter, GcpFirewallRule, GcpFirewallRuleSpec,
    GcpForwardingRule, GcpInstance, GcpNetwork, GcpNetworkInterface, GcpNetworkPeering, GcpRoute,
    GcpSecondaryIpRange, GcpSnapshot, GcpSubnetwork, GcpTags, GcpVpnTunnel,
    load_gcp_json_into_snapshot, load_gcp_json_with_source_into_snapshot, lower_gcp_into_snapshot,
    parse_gcp_snapshot_json,
};

fn snapshot_node_names(snapshot: &NetworkSnapshot) -> BTreeSet<String> {
    snapshot
        .devices()
        .keys()
        .chain(snapshot.hosts().keys())
        .cloned()
        .collect()
}

pub(crate) fn record_cloud_parse_result<T, F>(
    snapshot: &mut NetworkSnapshot,
    file_name: &str,
    file_format: &str,
    parsed: Result<T, serde_json::Error>,
    lower: F,
) -> Result<(), serde_json::Error>
where
    F: FnOnce(&mut NetworkSnapshot, &T),
{
    match parsed {
        Ok(doc) => {
            let before = snapshot_node_names(snapshot);
            lower(snapshot, &doc);
            let after = snapshot_node_names(snapshot);
            let added_nodes: Vec<String> = after.difference(&before).cloned().collect();
            snapshot.record_file_parse_status(SnapshotFileParseStatus::passed(
                file_name,
                file_format,
                added_nodes,
            ));
            Ok(())
        }
        Err(err) => {
            snapshot.record_file_parse_status(SnapshotFileParseStatus::failed(
                file_name,
                file_format,
                err.to_string(),
            ));
            Err(err)
        }
    }
}
