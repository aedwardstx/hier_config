//! End-to-end integration tests for deeper AWS and Azure cloud resource coverage:
//! - AWS Transit Gateway per-attachment route tables & blackholes
//! - AWS Network Firewall inline UDR inspection
//! - AWS VPC Endpoints (Interface / `PrivateLink` & Gateway), Direct Connect Gateway eBGP, & Client VPN
//! - Azure `VNet` Peering (direct reachability, reciprocal deduplication, non-transitivity)
//! - Azure Firewall hub-and-spoke UDR inspection, Application Gateway VIP/pool lowering, & `ExpressRoute` eBGP

use std::net::{IpAddr, Ipv4Addr};

use crate::common::{
    assert_tcp_cases, assert_tcp_with_hops, aws_dataplane, azure_dataplane, has_rib_route, ip4,
    onprem_bgp_host_snapshot, tcp,
};
use hier_config_cloud::{load_aws_json_into_snapshot, load_azure_json_into_snapshot};
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

#[test]
fn aws_tgw_isolated_route_tables_and_blackhole() {
    let aws_json = r#"{
        "Vpcs": [
            { "VpcId": "vpc-a", "CidrBlock": "10.1.0.0/16" },
            { "VpcId": "vpc-b", "CidrBlock": "10.2.0.0/16" },
            { "VpcId": "vpc-c", "CidrBlock": "10.3.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-a", "VpcId": "vpc-a", "CidrBlock": "10.1.1.0/24" },
            { "SubnetId": "sub-b", "VpcId": "vpc-b", "CidrBlock": "10.2.1.0/24" },
            { "SubnetId": "sub-c", "VpcId": "vpc-c", "CidrBlock": "10.3.1.0/24" }
        ],
        "TransitGateways": [{ "TransitGatewayId": "tgw-core", "AttachedVpcIds": ["vpc-a", "vpc-b", "vpc-c"] }],
        "TransitGatewayRouteTables": [
            {
                "TransitGatewayRouteTableId": "tgw-rtb-prod", "TransitGatewayId": "tgw-core", "AssociatedVpcIds": ["vpc-a"],
                "Routes": [
                    { "DestinationCidrBlock": "10.2.0.0/16", "TargetVpcId": "vpc-b" },
                    { "DestinationCidrBlock": "10.3.0.0/16", "Blackhole": true }
                ]
            },
            {
                "TransitGatewayRouteTableId": "tgw-rtb-shared", "TransitGatewayId": "tgw-core", "AssociatedVpcIds": ["vpc-b"],
                "Routes": [{ "DestinationCidrBlock": "10.1.0.0/16", "TargetVpcId": "vpc-a" }]
            },
            { "TransitGatewayRouteTableId": "tgw-rtb-isolated", "TransitGatewayId": "tgw-core", "AssociatedVpcIds": ["vpc-c"], "Routes": [] }
        ],
        "RouteTables": [
            { "RouteTableId": "rt-a", "VpcId": "vpc-a", "Routes": [{ "DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-core" }] },
            { "RouteTableId": "rt-b", "VpcId": "vpc-b", "Routes": [{ "DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-core" }] },
            { "RouteTableId": "rt-c", "VpcId": "vpc-c", "Routes": [{ "DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-core" }] }
        ],
        "Instances": [
            { "InstanceId": "i-a", "SubnetId": "sub-a", "PrivateIp": "10.1.1.10" },
            { "InstanceId": "i-b", "SubnetId": "sub-b", "PrivateIp": "10.2.1.10" },
            { "InstanceId": "i-c", "SubnetId": "sub-c", "PrivateIp": "10.3.1.10" }
        ]
    }"#;

    let (_snap, dp) = aws_dataplane(aws_json);
    let engine = TracerouteEngine::new(&dp);
    assert_tcp_cases(
        &engine,
        &[
            (
                "i-a",
                ip4(10, 1, 1, 10),
                ip4(10, 2, 1, 10),
                443,
                FlowDisposition::Accepted,
                "VPC-A -> VPC-B",
            ),
            (
                "i-b",
                ip4(10, 2, 1, 10),
                ip4(10, 1, 1, 10),
                443,
                FlowDisposition::Accepted,
                "VPC-B -> VPC-A",
            ),
            (
                "i-a",
                ip4(10, 1, 1, 10),
                ip4(10, 3, 1, 10),
                443,
                FlowDisposition::NullRouted,
                "VPC-A -> VPC-C blackhole",
            ),
            (
                "i-b",
                ip4(10, 2, 1, 10),
                ip4(10, 3, 1, 10),
                443,
                FlowDisposition::NoRoute,
                "VPC-B -> VPC-C isolated",
            ),
        ],
    );
}

#[test]
fn aws_network_firewall_inline_udr_inspection() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-prod", "CidrBlock": "10.10.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-app", "VpcId": "vpc-prod", "CidrBlock": "10.10.1.0/24" },
            { "SubnetId": "sub-fw",  "VpcId": "vpc-prod", "CidrBlock": "10.10.2.0/24" },
            { "SubnetId": "sub-db",  "VpcId": "vpc-prod", "CidrBlock": "10.10.3.0/24" }
        ],
        "NetworkFirewalls": [{
            "FirewallName": "nfw-prod", "VpcId": "vpc-prod", "SubnetId": "sub-fw", "EndpointIp": "10.10.2.10",
            "StatelessRules": [{ "Priority": 10, "Action": "drop", "Protocol": "tcp", "SourceCidr": "10.10.1.0/24", "DestinationCidr": "10.10.3.0/24", "DestinationPort": 23 }],
            "StatefulRules": [
                { "Priority": 100, "Action": "pass", "Protocol": "tcp", "SourceCidr": "10.10.1.0/24", "DestinationCidr": "10.10.3.0/24", "DestinationPort": 443 },
                { "Priority": 200, "Action": "drop", "Protocol": "tcp", "SourceCidr": "0.0.0.0/0", "DestinationCidr": "0.0.0.0/0", "DestinationPort": 22 }
            ]
        }],
        "RouteTables": [{
            "RouteTableId": "rt-app", "VpcId": "vpc-prod", "SubnetIds": ["sub-app"],
            "Routes": [{ "DestinationCidrBlock": "10.10.3.0/24", "NextHopIp": "10.10.2.10" }]
        }],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.10.1.10" },
            { "InstanceId": "i-db",  "SubnetId": "sub-db",  "PrivateIp": "10.10.3.10" }
        ]
    }"#;

    let (_snap, dp) = aws_dataplane(aws_json);
    let engine = TracerouteEngine::new(&dp);
    assert_tcp_with_hops(
        &engine,
        "i-app",
        ip4(10, 10, 1, 10),
        ip4(10, 10, 3, 10),
        443,
        FlowDisposition::Accepted,
        &["nfw-prod"],
    );
    assert_tcp_cases(
        &engine,
        &[
            (
                "i-app",
                ip4(10, 10, 1, 10),
                ip4(10, 10, 3, 10),
                22,
                FlowDisposition::DeniedIn,
                "SSH denied stateful",
            ),
            (
                "i-app",
                ip4(10, 10, 1, 10),
                ip4(10, 10, 3, 10),
                23,
                FlowDisposition::DeniedIn,
                "Telnet denied stateless",
            ),
            (
                "i-db",
                ip4(10, 10, 3, 10),
                ip4(10, 10, 1, 10),
                443,
                FlowDisposition::Accepted,
                "return traffic",
            ),
        ],
    );
}

#[test]
fn aws_vpc_endpoints_privatelink_and_direct_connect_gateway_bgp() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-hybrid", "CidrBlock": "10.20.0.0/16" }],
        "Subnets": [{ "SubnetId": "sub-app", "VpcId": "vpc-hybrid", "CidrBlock": "10.20.1.0/24" }],
        "VpcEndpoints": [
            { "VpcEndpointId": "vpce-kms", "VpcId": "vpc-hybrid", "SubnetIds": ["sub-app"], "ServiceName": "com.amazonaws.us-east-1.kms", "EndpointType": "Interface", "PrivateIp": "10.20.1.50" },
            { "VpcEndpointId": "vpce-s3", "VpcId": "vpc-hybrid", "ServiceName": "com.amazonaws.us-east-1.s3", "EndpointType": "Gateway", "TargetServiceCidrs": ["52.216.0.0/16"] }
        ],
        "DirectConnectGateways": [{
            "DirectConnectGatewayId": "dxgw-prod", "AmazonSideAsn": 64512, "AttachedVpcIds": ["vpc-hybrid"],
            "BgpPeers": [{ "LocalIp": "169.254.20.1", "PeerIp": "169.254.20.2", "PeerAsn": 65001, "RemoteDevice": "onprem-edge", "RemoteInterface": "GigabitEthernet0/0" }]
        }],
        "Instances": [{ "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.20.1.10" }]
    }"#;

    let mut snap = onprem_bgp_host_snapshot(
        "onprem-edge",
        65_001,
        "169.254.20.2/30",
        ip4(169, 254, 20, 2),
        ip4(169, 254, 20, 1),
        64_512,
        "172.20.0.1/24",
        "172.20.0.0/24",
        "onprem-db",
        "172.20.0.10/24",
        ip4(172, 20, 0, 1),
    );
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    assert_tcp_with_hops(
        &engine,
        "i-app",
        ip4(10, 20, 1, 10),
        ip4(10, 20, 1, 50),
        443,
        FlowDisposition::Accepted,
        &[],
    );
    assert_tcp_with_hops(
        &engine,
        "i-app",
        ip4(10, 20, 1, 10),
        ip4(52, 216, 0, 1),
        443,
        FlowDisposition::Accepted,
        &["vpce-s3"],
    );
    assert_tcp_with_hops(
        &engine,
        "i-app",
        ip4(10, 20, 1, 10),
        ip4(172, 20, 0, 10),
        5432,
        FlowDisposition::Accepted,
        &["dxgw-prod"],
    );
    assert_tcp_with_hops(
        &engine,
        "onprem-db",
        ip4(172, 20, 0, 10),
        ip4(10, 20, 1, 10),
        443,
        FlowDisposition::Accepted,
        &["dxgw-prod"],
    );
}

#[test]
fn azure_vnet_peering_direct_and_non_transitive() {
    let az_json = r#"{
        "vnets": [
            {
                "name": "vnet-a", "addressPrefixes": ["10.1.0.0/16"],
                "subnets": [{ "name": "sub-a", "addressPrefix": "10.1.0.0/24" }],
                "peerings": [{ "name": "a-to-b", "remoteVnetName": "vnet-b", "peeringState": "Connected" }]
            },
            { "name": "vnet-b", "addressPrefixes": ["10.2.0.0/16"], "subnets": [{ "name": "sub-b", "addressPrefix": "10.2.0.0/24" }] },
            { "name": "vnet-c", "addressPrefixes": ["10.3.0.0/16"], "subnets": [{ "name": "sub-c", "addressPrefix": "10.3.0.0/24" }] }
        ],
        "vnetPeerings": [
            { "name": "b-to-a", "localVnetName": "vnet-b", "remoteVnetName": "vnet-a", "peeringState": "Connected" },
            { "name": "b-to-c", "localVnetName": "vnet-b", "remoteVnetName": "vnet-c", "peeringState": "Connected" },
            { "name": "c-to-b", "localVnetName": "vnet-c", "remoteVnetName": "vnet-b", "peeringState": "Connected" }
        ],
        "vms": [
            { "name": "vm-a", "vnetName": "vnet-a", "subnetName": "sub-a", "privateIp": "10.1.0.10" },
            { "name": "vm-b", "vnetName": "vnet-b", "subnetName": "sub-b", "privateIp": "10.2.0.10" },
            { "name": "vm-c", "vnetName": "vnet-c", "subnetName": "sub-c", "privateIp": "10.3.0.10" }
        ]
    }"#;

    let (snap, dp) = azure_dataplane(az_json);
    let vnet_a = snap.devices().get("vnet-a").expect("vnet-a");
    let peer_ifaces: Vec<&String> = vnet_a
        .neutral
        .interfaces
        .keys()
        .filter(|k| k.starts_with("peer-"))
        .collect();
    assert_eq!(peer_ifaces, vec!["peer-vnet-b"]);

    let engine = TracerouteEngine::new(&dp);
    assert_tcp_cases(
        &engine,
        &[
            (
                "vm-a",
                ip4(10, 1, 0, 10),
                ip4(10, 2, 0, 10),
                443,
                FlowDisposition::Accepted,
                "A <-> B",
            ),
            (
                "vm-b",
                ip4(10, 2, 0, 10),
                ip4(10, 3, 0, 10),
                443,
                FlowDisposition::Accepted,
                "B <-> C",
            ),
            (
                "vm-a",
                ip4(10, 1, 0, 10),
                ip4(10, 3, 0, 10),
                443,
                FlowDisposition::NoRoute,
                "A -> C non-transitive",
            ),
        ],
    );
}

#[test]
fn azure_firewall_hub_and_spoke_udr_and_application_gateway() {
    let az_json = r#"{
        "vnets": [
            { "name": "vnet-hub", "addressPrefixes": ["10.0.0.0/16"], "subnets": [{ "name": "AzureFirewallSubnet", "addressPrefix": "10.0.1.0/24" }] },
            { "name": "vnet-spoke-a", "addressPrefixes": ["10.1.0.0/16"], "subnets": [{ "name": "sub-a", "addressPrefix": "10.1.0.0/24", "routeTableName": "rt-spoke-a" }] },
            { "name": "vnet-spoke-b", "addressPrefixes": ["10.2.0.0/16"], "subnets": [{ "name": "sub-b", "addressPrefix": "10.2.0.0/24" }] }
        ],
        "vnetPeerings": [
            { "name": "spoke-a-to-hub", "localVnetName": "vnet-spoke-a", "remoteVnetName": "vnet-hub", "allowForwardedTraffic": true, "peeringState": "Connected" },
            { "name": "hub-to-spoke-a", "localVnetName": "vnet-hub", "remoteVnetName": "vnet-spoke-a", "allowForwardedTraffic": true, "peeringState": "Connected" },
            { "name": "spoke-b-to-hub", "localVnetName": "vnet-spoke-b", "remoteVnetName": "vnet-hub", "allowForwardedTraffic": true, "peeringState": "Connected" },
            { "name": "hub-to-spoke-b", "localVnetName": "vnet-hub", "remoteVnetName": "vnet-spoke-b", "allowForwardedTraffic": true, "peeringState": "Connected" }
        ],
        "routeTables": [{
            "name": "rt-spoke-a",
            "routes": [{ "addressPrefix": "10.2.0.0/16", "nextHopType": "VirtualAppliance", "nextHopIpAddress": "10.0.1.4" }]
        }],
        "firewalls": [{
            "name": "azfw-hub", "vnetName": "vnet-hub", "subnetName": "AzureFirewallSubnet", "privateIp": "10.0.1.4",
            "rules": [
                { "name": "allow-https", "priority": 100, "action": "Allow", "protocol": "Tcp", "sourceAddresses": ["10.1.0.0/16"], "destinationAddresses": ["10.2.0.0/16"], "destinationPorts": ["443"] },
                { "name": "deny-ssh", "priority": 200, "action": "Deny", "protocol": "Tcp", "sourceAddresses": ["*"], "destinationAddresses": ["*"], "destinationPorts": ["22"] }
            ]
        }],
        "applicationGateways": [{
            "name": "appgw-web", "vnetName": "vnet-spoke-b", "frontendIp": "10.2.0.100", "frontendPort": 443,
            "protocol": "Https", "backendIps": ["10.2.0.10"], "backendPort": 8443
        }],
        "vms": [
            { "name": "vm-a", "vnetName": "vnet-spoke-a", "subnetName": "sub-a", "privateIp": "10.1.0.10" },
            { "name": "vm-b", "vnetName": "vnet-spoke-b", "subnetName": "sub-b", "privateIp": "10.2.0.10" }
        ]
    }"#;

    let (snap, dp) = azure_dataplane(az_json);
    let spoke_b = snap.devices().get("vnet-spoke-b").expect("vnet-spoke-b");
    let vs = spoke_b
        .neutral
        .virtual_servers()
        .and_then(|m| m.get("appgw-web"))
        .expect("appgw-web virtual server");
    assert_eq!(vs.vip, IpAddr::V4(Ipv4Addr::new(10, 2, 0, 100)));
    assert_eq!(vs.vip_port, Some(443));
    assert_eq!(vs.protocol, Some(6));
    let pool = spoke_b
        .neutral
        .lb_pools()
        .and_then(|m| m.get(&vs.pool_name))
        .expect("appgw-web pool");
    assert_eq!(pool.members.len(), 1);
    assert_eq!(pool.members[0].address, IpAddr::V4(ip4(10, 2, 0, 10)));
    assert_eq!(pool.members[0].port, 8443);

    let engine = TracerouteEngine::new(&dp);
    assert_tcp_with_hops(
        &engine,
        "vm-a",
        ip4(10, 1, 0, 10),
        ip4(10, 2, 0, 10),
        443,
        FlowDisposition::Accepted,
        &["azfw-hub"],
    );
    assert_tcp_cases(
        &engine,
        &[(
            "vm-a",
            ip4(10, 1, 0, 10),
            ip4(10, 2, 0, 10),
            22,
            FlowDisposition::DeniedIn,
            "SSH denied",
        )],
    );
}

#[test]
fn aws_client_vpn_endpoint_authorization_and_return_reachability() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-corp", "CidrBlock": "10.30.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-app",    "VpcId": "vpc-corp", "CidrBlock": "10.30.1.0/24" },
            { "SubnetId": "sub-secret", "VpcId": "vpc-corp", "CidrBlock": "10.30.2.0/24" }
        ],
        "ClientVpnEndpoints": [{
            "ClientVpnEndpointId": "cvpn-endpoint-corp", "VpcId": "vpc-corp", "ClientCidrBlock": "172.16.0.0/22",
            "AssociatedSubnetIds": ["sub-app"],
            "AuthorizationRules": [
                { "TargetNetworkCidr": "10.30.1.0/24", "AuthorizeAllGroups": true },
                { "TargetNetworkCidr": "10.30.2.0/24", "AuthorizeAllGroups": false }
            ],
            "Routes": [{ "DestinationCidrBlock": "10.30.0.0/16", "TargetSubnetId": "sub-app" }],
            "SplitTunnel": true
        }],
        "Instances": [
            { "InstanceId": "i-app",    "SubnetId": "sub-app",    "PrivateIp": "10.30.1.10" },
            { "InstanceId": "i-secret", "SubnetId": "sub-secret", "PrivateIp": "10.30.2.10" }
        ]
    }"#;

    let mut vpn_laptop = HostEndpoint::new("vpn-laptop", "eth0")
        .with_ipv4("172.16.0.10/22".parse().expect("client"));
    vpn_laptop.gateway_ipv4 = Some(ip4(172, 16, 0, 1));
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("vpn-laptop", "eth0"),
        NodeInterface::new("cvpn-endpoint-corp", "client-pool"),
    ));

    let mut snap = NetworkSnapshot::new().with_host(vpn_laptop).with_layer1(l1);
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    assert_tcp_cases(
        &engine,
        &[
            (
                "cvpn-endpoint-corp",
                ip4(172, 16, 0, 10),
                ip4(10, 30, 1, 10),
                443,
                FlowDisposition::Accepted,
                "gw -> app",
            ),
            (
                "cvpn-endpoint-corp",
                ip4(172, 16, 0, 10),
                ip4(10, 30, 2, 10),
                443,
                FlowDisposition::DeniedOut,
                "gw -> secret",
            ),
            (
                "vpn-laptop",
                ip4(172, 16, 0, 10),
                ip4(10, 30, 2, 10),
                443,
                FlowDisposition::DeniedIn,
                "laptop -> secret",
            ),
            (
                "i-secret",
                ip4(10, 30, 2, 10),
                ip4(172, 16, 0, 10),
                50_000,
                FlowDisposition::DeniedIn,
                "secret -> laptop",
            ),
        ],
    );
    assert_tcp_with_hops(
        &engine,
        "vpn-laptop",
        ip4(172, 16, 0, 10),
        ip4(10, 30, 1, 10),
        443,
        FlowDisposition::Accepted,
        &["cvpn-endpoint-corp"],
    );
    assert_tcp_with_hops(
        &engine,
        "i-app",
        ip4(10, 30, 1, 10),
        ip4(172, 16, 0, 10),
        50_000,
        FlowDisposition::Accepted,
        &["cvpn-endpoint-corp"],
    );
}

#[test]
fn azure_express_route_circuit_ebgp_hybrid_reachability() {
    let az_json = r#"{
        "vnets": [{ "name": "vnet-er", "addressPrefixes": ["10.40.0.0/16"], "subnets": [{ "name": "sub-app", "addressPrefix": "10.40.1.0/24" }] }],
        "expressRouteCircuits": [{
            "name": "prod-er", "vnetName": "vnet-er", "localIp": "169.254.40.1", "peerIp": "169.254.40.2",
            "peerAsn": 65010, "remoteDevice": "onprem-er-edge", "remoteInterface": "GigabitEthernet0/0"
        }],
        "vms": [{ "name": "vm-app", "vnetName": "vnet-er", "subnetName": "sub-app", "privateIp": "10.40.1.10" }]
    }"#;

    let mut snap = onprem_bgp_host_snapshot(
        "onprem-er-edge",
        65_010,
        "169.254.40.2/30",
        ip4(169, 254, 40, 2),
        ip4(169, 254, 40, 1),
        65_515,
        "172.30.0.1/24",
        "172.30.0.0/24",
        "onprem-erp",
        "172.30.0.10/24",
        ip4(172, 30, 0, 1),
    );
    load_azure_json_into_snapshot(&mut snap, az_json).expect("load azure");

    let er_gw = snap.devices().get("er-gw-prod-er").expect("er-gw-prod-er");
    assert_eq!(er_gw.neutral.routing.bgp_processes[0].local_as, 65_515);

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);
    assert_tcp_with_hops(
        &engine,
        "vm-app",
        ip4(10, 40, 1, 10),
        ip4(172, 30, 0, 10),
        5432,
        FlowDisposition::Accepted,
        &["er-gw-prod-er"],
    );
    assert_tcp_with_hops(
        &engine,
        "onprem-erp",
        ip4(172, 30, 0, 10),
        ip4(10, 40, 1, 10),
        443,
        FlowDisposition::Accepted,
        &["er-gw-prod-er"],
    );
}

#[test]
fn aws_dxgw_tgw_association_allowed_prefixes_unidirectional() {
    let aws_json = r#"{
        "Vpcs": [
            { "VpcId": "vpc-allowed",    "CidrBlock": "10.10.0.0/16" },
            { "VpcId": "vpc-restricted", "CidrBlock": "10.20.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-allowed",    "VpcId": "vpc-allowed",    "CidrBlock": "10.10.1.0/24" },
            { "SubnetId": "sub-restricted", "VpcId": "vpc-restricted", "CidrBlock": "10.20.1.0/24" }
        ],
        "TransitGateways": [{ "TransitGatewayId": "tgw-hub", "AttachedVpcIds": ["vpc-allowed", "vpc-restricted"] }],
        "RouteTables": [
            { "RouteTableId": "rt-allowed", "VpcId": "vpc-allowed", "Routes": [{ "DestinationCidrBlock": "172.16.0.0/12", "TransitGatewayId": "tgw-hub" }] },
            { "RouteTableId": "rt-restricted", "VpcId": "vpc-restricted", "Routes": [{ "DestinationCidrBlock": "172.16.0.0/12", "TransitGatewayId": "tgw-hub" }] }
        ],
        "DirectConnectGateways": [{
            "DirectConnectGatewayId": "dxgw-corp", "AmazonSideAsn": 64512,
            "BgpPeers": [{ "LocalIp": "169.254.30.1", "PeerIp": "169.254.30.2", "PeerAsn": 65001, "RemoteDevice": "onprem-edge", "RemoteInterface": "GigabitEthernet0/0" }]
        }],
        "DirectConnectGatewayAssociations": [{
            "DirectConnectGatewayId": "dxgw-corp", "AssociatedGatewayId": "tgw-hub", "AllowedPrefixes": ["10.10.0.0/16"]
        }],
        "Instances": [
            { "InstanceId": "i-allowed",    "SubnetId": "sub-allowed",    "PrivateIp": "10.10.1.10" },
            { "InstanceId": "i-restricted", "SubnetId": "sub-restricted", "PrivateIp": "10.20.1.10" }
        ]
    }"#;

    let mut snap = onprem_bgp_host_snapshot(
        "onprem-edge",
        65_001,
        "169.254.30.2/30",
        ip4(169, 254, 30, 2),
        ip4(169, 254, 30, 1),
        64_512,
        "172.25.0.1/24",
        "172.25.0.0/24",
        "onprem-srv",
        "172.25.0.10/24",
        ip4(172, 25, 0, 1),
    );
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    assert!(
        has_rib_route(&dp, "tgw-hub", "default", "172.25.0.0/24"),
        "on-prem prefix outside AllowedPrefixes must still propagate into TGW"
    );
    assert_tcp_with_hops(
        &engine,
        "i-allowed",
        ip4(10, 10, 1, 10),
        ip4(172, 25, 0, 10),
        5432,
        FlowDisposition::Accepted,
        &["tgw-hub", "dxgw-corp"],
    );
    assert!(
        has_rib_route(&dp, "onprem-edge", "default", "10.10.0.0/16"),
        "AllowedPrefixes CIDR 10.10.0.0/16 must be advertised to on-prem"
    );
    assert!(
        !has_rib_route(&dp, "onprem-edge", "default", "10.20.0.0/16"),
        "non-allowed CIDR 10.20.0.0/16 must NOT be advertised to on-prem"
    );
    assert_tcp_cases(
        &engine,
        &[
            (
                "i-restricted",
                ip4(10, 20, 1, 10),
                ip4(172, 25, 0, 10),
                5432,
                FlowDisposition::Accepted,
                "restricted -> onprem",
            ),
            (
                "onprem-srv",
                ip4(172, 25, 0, 10),
                ip4(10, 10, 1, 10),
                443,
                FlowDisposition::Accepted,
                "onprem -> allowed",
            ),
            (
                "onprem-srv",
                ip4(172, 25, 0, 10),
                ip4(10, 20, 1, 10),
                443,
                FlowDisposition::NoRoute,
                "onprem -> restricted",
            ),
        ],
    );
}

#[test]
fn aws_vpc_route_table_network_interface_eni_target() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-nat", "CidrBlock": "10.50.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-private", "VpcId": "vpc-nat", "CidrBlock": "10.50.1.0/24" },
            { "SubnetId": "sub-public",  "VpcId": "vpc-nat", "CidrBlock": "10.50.2.0/24" }
        ],
        "InternetGateways": [{ "InternetGatewayId": "igw-nat", "VpcIds": ["vpc-nat"] }],
        "NetworkInterfaces": [
            { "NetworkInterfaceId": "eni-nat-01", "SubnetId": "sub-public", "PrivateIpAddress": "10.50.2.10", "InstanceId": "i-nat" },
            { "NetworkInterfaceId": "eni-appliance-02", "SubnetId": "sub-public", "PrivateIp": "10.50.2.20" }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rt-private", "VpcId": "vpc-nat", "SubnetIds": ["sub-private"],
                "Routes": [
                    { "DestinationCidrBlock": "198.51.100.0/24", "NetworkInterfaceId": "eni-appliance-02" },
                    { "DestinationCidrBlock": "0.0.0.0/0", "NetworkInterfaceId": "eni-nat-01" }
                ]
            },
            {
                "RouteTableId": "rt-public", "VpcId": "vpc-nat", "SubnetIds": ["sub-public"],
                "Routes": [{ "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-nat" }]
            }
        ],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-private", "PrivateIp": "10.50.1.10" },
            { "InstanceId": "i-nat", "SubnetId": "sub-public",  "PrivateIp": "10.50.2.10" }
        ]
    }"#;

    let (_snap, dp) = aws_dataplane(aws_json);
    let engine = TracerouteEngine::new(&dp);

    for (dst, expected_hops) in [
        (ip4(8, 8, 8, 8), &["i-nat", "igw-nat"][..]),
        (ip4(198, 51, 100, 5), &["eni-appliance-02"][..]),
    ] {
        let trace = engine.trace(
            &StartLocation::node_vrf("i-app", "default"),
            tcp(ip4(10, 50, 1, 10), dst, 443),
        );
        assert_ne!(
            trace[0].disposition,
            FlowDisposition::Loop,
            "ENI route must not loop: {trace:?}"
        );
        let hops: Vec<&str> = trace[0].hops.iter().map(|h| h.node.as_str()).collect();
        for &hop in expected_hops {
            assert!(hops.contains(&hop), "expected hop {hop}, got {hops:?}");
        }
    }
}
