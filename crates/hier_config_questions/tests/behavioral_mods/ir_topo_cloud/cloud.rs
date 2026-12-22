//! Vendor-neutral behavioral tests for `hier_config_cloud` edge cases:
//! AWS (`aws.rs`), Azure (`azure.rs`), GCP (`gcp.rs`), and parse-status tracking (`lib.rs`).

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_aws_json_with_source_into_snapshot,
    load_azure_json_into_snapshot, load_azure_json_with_source_into_snapshot,
    load_gcp_json_into_snapshot, load_gcp_json_with_source_into_snapshot,
};
use hier_config_topology::NetworkSnapshot;

#[test]
fn cloud_aws_azure_gcp_edge_cases_and_error_recording() {
    let mut snap = NetworkSnapshot::new();

    // Parse-failure tracking in lib.rs record_cloud_parse_result
    assert!(
        load_aws_json_with_source_into_snapshot(&mut snap, "{not-valid-json", "bad_aws.json")
            .is_err()
    );
    assert!(
        load_azure_json_with_source_into_snapshot(&mut snap, "{not-valid-json", "bad_az.json")
            .is_err()
    );
    assert!(
        load_gcp_json_with_source_into_snapshot(&mut snap, "{not-valid-json", "bad_gcp.json")
            .is_err()
    );

    // AWS: VPC Peering, default SG egress (omitted IpPermissionsEgress), Gateway S3 Endpoint,
    // multi-ENI instance, and IGW + RouteTables
    let aws_json = r#"{
        "SynthesizeInternet": false,
        "Vpcs": [
            { "VpcId": "vpc-1", "CidrBlock": "10.10.0.0/16" },
            { "VpcId": "vpc-2", "CidrBlock": "10.20.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-1", "VpcId": "vpc-1", "CidrBlock": "10.10.1.0/24" },
            { "SubnetId": "sub-1b", "VpcId": "vpc-1", "CidrBlock": "10.10.2.0/24" },
            { "SubnetId": "sub-2", "VpcId": "vpc-2", "CidrBlock": "10.20.1.0/24" }
        ],
        "InternetGateways": [
            { "InternetGatewayId": "igw-1", "Attachments": [{ "VpcId": "vpc-1" }] }
        ],
        "VpcPeeringConnections": [
            {
                "VpcPeeringConnectionId": "pcx-12",
                "RequesterVpcId": "vpc-1",
                "AccepterVpcId": "vpc-2"
            }
        ],
        "VpcEndpoints": [
            {
                "VpcEndpointId": "vpce-s3",
                "VpcId": "vpc-1",
                "ServiceName": "com.amazonaws.us-east-1.s3",
                "VpcEndpointType": "Gateway",
                "RouteTableIds": ["rtb-1"]
            }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rtb-1",
                "VpcId": "vpc-1",
                "Associations": [{ "SubnetId": "sub-1", "Main": false }],
                "Routes": [
                    { "DestinationCidrBlock": "10.20.0.0/16", "VpcPeeringConnectionId": "pcx-12" },
                    { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1" }
                ]
            },
            {
                "RouteTableId": "rtb-1-main",
                "VpcId": "vpc-1",
                "Associations": [{ "Main": true }],
                "Routes": [
                    { "DestinationCidrBlock": "10.20.0.0/16", "VpcPeeringConnectionId": "pcx-12" }
                ]
            },
            {
                "RouteTableId": "rtb-2",
                "VpcId": "vpc-2",
                "Associations": [{ "SubnetId": "sub-2", "Main": true }],
                "Routes": [
                    { "DestinationCidrBlock": "10.10.0.0/16", "VpcPeeringConnectionId": "pcx-12" }
                ]
            }
        ],
        "SecurityGroups": [
            {
                "GroupId": "sg-def-egress",
                "VpcId": "vpc-1",
                "GroupName": "default-egress",
                "IpPermissions": [
                    { "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{ "CidrIp": "0.0.0.0/0" }] }
                ]
            }
        ],
        "NetworkInterfaces": [
            {
                "NetworkInterfaceId": "eni-standalone-1",
                "SubnetId": "sub-1",
                "PrivateIpAddress": "10.10.1.50",
                "InstanceId": "i-implicit-multi",
                "DeviceIndex": 0,
                "Groups": [{ "GroupId": "sg-def-egress" }]
            },
            {
                "NetworkInterfaceId": "eni-standalone-2",
                "SubnetId": "sub-1b",
                "PrivateIpAddress": "10.10.2.50",
                "InstanceId": "i-implicit-multi",
                "DeviceIndex": 1,
                "Groups": [{ "GroupId": "sg-def-egress" }]
            }
        ],
        "Instances": [
            {
                "InstanceId": "i-multi-eni",
                "VpcId": "vpc-1",
                "SubnetId": "sub-1",
                "PrivateIpAddress": "10.10.1.10",
                "SecurityGroups": [{ "GroupId": "sg-def-egress" }],
                "NetworkInterfaces": [
                    {
                        "NetworkInterfaceId": "eni-1",
                        "SubnetId": "sub-1",
                        "PrivateIpAddress": "10.10.1.10",
                        "Groups": [{ "GroupId": "sg-def-egress" }]
                    },
                    {
                        "NetworkInterfaceId": "eni-2",
                        "SubnetId": "sub-1",
                        "PrivateIpAddress": "10.10.1.11",
                        "Groups": [{ "GroupId": "sg-def-egress" }]
                    }
                ]
            },
            {
                "InstanceId": "i-peer",
                "VpcId": "vpc-2",
                "SubnetId": "sub-2",
                "PrivateIpAddress": "10.20.1.10"
            }
        ]
    }"#;
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    assert!(snap.devices().contains_key("vpc-1"));
    assert!(snap.devices().contains_key("vpc-2"));

    // Azure: Same-VNet UDR steering into AzureFirewallSubnet (triggers same-VNet PBR)
    let azure_json = r#"{
        "vnets": [
            {
                "name": "vnet-hub",
                "addressPrefixes": ["10.50.0.0/16"],
                "subnets": [
                    { "name": "app-sub", "addressPrefix": "10.50.1.0/24", "routeTableName": "rt-app" },
                    { "name": "AzureFirewallSubnet", "addressPrefix": "10.50.255.0/24" }
                ]
            }
        ],
        "firewalls": [
            {
                "name": "azfw-hub",
                "vnetName": "vnet-hub",
                "subnetName": "AzureFirewallSubnet",
                "privateIp": "10.50.255.4",
                "rules": [
                    {
                        "name": "allow-https",
                        "priority": 100,
                        "action": "Allow",
                        "protocol": "Tcp",
                        "sourcePrefixes": ["10.50.1.0/24"],
                        "destinationPrefixes": ["0.0.0.0/0"],
                        "destinationPorts": ["443"]
                    }
                ]
            }
        ],
        "routeTables": [
            {
                "name": "rt-app",
                "vpnTunnels": [
            {
                "name": "vpn-ab",
                "network": "gcp-vpc-a",
                "peerNetwork": "gcp-vpc-b",
                "remoteTrafficSelectors": ["10.128.2.0/24"]
            }
        ],
        "routes": [
                    {
                        "name": "to-fw",
                        "addressPrefix": "0.0.0.0/0",
                        "nextHopType": "VirtualAppliance",
                        "nextHopIpAddress": "10.50.255.4"
                    },
                    {
                        "name": "drop-bad",
                        "addressPrefix": "192.0.2.0/24",
                        "nextHopType": "None"
                    }
                ]
            }
        ],
        "vms": [
            {
                "name": "vm-app1",
                "vnetName": "vnet-hub",
                "subnetName": "app-sub",
                "privateIp": "10.50.1.10"
            }
        ]
    }"#;
    load_azure_json_into_snapshot(&mut snap, azure_json).expect("load azure");
    assert!(snap.devices().contains_key("vnet-hub"));
    assert!(snap.devices().contains_key("azfw-hub"));

    // GCP: VPC peering + nextHopIlb IPv4 route
    let gcp_json = r#"{
        "networks": [
            { "name": "gcp-vpc-a", "peerings": [{ "name": "peer-ab", "peerNetwork": "projects/p/global/networks/gcp-vpc-b", "state": "ACTIVE" }] },
            { "name": "gcp-vpc-b", "peerings": [{ "name": "peer-ba", "peerNetwork": "projects/p/global/networks/gcp-vpc-a", "state": "ACTIVE" }] }
        ],
        "subnetworks": [
            { "name": "sub-a", "network": "gcp-vpc-a", "ipCidrRange": "10.128.1.0/24" },
            { "name": "sub-b", "network": "gcp-vpc-b", "ipCidrRange": "10.128.2.0/24" }
        ],
        "vpnTunnels": [
            {
                "name": "vpn-ab",
                "network": "gcp-vpc-a",
                "peerNetwork": "gcp-vpc-b",
                "remoteTrafficSelectors": ["10.128.2.0/24"]
            }
        ],
        "routes": [
            {
                "name": "ilb-route",
                "network": "gcp-vpc-a",
                "destRange": "172.31.0.0/16",
                "nextHopIlb": "10.128.1.50",
                "priority": 100
            }
        ],
        "instances": [
            {
                "name": "gce-a",
                "networkInterfaces": [{ "network": "gcp-vpc-a", "subnetwork": "sub-a", "networkIP": "10.128.1.10" }]
            },
            {
                "name": "gce-b",
                "networkInterfaces": [{ "network": "gcp-vpc-b", "subnetwork": "sub-b", "networkIP": "10.128.2.10" }]
            }
        ]
    }"#;
    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp");
    assert!(snap.devices().contains_key("gcp-vpc-a"));
    assert!(snap.devices().contains_key("gcp-vpc-b"));
}
