//! End-to-end integration tests for deeper AWS and Azure cloud resource coverage:
//! - AWS Transit Gateway per-attachment route tables & blackholes
//! - AWS Network Firewall inline UDR inspection
//! - AWS VPC Endpoints (Interface / `PrivateLink` & Gateway), Direct Connect Gateway eBGP, & Client VPN
//! - Azure `VNet` Peering (direct reachability, reciprocal deduplication, non-transitivity)
//! - Azure Firewall hub-and-spoke UDR inspection, Application Gateway VIP/pool lowering, & `ExpressRoute` eBGP

use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{load_aws_json_into_snapshot, load_azure_json_into_snapshot};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::primitives::IpPrefix;
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{NeutralConfig, NeutralDeviceConfig, NeutralInterface};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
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
#[allow(clippy::too_many_lines)]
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
        "TransitGateways": [
            {
                "TransitGatewayId": "tgw-core",
                "AttachedVpcIds": ["vpc-a", "vpc-b", "vpc-c"]
            }
        ],
        "TransitGatewayRouteTables": [
            {
                "TransitGatewayRouteTableId": "tgw-rtb-prod",
                "TransitGatewayId": "tgw-core",
                "AssociatedVpcIds": ["vpc-a"],
                "Routes": [
                    { "DestinationCidrBlock": "10.2.0.0/16", "TargetVpcId": "vpc-b" },
                    { "DestinationCidrBlock": "10.3.0.0/16", "Blackhole": true }
                ]
            },
            {
                "TransitGatewayRouteTableId": "tgw-rtb-shared",
                "TransitGatewayId": "tgw-core",
                "AssociatedVpcIds": ["vpc-b"],
                "Routes": [
                    { "DestinationCidrBlock": "10.1.0.0/16", "TargetVpcId": "vpc-a" }
                ]
            },
            {
                "TransitGatewayRouteTableId": "tgw-rtb-isolated",
                "TransitGatewayId": "tgw-core",
                "AssociatedVpcIds": ["vpc-c"],
                "Routes": []
            }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rt-a",
                "VpcId": "vpc-a",
                "Routes": [{ "DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-core" }]
            },
            {
                "RouteTableId": "rt-b",
                "VpcId": "vpc-b",
                "Routes": [{ "DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-core" }]
            },
            {
                "RouteTableId": "rt-c",
                "VpcId": "vpc-c",
                "Routes": [{ "DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": "tgw-core" }]
            }
        ],
        "Instances": [
            { "InstanceId": "i-a", "SubnetId": "sub-a", "PrivateIp": "10.1.1.10" },
            { "InstanceId": "i-b", "SubnetId": "sub-b", "PrivateIp": "10.2.1.10" },
            { "InstanceId": "i-c", "SubnetId": "sub-c", "PrivateIp": "10.3.1.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // VPC-A -> VPC-B is permitted by tgw-rtb-prod.
    let a_to_b = engine.trace(
        &StartLocation::node_vrf("i-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 1, 10),
            Ipv4Addr::new(10, 2, 1, 10),
            443,
        ),
    );
    assert_eq!(a_to_b[0].disposition, FlowDisposition::Accepted);

    // Return VPC-B -> VPC-A is permitted by tgw-rtb-shared.
    let b_to_a = engine.trace(
        &StartLocation::node_vrf("i-b", "default"),
        tcp(
            Ipv4Addr::new(10, 2, 1, 10),
            Ipv4Addr::new(10, 1, 1, 10),
            443,
        ),
    );
    assert_eq!(b_to_a[0].disposition, FlowDisposition::Accepted);

    // VPC-A -> VPC-C hits the explicit TGW blackhole route.
    let a_to_c = engine.trace(
        &StartLocation::node_vrf("i-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 1, 10),
            Ipv4Addr::new(10, 3, 1, 10),
            443,
        ),
    );
    assert_eq!(a_to_c[0].disposition, FlowDisposition::NullRouted);

    // VPC-B -> VPC-C has no route in tgw-rtb-shared (isolated VRF).
    let b_to_c = engine.trace(
        &StartLocation::node_vrf("i-b", "default"),
        tcp(
            Ipv4Addr::new(10, 2, 1, 10),
            Ipv4Addr::new(10, 3, 1, 10),
            443,
        ),
    );
    assert_eq!(b_to_c[0].disposition, FlowDisposition::NoRoute);
}

#[test]
#[allow(clippy::too_many_lines)]
fn aws_network_firewall_inline_udr_inspection() {
    let aws_json = r#"{
        "Vpcs": [
            { "VpcId": "vpc-prod", "CidrBlock": "10.10.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-app", "VpcId": "vpc-prod", "CidrBlock": "10.10.1.0/24" },
            { "SubnetId": "sub-fw",  "VpcId": "vpc-prod", "CidrBlock": "10.10.2.0/24" },
            { "SubnetId": "sub-db",  "VpcId": "vpc-prod", "CidrBlock": "10.10.3.0/24" }
        ],
        "NetworkFirewalls": [
            {
                "FirewallName": "nfw-prod",
                "VpcId": "vpc-prod",
                "SubnetId": "sub-fw",
                "EndpointIp": "10.10.2.10",
                "StatelessRules": [
                    {
                        "Priority": 10,
                        "Action": "drop",
                        "Protocol": "tcp",
                        "SourceCidr": "10.10.1.0/24",
                        "DestinationCidr": "10.10.3.0/24",
                        "DestinationPort": 23
                    }
                ],
                "StatefulRules": [
                    {
                        "Priority": 100,
                        "Action": "pass",
                        "Protocol": "tcp",
                        "SourceCidr": "10.10.1.0/24",
                        "DestinationCidr": "10.10.3.0/24",
                        "DestinationPort": 443
                    },
                    {
                        "Priority": 200,
                        "Action": "drop",
                        "Protocol": "tcp",
                        "SourceCidr": "0.0.0.0/0",
                        "DestinationCidr": "0.0.0.0/0",
                        "DestinationPort": 22
                    }
                ]
            }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rt-app",
                "VpcId": "vpc-prod",
                "SubnetIds": ["sub-app"],
                "Routes": [
                    { "DestinationCidrBlock": "10.10.3.0/24", "NextHopIp": "10.10.2.10" }
                ]
            }
        ],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.10.1.10" },
            { "InstanceId": "i-db",  "SubnetId": "sub-db",  "PrivateIp": "10.10.3.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // HTTPS (443) is steered through nfw-prod, permitted, and reaches i-db.
    let https = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 1, 10),
            Ipv4Addr::new(10, 10, 3, 10),
            443,
        ),
    );
    assert_eq!(https[0].disposition, FlowDisposition::Accepted);
    assert!(
        https[0].hops.iter().any(|h| h.node == "nfw-prod"),
        "expected trace to traverse AWS Network Firewall nfw-prod, got hops: {:?}",
        https[0]
            .hops
            .iter()
            .map(|h| h.node.as_str())
            .collect::<Vec<_>>()
    );

    // SSH (22) is denied by stateful rule on nfw-prod.
    let ssh = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 1, 10),
            Ipv4Addr::new(10, 10, 3, 10),
            22,
        ),
    );
    assert_eq!(ssh[0].disposition, FlowDisposition::DeniedIn);

    // Telnet (23) is denied by stateless rule on nfw-prod.
    let telnet = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 1, 10),
            Ipv4Addr::new(10, 10, 3, 10),
            23,
        ),
    );
    assert_eq!(telnet[0].disposition, FlowDisposition::DeniedIn);

    // Return traffic from i-db -> i-app reaches i-app cleanly via VRF return route.
    let ret = engine.trace(
        &StartLocation::node_vrf("i-db", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 3, 10),
            Ipv4Addr::new(10, 10, 1, 10),
            443,
        ),
    );
    assert_eq!(ret[0].disposition, FlowDisposition::Accepted);
}

#[test]
#[allow(clippy::too_many_lines)]
fn aws_vpc_endpoints_privatelink_and_direct_connect_gateway_bgp() {
    let aws_json = r#"{
        "Vpcs": [
            { "VpcId": "vpc-hybrid", "CidrBlock": "10.20.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-app", "VpcId": "vpc-hybrid", "CidrBlock": "10.20.1.0/24" }
        ],
        "VpcEndpoints": [
            {
                "VpcEndpointId": "vpce-kms",
                "VpcId": "vpc-hybrid",
                "SubnetIds": ["sub-app"],
                "ServiceName": "com.amazonaws.us-east-1.kms",
                "EndpointType": "Interface",
                "PrivateIp": "10.20.1.50"
            },
            {
                "VpcEndpointId": "vpce-s3",
                "VpcId": "vpc-hybrid",
                "ServiceName": "com.amazonaws.us-east-1.s3",
                "EndpointType": "Gateway",
                "TargetServiceCidrs": ["52.216.0.0/16"]
            }
        ],
        "DirectConnectGateways": [
            {
                "DirectConnectGatewayId": "dxgw-prod",
                "AmazonSideAsn": 64512,
                "AttachedVpcIds": ["vpc-hybrid"],
                "BgpPeers": [
                    {
                        "LocalIp": "169.254.20.1",
                        "PeerIp": "169.254.20.2",
                        "PeerAsn": 65001,
                        "RemoteDevice": "onprem-edge",
                        "RemoteInterface": "GigabitEthernet0/0"
                    }
                ]
            }
        ],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.20.1.10" }
        ]
    }"#;

    // On-prem border router peering via eBGP with AWS Direct Connect Gateway.
    let mut onprem = NeutralConfig::new();
    onprem.system.hostname = Some("onprem-edge".to_string());
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.l3_mut()
        .ipv4_addresses
        .push("169.254.20.2/30".parse().expect("p2p"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), gi0);
    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut()
        .ipv4_addresses
        .push("172.20.0.1/24".parse().expect("lan"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/1".to_string(), gi1);

    let mut onprem_bgp = BgpProcess::new(65_001);
    onprem_bgp.router_id = Some(Ipv4Addr::new(169, 254, 20, 2));
    onprem_bgp
        .networks
        .push(IpPrefix::V4("172.20.0.0/24".parse().expect("net")));
    let mut dxgw_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(169, 254, 20, 1)));
    dxgw_nbr.remote_as = Some(64_512);
    onprem_bgp
        .neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(169, 254, 20, 1)), dxgw_nbr);
    onprem.routing.bgp_processes.push(onprem_bgp);

    let mut onprem_host =
        HostEndpoint::new("onprem-db", "eth0").with_ipv4("172.20.0.10/24".parse().expect("host"));
    onprem_host.gateway_ipv4 = Some(Ipv4Addr::new(172, 20, 0, 1));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("onprem-db", "eth0"),
        NodeInterface::new("onprem-edge", "GigabitEthernet0/1"),
    ));

    let mut snap = NetworkSnapshot::new()
        .with_device("onprem-edge", NeutralDeviceConfig::from_model(onprem))
        .with_host(onprem_host)
        .with_layer1(l1);
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Interface / PrivateLink VPC Endpoint reachable at its private IP in sub-app.
    let kms = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 20, 1, 10),
            Ipv4Addr::new(10, 20, 1, 50),
            443,
        ),
    );
    assert_eq!(kms[0].disposition, FlowDisposition::Accepted);

    // 2. Gateway VPC Endpoint (S3) reachable via auto-installed VPC prefix route.
    let s3 = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 20, 1, 10),
            Ipv4Addr::new(52, 216, 0, 1),
            443,
        ),
    );
    assert_eq!(s3[0].disposition, FlowDisposition::Accepted);
    assert!(s3[0].hops.iter().any(|h| h.node == "vpce-s3"));

    // 3. Hybrid eBGP reachability: AWS EC2 -> Direct Connect Gateway -> On-prem DB.
    let aws_to_onprem = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 20, 1, 10),
            Ipv4Addr::new(172, 20, 0, 10),
            5432,
        ),
    );
    assert_eq!(aws_to_onprem[0].disposition, FlowDisposition::Accepted);
    assert!(aws_to_onprem[0].hops.iter().any(|h| h.node == "dxgw-prod"));

    // 4. Reverse hybrid eBGP reachability: On-prem DB -> Direct Connect Gateway -> AWS EC2.
    let onprem_to_aws = engine.trace(
        &StartLocation::node_vrf("onprem-db", "default"),
        tcp(
            Ipv4Addr::new(172, 20, 0, 10),
            Ipv4Addr::new(10, 20, 1, 10),
            443,
        ),
    );
    assert_eq!(onprem_to_aws[0].disposition, FlowDisposition::Accepted);
    assert!(onprem_to_aws[0].hops.iter().any(|h| h.node == "dxgw-prod"));
}

#[test]
fn azure_vnet_peering_direct_and_non_transitive() {
    let az_json = r#"{
        "vnets": [
            {
                "name": "vnet-a",
                "addressPrefixes": ["10.1.0.0/16"],
                "subnets": [{ "name": "sub-a", "addressPrefix": "10.1.0.0/24" }],
                "peerings": [
                    {
                        "name": "a-to-b",
                        "remoteVnetName": "vnet-b",
                        "peeringState": "Connected"
                    }
                ]
            },
            {
                "name": "vnet-b",
                "addressPrefixes": ["10.2.0.0/16"],
                "subnets": [{ "name": "sub-b", "addressPrefix": "10.2.0.0/24" }]
            },
            {
                "name": "vnet-c",
                "addressPrefixes": ["10.3.0.0/16"],
                "subnets": [{ "name": "sub-c", "addressPrefix": "10.3.0.0/24" }]
            }
        ],
        "vnetPeerings": [
            {
                "name": "b-to-a",
                "localVnetName": "vnet-b",
                "remoteVnetName": "vnet-a",
                "peeringState": "Connected"
            },
            {
                "name": "b-to-c",
                "localVnetName": "vnet-b",
                "remoteVnetName": "vnet-c",
                "peeringState": "Connected"
            },
            {
                "name": "c-to-b",
                "localVnetName": "vnet-c",
                "remoteVnetName": "vnet-b",
                "peeringState": "Connected"
            }
        ],
        "vms": [
            { "name": "vm-a", "vnetName": "vnet-a", "subnetName": "sub-a", "privateIp": "10.1.0.10" },
            { "name": "vm-b", "vnetName": "vnet-b", "subnetName": "sub-b", "privateIp": "10.2.0.10" },
            { "name": "vm-c", "vnetName": "vnet-c", "subnetName": "sub-c", "privateIp": "10.3.0.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_azure_json_into_snapshot(&mut snap, az_json).expect("load azure");

    // Verify reciprocal peering pair was deduplicated into a single /31 link.
    let vnet_a = snap.devices().get("vnet-a").expect("vnet-a");
    let peer_ifaces: Vec<&String> = vnet_a
        .neutral
        .interfaces
        .keys()
        .filter(|k| k.starts_with("peer-"))
        .collect();
    assert_eq!(peer_ifaces, vec!["peer-vnet-b"]);

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // Direct peering A <-> B succeeds.
    let a_to_b = engine.trace(
        &StartLocation::node_vrf("vm-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 0, 10),
            Ipv4Addr::new(10, 2, 0, 10),
            443,
        ),
    );
    assert_eq!(a_to_b[0].disposition, FlowDisposition::Accepted);

    // Direct peering B <-> C succeeds.
    let b_to_c = engine.trace(
        &StartLocation::node_vrf("vm-b", "default"),
        tcp(
            Ipv4Addr::new(10, 2, 0, 10),
            Ipv4Addr::new(10, 3, 0, 10),
            443,
        ),
    );
    assert_eq!(b_to_c[0].disposition, FlowDisposition::Accepted);

    // Non-transitivity: A -> C has no route without gateway transit or hub UDR.
    let a_to_c = engine.trace(
        &StartLocation::node_vrf("vm-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 0, 10),
            Ipv4Addr::new(10, 3, 0, 10),
            443,
        ),
    );
    assert_eq!(a_to_c[0].disposition, FlowDisposition::NoRoute);
}

#[test]
#[allow(clippy::too_many_lines)]
fn azure_firewall_hub_and_spoke_udr_and_application_gateway() {
    let az_json = r#"{
        "vnets": [
            {
                "name": "vnet-hub",
                "addressPrefixes": ["10.0.0.0/16"],
                "subnets": [
                    { "name": "AzureFirewallSubnet", "addressPrefix": "10.0.1.0/24" }
                ]
            },
            {
                "name": "vnet-spoke-a",
                "addressPrefixes": ["10.1.0.0/16"],
                "subnets": [
                    { "name": "sub-a", "addressPrefix": "10.1.0.0/24", "routeTableName": "rt-spoke-a" }
                ]
            },
            {
                "name": "vnet-spoke-b",
                "addressPrefixes": ["10.2.0.0/16"],
                "subnets": [
                    { "name": "sub-b", "addressPrefix": "10.2.0.0/24" }
                ]
            }
        ],
        "vnetPeerings": [
            {
                "name": "spoke-a-to-hub",
                "localVnetName": "vnet-spoke-a",
                "remoteVnetName": "vnet-hub",
                "allowForwardedTraffic": true,
                "peeringState": "Connected"
            },
            {
                "name": "hub-to-spoke-a",
                "localVnetName": "vnet-hub",
                "remoteVnetName": "vnet-spoke-a",
                "allowForwardedTraffic": true,
                "peeringState": "Connected"
            },
            {
                "name": "spoke-b-to-hub",
                "localVnetName": "vnet-spoke-b",
                "remoteVnetName": "vnet-hub",
                "allowForwardedTraffic": true,
                "peeringState": "Connected"
            },
            {
                "name": "hub-to-spoke-b",
                "localVnetName": "vnet-hub",
                "remoteVnetName": "vnet-spoke-b",
                "allowForwardedTraffic": true,
                "peeringState": "Connected"
            }
        ],
        "routeTables": [
            {
                "name": "rt-spoke-a",
                "routes": [
                    {
                        "addressPrefix": "10.2.0.0/16",
                        "nextHopType": "VirtualAppliance",
                        "nextHopIpAddress": "10.0.1.4"
                    }
                ]
            }
        ],
        "firewalls": [
            {
                "name": "azfw-hub",
                "vnetName": "vnet-hub",
                "subnetName": "AzureFirewallSubnet",
                "privateIp": "10.0.1.4",
                "rules": [
                    {
                        "name": "allow-https",
                        "priority": 100,
                        "action": "Allow",
                        "protocol": "Tcp",
                        "sourceAddresses": ["10.1.0.0/16"],
                        "destinationAddresses": ["10.2.0.0/16"],
                        "destinationPorts": ["443"]
                    },
                    {
                        "name": "deny-ssh",
                        "priority": 200,
                        "action": "Deny",
                        "protocol": "Tcp",
                        "sourceAddresses": ["*"],
                        "destinationAddresses": ["*"],
                        "destinationPorts": ["22"]
                    }
                ]
            }
        ],
        "applicationGateways": [
            {
                "name": "appgw-web",
                "vnetName": "vnet-spoke-b",
                "frontendIp": "10.2.0.100",
                "frontendPort": 443,
                "protocol": "Https",
                "backendIps": ["10.2.0.10"],
                "backendPort": 8443
            }
        ],
        "vms": [
            { "name": "vm-a", "vnetName": "vnet-spoke-a", "subnetName": "sub-a", "privateIp": "10.1.0.10" },
            { "name": "vm-b", "vnetName": "vnet-spoke-b", "subnetName": "sub-b", "privateIp": "10.2.0.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_azure_json_into_snapshot(&mut snap, az_json).expect("load azure");

    // Verify Application Gateway lowered into VirtualServer + LoadBalancerPool on vnet-spoke-b.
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
    assert_eq!(
        pool.members[0].address,
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 10))
    );
    assert_eq!(pool.members[0].port, 8443);

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // Spoke-A -> Spoke-B on TCP/443 is steered through azfw-hub, permitted, and accepted at vm-b.
    let https = engine.trace(
        &StartLocation::node_vrf("vm-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 0, 10),
            Ipv4Addr::new(10, 2, 0, 10),
            443,
        ),
    );
    assert_eq!(https[0].disposition, FlowDisposition::Accepted);
    assert!(
        https[0].hops.iter().any(|h| h.node == "azfw-hub"),
        "expected trace to traverse Azure Firewall azfw-hub, got hops: {:?}",
        https[0]
            .hops
            .iter()
            .map(|h| h.node.as_str())
            .collect::<Vec<_>>()
    );

    // Spoke-A -> Spoke-B on TCP/22 is denied at azfw-hub.
    let ssh = engine.trace(
        &StartLocation::node_vrf("vm-a", "default"),
        tcp(Ipv4Addr::new(10, 1, 0, 10), Ipv4Addr::new(10, 2, 0, 10), 22),
    );
    assert_eq!(ssh[0].disposition, FlowDisposition::DeniedIn);
}

#[test]
#[allow(clippy::too_many_lines)]
fn aws_client_vpn_endpoint_authorization_and_return_reachability() {
    let aws_json = r#"{
        "Vpcs": [
            { "VpcId": "vpc-corp", "CidrBlock": "10.30.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-app",    "VpcId": "vpc-corp", "CidrBlock": "10.30.1.0/24" },
            { "SubnetId": "sub-secret", "VpcId": "vpc-corp", "CidrBlock": "10.30.2.0/24" }
        ],
        "ClientVpnEndpoints": [
            {
                "ClientVpnEndpointId": "cvpn-endpoint-corp",
                "VpcId": "vpc-corp",
                "ClientCidrBlock": "172.16.0.0/22",
                "AssociatedSubnetIds": ["sub-app"],
                "AuthorizationRules": [
                    { "TargetNetworkCidr": "10.30.1.0/24", "AuthorizeAllGroups": true },
                    { "TargetNetworkCidr": "10.30.2.0/24", "AuthorizeAllGroups": false }
                ],
                "Routes": [
                    { "DestinationCidrBlock": "10.30.0.0/16", "TargetSubnetId": "sub-app" }
                ],
                "SplitTunnel": true
            }
        ],
        "Instances": [
            { "InstanceId": "i-app",    "SubnetId": "sub-app",    "PrivateIp": "10.30.1.10" },
            { "InstanceId": "i-secret", "SubnetId": "sub-secret", "PrivateIp": "10.30.2.10" }
        ]
    }"#;

    let mut vpn_laptop = HostEndpoint::new("vpn-laptop", "eth0")
        .with_ipv4("172.16.0.10/22".parse().expect("client"));
    vpn_laptop.gateway_ipv4 = Some(Ipv4Addr::new(172, 16, 0, 1));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("vpn-laptop", "eth0"),
        NodeInterface::new("cvpn-endpoint-corp", "client-pool"),
    ));

    let mut snap = NetworkSnapshot::new().with_host(vpn_laptop).with_layer1(l1);
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Tracing from Client VPN gateway node directly: authorized subnet is Accepted.
    let gw_to_app = engine.trace(
        &StartLocation::node_vrf("cvpn-endpoint-corp", "default"),
        tcp(
            Ipv4Addr::new(172, 16, 0, 10),
            Ipv4Addr::new(10, 30, 1, 10),
            443,
        ),
    );
    assert_eq!(gw_to_app[0].disposition, FlowDisposition::Accepted);

    // 2. Tracing from Client VPN gateway node directly: unauthorized subnet is DeniedOut.
    let gw_to_secret = engine.trace(
        &StartLocation::node_vrf("cvpn-endpoint-corp", "default"),
        tcp(
            Ipv4Addr::new(172, 16, 0, 10),
            Ipv4Addr::new(10, 30, 2, 10),
            443,
        ),
    );
    assert_eq!(gw_to_secret[0].disposition, FlowDisposition::DeniedOut);

    // 3. Connected VPN client laptop -> authorized subnet (sub-app) is Accepted.
    let laptop_to_app = engine.trace(
        &StartLocation::node_vrf("vpn-laptop", "default"),
        tcp(
            Ipv4Addr::new(172, 16, 0, 10),
            Ipv4Addr::new(10, 30, 1, 10),
            443,
        ),
    );
    assert_eq!(laptop_to_app[0].disposition, FlowDisposition::Accepted);
    assert!(
        laptop_to_app[0]
            .hops
            .iter()
            .any(|h| h.node == "cvpn-endpoint-corp")
    );

    // 4. Connected VPN client laptop -> unauthorized subnet (sub-secret) is DeniedIn.
    let laptop_to_secret = engine.trace(
        &StartLocation::node_vrf("vpn-laptop", "default"),
        tcp(
            Ipv4Addr::new(172, 16, 0, 10),
            Ipv4Addr::new(10, 30, 2, 10),
            443,
        ),
    );
    assert_eq!(laptop_to_secret[0].disposition, FlowDisposition::DeniedIn);

    // 5. Return traffic from authorized subnet -> VPN client laptop is Accepted.
    let app_to_laptop = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 30, 1, 10),
            Ipv4Addr::new(172, 16, 0, 10),
            50_000,
        ),
    );
    assert_eq!(app_to_laptop[0].disposition, FlowDisposition::Accepted);
    assert!(
        app_to_laptop[0]
            .hops
            .iter()
            .any(|h| h.node == "cvpn-endpoint-corp")
    );

    // 6. Unauthorized subnet -> VPN client laptop is DeniedIn at the Client VPN gateway.
    let secret_to_laptop = engine.trace(
        &StartLocation::node_vrf("i-secret", "default"),
        tcp(
            Ipv4Addr::new(10, 30, 2, 10),
            Ipv4Addr::new(172, 16, 0, 10),
            50_000,
        ),
    );
    assert_eq!(secret_to_laptop[0].disposition, FlowDisposition::DeniedIn);
}

#[test]
#[allow(clippy::too_many_lines)]
fn azure_express_route_circuit_ebgp_hybrid_reachability() {
    let az_json = r#"{
        "vnets": [
            {
                "name": "vnet-er",
                "addressPrefixes": ["10.40.0.0/16"],
                "subnets": [
                    { "name": "sub-app", "addressPrefix": "10.40.1.0/24" }
                ]
            }
        ],
        "expressRouteCircuits": [
            {
                "name": "prod-er",
                "vnetName": "vnet-er",
                "localIp": "169.254.40.1",
                "peerIp": "169.254.40.2",
                "peerAsn": 65010,
                "remoteDevice": "onprem-er-edge",
                "remoteInterface": "GigabitEthernet0/0"
            }
        ],
        "vms": [
            { "name": "vm-app", "vnetName": "vnet-er", "subnetName": "sub-app", "privateIp": "10.40.1.10" }
        ]
    }"#;

    // On-prem border router peering via eBGP with Azure ExpressRoute Gateway (default ASN 65515).
    let mut onprem = NeutralConfig::new();
    onprem.system.hostname = Some("onprem-er-edge".to_string());
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.l3_mut()
        .ipv4_addresses
        .push("169.254.40.2/30".parse().expect("p2p"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), gi0);
    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut()
        .ipv4_addresses
        .push("172.30.0.1/24".parse().expect("lan"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/1".to_string(), gi1);

    let mut onprem_bgp = BgpProcess::new(65_010);
    onprem_bgp.router_id = Some(Ipv4Addr::new(169, 254, 40, 2));
    onprem_bgp
        .networks
        .push(IpPrefix::V4("172.30.0.0/24".parse().expect("net")));
    let mut er_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(169, 254, 40, 1)));
    er_nbr.remote_as = Some(65_515);
    onprem_bgp
        .neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(169, 254, 40, 1)), er_nbr);
    onprem.routing.bgp_processes.push(onprem_bgp);

    let mut onprem_host =
        HostEndpoint::new("onprem-erp", "eth0").with_ipv4("172.30.0.10/24".parse().expect("host"));
    onprem_host.gateway_ipv4 = Some(Ipv4Addr::new(172, 30, 0, 1));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("onprem-erp", "eth0"),
        NodeInterface::new("onprem-er-edge", "GigabitEthernet0/1"),
    ));

    let mut snap = NetworkSnapshot::new()
        .with_device("onprem-er-edge", NeutralDeviceConfig::from_model(onprem))
        .with_host(onprem_host)
        .with_layer1(l1);
    load_azure_json_into_snapshot(&mut snap, az_json).expect("load azure");

    // Verify ExpressRoute Virtual Network Gateway lowered with default ASN 65515.
    let er_gw = snap.devices().get("er-gw-prod-er").expect("er-gw-prod-er");
    assert_eq!(er_gw.neutral.routing.bgp_processes[0].local_as, 65_515);

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Azure VM -> ExpressRoute Gateway -> On-prem host via dynamically learned eBGP route.
    let azure_to_onprem = engine.trace(
        &StartLocation::node_vrf("vm-app", "default"),
        tcp(
            Ipv4Addr::new(10, 40, 1, 10),
            Ipv4Addr::new(172, 30, 0, 10),
            5432,
        ),
    );
    assert_eq!(azure_to_onprem[0].disposition, FlowDisposition::Accepted);
    assert!(
        azure_to_onprem[0]
            .hops
            .iter()
            .any(|h| h.node == "er-gw-prod-er")
    );

    // 2. On-prem host -> ExpressRoute Gateway -> Azure VM.
    let onprem_to_azure = engine.trace(
        &StartLocation::node_vrf("onprem-erp", "default"),
        tcp(
            Ipv4Addr::new(172, 30, 0, 10),
            Ipv4Addr::new(10, 40, 1, 10),
            443,
        ),
    );
    assert_eq!(onprem_to_azure[0].disposition, FlowDisposition::Accepted);
    assert!(
        onprem_to_azure[0]
            .hops
            .iter()
            .any(|h| h.node == "er-gw-prod-er")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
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
        "TransitGateways": [
            {
                "TransitGatewayId": "tgw-hub",
                "AttachedVpcIds": ["vpc-allowed", "vpc-restricted"]
            }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rt-allowed",
                "VpcId": "vpc-allowed",
                "Routes": [
                    { "DestinationCidrBlock": "172.16.0.0/12", "TransitGatewayId": "tgw-hub" }
                ]
            },
            {
                "RouteTableId": "rt-restricted",
                "VpcId": "vpc-restricted",
                "Routes": [
                    { "DestinationCidrBlock": "172.16.0.0/12", "TransitGatewayId": "tgw-hub" }
                ]
            }
        ],
        "DirectConnectGateways": [
            {
                "DirectConnectGatewayId": "dxgw-corp",
                "AmazonSideAsn": 64512,
                "BgpPeers": [
                    {
                        "LocalIp": "169.254.30.1",
                        "PeerIp": "169.254.30.2",
                        "PeerAsn": 65001,
                        "RemoteDevice": "onprem-edge",
                        "RemoteInterface": "GigabitEthernet0/0"
                    }
                ]
            }
        ],
        "DirectConnectGatewayAssociations": [
            {
                "DirectConnectGatewayId": "dxgw-corp",
                "AssociatedGatewayId": "tgw-hub",
                "AllowedPrefixes": ["10.10.0.0/16"]
            }
        ],
        "Instances": [
            { "InstanceId": "i-allowed",    "SubnetId": "sub-allowed",    "PrivateIp": "10.10.1.10" },
            { "InstanceId": "i-restricted", "SubnetId": "sub-restricted", "PrivateIp": "10.20.1.10" }
        ]
    }"#;

    // On-prem border router advertising 172.25.0.0/24 (outside AllowedPrefixes).
    let mut onprem = NeutralConfig::new();
    onprem.system.hostname = Some("onprem-edge".to_string());
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.l3_mut()
        .ipv4_addresses
        .push("169.254.30.2/30".parse().expect("p2p"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), gi0);
    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut()
        .ipv4_addresses
        .push("172.25.0.1/24".parse().expect("lan"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/1".to_string(), gi1);

    let mut onprem_bgp = BgpProcess::new(65_001);
    onprem_bgp.router_id = Some(Ipv4Addr::new(169, 254, 30, 2));
    onprem_bgp
        .networks
        .push(IpPrefix::V4("172.25.0.0/24".parse().expect("onprem net")));
    let mut dxgw_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(169, 254, 30, 1)));
    dxgw_nbr.remote_as = Some(64_512);
    onprem_bgp
        .neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(169, 254, 30, 1)), dxgw_nbr);
    onprem.routing.bgp_processes.push(onprem_bgp);

    let mut onprem_host =
        HostEndpoint::new("onprem-srv", "eth0").with_ipv4("172.25.0.10/24".parse().expect("host"));
    onprem_host.gateway_ipv4 = Some(Ipv4Addr::new(172, 25, 0, 1));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("onprem-srv", "eth0"),
        NodeInterface::new("onprem-edge", "GigabitEthernet0/1"),
    ));

    let mut snap = NetworkSnapshot::new()
        .with_device("onprem-edge", NeutralDeviceConfig::from_model(onprem))
        .with_host(onprem_host)
        .with_layer1(l1);
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. On-prem prefix 172.25.0.0/24 (outside AllowedPrefixes) MUST propagate into TGW RIB.
    let onprem_pfx: IpPrefix = "172.25.0.0/24".parse().expect("prefix");
    assert!(
        dp.vrf_rib("tgw-hub", "default")
            .and_then(|rib| rib.routes_for_prefix(onprem_pfx))
            .is_some_and(|routes| !routes.is_empty()),
        "on-prem prefix outside AllowedPrefixes must still propagate into TGW"
    );

    // Both VPCs can reach on-prem through TGW -> DXGW -> onprem-edge.
    let allowed_to_onprem = engine.trace(
        &StartLocation::node_vrf("i-allowed", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 1, 10),
            Ipv4Addr::new(172, 25, 0, 10),
            5432,
        ),
    );
    assert_eq!(allowed_to_onprem[0].disposition, FlowDisposition::Accepted);
    assert!(
        allowed_to_onprem[0]
            .hops
            .iter()
            .any(|h| h.node == "tgw-hub")
    );
    assert!(
        allowed_to_onprem[0]
            .hops
            .iter()
            .any(|h| h.node == "dxgw-corp")
    );

    let restricted_to_onprem = engine.trace(
        &StartLocation::node_vrf("i-restricted", "default"),
        tcp(
            Ipv4Addr::new(10, 20, 1, 10),
            Ipv4Addr::new(172, 25, 0, 10),
            5432,
        ),
    );
    assert_eq!(
        restricted_to_onprem[0].disposition,
        FlowDisposition::Accepted
    );

    // 2. TGW -> on-prem advertisements MUST respect AllowedPrefixes:
    //    10.10.0.0/16 is advertised to on-prem; 10.20.0.0/16 is filtered out.
    let allowed_vpc_pfx: IpPrefix = "10.10.0.0/16".parse().expect("prefix");
    let restricted_vpc_pfx: IpPrefix = "10.20.0.0/16".parse().expect("prefix");
    assert!(
        dp.vrf_rib("onprem-edge", "default")
            .and_then(|rib| rib.routes_for_prefix(allowed_vpc_pfx))
            .is_some_and(|routes| !routes.is_empty()),
        "AllowedPrefixes CIDR 10.10.0.0/16 must be advertised to on-prem"
    );
    assert!(
        dp.vrf_rib("onprem-edge", "default")
            .and_then(|rib| rib.routes_for_prefix(restricted_vpc_pfx))
            .is_none_or(<[_]>::is_empty),
        "non-allowed CIDR 10.20.0.0/16 must NOT be advertised to on-prem"
    );

    let onprem_to_allowed = engine.trace(
        &StartLocation::node_vrf("onprem-srv", "default"),
        tcp(
            Ipv4Addr::new(172, 25, 0, 10),
            Ipv4Addr::new(10, 10, 1, 10),
            443,
        ),
    );
    assert_eq!(onprem_to_allowed[0].disposition, FlowDisposition::Accepted);

    let onprem_to_restricted = engine.trace(
        &StartLocation::node_vrf("onprem-srv", "default"),
        tcp(
            Ipv4Addr::new(172, 25, 0, 10),
            Ipv4Addr::new(10, 20, 1, 10),
            443,
        ),
    );
    assert_eq!(
        onprem_to_restricted[0].disposition,
        FlowDisposition::NoRoute
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn aws_vpc_route_table_network_interface_eni_target() {
    let aws_json = r#"{
        "Vpcs": [
            { "VpcId": "vpc-nat", "CidrBlock": "10.50.0.0/16" }
        ],
        "Subnets": [
            { "SubnetId": "sub-private", "VpcId": "vpc-nat", "CidrBlock": "10.50.1.0/24" },
            { "SubnetId": "sub-public",  "VpcId": "vpc-nat", "CidrBlock": "10.50.2.0/24" }
        ],
        "InternetGateways": [
            { "InternetGatewayId": "igw-nat", "VpcIds": ["vpc-nat"] }
        ],
        "NetworkInterfaces": [
            {
                "NetworkInterfaceId": "eni-nat-01",
                "SubnetId": "sub-public",
                "PrivateIpAddress": "10.50.2.10",
                "InstanceId": "i-nat"
            },
            {
                "NetworkInterfaceId": "eni-appliance-02",
                "SubnetId": "sub-public",
                "PrivateIp": "10.50.2.20"
            }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rt-private",
                "VpcId": "vpc-nat",
                "SubnetIds": ["sub-private"],
                "Routes": [
                    { "DestinationCidrBlock": "198.51.100.0/24", "NetworkInterfaceId": "eni-appliance-02" },
                    { "DestinationCidrBlock": "0.0.0.0/0", "NetworkInterfaceId": "eni-nat-01" }
                ]
            },
            {
                "RouteTableId": "rt-public",
                "VpcId": "vpc-nat",
                "SubnetIds": ["sub-public"],
                "Routes": [
                    { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-nat" }
                ]
            }
        ],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-private", "PrivateIp": "10.50.1.10" },
            { "InstanceId": "i-nat", "SubnetId": "sub-public",  "PrivateIp": "10.50.2.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Default route via ENI attached to NAT instance i-nat routes cleanly through i-nat -> igw-nat.
    let via_nat_eni = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(Ipv4Addr::new(10, 50, 1, 10), Ipv4Addr::new(8, 8, 8, 8), 443),
    );
    assert_ne!(
        via_nat_eni[0].disposition,
        FlowDisposition::Loop,
        "ENI route must not loop: {via_nat_eni:?}"
    );
    assert!(
        via_nat_eni[0].hops.iter().any(|h| h.node == "i-nat"),
        "expected traffic to route through NAT instance ENI i-nat, got hops: {:?}",
        via_nat_eni[0]
            .hops
            .iter()
            .map(|h| h.node.as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        via_nat_eni[0].hops.iter().any(|h| h.node == "igw-nat"),
        "expected NAT instance egress to reach igw-nat, got hops: {:?}",
        via_nat_eni[0]
            .hops
            .iter()
            .map(|h| h.node.as_str())
            .collect::<Vec<_>>()
    );

    // 2. Specific route via standalone ENI eni-appliance-02 routes through eni-appliance-02 -> igw-nat.
    let via_standalone_eni = engine.trace(
        &StartLocation::node_vrf("i-app", "default"),
        tcp(
            Ipv4Addr::new(10, 50, 1, 10),
            Ipv4Addr::new(198, 51, 100, 5),
            443,
        ),
    );
    assert_ne!(
        via_standalone_eni[0].disposition,
        FlowDisposition::Loop,
        "standalone ENI route must not loop: {via_standalone_eni:?}"
    );
    assert!(
        via_standalone_eni[0]
            .hops
            .iter()
            .any(|h| h.node == "eni-appliance-02"),
        "expected traffic to route through standalone ENI eni-appliance-02, got hops: {:?}",
        via_standalone_eni[0]
            .hops
            .iter()
            .map(|h| h.node.as_str())
            .collect::<Vec<_>>()
    );
}
