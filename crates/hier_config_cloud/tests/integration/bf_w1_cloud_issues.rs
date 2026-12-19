//! Regression tests for Wave 1 Public Cloud Batfish issues:
//! - `#5673`: AWS VPC handling when subnet CIDR matches full VPC CIDR (`/16` == `/16`).
//! - `#2719`: Cloud snapshot JSON files (AWS/Azure/GCP) recorded in parse-status reporting.
//! - `#725`: AWS TGW/VGW BGP ECMP path matching mode (`EXACT_PATH` vs `PATH_LENGTH`).
//! - `#10593`: AWS Direct Connect `SiteLink` (`siteLinkEnabled: true`) inter-site BGP & forwarding.
//! - `#761`: AWS multi-ENI EC2 instances with deterministic primary-ENI (`DeviceIndex == 0`)
//!   default route and source-based routing.

use std::net::{IpAddr, Ipv4Addr};

use crate::common::{
    assert_tcp_cases, assert_tcp_with_hops, aws_dataplane, has_rib_route, ip4,
    make_onprem_bgp_router, tcp_ports as tcp,
};
use hier_config_cloud::{
    load_aws_json_into_snapshot, load_aws_json_with_source_into_snapshot,
    load_azure_json_with_source_into_snapshot, load_gcp_json_with_source_into_snapshot,
};
use hier_config_dataplane::{
    Dataplane, FibAction, FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, StaticRouteNextHop};
use hier_config_topology::NetworkSnapshot;

#[test]
fn issue_5673_aws_subnet_cidr_matches_full_vpc_cidr() {
    let json = r#"{
      "Vpcs": [
        { "VpcId": "vpc-full", "CidrBlock": "10.50.0.0/16" },
        { "VpcId": "vpc-peer", "CidrBlock": "10.60.0.0/16" }
      ],
      "Subnets": [
        { "SubnetId": "subnet-full", "VpcId": "vpc-full", "CidrBlock": "10.50.0.0/16" },
        { "SubnetId": "subnet-peer", "VpcId": "vpc-peer", "CidrBlock": "10.60.1.0/24" }
      ],
      "InternetGateways": [
        { "InternetGatewayId": "igw-full", "VpcIds": ["vpc-full"] }
      ],
      "TransitGateways": [
        { "TransitGatewayId": "tgw-1", "AttachedVpcIds": ["vpc-full", "vpc-peer"] }
      ],
      "RouteTables": [
        {
          "RouteTableId": "rtb-full",
          "VpcId": "vpc-full",
          "SubnetIds": ["subnet-full"],
          "Routes": [
            { "DestinationCidrBlock": "10.50.0.0/16", "GatewayId": "local" },
            { "DestinationCidrBlock": "10.60.0.0/16", "TransitGatewayId": "tgw-1" },
            { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-full" }
          ]
        },
        {
          "RouteTableId": "rtb-peer",
          "VpcId": "vpc-peer",
          "SubnetIds": ["subnet-peer"],
          "Routes": [
            { "DestinationCidrBlock": "10.60.0.0/16", "GatewayId": "local" },
            { "DestinationCidrBlock": "10.50.0.0/16", "TransitGatewayId": "tgw-1" }
          ]
        }
      ],
      "Instances": [
        { "InstanceId": "i-a", "SubnetId": "subnet-full", "PrivateIp": "10.50.0.10" },
        { "InstanceId": "i-b", "SubnetId": "subnet-full", "PrivateIp": "10.50.0.20" },
        { "InstanceId": "i-peer", "SubnetId": "subnet-peer", "PrivateIp": "10.60.1.10" }
      ]
    }"#;

    let (_snap, dp) = aws_dataplane(json);
    for (pfx, msg) in [
        (
            "10.50.0.0/16",
            "connected /16 route must not be dropped when subnet CIDR == VPC CIDR",
        ),
        ("0.0.0.0/0", "default route via IGW must remain installed"),
    ] {
        assert!(has_rib_route(&dp, "vpc-full", DEFAULT_VRF, pfx), "{msg}");
    }

    let engine = TracerouteEngine::new(&dp);
    assert_tcp_cases(
        &engine,
        &[
            (
                "i-a",
                ip4(10, 50, 0, 10),
                ip4(10, 50, 0, 20),
                443,
                FlowDisposition::Accepted,
                "intra-subnet /16 traffic must be Accepted",
            ),
            (
                "i-a",
                ip4(10, 50, 0, 10),
                ip4(10, 60, 1, 10),
                80,
                FlowDisposition::Accepted,
                "full-VPC subnet -> peer VPC via TGW must be Accepted",
            ),
            (
                "i-peer",
                ip4(10, 60, 1, 10),
                ip4(10, 50, 0, 10),
                80,
                FlowDisposition::Accepted,
                "peer VPC -> full-VPC subnet via TGW must be Accepted",
            ),
        ],
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_2719_cloud_snapshot_json_files_recorded_in_parse_status() {
    let aws_json = r#"{
      "Vpcs": [{ "VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16" }],
      "Subnets": [{ "SubnetId": "subnet-1", "VpcId": "vpc-1", "CidrBlock": "10.0.1.0/24" }],
      "Instances": [{ "InstanceId": "i-aws-1", "SubnetId": "subnet-1", "PrivateIp": "10.0.1.10" }]
    }"#;
    let azure_json = r#"{
      "vnets": [{
        "name": "vnet-prod",
        "addressPrefixes": ["10.20.0.0/16"],
        "subnets": [{ "name": "sub-app", "addressPrefix": "10.20.1.0/24" }]
      }],
      "vms": [{
        "name": "vm-app-1",
        "vnetName": "vnet-prod",
        "subnetName": "sub-app",
        "privateIp": "10.20.1.10"
      }]
    }"#;
    let gcp_json = r#"{
      "networks": [{ "name": "gcp-vpc-1" }],
      "subnetworks": [{
        "name": "gcp-sub-1",
        "network": "gcp-vpc-1",
        "ipCidrRange": "10.30.1.0/24"
      }],
      "instances": [{
        "name": "gcp-vm-1",
        "networkInterfaces": [{
          "network": "gcp-vpc-1",
          "subnetwork": "gcp-sub-1",
          "networkIP": "10.30.1.10"
        }]
      }]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_with_source_into_snapshot(&mut snap, "aws_configs/us-east-1.json", aws_json)
        .expect("aws json");
    load_azure_json_with_source_into_snapshot(&mut snap, "azure_configs/prod.json", azure_json)
        .expect("azure json");
    load_gcp_json_with_source_into_snapshot(&mut snap, "gcp_configs/prod.json", gcp_json)
        .expect("gcp json");
    let bad = load_aws_json_with_source_into_snapshot(
        &mut snap,
        "aws_configs/broken.json",
        "{ not valid json",
    );
    assert!(bad.is_err(), "malformed JSON must return Err");

    let statuses = snap.file_parse_statuses();
    assert_eq!(statuses.len(), 4, "all 4 cloud JSON files must be recorded");

    assert_eq!(statuses[0].file_name, "aws_configs/us-east-1.json");
    assert_eq!(statuses[0].status, "PASSED");
    assert_eq!(statuses[0].file_format, "AWS");
    assert!(statuses[0].nodes.contains(&"vpc-1".to_string()));
    assert!(statuses[0].nodes.contains(&"i-aws-1".to_string()));
    assert!(statuses[0].error_message.is_none());

    assert_eq!(statuses[1].file_name, "azure_configs/prod.json");
    assert_eq!(statuses[1].status, "PASSED");
    assert_eq!(statuses[1].file_format, "AZURE");
    assert!(statuses[1].nodes.contains(&"vnet-prod".to_string()));
    assert!(statuses[1].nodes.contains(&"vm-app-1".to_string()));

    assert_eq!(statuses[2].file_name, "gcp_configs/prod.json");
    assert_eq!(statuses[2].status, "PASSED");
    assert_eq!(statuses[2].file_format, "GCP");
    assert!(statuses[2].nodes.contains(&"gcp-vpc-1".to_string()));
    assert!(statuses[2].nodes.contains(&"gcp-vm-1".to_string()));

    assert_eq!(statuses[3].file_name, "aws_configs/broken.json");
    assert_eq!(statuses[3].status, "FAILED");
    assert_eq!(statuses[3].file_format, "AWS");
    assert_eq!(statuses[3].nodes, Vec::<String>::new());
    assert!(statuses[3].error_message.is_some());
}

#[test]
fn issue_725_aws_tgw_and_vgw_bgp_ecmp_path_matching_modes() {
    let target_pfx: IpPrefix = "192.168.100.0/24".parse().expect("prefix");

    let run_ecmp_case = |gw_key: &str, gw_id_field: &str, gw_id: &str, extra: &str, asn_b: u32| {
        let json = format!(
            r#"{{
              "Vpcs": [{{ "VpcId": "vpc-1", "CidrBlock": "10.1.0.0/16" }}],
              "{gw_key}": [{{
                "{gw_id_field}": "{gw_id}", "AmazonSideAsn": 64512, {extra} "AttachedVpcIds": ["vpc-1"],
                "BgpPeers": [
                  {{ "LocalIp": "169.254.10.1", "PeerIp": "169.254.10.2", "PeerAsn": 65001, "PrefixLen": 30, "RemoteDevice": "onprem-a", "RemoteInterface": "eth0" }},
                  {{ "LocalIp": "169.254.20.1", "PeerIp": "169.254.20.2", "PeerAsn": {asn_b}, "PrefixLen": 30, "RemoteDevice": "onprem-b", "RemoteInterface": "eth0" }}
                ]
              }}]
            }}"#
        );
        let mut snap = NetworkSnapshot::new()
            .with_device(
                "onprem-a",
                make_onprem_bgp_router(
                    "onprem-a",
                    65_001,
                    "eth0",
                    ip4(169, 254, 10, 2),
                    30,
                    ip4(169, 254, 10, 1),
                    64_512,
                    ip4(192, 168, 100, 1),
                    24,
                ),
            )
            .with_device(
                "onprem-b",
                make_onprem_bgp_router(
                    "onprem-b",
                    asn_b,
                    "eth0",
                    ip4(169, 254, 20, 2),
                    30,
                    ip4(169, 254, 20, 1),
                    64_512,
                    ip4(192, 168, 100, 2),
                    24,
                ),
            );
        load_aws_json_into_snapshot(&mut snap, &json).expect("gateway json");
        Dataplane::from_snapshot(&snap)
            .bgp_multipath_routes(gw_id, DEFAULT_VRF)
            .and_then(|m| m.get(&target_pfx))
            .map(Vec::len)
    };

    // 1. TGW default PATH_LENGTH (`multipath_relax = true`): distinct peer ASNs form ECMP.
    assert_eq!(
        run_ecmp_case(
            "TransitGateways",
            "TransitGatewayId",
            "tgw-1",
            r#""VpnEcmpSupport": "enable","#,
            65_002
        ),
        Some(2),
        "TGW PATH_LENGTH mode must install 2 ECMP routes across distinct peer ASNs"
    );
    // 2. VGW default EXACT_PATH (`multipath_relax = false`): distinct peer ASNs do NOT form ECMP.
    assert_eq!(
        run_ecmp_case("VpnGateways", "VpnGatewayId", "vgw-1", "", 65_002),
        Some(1),
        "VGW EXACT_PATH mode must install only 1 best path (no ECMP) across different AS_PATHs"
    );
    // 3. VGW EXACT_PATH with identical AS_PATH (both AS 65001) MUST form ECMP.
    assert_eq!(
        run_ecmp_case("VpnGateways", "VpnGatewayId", "vgw-same", "", 65_001),
        Some(2),
        "VGW EXACT_PATH mode must form ECMP when AS_PATH matches identically"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_10593_aws_direct_connect_sitelink_inter_site_routing_and_isolation() {
    let aws_json = r#"{
      "Vpcs": [
        { "VpcId": "vpc-1", "CidrBlock": "10.10.0.0/16" }
      ],
      "Subnets": [
        { "SubnetId": "subnet-1", "VpcId": "vpc-1", "CidrBlock": "10.10.1.0/24" }
      ],
      "Instances": [
        { "InstanceId": "i-app", "SubnetId": "subnet-1", "PrivateIp": "10.10.1.10" }
      ],
      "DirectConnectGateways": [
        {
          "DirectConnectGatewayId": "dxgw-1",
          "AmazonSideAsn": 64512,
          "AttachedVpcIds": ["vpc-1"]
        }
      ],
      "DirectConnectVirtualInterfaces": [
        {
          "VirtualInterfaceId": "dxvif-site-a",
          "DirectConnectGatewayId": "dxgw-1",
          "LocalIp": "169.254.101.1",
          "PeerIp": "169.254.101.2",
          "PeerAsn": 65101,
          "PrefixLen": 30,
          "RemoteDevice": "site-a",
          "RemoteInterface": "eth0",
          "siteLinkEnabled": true
        },
        {
          "VirtualInterfaceId": "dxvif-site-b",
          "DirectConnectGatewayId": "dxgw-1",
          "LocalIp": "169.254.102.1",
          "PeerIp": "169.254.102.2",
          "PeerAsn": 65102,
          "PrefixLen": 30,
          "RemoteDevice": "site-b",
          "RemoteInterface": "eth0",
          "siteLinkEnabled": true
        },
        {
          "VirtualInterfaceId": "dxvif-site-c",
          "DirectConnectGatewayId": "dxgw-1",
          "LocalIp": "169.254.103.1",
          "PeerIp": "169.254.103.2",
          "PeerAsn": 65103,
          "PrefixLen": 30,
          "RemoteDevice": "site-c",
          "RemoteInterface": "eth0",
          "siteLinkEnabled": false
        }
      ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    for (name, asn, oct, lan_oct) in [
        ("site-a", 65_101, 101, 1),
        ("site-b", 65_102, 102, 2),
        ("site-c", 65_103, 103, 3),
    ] {
        snap = snap.with_device(
            name,
            make_onprem_bgp_router(
                name,
                asn,
                "eth0",
                ip4(169, 254, oct, 2),
                30,
                ip4(169, 254, oct, 1),
                64_512,
                ip4(172, 16, lan_oct, 1),
                24,
            ),
        );
    }
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("dxgw sitelink json");
    let dp = Dataplane::from_snapshot(&snap);

    for (node, pfx, expected) in [
        ("site-a", "172.16.2.0/24", true),
        ("site-a", "10.10.0.0/16", true),
        ("site-a", "172.16.3.0/24", false),
        ("site-b", "172.16.1.0/24", true),
        ("site-b", "10.10.0.0/16", true),
        ("site-b", "172.16.3.0/24", false),
        ("site-c", "10.10.0.0/16", true),
        ("site-c", "172.16.1.0/24", false),
        ("site-c", "172.16.2.0/24", false),
    ] {
        assert_eq!(
            has_rib_route(&dp, node, DEFAULT_VRF, pfx),
            expected,
            "{node} route {pfx}"
        );
    }

    let engine = TracerouteEngine::new(&dp);
    assert_tcp_with_hops(
        &engine,
        "site-a",
        ip4(172, 16, 1, 1),
        ip4(172, 16, 2, 1),
        443,
        FlowDisposition::Accepted,
        &["dxgw-1", "site-b"],
    );
    assert_tcp_cases(
        &engine,
        &[
            (
                "site-a",
                ip4(172, 16, 1, 1),
                ip4(172, 16, 3, 1),
                443,
                FlowDisposition::NoRoute,
                "non-SiteLink site-c must be unreachable from site-a",
            ),
            (
                "site-c",
                ip4(172, 16, 3, 1),
                ip4(10, 10, 1, 10),
                80,
                FlowDisposition::Accepted,
                "non-SiteLink site-c must still reach AWS VPC workload",
            ),
        ],
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_761_aws_multi_eni_ec2_primary_default_route_and_source_based_routing() {
    // Deliberately list DeviceIndex 1 BEFORE DeviceIndex 0 to verify deterministic
    // primary-ENI (DeviceIndex == 0) default route selection.
    let aws_json = r#"{
      "Vpcs": [
        { "VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16" }
      ],
      "Subnets": [
        { "SubnetId": "subnet-a", "VpcId": "vpc-1", "CidrBlock": "10.0.1.0/24" },
        { "SubnetId": "subnet-b", "VpcId": "vpc-1", "CidrBlock": "10.0.2.0/24" },
        { "SubnetId": "subnet-c", "VpcId": "vpc-1", "CidrBlock": "10.0.3.0/24" }
      ],
      "RouteTables": [
        {
          "RouteTableId": "rtb-main",
          "VpcId": "vpc-1",
          "Routes": [
            { "DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local" }
          ]
        }
      ],
      "Instances": [
        {
          "InstanceId": "i-multi",
          "NetworkInterfaces": [
            {
              "NetworkInterfaceId": "eni-secondary",
              "SubnetId": "subnet-b",
              "PrivateIp": "10.0.2.10",
              "DeviceIndex": 1
            },
            {
              "NetworkInterfaceId": "eni-primary",
              "SubnetId": "subnet-a",
              "PrivateIp": "10.0.1.10",
              "DeviceIndex": 0
            }
          ]
        },
        {
          "InstanceId": "i-remote",
          "SubnetId": "subnet-c",
          "PrivateIp": "10.0.3.10"
        }
      ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("multi-eni json");

    // Verify deterministic primary-ENI (`DeviceIndex == 0`) default route in DEFAULT_VRF.
    let multi_dev = snap
        .device("i-multi")
        .expect("multi-ENI instance should be lowered as a NeutralDeviceConfig");
    let default_route = multi_dev
        .neutral
        .routing
        .static_routes
        .iter()
        .find(|r| r.vrf == DEFAULT_VRF && r.prefix.to_string() == "0.0.0.0/0")
        .expect("default route in DEFAULT_VRF");
    assert_eq!(
        default_route.next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "eth0".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        },
        "DEFAULT_VRF default route must deterministically use DeviceIndex == 0 (eth0 / subnet-a)"
    );

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1 & 2. Source IP = primary/secondary ENI -> egresses eth0 / eth1 via source-based routing.
    for (src_ip, src_port, expected_iface) in [
        (ip4(10, 0, 1, 10), 51_000, "eth0"),
        (ip4(10, 0, 2, 10), 51_001, "eth1"),
    ] {
        let traces = engine.trace(
            &StartLocation::node_vrf("i-multi", DEFAULT_VRF),
            tcp(src_ip, ip4(10, 0, 3, 10), src_port, 443),
        );
        assert!(
            traces.iter().any(|t| {
                t.disposition == FlowDisposition::Accepted
                    && t.hops.first().is_some_and(|h| {
                        h.steps.iter().any(|s| {
                            matches!(
                                s,
                                TraceHopStep::Routed {
                                    action: FibAction::Forward { egress_iface, .. },
                                    ..
                                } if egress_iface == expected_iface
                            )
                        })
                    })
            }),
            "source IP {src_ip} must egress {expected_iface}: {traces:?}"
        );
    }

    // 3. Inbound reachability to both ENIs from remote subnet.
    for dst_ip in [Ipv4Addr::new(10, 0, 1, 10), Ipv4Addr::new(10, 0, 2, 10)] {
        let inbound = engine.trace(
            &StartLocation::node_vrf("i-remote", DEFAULT_VRF),
            tcp(Ipv4Addr::new(10, 0, 3, 10), dst_ip, 51_002, 22),
        );
        assert!(
            inbound
                .iter()
                .any(|t| t.disposition == FlowDisposition::Accepted),
            "inbound traffic to {dst_ip} must be Accepted: {inbound:?}"
        );
    }
}
