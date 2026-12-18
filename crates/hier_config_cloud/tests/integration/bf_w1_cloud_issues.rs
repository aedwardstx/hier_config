//! Regression tests for Wave 1 Public Cloud Batfish issues:
//! - `#5673`: AWS VPC handling when subnet CIDR matches full VPC CIDR (`/16` == `/16`).
//! - `#2719`: Cloud snapshot JSON files (AWS/Azure/GCP) recorded in parse-status reporting.
//! - `#725`: AWS TGW/VGW BGP ECMP path matching mode (`EXACT_PATH` vs `PATH_LENGTH`).
//! - `#10593`: AWS Direct Connect `SiteLink` (`siteLinkEnabled: true`) inter-site BGP & forwarding.
//! - `#761`: AWS multi-ENI EC2 instances with deterministic primary-ENI (`DeviceIndex == 0`)
//!   default route and source-based routing.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_aws_json_with_source_into_snapshot,
    load_azure_json_with_source_into_snapshot, load_gcp_json_with_source_into_snapshot,
};
use hier_config_dataplane::{
    Dataplane, FibAction, Flow, FlowDisposition, StartLocation, TcpFlags, TraceHopStep,
    TracerouteEngine,
};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, StaticRouteNextHop,
};
use hier_config_topology::NetworkSnapshot;

fn tcp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_onprem_bgp_router(
    name: &str,
    asn: u32,
    wan_iface: &str,
    wan_ip: Ipv4Addr,
    wan_plen: u8,
    peer_ip: Ipv4Addr,
    peer_asn: u32,
    lan_ip: Ipv4Addr,
    lan_plen: u8,
) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name.to_string());

    let mut wan = NeutralInterface::new(wan_iface);
    wan.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(wan_ip, wan_plen).expect("valid wan prefix"));
    cfg.interfaces.insert(wan_iface.to_string(), wan);

    let mut lan = NeutralInterface::new("Loopback0");
    let lan_pfx = Ipv4Prefix::new(lan_ip, lan_plen).expect("valid lan prefix");
    lan.l3_mut().ipv4_addresses.push(lan_pfx);
    cfg.interfaces.insert("Loopback0".to_string(), lan);

    let mut bgp = BgpProcess::new(asn);
    bgp.router_id = Some(lan_ip);
    bgp.networks.push(IpPrefix::V4(
        Ipv4Prefix::new(lan_pfx.network(), lan_plen).expect("valid network prefix"),
    ));
    let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
    nbr.remote_as = Some(peer_asn);
    bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
    cfg.routing.bgp_processes.push(bgp);

    NeutralDeviceConfig::from_model(cfg)
}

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

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, json).expect("valid aws json");

    let dp = Dataplane::from_snapshot(&snap);
    let vpc_rib = dp.vrf_rib("vpc-full", DEFAULT_VRF).expect("vpc-full RIB");
    let full_pfx: IpPrefix = "10.50.0.0/16".parse().expect("prefix");
    let default_pfx: IpPrefix = "0.0.0.0/0".parse().expect("prefix");
    assert!(
        vpc_rib.routes().contains_key(&full_pfx),
        "connected /16 route must not be dropped when subnet CIDR == VPC CIDR"
    );
    assert!(
        vpc_rib.routes().contains_key(&default_pfx),
        "default route via IGW must remain installed"
    );

    let engine = TracerouteEngine::new(&dp);

    // Intra-subnet (full-VPC /16) reachability.
    let intra = engine.trace(
        &StartLocation::node_vrf("i-a", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(10, 50, 0, 10),
            Ipv4Addr::new(10, 50, 0, 20),
            44_000,
            443,
        ),
    );
    assert!(
        intra
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "intra-subnet /16 traffic must be Accepted: {intra:?}"
    );

    // Cross-VPC reachability via TGW (both directions).
    let fwd = engine.trace(
        &StartLocation::node_vrf("i-a", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(10, 50, 0, 10),
            Ipv4Addr::new(10, 60, 1, 10),
            44_001,
            80,
        ),
    );
    assert!(
        fwd.iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "full-VPC subnet -> peer VPC via TGW must be Accepted: {fwd:?}"
    );

    let rev = engine.trace(
        &StartLocation::node_vrf("i-peer", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(10, 60, 1, 10),
            Ipv4Addr::new(10, 50, 0, 10),
            44_002,
            80,
        ),
    );
    assert!(
        rev.iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "peer VPC -> full-VPC subnet via TGW must be Accepted: {rev:?}"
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
#[allow(clippy::too_many_lines)]
fn issue_725_aws_tgw_and_vgw_bgp_ecmp_path_matching_modes() {
    let target_pfx: IpPrefix = "192.168.100.0/24".parse().expect("prefix");

    // 1. TGW default mode is PATH_LENGTH (`multipath_relax = true`):
    //    two peers in DIFFERENT ASNs (65001 vs 65002) with equal AS_PATH length MUST form ECMP.
    let tgw_json = r#"{
      "Vpcs": [{ "VpcId": "vpc-1", "CidrBlock": "10.1.0.0/16" }],
      "TransitGateways": [{
        "TransitGatewayId": "tgw-1",
        "AmazonSideAsn": 64512,
        "VpnEcmpSupport": "enable",
        "AttachedVpcIds": ["vpc-1"],
        "BgpPeers": [
          {
            "LocalIp": "169.254.10.1",
            "PeerIp": "169.254.10.2",
            "PeerAsn": 65001,
            "PrefixLen": 30,
            "RemoteDevice": "onprem-a",
            "RemoteInterface": "eth0"
          },
          {
            "LocalIp": "169.254.20.1",
            "PeerIp": "169.254.20.2",
            "PeerAsn": 65002,
            "PrefixLen": 30,
            "RemoteDevice": "onprem-b",
            "RemoteInterface": "eth0"
          }
        ]
      }]
    }"#;

    let mut tgw_snap = NetworkSnapshot::new()
        .with_device(
            "onprem-a",
            make_onprem_bgp_router(
                "onprem-a",
                65_001,
                "eth0",
                Ipv4Addr::new(169, 254, 10, 2),
                30,
                Ipv4Addr::new(169, 254, 10, 1),
                64_512,
                Ipv4Addr::new(192, 168, 100, 1),
                24,
            ),
        )
        .with_device(
            "onprem-b",
            make_onprem_bgp_router(
                "onprem-b",
                65_002,
                "eth0",
                Ipv4Addr::new(169, 254, 20, 2),
                30,
                Ipv4Addr::new(169, 254, 20, 1),
                64_512,
                Ipv4Addr::new(192, 168, 100, 2),
                24,
            ),
        );
    load_aws_json_into_snapshot(&mut tgw_snap, tgw_json).expect("tgw json");
    let tgw_dp = Dataplane::from_snapshot(&tgw_snap);
    let tgw_routes = tgw_dp
        .bgp_multipath_routes("tgw-1", DEFAULT_VRF)
        .and_then(|m| m.get(&target_pfx));
    assert_eq!(
        tgw_routes.map(Vec::len),
        Some(2),
        "TGW PATH_LENGTH mode must install 2 ECMP routes across distinct peer ASNs"
    );

    // 2. VGW default mode is EXACT_PATH (`multipath_relax = false`):
    //    two peers in DIFFERENT ASNs (65001 vs 65002) MUST NOT form ECMP.
    let vgw_diff_as_json = r#"{
      "Vpcs": [{ "VpcId": "vpc-1", "CidrBlock": "10.1.0.0/16" }],
      "VpnGateways": [{
        "VpnGatewayId": "vgw-1",
        "AmazonSideAsn": 64512,
        "AttachedVpcIds": ["vpc-1"],
        "BgpPeers": [
          {
            "LocalIp": "169.254.10.1",
            "PeerIp": "169.254.10.2",
            "PeerAsn": 65001,
            "PrefixLen": 30,
            "RemoteDevice": "onprem-a",
            "RemoteInterface": "eth0"
          },
          {
            "LocalIp": "169.254.20.1",
            "PeerIp": "169.254.20.2",
            "PeerAsn": 65002,
            "PrefixLen": 30,
            "RemoteDevice": "onprem-b",
            "RemoteInterface": "eth0"
          }
        ]
      }]
    }"#;

    let mut vgw_diff_snap = NetworkSnapshot::new()
        .with_device(
            "onprem-a",
            make_onprem_bgp_router(
                "onprem-a",
                65_001,
                "eth0",
                Ipv4Addr::new(169, 254, 10, 2),
                30,
                Ipv4Addr::new(169, 254, 10, 1),
                64_512,
                Ipv4Addr::new(192, 168, 100, 1),
                24,
            ),
        )
        .with_device(
            "onprem-b",
            make_onprem_bgp_router(
                "onprem-b",
                65_002,
                "eth0",
                Ipv4Addr::new(169, 254, 20, 2),
                30,
                Ipv4Addr::new(169, 254, 20, 1),
                64_512,
                Ipv4Addr::new(192, 168, 100, 2),
                24,
            ),
        );
    load_aws_json_into_snapshot(&mut vgw_diff_snap, vgw_diff_as_json).expect("vgw json");
    let vgw_diff_dp = Dataplane::from_snapshot(&vgw_diff_snap);
    let vgw_diff_routes = vgw_diff_dp
        .bgp_multipath_routes("vgw-1", DEFAULT_VRF)
        .and_then(|m| m.get(&target_pfx));
    assert_eq!(
        vgw_diff_routes.map(Vec::len),
        Some(1),
        "VGW EXACT_PATH mode must install only 1 best path (no ECMP) across different AS_PATHs: {vgw_diff_routes:?}"
    );

    // 3. VGW EXACT_PATH mode with IDENTICAL AS_PATH (both AS 65001) MUST form ECMP.
    let vgw_same_as_json = r#"{
      "Vpcs": [{ "VpcId": "vpc-1", "CidrBlock": "10.1.0.0/16" }],
      "VpnGateways": [{
        "VpnGatewayId": "vgw-same",
        "AmazonSideAsn": 64512,
        "AttachedVpcIds": ["vpc-1"],
        "BgpPeers": [
          {
            "LocalIp": "169.254.10.1",
            "PeerIp": "169.254.10.2",
            "PeerAsn": 65001,
            "PrefixLen": 30,
            "RemoteDevice": "onprem-a",
            "RemoteInterface": "eth0"
          },
          {
            "LocalIp": "169.254.20.1",
            "PeerIp": "169.254.20.2",
            "PeerAsn": 65001,
            "PrefixLen": 30,
            "RemoteDevice": "onprem-b",
            "RemoteInterface": "eth0"
          }
        ]
      }]
    }"#;

    let mut vgw_same_snap = NetworkSnapshot::new()
        .with_device(
            "onprem-a",
            make_onprem_bgp_router(
                "onprem-a",
                65_001,
                "eth0",
                Ipv4Addr::new(169, 254, 10, 2),
                30,
                Ipv4Addr::new(169, 254, 10, 1),
                64_512,
                Ipv4Addr::new(192, 168, 100, 1),
                24,
            ),
        )
        .with_device(
            "onprem-b",
            make_onprem_bgp_router(
                "onprem-b",
                65_001,
                "eth0",
                Ipv4Addr::new(169, 254, 20, 2),
                30,
                Ipv4Addr::new(169, 254, 20, 1),
                64_512,
                Ipv4Addr::new(192, 168, 100, 2),
                24,
            ),
        );
    load_aws_json_into_snapshot(&mut vgw_same_snap, vgw_same_as_json).expect("vgw same-as json");
    let vgw_same_dp = Dataplane::from_snapshot(&vgw_same_snap);
    let vgw_same_routes = vgw_same_dp
        .bgp_multipath_routes("vgw-same", DEFAULT_VRF)
        .and_then(|m| m.get(&target_pfx));
    assert_eq!(
        vgw_same_routes.map(Vec::len),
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

    let mut snap = NetworkSnapshot::new()
        .with_device(
            "site-a",
            make_onprem_bgp_router(
                "site-a",
                65_101,
                "eth0",
                Ipv4Addr::new(169, 254, 101, 2),
                30,
                Ipv4Addr::new(169, 254, 101, 1),
                64_512,
                Ipv4Addr::new(172, 16, 1, 1),
                24,
            ),
        )
        .with_device(
            "site-b",
            make_onprem_bgp_router(
                "site-b",
                65_102,
                "eth0",
                Ipv4Addr::new(169, 254, 102, 2),
                30,
                Ipv4Addr::new(169, 254, 102, 1),
                64_512,
                Ipv4Addr::new(172, 16, 2, 1),
                24,
            ),
        )
        .with_device(
            "site-c",
            make_onprem_bgp_router(
                "site-c",
                65_103,
                "eth0",
                Ipv4Addr::new(169, 254, 103, 2),
                30,
                Ipv4Addr::new(169, 254, 103, 1),
                64_512,
                Ipv4Addr::new(172, 16, 3, 1),
                24,
            ),
        );
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("dxgw sitelink json");
    let dp = Dataplane::from_snapshot(&snap);

    let pfx_a: IpPrefix = "172.16.1.0/24".parse().expect("pfx");
    let pfx_b: IpPrefix = "172.16.2.0/24".parse().expect("pfx");
    let pfx_c: IpPrefix = "172.16.3.0/24".parse().expect("pfx");
    let pfx_vpc: IpPrefix = "10.10.0.0/16".parse().expect("pfx");

    let rib_a = dp.vrf_rib("site-a", DEFAULT_VRF).expect("site-a RIB");
    let rib_b = dp.vrf_rib("site-b", DEFAULT_VRF).expect("site-b RIB");
    let rib_c = dp.vrf_rib("site-c", DEFAULT_VRF).expect("site-c RIB");

    // SiteLink-enabled VIFs (site-a <-> site-b) exchange routes with each other + AWS VPC.
    assert!(
        rib_a.routes().contains_key(&pfx_b),
        "site-a must learn site-b via SiteLink"
    );
    assert!(
        rib_a.routes().contains_key(&pfx_vpc),
        "site-a must learn AWS VPC"
    );
    assert!(
        !rib_a.routes().contains_key(&pfx_c),
        "site-a must NOT learn non-SiteLink site-c"
    );

    assert!(
        rib_b.routes().contains_key(&pfx_a),
        "site-b must learn site-a via SiteLink"
    );
    assert!(
        rib_b.routes().contains_key(&pfx_vpc),
        "site-b must learn AWS VPC"
    );
    assert!(
        !rib_b.routes().contains_key(&pfx_c),
        "site-b must NOT learn non-SiteLink site-c"
    );

    // Non-SiteLink VIF (site-c) learns AWS VPC but NOT site-a or site-b.
    assert!(
        rib_c.routes().contains_key(&pfx_vpc),
        "site-c must learn AWS VPC"
    );
    assert!(
        !rib_c.routes().contains_key(&pfx_a),
        "non-SiteLink site-c must NOT learn site-a"
    );
    assert!(
        !rib_c.routes().contains_key(&pfx_b),
        "non-SiteLink site-c must NOT learn site-b"
    );

    let engine = TracerouteEngine::new(&dp);

    // SiteLink data-plane forwarding: site-a -> dxgw-1 -> site-b.
    let a_to_b = engine.trace(
        &StartLocation::node_vrf("site-a", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(172, 16, 1, 1),
            Ipv4Addr::new(172, 16, 2, 1),
            50_000,
            443,
        ),
    );
    assert!(
        a_to_b.iter().any(|t| {
            t.disposition == FlowDisposition::Accepted
                && t.hops.iter().any(|h| h.node == "dxgw-1")
                && t.hops.iter().any(|h| h.node == "site-b")
        }),
        "SiteLink traffic site-a -> dxgw-1 -> site-b must be Accepted: {a_to_b:?}"
    );

    // Non-SiteLink isolation: site-a -> site-c has no route.
    let a_to_c = engine.trace(
        &StartLocation::node_vrf("site-a", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(172, 16, 1, 1),
            Ipv4Addr::new(172, 16, 3, 1),
            50_001,
            443,
        ),
    );
    assert!(
        a_to_c
            .iter()
            .all(|t| t.disposition == FlowDisposition::NoRoute),
        "non-SiteLink site-c must be unreachable from site-a: {a_to_c:?}"
    );

    // Non-SiteLink site-c can still reach AWS VPC workloads.
    let c_to_vpc = engine.trace(
        &StartLocation::node_vrf("site-c", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(172, 16, 3, 1),
            Ipv4Addr::new(10, 10, 1, 10),
            50_002,
            80,
        ),
    );
    assert!(
        c_to_vpc
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "non-SiteLink site-c must still reach AWS VPC workload: {c_to_vpc:?}"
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

    // 1. Source IP = primary ENI (10.0.1.10) -> exits eth0 -> subnet-a -> vpc-1 -> i-remote.
    let from_primary = engine.trace(
        &StartLocation::node_vrf("i-multi", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(10, 0, 1, 10),
            Ipv4Addr::new(10, 0, 3, 10),
            51_000,
            443,
        ),
    );
    assert!(
        from_primary.iter().any(|t| {
            t.disposition == FlowDisposition::Accepted
                && t.hops.first().is_some_and(|h| {
                    h.steps.iter().any(|s| {
                        matches!(
                            s,
                            TraceHopStep::Routed {
                                action: FibAction::Forward { egress_iface, .. },
                                ..
                            } if egress_iface == "eth0"
                        )
                    })
                })
        }),
        "primary ENI source IP must egress eth0: {from_primary:?}"
    );

    // 2. Source IP = secondary ENI (10.0.2.10) -> source-based routing selects eni-table-eth1 -> exits eth1!
    let from_secondary = engine.trace(
        &StartLocation::node_vrf("i-multi", DEFAULT_VRF),
        tcp(
            Ipv4Addr::new(10, 0, 2, 10),
            Ipv4Addr::new(10, 0, 3, 10),
            51_001,
            443,
        ),
    );
    assert!(
        from_secondary.iter().any(|t| {
            t.disposition == FlowDisposition::Accepted
                && t.hops.first().is_some_and(|h| {
                    h.steps.iter().any(|s| {
                        matches!(
                            s,
                            TraceHopStep::Routed {
                                action: FibAction::Forward { egress_iface, .. },
                                ..
                            } if egress_iface == "eth1"
                        )
                    })
                })
        }),
        "secondary ENI source IP must egress eth1 via source-based routing: {from_secondary:?}"
    );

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
