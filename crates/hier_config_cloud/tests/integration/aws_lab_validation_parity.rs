//! End-to-end AWS Lab-Validation parity tests (`Wave 4`):
//! - `LV#30`: Stateful `AwsNatGateway` node (`vpc <-> nat_gw <-> igw`), Elastic IP SNAT,
//!   primary + secondary VPC CIDR return routing, and stateful bidirectional sessions.
//! - `LV#36`: `AwsNatGateway` blocking unsolicited inbound traffic and asymmetric return
//!   TCP `ACK` / `SYN-ACK` / `RST` packets in both directions.
//! - `LV#35`: AWS Network Load Balancer (`load_balancer_type = "network"`) client-IP
//!   preservation (`SnatMode::None`) and self-hairpin blocking (`deny_self_hairpin`).
//! - `LV#33`: AWS S3 Gateway & Interface VPC Endpoint port filtering (TCP 80/443 & ICMP only).
//! - `LV#32`: AWS `IPsec` Virtual Private Gateway (VGW) endpoint IP TCP filtering (BGP TCP/179
//!   from configured peer IP, ICMP, UDP 500/4500, ESP 50; other TCP denied; transit permitted).
//! - `LV#31`: AWS Multi-ENI EC2 instance per-interface Security Group enforcement with
//!   source-based routing and stateful return flows.
//! - `LV#28`: AWS Multi-Account Shared VPC (`Accounts` / `AwsSnapshot::merge`) resource
//!   deduplication, cross-account Security Group references, and shared gateway routing.

use std::net::IpAddr;

use crate::common::{
    assert_bidir_accepted, assert_flow_cases, aws_dataplane, icmp_echo, ip_proto_flow, ip4,
    tcp_syn, tcp_with_flags, udp_flow,
};
use hier_config_cloud::{
    load_aws_json_into_snapshot, lower_aws_into_snapshot, parse_aws_snapshot_json,
};
use hier_config_dataplane::{
    BddArena, Dataplane, FibAction, FlowDisposition, HeaderSpace, Ipv4Prefix as HsIpv4Prefix,
    PortRange as HsPortRange, StartLocation, SymbolicReachabilityEngine, TcpFlags, TcpFlagsMatch,
    TraceHopStep, TracerouteEngine,
};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, IpPrefix, NatDirection, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, SnatMode,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

#[test]
fn lv30_aws_nat_gateway_stateful_outbound_snat_and_return_reachability() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-prod", "CidrBlock": "10.0.0.0/16", "SecondaryCidrBlocks": ["100.64.0.0/16"] }],
        "Subnets": [
            { "SubnetId": "sub-public",  "VpcId": "vpc-prod", "CidrBlock": "10.0.1.0/24" },
            { "SubnetId": "sub-priv-1",  "VpcId": "vpc-prod", "CidrBlock": "10.0.2.0/24" },
            { "SubnetId": "sub-priv-2",  "VpcId": "vpc-prod", "CidrBlock": "100.64.1.0/24" }
        ],
        "InternetGateways": [{ "InternetGatewayId": "igw-prod", "VpcIds": ["vpc-prod"] }],
        "NatGateways": [{ "NatGatewayId": "nat-prod", "SubnetId": "sub-public", "PublicIp": "198.51.100.10", "PrivateIp": "10.0.1.5" }],
        "RouteTables": [
            {
                "RouteTableId": "rtb-public", "VpcId": "vpc-prod", "SubnetIds": ["sub-public"],
                "Routes": [
                    { "DestinationCidrBlock": "10.0.0.0/16",   "GatewayId": "local" },
                    { "DestinationCidrBlock": "100.64.0.0/16", "GatewayId": "local" },
                    { "DestinationCidrBlock": "0.0.0.0/0",     "GatewayId": "igw-prod" }
                ]
            },
            {
                "RouteTableId": "rtb-private", "VpcId": "vpc-prod", "SubnetIds": ["sub-priv-1", "sub-priv-2"],
                "Routes": [
                    { "DestinationCidrBlock": "10.0.0.0/16",   "GatewayId": "local" },
                    { "DestinationCidrBlock": "100.64.0.0/16", "GatewayId": "local" },
                    { "DestinationCidrBlock": "0.0.0.0/0",     "NatGatewayId": "nat-prod" }
                ]
            }
        ],
        "Instances": [
            { "InstanceId": "i-pub",    "SubnetId": "sub-public", "PrivateIp": "10.0.1.10" },
            { "InstanceId": "i-priv-1", "SubnetId": "sub-priv-1", "PrivateIp": "10.0.2.10" },
            { "InstanceId": "i-priv-2", "SubnetId": "sub-priv-2", "PrivateIp": "100.64.1.10" }
        ]
    }"#;

    let (snap, dp) = aws_dataplane(aws_json);
    let nat_dev = snap
        .device("nat-prod")
        .expect("nat-prod must be lowered as a dedicated NeutralDeviceConfig");
    assert!(nat_dev.neutral.firewall_sessions().enabled);
    assert!(nat_dev.neutral.firewall_sessions().match_return_flows);
    assert!(
        nat_dev
            .neutral
            .security_zones()
            .is_some_and(|m| m.contains_key("inside"))
    );
    assert!(
        nat_dev
            .neutral
            .security_zones()
            .is_some_and(|m| m.contains_key("outside"))
    );

    let engine = TracerouteEngine::new(&dp);

    // 1. Outbound bidirectional reachability from primary-CIDR private subnet via nat-prod -> igw-prod.
    let bidir_1 = assert_bidir_accepted(
        &engine,
        "i-priv-1",
        tcp_syn(ip4(10, 0, 2, 10), ip4(8, 8, 8, 8), 52_000, 443),
        FlowDisposition::ExitsNetwork,
        "primary-CIDR private outbound via nat-prod",
    );
    assert_eq!(bidir_1.len(), 1);
    let fwd_nodes: Vec<&str> = bidir_1[0]
        .forward_trace
        .hops
        .iter()
        .map(|h| h.node.as_str())
        .collect();
    assert_eq!(
        fwd_nodes,
        vec!["i-priv-1", "vpc-prod", "nat-prod", "igw-prod"]
    );
    assert!(
        bidir_1[0].forward_trace.hops.iter().any(|h| {
            h.node == "nat-prod"
                && h.steps.iter().any(|s| {
                    matches!(
                        s,
                        TraceHopStep::Transformed {
                            direction: NatDirection::Source,
                            translated_ip,
                            ..
                        } if *translated_ip == IpAddr::V4(ip4(198, 51, 100, 10))
                    )
                })
        }),
        "nat-prod must SNAT outbound private traffic to Elastic IP 198.51.100.10: {bidir_1:?}"
    );

    // 2. Outbound bidirectional reachability from SECONDARY-CIDR private subnet (`100.64.1.10`).
    assert_bidir_accepted(
        &engine,
        "i-priv-2",
        tcp_syn(ip4(100, 64, 1, 10), ip4(1, 1, 1, 1), 52_001, 443),
        FlowDisposition::ExitsNetwork,
        "secondary VPC CIDR outbound via nat-prod",
    );

    // 3. Public subnet routes directly to igw-prod without traversing nat-prod.
    let pub_out = engine.trace(
        &StartLocation::node_vrf("i-pub", DEFAULT_VRF),
        tcp_syn(ip4(10, 0, 1, 10), ip4(8, 8, 8, 8), 52_002, 443),
    );
    assert_eq!(pub_out.len(), 1);
    assert_eq!(pub_out[0].disposition, FlowDisposition::ExitsNetwork);
    assert!(!pub_out[0].hops.iter().any(|h| h.node == "nat-prod"));

    // 4. Intra-VPC traffic between private and public/secondary subnets stays local.
    let intra = engine.trace(
        &StartLocation::node_vrf("i-priv-1", DEFAULT_VRF),
        tcp_syn(ip4(10, 0, 2, 10), ip4(100, 64, 1, 10), 52_003, 443),
    );
    assert_eq!(intra[0].disposition, FlowDisposition::Accepted);
    assert!(!intra[0].hops.iter().any(|h| h.node == "nat-prod"));

    // 5. Symbolic reachability confirms outbound ExitsNetwork via nat-prod.
    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);
    let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(ip4(8, 8, 8, 8), 32).expect("prefix"),
    )
    .expect("bdd");
    let syn_bdd = HeaderSpace::encode_tcp_flags(
        &mut arena,
        TcpFlagsMatch::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN),
    )
    .expect("bdd");
    let proto_bdd = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("bdd");
    let query = arena.and(dst_bdd, proto_bdd).expect("and");
    let query = arena.and(query, syn_bdd).expect("and");
    let res = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("i-priv-1", DEFAULT_VRF),
            query,
        )
        .expect("symbolic reachability");
    assert!(
        res.dispositions()
            .get(&FlowDisposition::ExitsNetwork)
            .is_some_and(|b| !b.is_false()),
        "symbolic outbound SYN from i-priv-1 must reach ExitsNetwork: {:?}",
        res.dispositions()
    );
}

#[test]
fn lv36_aws_nat_gateway_blocks_unsolicited_inbound_and_asymmetric_return_tcp() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-pub",  "VpcId": "vpc-1", "CidrBlock": "10.0.1.0/24" },
            { "SubnetId": "sub-priv", "VpcId": "vpc-1", "CidrBlock": "10.0.2.0/24" }
        ],
        "InternetGateways": [{ "InternetGatewayId": "igw-1", "VpcIds": ["vpc-1"] }],
        "NatGateways": [{ "NatGatewayId": "nat-1", "SubnetId": "sub-pub", "PublicIp": "203.0.113.55", "PrivateIp": "10.0.1.5" }],
        "RouteTables": [
            { "RouteTableId": "rt-pub", "VpcId": "vpc-1", "SubnetIds": ["sub-pub"], "Routes": [{ "DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local" }, { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1" }] },
            { "RouteTableId": "rt-priv", "VpcId": "vpc-1", "SubnetIds": ["sub-priv"], "Routes": [{ "DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local" }, { "DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1" }] }
        ],
        "Instances": [{ "InstanceId": "i-priv", "SubnetId": "sub-priv", "PrivateIp": "10.0.2.10" }]
    }"#;

    let (_snap, dp) = aws_dataplane(aws_json);
    let engine = TracerouteEngine::new(&dp);

    for unsolicited in [
        tcp_syn(ip4(8, 8, 8, 8), ip4(203, 0, 113, 55), 53_000, 443),
        udp_flow(ip4(8, 8, 8, 8), ip4(203, 0, 113, 55), 53_000, 53),
        icmp_echo(ip4(8, 8, 8, 8), ip4(203, 0, 113, 55)),
    ] {
        let traces = engine.trace(&StartLocation::interface("igw-1", "backbone"), unsolicited);
        assert!(
            traces
                .iter()
                .all(|t| t.disposition == FlowDisposition::DeniedOut)
        );
        assert!(traces[0].hops.iter().any(|h| {
            h.node == "nat-1"
                && h.steps
                    .iter()
                    .any(|s| matches!(s, TraceHopStep::DeniedByZonePolicy { .. }))
        }));
    }

    for asym_outside in [
        tcp_with_flags(
            ip4(8, 8, 8, 8),
            ip4(203, 0, 113, 55),
            443,
            53_001,
            TcpFlags::SYN | TcpFlags::ACK,
        ),
        tcp_with_flags(
            ip4(8, 8, 8, 8),
            ip4(10, 0, 2, 10),
            443,
            53_001,
            TcpFlags::ACK,
        ),
    ] {
        let traces = engine.trace(&StartLocation::interface("nat-1", "igw-1"), asym_outside);
        assert!(
            traces
                .iter()
                .all(|t| t.disposition == FlowDisposition::DeniedOut)
        );
    }

    let asym_bidir = engine.trace_bidirectional(
        &StartLocation::interface("igw-1", "backbone"),
        tcp_syn(ip4(8, 8, 8, 8), ip4(10, 0, 2, 10), 53_010, 443),
    );
    assert_eq!(
        asym_bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        asym_bidir[0]
            .reverse_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeniedIn)
    );
    assert!(
        asym_bidir[0].reverse_traces[0]
            .hops
            .iter()
            .any(|h| h.node == "nat-1")
    );

    for flags in [TcpFlags::ACK, TcpFlags::RST] {
        let midstream = engine.trace(
            &StartLocation::node_vrf("i-priv", DEFAULT_VRF),
            tcp_with_flags(ip4(10, 0, 2, 10), ip4(8, 8, 8, 8), 53_020, 443, flags),
        );
        assert!(
            midstream
                .iter()
                .all(|t| t.disposition == FlowDisposition::DeniedIn)
        );
    }
}

#[test]
fn lv35_aws_nlb_client_ip_preservation_and_self_hairpin_blocking() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-lb", "CidrBlock": "10.10.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-client",  "VpcId": "vpc-lb", "CidrBlock": "10.10.1.0/24" },
            { "SubnetId": "sub-backend", "VpcId": "vpc-lb", "CidrBlock": "10.10.2.0/24" },
            { "SubnetId": "sub-other",   "VpcId": "vpc-lb", "CidrBlock": "10.10.3.0/24" }
        ],
        "SecurityGroups": [{
            "GroupId": "sg-backend", "VpcId": "vpc-lb",
            "Ingress": [
                { "IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "CidrIp": "10.10.1.0/24" },
                { "IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "CidrIp": "10.10.2.0/24" }
            ]
        }],
        "LoadBalancers": [
            { "Name": "nlb-single", "VpcId": "vpc-lb", "Vip": "10.10.2.100", "Port": 80, "TargetIps": ["10.10.2.10"], "TargetPort": 8080, "LoadBalancerType": "network", "Scheme": "internal" },
            { "Name": "nlb-multi", "VpcId": "vpc-lb", "Vip": "10.10.2.101", "Port": 80, "TargetIps": ["10.10.2.10", "10.10.2.20"], "TargetPort": 8080, "Type": "network" },
            { "Name": "alb-default", "VpcId": "vpc-lb", "Vip": "10.10.2.102", "Port": 80, "TargetIps": ["10.10.2.10"], "TargetPort": 8080, "LoadBalancerType": "application" },
            { "Name": "nlb-snat", "VpcId": "vpc-lb", "Vip": "10.10.2.103", "Port": 80, "TargetIps": ["10.10.2.10"], "TargetPort": 8080, "LoadBalancerType": "network", "PreserveClientIp": false }
        ],
        "Instances": [
            { "InstanceId": "i-client-ok", "SubnetId": "sub-client", "PrivateIp": "10.10.1.50" },
            { "InstanceId": "i-client-blocked", "SubnetId": "sub-other", "PrivateIp": "10.10.3.50" },
            { "InstanceId": "i-target-1", "SubnetId": "sub-backend", "PrivateIp": "10.10.2.10", "SecurityGroupIds": ["sg-backend"] },
            { "InstanceId": "i-target-2", "SubnetId": "sub-backend", "PrivateIp": "10.10.2.20", "SecurityGroupIds": ["sg-backend"] }
        ]
    }"#;

    let (snap, dp) = aws_dataplane(aws_json);
    let vpc_dev = snap.device("vpc-lb").expect("vpc-lb");
    for (name, expected_snat, expected_deny) in [
        ("nlb-single", SnatMode::None, true),
        ("alb-default", SnatMode::Automap, false),
        ("nlb-snat", SnatMode::Automap, false),
    ] {
        let vs = &vpc_dev.neutral.virtual_servers().unwrap()[name];
        assert_eq!(vs.snat, expected_snat);
        assert_eq!(vs.deny_self_hairpin, expected_deny);
    }

    let engine = TracerouteEngine::new(&dp);
    let ok_traces = assert_bidir_accepted(
        &engine,
        "i-client-ok",
        tcp_syn(ip4(10, 10, 1, 50), ip4(10, 10, 2, 100), 54_000, 80),
        FlowDisposition::Accepted,
        "NLB client IP preservation",
    );
    assert!(ok_traces[0].forward_trace.hops.iter().any(|h| {
        h.steps
            .iter()
            .any(|s| matches!(s, TraceHopStep::LoadBalanced { snat_ip: None, .. }))
    }));

    assert_flow_cases(
        &engine,
        &[
            (
                "i-client-blocked",
                tcp_syn(ip4(10, 10, 3, 50), ip4(10, 10, 2, 100), 54_001, 80),
                FlowDisposition::DeniedIn,
                "NLB unauthorized client",
            ),
            (
                "i-client-blocked",
                tcp_syn(ip4(10, 10, 3, 50), ip4(10, 10, 2, 102), 54_001, 80),
                FlowDisposition::Accepted,
                "ALB automap SNAT",
            ),
            (
                "i-target-1",
                tcp_syn(ip4(10, 10, 2, 10), ip4(10, 10, 2, 100), 54_002, 80),
                FlowDisposition::DeniedIn,
                "NLB self-hairpin",
            ),
            (
                "i-target-1",
                tcp_syn(ip4(10, 10, 2, 10), ip4(10, 10, 2, 103), 54_004, 80),
                FlowDisposition::Accepted,
                "NLB snat hairpin",
            ),
        ],
    );

    let multi_hairpin = engine.trace(
        &StartLocation::node_vrf("i-target-1", DEFAULT_VRF),
        tcp_syn(ip4(10, 10, 2, 10), ip4(10, 10, 2, 101), 54_003, 80),
    );
    assert_eq!(multi_hairpin.len(), 1);
    assert_eq!(multi_hairpin[0].disposition, FlowDisposition::Accepted);
    assert_eq!(
        multi_hairpin[0].hops.last().map(|h| h.node.as_str()),
        Some("i-target-2")
    );

    // Symbolic BDD reachability parity for NLB self-hairpin blocking.
    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);
    let self_src = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(ip4(10, 10, 2, 10), 32).expect("prefix"),
    )
    .expect("bdd");
    let vip_dst = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(ip4(10, 10, 2, 100), 32).expect("prefix"),
    )
    .expect("bdd");
    let proto_tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("bdd");
    let port_80 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(80)).expect("bdd");
    let q = arena.and(self_src, vip_dst).expect("and");
    let q = arena.and(q, proto_tcp).expect("and");
    let q = arena.and(q, port_80).expect("and");
    let sym_res = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("i-target-1", DEFAULT_VRF),
            q,
        )
        .expect("symbolic NLB reachability");
    assert!(
        sym_res
            .dispositions()
            .get(&FlowDisposition::Accepted)
            .is_none_or(|b| b.is_false())
    );
    assert!(
        sym_res
            .dispositions()
            .get(&FlowDisposition::DeniedIn)
            .is_some_and(|b| !b.is_false())
    );
}

#[test]
fn lv33_aws_s3_endpoint_allows_only_http_https_and_icmp() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-s3", "CidrBlock": "10.20.0.0/16" }],
        "Subnets": [{ "SubnetId": "sub-app", "VpcId": "vpc-s3", "CidrBlock": "10.20.1.0/24" }],
        "VpcEndpoints": [
            { "VpcEndpointId": "vpce-s3-gw", "VpcId": "vpc-s3", "ServiceName": "com.amazonaws.us-east-1.s3", "EndpointType": "Gateway", "TargetServiceCidrs": ["52.216.0.0/16"] },
            { "VpcEndpointId": "vpce-s3-if", "VpcId": "vpc-s3", "SubnetIds": ["sub-app"], "ServiceName": "S3", "EndpointType": "Interface", "PrivateIp": "10.20.1.60" },
            { "VpcEndpointId": "vpce-sqs-if", "VpcId": "vpc-s3", "SubnetIds": ["sub-app"], "ServiceName": "com.amazonaws.us-east-1.sqs", "EndpointType": "Interface", "PrivateIp": "10.20.1.61" }
        ],
        "Instances": [{ "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.20.1.10" }]
    }"#;

    let (_snap, dp) = aws_dataplane(aws_json);
    let engine = TracerouteEngine::new(&dp);

    for s3_dst in [ip4(52, 216, 0, 1), ip4(10, 20, 1, 60)] {
        for allowed in [
            tcp_syn(ip4(10, 20, 1, 10), s3_dst, 55_000, 80),
            tcp_syn(ip4(10, 20, 1, 10), s3_dst, 55_001, 443),
            icmp_echo(ip4(10, 20, 1, 10), s3_dst),
        ] {
            let traces = engine.trace(&StartLocation::node_vrf("i-app", DEFAULT_VRF), allowed);
            assert!(
                traces
                    .iter()
                    .any(|t| t.disposition == FlowDisposition::Accepted)
            );
        }
        for denied in [
            tcp_syn(ip4(10, 20, 1, 10), s3_dst, 55_010, 22),
            tcp_syn(ip4(10, 20, 1, 10), s3_dst, 55_011, 8080),
            tcp_syn(ip4(10, 20, 1, 10), s3_dst, 443, 22),
            udp_flow(ip4(10, 20, 1, 10), s3_dst, 55_012, 53),
            udp_flow(ip4(10, 20, 1, 10), s3_dst, 55_013, 443),
        ] {
            let traces = engine.trace(&StartLocation::node_vrf("i-app", DEFAULT_VRF), denied);
            assert!(
                traces
                    .iter()
                    .all(|t| t.disposition == FlowDisposition::DeniedIn)
            );
        }
    }

    assert_flow_cases(
        &engine,
        &[(
            "i-app",
            tcp_syn(ip4(10, 20, 1, 10), ip4(10, 20, 1, 61), 55_020, 8080),
            FlowDisposition::Accepted,
            "SQS unrestricted",
        )],
    );
}

#[test]
fn lv32_aws_vpn_gateway_endpoint_ip_tcp_filtering_and_transit() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-vpn", "CidrBlock": "10.30.0.0/16" }],
        "Subnets": [{ "SubnetId": "sub-app", "VpcId": "vpc-vpn", "CidrBlock": "10.30.1.0/24" }],
        "VpnGateways": [{
            "VpnGatewayId": "vgw-sec", "AmazonSideAsn": 64512, "AttachedVpcIds": ["vpc-vpn"],
            "BgpPeers": [{ "LocalIp": "169.254.44.1", "PeerIp": "169.254.44.2", "PeerAsn": 65001, "PrefixLen": 30, "RemoteDevice": "cgw-1", "RemoteInterface": "Tunnel0" }]
        }],
        "RouteTables": [{
            "RouteTableId": "rt-vpn", "VpcId": "vpc-vpn", "SubnetIds": ["sub-app"],
            "Routes": [
                { "DestinationCidrBlock": "10.30.0.0/16",    "GatewayId": "local" },
                { "DestinationCidrBlock": "169.254.44.0/30", "GatewayId": "vgw-sec" }
            ]
        }],
        "Instances": [{ "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.30.1.10" }]
    }"#;

    let mut cgw = NeutralConfig::new();
    cgw.system.hostname = Some("cgw-1".to_string());
    let mut tun0 = NeutralInterface::new("Tunnel0");
    tun0.l3_mut()
        .ipv4_addresses
        .push("169.254.44.2/30".parse().expect("tun"));
    cgw.interfaces.insert("Tunnel0".to_string(), tun0);
    let mut lan0 = NeutralInterface::new("GigabitEthernet0/0");
    lan0.l3_mut()
        .ipv4_addresses
        .push("172.16.10.1/24".parse().expect("lan"));
    cgw.interfaces
        .insert("GigabitEthernet0/0".to_string(), lan0);

    let mut bgp = BgpProcess::new(65_001);
    bgp.router_id = Some(ip4(169, 254, 44, 2));
    bgp.networks
        .push(IpPrefix::V4("172.16.10.0/24".parse().expect("net")));
    let mut nbr = BgpNeighbor::new(IpAddr::V4(ip4(169, 254, 44, 1)));
    nbr.remote_as = Some(64_512);
    bgp.neighbors.insert(IpAddr::V4(ip4(169, 254, 44, 1)), nbr);
    cgw.routing.bgp_processes.push(bgp);

    let mut onprem_host = HostEndpoint::new("onprem-host", "eth0")
        .with_ipv4("172.16.10.10/24".parse().expect("host"));
    onprem_host.gateway_ipv4 = Some(ip4(172, 16, 10, 1));
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("onprem-host", "eth0"),
        NodeInterface::new("cgw-1", "GigabitEthernet0/0"),
    ));

    let mut snap = NetworkSnapshot::new()
        .with_device("cgw-1", NeutralDeviceConfig::from_model(cgw))
        .with_host(onprem_host)
        .with_layer1(l1);
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);
    let (vgw_ip, cgw_ip) = (ip4(169, 254, 44, 1), ip4(169, 254, 44, 2));

    assert_flow_cases(
        &engine,
        &[
            (
                "cgw-1",
                tcp_syn(cgw_ip, vgw_ip, 56_000, 179),
                FlowDisposition::Accepted,
                "BGP from peer",
            ),
            (
                "cgw-1",
                icmp_echo(cgw_ip, vgw_ip),
                FlowDisposition::Accepted,
                "ICMP",
            ),
            (
                "cgw-1",
                udp_flow(cgw_ip, vgw_ip, 500, 500),
                FlowDisposition::Accepted,
                "UDP 500",
            ),
            (
                "cgw-1",
                udp_flow(cgw_ip, vgw_ip, 4500, 4500),
                FlowDisposition::Accepted,
                "UDP 4500",
            ),
            (
                "cgw-1",
                ip_proto_flow(cgw_ip, vgw_ip, 50),
                FlowDisposition::Accepted,
                "ESP 50",
            ),
            (
                "cgw-1",
                tcp_syn(cgw_ip, vgw_ip, 56_001, 22),
                FlowDisposition::DeniedIn,
                "SSH denied",
            ),
            (
                "cgw-1",
                tcp_syn(cgw_ip, vgw_ip, 56_002, 443),
                FlowDisposition::DeniedIn,
                "HTTPS denied",
            ),
            (
                "cgw-1",
                udp_flow(cgw_ip, vgw_ip, 56_003, 9999),
                FlowDisposition::DeniedIn,
                "UDP 9999 denied",
            ),
            (
                "i-app",
                tcp_syn(ip4(10, 30, 1, 10), vgw_ip, 56_004, 179),
                FlowDisposition::DeniedIn,
                "spoofed BGP denied",
            ),
            (
                "i-app",
                tcp_syn(ip4(10, 30, 1, 10), ip4(172, 16, 10, 10), 56_010, 5432),
                FlowDisposition::Accepted,
                "VPC -> onprem transit",
            ),
            (
                "onprem-host",
                tcp_syn(ip4(172, 16, 10, 10), ip4(10, 30, 1, 10), 56_011, 22),
                FlowDisposition::Accepted,
                "onprem -> VPC transit",
            ),
        ],
    );
}

#[test]
fn lv31_aws_multi_eni_instance_per_interface_security_group_enforcement() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-eni", "CidrBlock": "10.40.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-mgmt",  "VpcId": "vpc-eni", "CidrBlock": "10.40.1.0/24" },
            { "SubnetId": "sub-data",  "VpcId": "vpc-eni", "CidrBlock": "10.40.2.0/24" },
            { "SubnetId": "sub-peers", "VpcId": "vpc-eni", "CidrBlock": "10.40.3.0/24" },
            { "SubnetId": "sub-admin", "VpcId": "vpc-eni", "CidrBlock": "10.40.99.0/24" }
        ],
        "SecurityGroups": [
            { "GroupId": "sg-mgmt", "VpcId": "vpc-eni", "Ingress": [{ "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "10.40.99.0/24" }], "Egress": [{ "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "10.40.3.0/24" }] },
            { "GroupId": "sg-data", "VpcId": "vpc-eni", "Ingress": [{ "IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "CidrIp": "10.40.3.0/24" }], "Egress": [{ "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "CidrIp": "10.40.3.0/24" }] },
            { "GroupId": "sg-inbound-only", "VpcId": "vpc-eni", "Ingress": [{ "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "CidrIp": "10.40.1.0/24" }], "Egress": [] }
        ],
        "Instances": [
            {
                "InstanceId": "i-dual",
                "NetworkInterfaces": [
                    { "NetworkInterfaceId": "eni-mgmt", "SubnetId": "sub-mgmt", "PrivateIp": "10.40.1.10", "DeviceIndex": 0, "SecurityGroupIds": ["sg-mgmt"] },
                    { "NetworkInterfaceId": "eni-data", "SubnetId": "sub-data", "PrivateIp": "10.40.2.10", "DeviceIndex": 1, "SecurityGroupIds": ["sg-data"] }
                ]
            },
            { "InstanceId": "i-db", "SubnetId": "sub-peers", "PrivateIp": "10.40.3.10" },
            { "InstanceId": "i-admin", "SubnetId": "sub-admin", "PrivateIp": "10.40.99.10" },
            { "InstanceId": "i-locked", "SubnetId": "sub-peers", "PrivateIp": "10.40.3.20", "SecurityGroupIds": ["sg-inbound-only"] }
        ]
    }"#;

    let (_snap, dp) = aws_dataplane(aws_json);
    let engine = TracerouteEngine::new(&dp);

    assert_bidir_accepted(
        &engine,
        "i-dual",
        tcp_syn(ip4(10, 40, 1, 10), ip4(10, 40, 3, 10), 57_000, 443),
        FlowDisposition::Accepted,
        "eth0 outbound HTTPS",
    );
    let eth1_pg = assert_bidir_accepted(
        &engine,
        "i-dual",
        tcp_syn(ip4(10, 40, 2, 10), ip4(10, 40, 3, 10), 57_002, 5432),
        FlowDisposition::Accepted,
        "eth1 outbound Postgres",
    );
    assert!(eth1_pg[0].forward_trace.hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Routed { action: FibAction::Forward { egress_iface, .. }, .. } if egress_iface == "eth1"
    )));
    assert_bidir_accepted(
        &engine,
        "i-admin",
        tcp_syn(ip4(10, 40, 99, 10), ip4(10, 40, 1, 10), 57_010, 22),
        FlowDisposition::Accepted,
        "SSH to eth0",
    );
    assert_bidir_accepted(
        &engine,
        "i-db",
        tcp_syn(ip4(10, 40, 3, 10), ip4(10, 40, 2, 10), 57_012, 8443),
        FlowDisposition::Accepted,
        "8443 to eth1",
    );

    assert_flow_cases(
        &engine,
        &[
            (
                "i-dual",
                tcp_syn(ip4(10, 40, 1, 10), ip4(10, 40, 3, 10), 57_001, 5432),
                FlowDisposition::DeniedOut,
                "eth0 denies 5432",
            ),
            (
                "i-dual",
                tcp_syn(ip4(10, 40, 2, 10), ip4(10, 40, 3, 10), 57_003, 443),
                FlowDisposition::DeniedOut,
                "eth1 denies 443",
            ),
            (
                "i-admin",
                tcp_syn(ip4(10, 40, 99, 10), ip4(10, 40, 2, 10), 57_011, 22),
                FlowDisposition::DeniedIn,
                "SSH to eth1 denied",
            ),
            (
                "i-db",
                tcp_syn(ip4(10, 40, 3, 10), ip4(10, 40, 1, 10), 57_013, 8443),
                FlowDisposition::DeniedIn,
                "8443 to eth0 denied",
            ),
            (
                "i-locked",
                tcp_syn(ip4(10, 40, 3, 20), ip4(10, 40, 1, 10), 57_020, 80),
                FlowDisposition::DeniedOut,
                "explicit empty egress",
            ),
        ],
    );
}

#[test]
fn lv28_aws_multi_account_shared_vpc_merging_and_reachability() {
    let multi_account_json = r#"{
        "Accounts": [
            {
                "AccountId": "111111111111",
                "Vpcs": [{ "VpcId": "vpc-shared", "CidrBlock": "10.80.0.0/16", "CidrBlockAssociationSet": [{ "CidrBlock": "10.80.0.0/16" }, { "CidrBlock": "100.80.0.0/16" }] }],
                "Subnets": [
                    { "SubnetId": "sub-pub",      "VpcId": "vpc-shared", "CidrBlock": "10.80.0.0/24" },
                    { "SubnetId": "sub-shared-a", "VpcId": "vpc-shared", "CidrBlock": "10.80.1.0/24" },
                    { "SubnetId": "sub-shared-b", "VpcId": "vpc-shared", "CidrBlock": "100.80.1.0/24" }
                ],
                "InternetGateways": [{ "InternetGatewayId": "igw-shared", "VpcIds": ["vpc-shared"] }],
                "NatGateways": [{ "NatGatewayId": "nat-shared", "SubnetId": "sub-pub", "PublicIp": "198.51.100.88", "PrivateIp": "10.80.0.5" }],
                "RouteTables": [
                    { "RouteTableId": "rt-pub", "VpcId": "vpc-shared", "SubnetIds": ["sub-pub"], "Routes": [{ "DestinationCidrBlock": "10.80.0.0/16", "GatewayId": "local" }, { "DestinationCidrBlock": "100.80.0.0/16", "GatewayId": "local" }, { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-shared" }] },
                    { "RouteTableId": "rt-priv", "VpcId": "vpc-shared", "SubnetIds": ["sub-shared-a", "sub-shared-b"], "Routes": [{ "DestinationCidrBlock": "10.80.0.0/16", "GatewayId": "local" }, { "DestinationCidrBlock": "100.80.0.0/16", "GatewayId": "local" }, { "DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-shared" }] }
                ],
                "SecurityGroups": [{ "GroupId": "sg-owner-client", "VpcId": "vpc-shared", "Ingress": [] }],
                "Instances": [
                    { "InstanceId": "i-owner", "SubnetId": "sub-shared-a", "PrivateIp": "10.80.1.10", "SecurityGroupIds": ["sg-owner-client"] },
                    { "InstanceId": "i-untrusted", "SubnetId": "sub-shared-a", "PrivateIp": "10.80.1.99" }
                ]
            },
            {
                "AccountId": "222222222222",
                "Vpcs": [{ "VpcId": "vpc-shared", "CidrBlock": "10.80.0.0/16" }],
                "Subnets": [
                    { "SubnetId": "sub-shared-a", "VpcId": "vpc-shared", "CidrBlock": "10.80.1.0/24" },
                    { "SubnetId": "sub-shared-b", "VpcId": "vpc-shared", "CidrBlock": "100.80.1.0/24" }
                ],
                "SecurityGroups": [{ "GroupId": "sg-participant-svc", "VpcId": "vpc-shared", "Ingress": [{ "IpProtocol": "tcp", "FromPort": 9000, "ToPort": 9000, "SourceSecurityGroupId": "sg-owner-client" }] }],
                "Instances": [{ "InstanceId": "i-participant", "SubnetId": "sub-shared-b", "PrivateIp": "100.80.1.20", "SecurityGroupIds": ["sg-participant-svc"] }]
            }
        ]
    }"#;

    let parsed = parse_aws_snapshot_json(multi_account_json).expect("parse multi-account json");
    assert_eq!(parsed.accounts.len(), 2);
    let merged = parsed.merged();
    assert_eq!(merged.vpcs.len(), 1);
    assert_eq!(merged.subnets.len(), 3);
    assert_eq!(merged.instances.len(), 3);

    let mut manual_merged = parsed.accounts[0].snapshot.clone();
    manual_merged.merge(parsed.accounts[1].snapshot.clone());
    assert_eq!(manual_merged.vpcs.len(), 1);
    assert_eq!(manual_merged.subnets.len(), 3);

    let mut snap = NetworkSnapshot::new();
    lower_aws_into_snapshot(&mut snap, &parsed);
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    assert_bidir_accepted(
        &engine,
        "i-owner",
        tcp_syn(ip4(10, 80, 1, 10), ip4(100, 80, 1, 20), 58_000, 9000),
        FlowDisposition::Accepted,
        "cross-account SG allowed",
    );
    assert_flow_cases(
        &engine,
        &[(
            "i-untrusted",
            tcp_syn(ip4(10, 80, 1, 99), ip4(100, 80, 1, 20), 58_001, 9000),
            FlowDisposition::DeniedIn,
            "untrusted denied",
        )],
    );
    let participant_egress = assert_bidir_accepted(
        &engine,
        "i-participant",
        tcp_syn(ip4(100, 80, 1, 20), ip4(8, 8, 4, 4), 58_002, 443),
        FlowDisposition::ExitsNetwork,
        "participant egress via owner NAT",
    );
    assert!(
        participant_egress[0]
            .forward_trace
            .hops
            .iter()
            .any(|h| h.node == "nat-shared")
    );
}
