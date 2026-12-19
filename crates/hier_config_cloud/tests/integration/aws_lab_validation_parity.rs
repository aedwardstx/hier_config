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

use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{
    load_aws_json_into_snapshot, lower_aws_into_snapshot, parse_aws_snapshot_json,
};
use hier_config_dataplane::{
    BddArena, Dataplane, FibAction, Flow, FlowDisposition, HeaderSpace, Ipv4Prefix as HsIpv4Prefix,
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

const fn tcp_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

const fn tcp_with_flags(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(flags),
    }
}

const fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 17,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

const fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

const fn ip_proto_flow(src: Ipv4Addr, dst: Ipv4Addr, proto: u8) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: proto,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lv30_aws_nat_gateway_stateful_outbound_snat_and_return_reachability() {
    let aws_json = r#"{
        "Vpcs": [
            {
                "VpcId": "vpc-prod",
                "CidrBlock": "10.0.0.0/16",
                "SecondaryCidrBlocks": ["100.64.0.0/16"]
            }
        ],
        "Subnets": [
            { "SubnetId": "sub-public",  "VpcId": "vpc-prod", "CidrBlock": "10.0.1.0/24" },
            { "SubnetId": "sub-priv-1",  "VpcId": "vpc-prod", "CidrBlock": "10.0.2.0/24" },
            { "SubnetId": "sub-priv-2",  "VpcId": "vpc-prod", "CidrBlock": "100.64.1.0/24" }
        ],
        "InternetGateways": [
            { "InternetGatewayId": "igw-prod", "VpcIds": ["vpc-prod"] }
        ],
        "NatGateways": [
            {
                "NatGatewayId": "nat-prod",
                "SubnetId": "sub-public",
                "PublicIp": "198.51.100.10",
                "PrivateIp": "10.0.1.5"
            }
        ],
        "RouteTables": [
            {
                "RouteTableId": "rtb-public",
                "VpcId": "vpc-prod",
                "SubnetIds": ["sub-public"],
                "Routes": [
                    { "DestinationCidrBlock": "10.0.0.0/16",   "GatewayId": "local" },
                    { "DestinationCidrBlock": "100.64.0.0/16", "GatewayId": "local" },
                    { "DestinationCidrBlock": "0.0.0.0/0",     "GatewayId": "igw-prod" }
                ]
            },
            {
                "RouteTableId": "rtb-private",
                "VpcId": "vpc-prod",
                "SubnetIds": ["sub-priv-1", "sub-priv-2"],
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

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws json");

    // Verify dedicated NAT Gateway node & stateful firewall configuration.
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

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Outbound bidirectional reachability from primary-CIDR private subnet via nat-prod -> igw-prod.
    let bidir_1 = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-priv-1", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 0, 2, 10),
            Ipv4Addr::new(8, 8, 8, 8),
            52_000,
            443,
        ),
    );
    assert_eq!(bidir_1.len(), 1);
    assert_eq!(
        bidir_1[0].forward_trace.disposition,
        FlowDisposition::ExitsNetwork,
        "private outbound trace must exit via igw-prod: {bidir_1:?}"
    );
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
                        } if *translated_ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
                    )
                })
        }),
        "nat-prod must SNAT outbound private traffic to Elastic IP 198.51.100.10: {bidir_1:?}"
    );
    assert!(
        bidir_1[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "stateful return flow via igw-prod -> nat-prod -> vpc-prod -> i-priv-1 must be Accepted: {bidir_1:?}"
    );

    // 2. Outbound bidirectional reachability from SECONDARY-CIDR private subnet (`100.64.1.10`).
    let bidir_2 = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-priv-2", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(100, 64, 1, 10),
            Ipv4Addr::new(1, 1, 1, 1),
            52_001,
            443,
        ),
    );
    assert_eq!(
        bidir_2[0].forward_trace.disposition,
        FlowDisposition::ExitsNetwork
    );
    assert!(
        bidir_2[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "secondary VPC CIDR return flow must route back through nat-prod to i-priv-2: {bidir_2:?}"
    );

    // 3. Public subnet routes directly to igw-prod without traversing nat-prod.
    let pub_out = engine.trace(
        &StartLocation::node_vrf("i-pub", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 0, 1, 10),
            Ipv4Addr::new(8, 8, 8, 8),
            52_002,
            443,
        ),
    );
    assert_eq!(pub_out.len(), 1);
    assert_eq!(pub_out[0].disposition, FlowDisposition::ExitsNetwork);
    assert!(
        !pub_out[0].hops.iter().any(|h| h.node == "nat-prod"),
        "public subnet egress must NOT traverse nat-prod: {pub_out:?}"
    );

    // 4. Intra-VPC traffic between private and public/secondary subnets stays local.
    let intra = engine.trace(
        &StartLocation::node_vrf("i-priv-1", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 0, 2, 10),
            Ipv4Addr::new(100, 64, 1, 10),
            52_003,
            443,
        ),
    );
    assert_eq!(intra[0].disposition, FlowDisposition::Accepted);
    assert!(!intra[0].hops.iter().any(|h| h.node == "nat-prod"));

    // 5. Symbolic reachability confirms outbound ExitsNetwork via nat-prod.
    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);
    let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(8, 8, 8, 8), 32).expect("prefix"),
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
#[allow(clippy::too_many_lines)]
fn lv36_aws_nat_gateway_blocks_unsolicited_inbound_and_asymmetric_return_tcp() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-pub",  "VpcId": "vpc-1", "CidrBlock": "10.0.1.0/24" },
            { "SubnetId": "sub-priv", "VpcId": "vpc-1", "CidrBlock": "10.0.2.0/24" }
        ],
        "InternetGateways": [{ "InternetGatewayId": "igw-1", "VpcIds": ["vpc-1"] }],
        "NatGateways": [{
            "NatGatewayId": "nat-1",
            "SubnetId": "sub-pub",
            "PublicIp": "203.0.113.55",
            "PrivateIp": "10.0.1.5"
        }],
        "RouteTables": [
            {
                "RouteTableId": "rt-pub",
                "VpcId": "vpc-1",
                "SubnetIds": ["sub-pub"],
                "Routes": [
                    { "DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local" },
                    { "DestinationCidrBlock": "0.0.0.0/0",   "GatewayId": "igw-1" }
                ]
            },
            {
                "RouteTableId": "rt-priv",
                "VpcId": "vpc-1",
                "SubnetIds": ["sub-priv"],
                "Routes": [
                    { "DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local" },
                    { "DestinationCidrBlock": "0.0.0.0/0",   "NatGatewayId": "nat-1" }
                ]
            }
        ],
        "Instances": [
            { "InstanceId": "i-priv", "SubnetId": "sub-priv", "PrivateIp": "10.0.2.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Unsolicited inbound TCP SYN, UDP, and ICMP from outside (igw-1) to NAT Elastic IP are denied.
    for unsolicited in [
        tcp_syn(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(203, 0, 113, 55),
            53_000,
            443,
        ),
        udp_flow(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(203, 0, 113, 55),
            53_000,
            53,
        ),
        icmp_echo(Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(203, 0, 113, 55)),
    ] {
        let traces = engine.trace(&StartLocation::interface("igw-1", "backbone"), unsolicited);
        assert!(
            traces
                .iter()
                .all(|t| t.disposition == FlowDisposition::DeniedOut),
            "unsolicited inbound flow to NAT EIP must be DeniedOut at nat-1: {traces:?}"
        );
        assert!(
            traces[0].hops.iter().any(|h| {
                h.node == "nat-1"
                    && h.steps
                        .iter()
                        .any(|s| matches!(s, TraceHopStep::DeniedByZonePolicy { .. }))
            }),
            "expected DeniedByZonePolicy on nat-1: {traces:?}"
        );
    }

    // 2. Asymmetric return TCP SYN-ACK / ACK from outside -> inside on nat-1 without forward session.
    for asym_outside in [
        tcp_with_flags(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(203, 0, 113, 55),
            443,
            53_001,
            TcpFlags::SYN | TcpFlags::ACK,
        ),
        tcp_with_flags(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(10, 0, 2, 10),
            443,
            53_001,
            TcpFlags::ACK,
        ),
    ] {
        let traces = engine.trace(&StartLocation::interface("nat-1", "igw-1"), asym_outside);
        assert!(
            traces
                .iter()
                .all(|t| t.disposition == FlowDisposition::DeniedOut),
            "asymmetric outside->inside TCP ACK/SYN-ACK must be DeniedOut on nat-1: {traces:?}"
        );
    }

    // 3. Asymmetric return TCP SYN-ACK / ACK / RST from inside -> outside via nat-1:
    //    When an external client initiates a TCP SYN that enters vpc-1 via igw-1 directly to i-priv,
    //    i-priv's return SYN-ACK is steered by rt-priv (0.0.0.0/0 -> nat-1) into nat-1 without an
    //    established NAT session and MUST be dropped (`DeniedIn`).
    let asym_bidir = engine.trace_bidirectional(
        &StartLocation::interface("igw-1", "backbone"),
        tcp_syn(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(10, 0, 2, 10),
            53_010,
            443,
        ),
    );
    assert_eq!(
        asym_bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        asym_bidir[0]
            .reverse_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeniedIn),
        "asymmetric return SYN-ACK routed through nat-1 must be DeniedIn: {asym_bidir:?}"
    );
    assert!(
        asym_bidir[0].reverse_traces[0]
            .hops
            .iter()
            .any(|h| h.node == "nat-1"),
        "asymmetric return SYN-ACK must be blocked at nat-1: {asym_bidir:?}"
    );

    // Direct mid-stream ACK & RST from i-priv -> 8.8.8.8 via nat-1 are also blocked.
    for flags in [TcpFlags::ACK, TcpFlags::RST] {
        let midstream = engine.trace(
            &StartLocation::node_vrf("i-priv", DEFAULT_VRF),
            tcp_with_flags(
                Ipv4Addr::new(10, 0, 2, 10),
                Ipv4Addr::new(8, 8, 8, 8),
                53_020,
                443,
                flags,
            ),
        );
        assert!(
            midstream
                .iter()
                .all(|t| t.disposition == FlowDisposition::DeniedIn),
            "mid-stream TCP flags {flags:#x} entering nat-1 without session must be DeniedIn: {midstream:?}"
        );
    }
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lv35_aws_nlb_client_ip_preservation_and_self_hairpin_blocking() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-lb", "CidrBlock": "10.10.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-client",  "VpcId": "vpc-lb", "CidrBlock": "10.10.1.0/24" },
            { "SubnetId": "sub-backend", "VpcId": "vpc-lb", "CidrBlock": "10.10.2.0/24" },
            { "SubnetId": "sub-other",   "VpcId": "vpc-lb", "CidrBlock": "10.10.3.0/24" }
        ],
        "SecurityGroups": [
            {
                "GroupId": "sg-backend",
                "VpcId": "vpc-lb",
                "Ingress": [
                    { "IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "CidrIp": "10.10.1.0/24" },
                    { "IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "CidrIp": "10.10.2.0/24" }
                ]
            }
        ],
        "LoadBalancers": [
            {
                "Name": "nlb-single",
                "VpcId": "vpc-lb",
                "Vip": "10.10.2.100",
                "Port": 80,
                "TargetIps": ["10.10.2.10"],
                "TargetPort": 8080,
                "LoadBalancerType": "network",
                "Scheme": "internal"
            },
            {
                "Name": "nlb-multi",
                "VpcId": "vpc-lb",
                "Vip": "10.10.2.101",
                "Port": 80,
                "TargetIps": ["10.10.2.10", "10.10.2.20"],
                "TargetPort": 8080,
                "Type": "network"
            },
            {
                "Name": "alb-default",
                "VpcId": "vpc-lb",
                "Vip": "10.10.2.102",
                "Port": 80,
                "TargetIps": ["10.10.2.10"],
                "TargetPort": 8080,
                "LoadBalancerType": "application"
            },
            {
                "Name": "nlb-snat",
                "VpcId": "vpc-lb",
                "Vip": "10.10.2.103",
                "Port": 80,
                "TargetIps": ["10.10.2.10"],
                "TargetPort": 8080,
                "LoadBalancerType": "network",
                "PreserveClientIp": false
            }
        ],
        "Instances": [
            {
                "InstanceId": "i-client-ok",
                "SubnetId": "sub-client",
                "PrivateIp": "10.10.1.50"
            },
            {
                "InstanceId": "i-client-blocked",
                "SubnetId": "sub-other",
                "PrivateIp": "10.10.3.50"
            },
            {
                "InstanceId": "i-target-1",
                "SubnetId": "sub-backend",
                "PrivateIp": "10.10.2.10",
                "SecurityGroupIds": ["sg-backend"]
            },
            {
                "InstanceId": "i-target-2",
                "SubnetId": "sub-backend",
                "PrivateIp": "10.10.2.20",
                "SecurityGroupIds": ["sg-backend"]
            }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");

    let vpc_dev = snap.device("vpc-lb").expect("vpc-lb");
    let network_vs = &vpc_dev.neutral.virtual_servers().unwrap()["nlb-single"];
    assert_eq!(network_vs.snat, SnatMode::None);
    assert!(network_vs.deny_self_hairpin);

    let app_vs = &vpc_dev.neutral.virtual_servers().unwrap()["alb-default"];
    assert_eq!(app_vs.snat, SnatMode::Automap);
    assert!(!app_vs.deny_self_hairpin);

    let snat_vs = &vpc_dev.neutral.virtual_servers().unwrap()["nlb-snat"];
    assert_eq!(snat_vs.snat, SnatMode::Automap);
    assert!(!snat_vs.deny_self_hairpin);

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. NLB preserves original client IP: permitted client (10.10.1.50) reaches i-target-1.
    let ok_traces = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-client-ok", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 10, 1, 50),
            Ipv4Addr::new(10, 10, 2, 100),
            54_000,
            80,
        ),
    );
    assert_eq!(
        ok_traces[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        ok_traces[0].forward_trace.hops.iter().any(|h| {
            h.steps
                .iter()
                .any(|s| matches!(s, TraceHopStep::LoadBalanced { snat_ip: None, .. }))
        }),
        "NLB must preserve client IP (snat_ip == None): {ok_traces:?}"
    );
    assert!(
        ok_traces[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "NLB bidirectional return must reach i-client-ok: {ok_traces:?}"
    );

    // 2. NLB preserves unauthorized client IP (10.10.3.50), so backend SG denies it!
    //    (Whereas ALB Automap rewrites src_ip to sub-backend GW 10.10.2.1, which sg-backend permits!)
    let blocked_nlb = engine.trace(
        &StartLocation::node_vrf("i-client-blocked", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 10, 3, 50),
            Ipv4Addr::new(10, 10, 2, 100),
            54_001,
            80,
        ),
    );
    assert_eq!(blocked_nlb[0].disposition, FlowDisposition::DeniedIn);

    let allowed_alb = engine.trace(
        &StartLocation::node_vrf("i-client-blocked", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 10, 3, 50),
            Ipv4Addr::new(10, 10, 2, 102),
            54_001,
            80,
        ),
    );
    assert_eq!(allowed_alb[0].disposition, FlowDisposition::Accepted);

    // 3. Self-hairpin through single-target NLB (`10.10.2.10 -> 10.10.2.100`) MUST fail (`DeniedIn`)!
    let self_hairpin = engine.trace(
        &StartLocation::node_vrf("i-target-1", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 10, 2, 10),
            Ipv4Addr::new(10, 10, 2, 100),
            54_002,
            80,
        ),
    );
    assert_eq!(
        self_hairpin[0].disposition,
        FlowDisposition::DeniedIn,
        "AWS NLB self-hairpin flow must fail: {self_hairpin:?}"
    );

    // 4. Multi-target NLB (`["10.10.2.10", "10.10.2.20"]`): i-target-1 -> VIP excludes self (10.10.2.10)
    //    and only delivers to sibling target i-target-2 (10.10.2.20).
    let multi_hairpin = engine.trace(
        &StartLocation::node_vrf("i-target-1", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 10, 2, 10),
            Ipv4Addr::new(10, 10, 2, 101),
            54_003,
            80,
        ),
    );
    assert_eq!(multi_hairpin.len(), 1);
    assert_eq!(multi_hairpin[0].disposition, FlowDisposition::Accepted);
    assert_eq!(
        multi_hairpin[0].hops.last().map(|h| h.node.as_str()),
        Some("i-target-2")
    );

    // 5. NLB with `PreserveClientIp: false` allows hairpinning via SNAT Automap.
    let snat_nlb_hairpin = engine.trace(
        &StartLocation::node_vrf("i-target-1", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 10, 2, 10),
            Ipv4Addr::new(10, 10, 2, 103),
            54_004,
            80,
        ),
    );
    assert_eq!(snat_nlb_hairpin[0].disposition, FlowDisposition::Accepted);

    // 6. Symbolic BDD reachability parity for NLB self-hairpin blocking!
    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);
    let self_src = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 2, 10), 32).expect("prefix"),
    )
    .expect("bdd");
    let vip_dst = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 2, 100), 32).expect("prefix"),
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
            .is_none_or(|b| b.is_false()),
        "symbolic NLB self-hairpin must NOT be Accepted"
    );
    assert!(
        sym_res
            .dispositions()
            .get(&FlowDisposition::DeniedIn)
            .is_some_and(|b| !b.is_false()),
        "symbolic NLB self-hairpin must record DeniedIn"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn lv33_aws_s3_endpoint_allows_only_http_https_and_icmp() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-s3", "CidrBlock": "10.20.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-app", "VpcId": "vpc-s3", "CidrBlock": "10.20.1.0/24" }
        ],
        "VpcEndpoints": [
            {
                "VpcEndpointId": "vpce-s3-gw",
                "VpcId": "vpc-s3",
                "ServiceName": "com.amazonaws.us-east-1.s3",
                "EndpointType": "Gateway",
                "TargetServiceCidrs": ["52.216.0.0/16"]
            },
            {
                "VpcEndpointId": "vpce-s3-if",
                "VpcId": "vpc-s3",
                "SubnetIds": ["sub-app"],
                "ServiceName": "S3",
                "EndpointType": "Interface",
                "PrivateIp": "10.20.1.60"
            },
            {
                "VpcEndpointId": "vpce-sqs-if",
                "VpcId": "vpc-s3",
                "SubnetIds": ["sub-app"],
                "ServiceName": "com.amazonaws.us-east-1.sqs",
                "EndpointType": "Interface",
                "PrivateIp": "10.20.1.61"
            }
        ],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.20.1.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    for s3_dst in [Ipv4Addr::new(52, 216, 0, 1), Ipv4Addr::new(10, 20, 1, 60)] {
        // TCP 80, TCP 443, and ICMP are permitted to S3 endpoints.
        for allowed in [
            tcp_syn(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 55_000, 80),
            tcp_syn(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 55_001, 443),
            icmp_echo(Ipv4Addr::new(10, 20, 1, 10), s3_dst),
        ] {
            let traces = engine.trace(&StartLocation::node_vrf("i-app", DEFAULT_VRF), allowed);
            assert!(
                traces
                    .iter()
                    .any(|t| t.disposition == FlowDisposition::Accepted),
                "S3 endpoint {s3_dst} must permit HTTP/HTTPS/ICMP ({allowed:?}): {traces:?}"
            );
        }

        // TCP 22, TCP 8080, UDP 53, and UDP 443 (QUIC) are denied to S3 endpoints.
        for denied in [
            tcp_syn(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 55_010, 22),
            tcp_syn(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 55_011, 8080),
            // Spoofing src_port = 443 on a new SYN to port 22 must still be denied!
            tcp_syn(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 443, 22),
            udp_flow(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 55_012, 53),
            udp_flow(Ipv4Addr::new(10, 20, 1, 10), s3_dst, 55_013, 443),
        ] {
            let traces = engine.trace(&StartLocation::node_vrf("i-app", DEFAULT_VRF), denied);
            assert!(
                traces
                    .iter()
                    .all(|t| t.disposition == FlowDisposition::DeniedIn),
                "S3 endpoint {s3_dst} must deny non-80/443/ICMP traffic ({denied:?}): {traces:?}"
            );
        }
    }

    // Non-S3 Interface endpoint (SQS) remains unrestricted on other ports unless SG-restricted.
    let sqs_custom = engine.trace(
        &StartLocation::node_vrf("i-app", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 20, 1, 10),
            Ipv4Addr::new(10, 20, 1, 61),
            55_020,
            8080,
        ),
    );
    assert_eq!(sqs_custom[0].disposition, FlowDisposition::Accepted);
}

#[test]
#[allow(clippy::too_many_lines)]
fn lv32_aws_vpn_gateway_endpoint_ip_tcp_filtering_and_transit() {
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-vpn", "CidrBlock": "10.30.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-app", "VpcId": "vpc-vpn", "CidrBlock": "10.30.1.0/24" }
        ],
        "VpnGateways": [{
            "VpnGatewayId": "vgw-sec",
            "AmazonSideAsn": 64512,
            "AttachedVpcIds": ["vpc-vpn"],
            "BgpPeers": [{
                "LocalIp": "169.254.44.1",
                "PeerIp": "169.254.44.2",
                "PeerAsn": 65001,
                "PrefixLen": 30,
                "RemoteDevice": "cgw-1",
                "RemoteInterface": "Tunnel0"
            }]
        }],
        "RouteTables": [{
            "RouteTableId": "rt-vpn",
            "VpcId": "vpc-vpn",
            "SubnetIds": ["sub-app"],
            "Routes": [
                { "DestinationCidrBlock": "10.30.0.0/16",    "GatewayId": "local" },
                { "DestinationCidrBlock": "169.254.44.0/30", "GatewayId": "vgw-sec" }
            ]
        }],
        "Instances": [
            { "InstanceId": "i-app", "SubnetId": "sub-app", "PrivateIp": "10.30.1.10" }
        ]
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
    bgp.router_id = Some(Ipv4Addr::new(169, 254, 44, 2));
    bgp.networks
        .push(IpPrefix::V4("172.16.10.0/24".parse().expect("net")));
    let mut nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(169, 254, 44, 1)));
    nbr.remote_as = Some(64_512);
    bgp.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(169, 254, 44, 1)), nbr);
    cgw.routing.bgp_processes.push(bgp);

    let mut onprem_host = HostEndpoint::new("onprem-host", "eth0")
        .with_ipv4("172.16.10.10/24".parse().expect("host"));
    onprem_host.gateway_ipv4 = Some(Ipv4Addr::new(172, 16, 10, 1));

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
    let vgw_ip = Ipv4Addr::new(169, 254, 44, 1);
    let cgw_ip = Ipv4Addr::new(169, 254, 44, 2);

    // 1. BGP TCP/179 from configured peer IP (169.254.44.2) to VGW endpoint IP is Accepted.
    let bgp_ok = engine.trace(
        &StartLocation::node_vrf("cgw-1", DEFAULT_VRF),
        tcp_syn(cgw_ip, vgw_ip, 56_000, 179),
    );
    assert_eq!(bgp_ok[0].disposition, FlowDisposition::Accepted);

    // 2. ICMP, UDP 500, UDP 4500, and ESP (50) to VGW endpoint IP are Accepted.
    for allowed in [
        icmp_echo(cgw_ip, vgw_ip),
        udp_flow(cgw_ip, vgw_ip, 500, 500),
        udp_flow(cgw_ip, vgw_ip, 4500, 4500),
        ip_proto_flow(cgw_ip, vgw_ip, 50),
    ] {
        let traces = engine.trace(&StartLocation::node_vrf("cgw-1", DEFAULT_VRF), allowed);
        assert_eq!(
            traces[0].disposition,
            FlowDisposition::Accepted,
            "VGW endpoint must permit {allowed:?}: {traces:?}"
        );
    }

    // 3. Other TCP ports from cgw-1 (SSH 22, HTTPS 443) AND TCP/179 from non-peer IP are DeniedIn!
    for denied in [
        tcp_syn(cgw_ip, vgw_ip, 56_001, 22),
        tcp_syn(cgw_ip, vgw_ip, 56_002, 443),
        udp_flow(cgw_ip, vgw_ip, 56_003, 9999),
    ] {
        let traces = engine.trace(&StartLocation::node_vrf("cgw-1", DEFAULT_VRF), denied);
        assert_eq!(
            traces[0].disposition,
            FlowDisposition::DeniedIn,
            "VGW endpoint must deny {denied:?}: {traces:?}"
        );
    }
    let spoofed_bgp = engine.trace(
        &StartLocation::node_vrf("i-app", DEFAULT_VRF),
        tcp_syn(Ipv4Addr::new(10, 30, 1, 10), vgw_ip, 56_004, 179),
    );
    assert_eq!(
        spoofed_bgp[0].disposition,
        FlowDisposition::DeniedIn,
        "TCP/179 from non-peer IP must be DeniedIn at VGW: {spoofed_bgp:?}"
    );

    // 4. Transit traffic between VPC and customer prefixes on arbitrary TCP/UDP ports succeeds!
    let vpc_to_onprem = engine.trace(
        &StartLocation::node_vrf("i-app", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 30, 1, 10),
            Ipv4Addr::new(172, 16, 10, 10),
            56_010,
            5432,
        ),
    );
    assert_eq!(vpc_to_onprem[0].disposition, FlowDisposition::Accepted);

    let onprem_to_vpc = engine.trace(
        &StartLocation::node_vrf("onprem-host", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(172, 16, 10, 10),
            Ipv4Addr::new(10, 30, 1, 10),
            56_011,
            22,
        ),
    );
    assert_eq!(onprem_to_vpc[0].disposition, FlowDisposition::Accepted);
}

#[test]
#[allow(clippy::too_many_lines)]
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
            {
                "GroupId": "sg-mgmt",
                "VpcId": "vpc-eni",
                "Ingress": [
                    { "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "10.40.99.0/24" }
                ],
                "Egress": [
                    { "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "10.40.3.0/24" }
                ]
            },
            {
                "GroupId": "sg-data",
                "VpcId": "vpc-eni",
                "Ingress": [
                    { "IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "CidrIp": "10.40.3.0/24" }
                ],
                "Egress": [
                    { "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "CidrIp": "10.40.3.0/24" }
                ]
            },
            {
                "GroupId": "sg-inbound-only",
                "VpcId": "vpc-eni",
                "Ingress": [
                    { "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "CidrIp": "10.40.1.0/24" }
                ],
                "Egress": []
            }
        ],
        "Instances": [
            {
                "InstanceId": "i-dual",
                "NetworkInterfaces": [
                    {
                        "NetworkInterfaceId": "eni-mgmt",
                        "SubnetId": "sub-mgmt",
                        "PrivateIp": "10.40.1.10",
                        "DeviceIndex": 0,
                        "SecurityGroupIds": ["sg-mgmt"]
                    },
                    {
                        "NetworkInterfaceId": "eni-data",
                        "SubnetId": "sub-data",
                        "PrivateIp": "10.40.2.10",
                        "DeviceIndex": 1,
                        "SecurityGroupIds": ["sg-data"]
                    }
                ]
            },
            {
                "InstanceId": "i-db",
                "SubnetId": "sub-peers",
                "PrivateIp": "10.40.3.10"
            },
            {
                "InstanceId": "i-admin",
                "SubnetId": "sub-admin",
                "PrivateIp": "10.40.99.10"
            },
            {
                "InstanceId": "i-locked",
                "SubnetId": "sub-peers",
                "PrivateIp": "10.40.3.20",
                "SecurityGroupIds": ["sg-inbound-only"]
            }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Outbound from eth0 (10.40.1.10 -> sg-mgmt): TCP 443 permitted (with stateful return), TCP 5432 denied!
    let eth0_https = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-dual", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 1, 10),
            Ipv4Addr::new(10, 40, 3, 10),
            57_000,
            443,
        ),
    );
    assert_eq!(
        eth0_https[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        eth0_https[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "eth0 outbound HTTPS stateful return must be Accepted: {eth0_https:?}"
    );

    let eth0_pg = engine.trace(
        &StartLocation::node_vrf("i-dual", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 1, 10),
            Ipv4Addr::new(10, 40, 3, 10),
            57_001,
            5432,
        ),
    );
    assert_eq!(
        eth0_pg[0].disposition,
        FlowDisposition::DeniedOut,
        "eth0 (sg-mgmt) must deny TCP 5432 even though eth1 (sg-data) allows it: {eth0_pg:?}"
    );

    // 2. Outbound from eth1 (10.40.2.10 -> sg-data via source routing): TCP 5432 permitted, TCP 443 denied!
    let eth1_pg = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-dual", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 2, 10),
            Ipv4Addr::new(10, 40, 3, 10),
            57_002,
            5432,
        ),
    );
    assert_eq!(
        eth1_pg[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        eth1_pg[0].forward_trace.hops[0].steps.iter().any(|s| {
            matches!(
                s,
                TraceHopStep::Routed {
                    action: FibAction::Forward { egress_iface, .. },
                    ..
                } if egress_iface == "eth1"
            )
        }),
        "10.40.2.10 source must egress eth1"
    );
    assert!(
        eth1_pg[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "eth1 outbound Postgres stateful return must be Accepted: {eth1_pg:?}"
    );

    let eth1_https = engine.trace(
        &StartLocation::node_vrf("i-dual", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 2, 10),
            Ipv4Addr::new(10, 40, 3, 10),
            57_003,
            443,
        ),
    );
    assert_eq!(
        eth1_https[0].disposition,
        FlowDisposition::DeniedOut,
        "eth1 (sg-data) must deny TCP 443 even though eth0 (sg-mgmt) allows it: {eth1_https:?}"
    );

    // 3. Inbound per-ENI SG enforcement: SSH to eth0 Accepted, SSH to eth1 DeniedIn;
    //    8443 to eth1 Accepted, 8443 to eth0 DeniedIn!
    let ssh_to_eth0 = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-admin", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 99, 10),
            Ipv4Addr::new(10, 40, 1, 10),
            57_010,
            22,
        ),
    );
    assert_eq!(
        ssh_to_eth0[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        ssh_to_eth0[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    let ssh_to_eth1 = engine.trace(
        &StartLocation::node_vrf("i-admin", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 99, 10),
            Ipv4Addr::new(10, 40, 2, 10),
            57_011,
            22,
        ),
    );
    assert_eq!(ssh_to_eth1[0].disposition, FlowDisposition::DeniedIn);

    let app_to_eth1 = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-db", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 3, 10),
            Ipv4Addr::new(10, 40, 2, 10),
            57_012,
            8443,
        ),
    );
    assert_eq!(
        app_to_eth1[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        app_to_eth1[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    let app_to_eth0 = engine.trace(
        &StartLocation::node_vrf("i-db", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 3, 10),
            Ipv4Addr::new(10, 40, 1, 10),
            57_013,
            8443,
        ),
    );
    assert_eq!(app_to_eth0[0].disposition, FlowDisposition::DeniedIn);

    // 4. Explicit `"Egress": []` on i-locked blocks outbound initiation while allowing inbound replies.
    let locked_out = engine.trace(
        &StartLocation::node_vrf("i-locked", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 40, 3, 20),
            Ipv4Addr::new(10, 40, 1, 10),
            57_020,
            80,
        ),
    );
    assert_eq!(locked_out[0].disposition, FlowDisposition::DeniedOut);
}

#[test]
#[allow(clippy::too_many_lines)]
fn lv28_aws_multi_account_shared_vpc_merging_and_reachability() {
    let multi_account_json = r#"{
        "Accounts": [
            {
                "AccountId": "111111111111",
                "Vpcs": [
                    {
                        "VpcId": "vpc-shared",
                        "CidrBlock": "10.80.0.0/16",
                        "CidrBlockAssociationSet": [
                            { "CidrBlock": "10.80.0.0/16" },
                            { "CidrBlock": "100.80.0.0/16" }
                        ]
                    }
                ],
                "Subnets": [
                    { "SubnetId": "sub-pub",      "VpcId": "vpc-shared", "CidrBlock": "10.80.0.0/24" },
                    { "SubnetId": "sub-shared-a", "VpcId": "vpc-shared", "CidrBlock": "10.80.1.0/24" },
                    { "SubnetId": "sub-shared-b", "VpcId": "vpc-shared", "CidrBlock": "100.80.1.0/24" }
                ],
                "InternetGateways": [
                    { "InternetGatewayId": "igw-shared", "VpcIds": ["vpc-shared"] }
                ],
                "NatGateways": [
                    {
                        "NatGatewayId": "nat-shared",
                        "SubnetId": "sub-pub",
                        "PublicIp": "198.51.100.88",
                        "PrivateIp": "10.80.0.5"
                    }
                ],
                "RouteTables": [
                    {
                        "RouteTableId": "rt-pub",
                        "VpcId": "vpc-shared",
                        "SubnetIds": ["sub-pub"],
                        "Routes": [
                            { "DestinationCidrBlock": "10.80.0.0/16",  "GatewayId": "local" },
                            { "DestinationCidrBlock": "100.80.0.0/16", "GatewayId": "local" },
                            { "DestinationCidrBlock": "0.0.0.0/0",     "GatewayId": "igw-shared" }
                        ]
                    },
                    {
                        "RouteTableId": "rt-priv",
                        "VpcId": "vpc-shared",
                        "SubnetIds": ["sub-shared-a", "sub-shared-b"],
                        "Routes": [
                            { "DestinationCidrBlock": "10.80.0.0/16",  "GatewayId": "local" },
                            { "DestinationCidrBlock": "100.80.0.0/16", "GatewayId": "local" },
                            { "DestinationCidrBlock": "0.0.0.0/0",     "NatGatewayId": "nat-shared" }
                        ]
                    }
                ],
                "SecurityGroups": [
                    {
                        "GroupId": "sg-owner-client",
                        "VpcId": "vpc-shared",
                        "Ingress": []
                    }
                ],
                "Instances": [
                    {
                        "InstanceId": "i-owner",
                        "SubnetId": "sub-shared-a",
                        "PrivateIp": "10.80.1.10",
                        "SecurityGroupIds": ["sg-owner-client"]
                    },
                    {
                        "InstanceId": "i-untrusted",
                        "SubnetId": "sub-shared-a",
                        "PrivateIp": "10.80.1.99"
                    }
                ]
            },
            {
                "AccountId": "222222222222",
                "Vpcs": [
                    { "VpcId": "vpc-shared", "CidrBlock": "10.80.0.0/16" }
                ],
                "Subnets": [
                    { "SubnetId": "sub-shared-a", "VpcId": "vpc-shared", "CidrBlock": "10.80.1.0/24" },
                    { "SubnetId": "sub-shared-b", "VpcId": "vpc-shared", "CidrBlock": "100.80.1.0/24" }
                ],
                "SecurityGroups": [
                    {
                        "GroupId": "sg-participant-svc",
                        "VpcId": "vpc-shared",
                        "Ingress": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 9000,
                                "ToPort": 9000,
                                "SourceSecurityGroupId": "sg-owner-client"
                            }
                        ]
                    }
                ],
                "Instances": [
                    {
                        "InstanceId": "i-participant",
                        "SubnetId": "sub-shared-b",
                        "PrivateIp": "100.80.1.20",
                        "SecurityGroupIds": ["sg-participant-svc"]
                    }
                ]
            }
        ]
    }"#;

    let parsed = parse_aws_snapshot_json(multi_account_json).expect("parse multi-account json");
    assert_eq!(parsed.accounts.len(), 2);
    let merged = parsed.merged();
    assert_eq!(
        merged.vpcs.len(),
        1,
        "shared VPC must deduplicate to 1 entry"
    );
    assert_eq!(
        merged.subnets.len(),
        3,
        "shared subnets must deduplicate across owner and participant accounts"
    );
    assert_eq!(merged.instances.len(), 3);

    // Also test programmatic `AwsSnapshot::merge` idempotence.
    let mut manual_merged = parsed.accounts[0].snapshot.clone();
    manual_merged.merge(parsed.accounts[1].snapshot.clone());
    assert_eq!(manual_merged.vpcs.len(), 1);
    assert_eq!(manual_merged.subnets.len(), 3);

    let mut snap = NetworkSnapshot::new();
    lower_aws_into_snapshot(&mut snap, &parsed);
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // 1. Owner instance (`sg-owner-client`) reaches Participant instance (`sg-participant-svc`) on TCP 9000
    //    across shared VPC subnets and cross-account SG reference!
    let cross_acct_ok = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-owner", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 80, 1, 10),
            Ipv4Addr::new(100, 80, 1, 20),
            58_000,
            9000,
        ),
    );
    assert_eq!(
        cross_acct_ok[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        cross_acct_ok[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    // 2. Untrusted instance (not in `sg-owner-client`) is denied by `sg-participant-svc`.
    let cross_acct_denied = engine.trace(
        &StartLocation::node_vrf("i-untrusted", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(10, 80, 1, 99),
            Ipv4Addr::new(100, 80, 1, 20),
            58_001,
            9000,
        ),
    );
    assert_eq!(cross_acct_denied[0].disposition, FlowDisposition::DeniedIn);

    // 3. Participant instance in shared secondary-CIDR subnet uses Owner's NAT Gateway + IGW for internet egress!
    let participant_egress = engine.trace_bidirectional(
        &StartLocation::node_vrf("i-participant", DEFAULT_VRF),
        tcp_syn(
            Ipv4Addr::new(100, 80, 1, 20),
            Ipv4Addr::new(8, 8, 4, 4),
            58_002,
            443,
        ),
    );
    assert_eq!(
        participant_egress[0].forward_trace.disposition,
        FlowDisposition::ExitsNetwork
    );
    assert!(
        participant_egress[0]
            .forward_trace
            .hops
            .iter()
            .any(|h| h.node == "nat-shared")
    );
    assert!(
        participant_egress[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "participant return flow via owner NAT gateway must reach i-participant: {participant_egress:?}"
    );
}
