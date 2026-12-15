//! End-to-end AWS parity tests against upstream Batfish `tests/aws/` golden
//! reference artifacts (`topology-example-aws.ref`, `init-example-aws.ref`,
//! `vimodel-example-aws.ref`).
//!
//! Note: `tests/aws/commands` references `networks/hybrid-cloud-aws`, which is
//! outside the sparse-checkout of `.cache/batfish-corpus`. This suite therefore
//! constructs a faithful inline `AwsSnapshot` fixture whose VPCs, subnets,
//! CIDRs, Internet Gateways, route tables, and host endpoints match the exact
//! upstream `vimodel-example-aws.ref` and asserts 1-to-1 topology and
//! forwarding parity against the parsed `tests/aws/topology-example-aws.ref`
//! golden file whenever `BATFISH_CORPUS_DIR` (or `.cache/batfish-corpus`) is
//! present on disk (skipping corpus-backed tests gracefully when absent).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use hier_config_cloud::load_aws_json_into_snapshot;
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, RouteProtocol, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

/// Faithful AWS JSON fixture mirroring `basic-example-aws` (`us-west-2`) from
/// upstream Batfish `tests/aws/topology-example-aws.ref` and
/// `tests/aws/vimodel-example-aws.ref`.
const EXAMPLE_AWS_FIXTURE_JSON: &str = r#"{
  "Vpcs": [
    { "VpcId": "vpc-815775e7", "CidrBlock": "10.100.0.0/16" },
    { "VpcId": "vpc-925131f4", "CidrBlock": "10.0.0.0/16" },
    { "VpcId": "vpc-b390fad5", "CidrBlock": "192.168.0.0/16" },
    { "VpcId": "vpc-f8fad69d", "CidrBlock": "172.31.0.0/16" }
  ],
  "Subnets": [
    { "SubnetId": "subnet-62f14104", "VpcId": "vpc-925131f4", "CidrBlock": "10.0.0.0/24" },
    { "SubnetId": "subnet-8d0cbdeb", "VpcId": "vpc-925131f4", "CidrBlock": "10.0.1.0/24" },
    { "SubnetId": "subnet-1641fa70", "VpcId": "vpc-b390fad5", "CidrBlock": "192.168.1.0/24" },
    { "SubnetId": "subnet-7044ff16", "VpcId": "vpc-b390fad5", "CidrBlock": "192.168.2.0/28" },
    { "SubnetId": "subnet-073b8061", "VpcId": "vpc-b390fad5", "CidrBlock": "192.168.2.16/28" },
    { "SubnetId": "subnet-30398256", "VpcId": "vpc-b390fad5", "CidrBlock": "192.168.2.32/28" },
    { "SubnetId": "subnet-f73a8191", "VpcId": "vpc-b390fad5", "CidrBlock": "192.168.2.48/28" },
    { "SubnetId": "subnet-1f315846", "VpcId": "vpc-f8fad69d", "CidrBlock": "172.31.0.0/20" },
    { "SubnetId": "subnet-d9cafabc", "VpcId": "vpc-f8fad69d", "CidrBlock": "172.31.16.0/20" },
    { "SubnetId": "subnet-9c8adceb", "VpcId": "vpc-f8fad69d", "CidrBlock": "172.31.32.0/20" }
  ],
  "InternetGateways": [
    { "InternetGatewayId": "igw-fac5839d", "VpcIds": ["vpc-925131f4"] },
    { "InternetGatewayId": "igw-9b93ddfc", "VpcIds": ["vpc-b390fad5"] },
    { "InternetGatewayId": "igw-068fee63", "VpcIds": ["vpc-f8fad69d"] }
  ],
  "RouteTables": [
    {
      "RouteTableId": "rtb-925131f4",
      "VpcId": "vpc-925131f4",
      "SubnetIds": ["subnet-62f14104", "subnet-8d0cbdeb"],
      "Routes": [
        { "DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local" },
        { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-fac5839d" }
      ]
    },
    {
      "RouteTableId": "rtb-b390fad5",
      "VpcId": "vpc-b390fad5",
      "SubnetIds": [
        "subnet-1641fa70",
        "subnet-7044ff16",
        "subnet-073b8061",
        "subnet-30398256",
        "subnet-f73a8191"
      ],
      "Routes": [
        { "DestinationCidrBlock": "192.168.0.0/16", "GatewayId": "local" },
        { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-9b93ddfc" }
      ]
    },
    {
      "RouteTableId": "rtb-f8fad69d",
      "VpcId": "vpc-f8fad69d",
      "SubnetIds": ["subnet-1f315846", "subnet-d9cafabc", "subnet-9c8adceb"],
      "Routes": [
        { "DestinationCidrBlock": "172.31.0.0/16", "GatewayId": "local" },
        { "DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-068fee63" }
      ]
    }
  ],
  "Instances": [
    {
      "InstanceId": "0-vpc-es-domain-uiqo2tedr5ttdqrhdzcu5upaee.us-west-2.es.amazonaws.com",
      "SubnetId": "subnet-1641fa70",
      "PrivateIp": "192.168.1.2"
    },
    {
      "InstanceId": "test-rds",
      "SubnetId": "subnet-1641fa70",
      "PrivateIp": "192.168.1.3"
    },
    {
      "InstanceId": "1-vpc-es-domain-uiqo2tedr5ttdqrhdzcu5upaee.us-west-2.es.amazonaws.com",
      "SubnetId": "subnet-7044ff16",
      "PrivateIp": "192.168.2.2"
    }
  ]
}"#;

fn is_readable_aws_corpus(root: &Path) -> bool {
    fs::read_dir(root.join("tests/aws")).is_ok()
}

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let p = PathBuf::from(env_path);
        return is_readable_aws_corpus(&p).then_some(p);
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if is_readable_aws_corpus(&direct) {
        return Some(direct);
    }
    let dot_git = workspace_root.join(".git");
    if dot_git.is_file()
        && let Ok(content) = fs::read_to_string(&dot_git)
        && let Some(gitdir) = content.trim().strip_prefix("gitdir:").map(str::trim)
    {
        let gitdir_path = PathBuf::from(gitdir);
        if let Some(main_repo) = gitdir_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let candidate = main_repo.join(".cache/batfish-corpus");
            if is_readable_aws_corpus(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn build_example_aws_snapshot() -> (NetworkSnapshot, Dataplane) {
    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, EXAMPLE_AWS_FIXTURE_JSON)
        .expect("load example-aws JSON into NetworkSnapshot");
    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        dp.report().converged,
        "example-aws dataplane did not converge: {:?}",
        dp.report()
    );
    (snap, dp)
}

fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

fn has_rib_route_with_protocol(
    dp: &Dataplane,
    node: &str,
    prefix_str: &str,
    proto: RouteProtocol,
) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, DEFAULT_VRF)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| routes.iter().any(|r| r.protocol == proto))
}

struct GoldenAwsTopology {
    vpc_subnets: BTreeMap<String, BTreeSet<String>>,
    subnet_hosts: BTreeMap<String, BTreeSet<String>>,
    igws: BTreeSet<String>,
    hosts: BTreeSet<String>,
    vpc_igw_pairs: BTreeSet<(String, String)>,
}

fn extract_golden_topology(golden: &Value) -> GoldenAwsTopology {
    let aggregates = golden
        .get("aggregates")
        .and_then(Value::as_array)
        .expect("aggregates array");
    let mut vpc_subnets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut subnet_hosts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for agg in aggregates {
        let agg_type = agg.get("type").and_then(Value::as_str).unwrap_or("");
        let name = agg.get("name").and_then(Value::as_str).unwrap_or("");
        let contents = agg
            .get("contents")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);

        if agg_type == "VNET" {
            let entry = vpc_subnets.entry(name.to_string()).or_default();
            for item in contents {
                if let Some(sub) = item
                    .as_str()
                    .and_then(|s| s.strip_prefix("aggregate-subnet-"))
                {
                    entry.insert(format!("subnet-{sub}"));
                }
            }
        } else if agg_type == "SUBNET" {
            let entry = subnet_hosts.entry(name.to_string()).or_default();
            let self_node = format!("node-{name}");
            for item in contents {
                if let Some(s) = item.as_str()
                    && s != self_node
                    && let Some(host) = s.strip_prefix("node-")
                {
                    entry.insert(host.to_string());
                }
            }
        }
    }

    let nodes = golden
        .get("nodes")
        .and_then(Value::as_array)
        .expect("nodes array");
    let igws = nodes
        .iter()
        .filter_map(|n| n.get("name").and_then(Value::as_str))
        .filter(|name| name.starts_with("igw-"))
        .map(ToOwned::to_owned)
        .collect();
    let hosts = nodes
        .iter()
        .filter(|n| n.get("type").and_then(Value::as_str) == Some("HOST"))
        .filter_map(|n| n.get("name").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .collect();

    let links = golden
        .get("links")
        .and_then(Value::as_array)
        .expect("links array");
    let mut vpc_igw_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for link in links {
        if let (Some(src), Some(dst)) = (
            link.get("srcId").and_then(Value::as_str),
            link.get("dstId").and_then(Value::as_str),
        ) && let Some(rest) = src.strip_prefix("interface-node-")
            && rest.starts_with("vpc-")
            && dst.starts_with("interface-node-igw-")
        {
            let parts: Vec<&str> = rest.split('-').collect();
            if parts.len() >= 4 {
                vpc_igw_pairs.insert((
                    format!("{}-{}", parts[0], parts[1]),
                    format!("{}-{}", parts[2], parts[3]),
                ));
            }
        }
    }

    GoldenAwsTopology {
        vpc_subnets,
        subnet_hosts,
        igws,
        hosts,
        vpc_igw_pairs,
    }
}

fn assert_vpc_and_igw_parity(snap: &NetworkSnapshot, dp: &Dataplane, expected: &GoldenAwsTopology) {
    for (vpc_id, subnets) in &expected.vpc_subnets {
        let dev = snap
            .devices()
            .get(vpc_id)
            .unwrap_or_else(|| panic!("missing VPC device '{vpc_id}' in lowered snapshot"));
        for sub_id in subnets {
            assert!(
                dev.model.interfaces.contains_key(sub_id),
                "VPC '{vpc_id}' missing subnet SVI interface '{sub_id}'"
            );
        }
    }

    for igw_id in &expected.igws {
        assert!(
            snap.devices().contains_key(igw_id),
            "missing IGW device '{igw_id}' in lowered snapshot"
        );
    }

    for (vpc_id, igw_id) in &expected.vpc_igw_pairs {
        let vpc_dev = snap.devices().get(vpc_id).expect("vpc present");
        let igw_dev = snap.devices().get(igw_id).expect("igw present");
        assert!(vpc_dev.model.interfaces.contains_key(igw_id));
        assert!(igw_dev.model.interfaces.contains_key(vpc_id));
        assert!(
            has_rib_route_with_protocol(dp, vpc_id, "0.0.0.0/0", RouteProtocol::Static),
            "VPC '{vpc_id}' must install default route 0.0.0.0/0 -> '{igw_id}'"
        );
    }
}

fn assert_host_wiring_parity(snap: &NetworkSnapshot, expected: &GoldenAwsTopology) {
    let l1 = snap.raw_layer1().expect("AWS lowering populates Layer 1");
    for host_name in &expected.hosts {
        assert!(
            snap.hosts().contains_key(host_name),
            "missing AWS host endpoint '{host_name}' in lowered snapshot"
        );
    }
    for (sub_id, hosts) in &expected.subnet_hosts {
        for host_name in hosts {
            let wired = l1.edges().iter().any(|e| {
                (e.node1.node == *host_name && e.node2.interface == *sub_id)
                    || (e.node2.node == *host_name && e.node1.interface == *sub_id)
            });
            assert!(
                wired,
                "host '{host_name}' must be wired to subnet '{sub_id}' in Layer 1 topology"
            );
        }
    }
}

#[test]
fn test_aws_topology_parity_against_batfish_golden_ref() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping test_aws_topology_parity_against_batfish_golden_ref: corpus not found");
        return;
    };

    let topo_ref_path = corpus.join("tests/aws/topology-example-aws.ref");
    assert!(
        topo_ref_path.is_file(),
        "expected golden AWS topology ref at {}",
        topo_ref_path.display()
    );
    let golden_raw =
        fs::read_to_string(&topo_ref_path).expect("read tests/aws/topology-example-aws.ref");
    let golden_json: Value =
        serde_json::from_str(&golden_raw).expect("parse tests/aws/topology-example-aws.ref");
    assert_eq!(
        golden_json.get("testrigName").and_then(Value::as_str),
        Some("basic-example-aws")
    );

    let expected = extract_golden_topology(&golden_json);
    assert_eq!(expected.vpc_subnets.len(), 4, "golden ref has 4 VPCs");
    assert_eq!(expected.igws.len(), 3, "golden ref has 3 IGWs");
    assert_eq!(expected.hosts.len(), 3, "golden ref has 3 AWS host nodes");
    assert_eq!(
        expected.vpc_igw_pairs.len(),
        3,
        "golden ref has 3 VPC <-> IGW links"
    );

    let (snap, dp) = build_example_aws_snapshot();
    assert_vpc_and_igw_parity(&snap, &dp, &expected);
    assert_host_wiring_parity(&snap, &expected);
}

#[test]
fn test_aws_init_ref_inventory_parity() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping test_aws_init_ref_inventory_parity: corpus not found");
        return;
    };

    let init_ref_path = corpus.join("tests/aws/init-example-aws.ref");
    assert!(
        init_ref_path.is_file(),
        "expected golden AWS init ref at {}",
        init_ref_path.display()
    );
    let raw = fs::read_to_string(&init_ref_path).expect("read init-example-aws.ref");
    let elements: Value = serde_json::from_str(&raw).expect("parse init-example-aws.ref");
    let aws_files = elements[0]
        .get("fileMap")
        .and_then(|m| m.get("aws_configs"))
        .and_then(Value::as_array)
        .expect("aws_configs fileMap array");

    let file_names: BTreeSet<&str> = aws_files.iter().filter_map(Value::as_str).collect();
    for required in [
        "aws_configs/us-west-2/Vpcs.json",
        "aws_configs/us-west-2/Subnets.json",
        "aws_configs/us-west-2/RouteTables.json",
        "aws_configs/us-west-2/InternetGateways.json",
        "aws_configs/us-west-2/NatGateways.json",
        "aws_configs/us-west-2/NetworkAcls.json",
        "aws_configs/us-west-2/SecurityGroups.json",
        "aws_configs/us-west-2/VpcPeeringConnections.json",
    ] {
        assert!(
            file_names.contains(required),
            "expected '{required}' in tests/aws/init-example-aws.ref fileMap"
        );
    }
}

#[test]
fn test_aws_example_dataplane_forwarding_and_reachability() {
    let (_snap, dp) = build_example_aws_snapshot();
    let engine = TracerouteEngine::new(&dp);

    // 1. Inter-subnet reachability inside vpc-b390fad5:
    //    test-rds (192.168.1.3 in subnet-1641fa70) -> ES node 1 (192.168.2.2 in subnet-7044ff16).
    let inter_subnet = engine.trace(
        &StartLocation::NodeVrf {
            node: "test-rds".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        icmp_flow(Ipv4Addr::new(192, 168, 1, 3), Ipv4Addr::new(192, 168, 2, 2)),
    );
    assert!(
        inter_subnet
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "inter-subnet trace test-rds -> ES node 1 must be Accepted, got: {inter_subnet:?}"
    );
    assert!(
        inter_subnet
            .iter()
            .any(|t| t.hops.iter().any(|h| h.node == "vpc-b390fad5")),
        "inter-subnet trace must traverse vpc-b390fad5, got: {inter_subnet:?}"
    );

    // 2. Internet egress from test-rds -> 8.8.8.8 must route through vpc-b390fad5 to igw-9b93ddfc.
    let egress = engine.trace(
        &StartLocation::NodeVrf {
            node: "test-rds".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        icmp_flow(Ipv4Addr::new(192, 168, 1, 3), Ipv4Addr::new(8, 8, 8, 8)),
    );
    assert!(
        egress
            .iter()
            .any(|t| t.hops.iter().any(|h| h.node == "igw-9b93ddfc")),
        "internet egress from test-rds must reach igw-9b93ddfc, got: {egress:?}"
    );

    // 3. Connected subnet routes are installed on every VPC.
    assert!(has_rib_route_with_protocol(
        &dp,
        "vpc-925131f4",
        "10.0.0.0/24",
        RouteProtocol::Connected
    ));
    assert!(has_rib_route_with_protocol(
        &dp,
        "vpc-925131f4",
        "10.0.1.0/24",
        RouteProtocol::Connected
    ));
    assert!(has_rib_route_with_protocol(
        &dp,
        "vpc-f8fad69d",
        "172.31.0.0/20",
        RouteProtocol::Connected
    ));
    assert!(has_rib_route_with_protocol(
        &dp,
        "vpc-f8fad69d",
        "172.31.16.0/20",
        RouteProtocol::Connected
    ));
    assert!(has_rib_route_with_protocol(
        &dp,
        "vpc-f8fad69d",
        "172.31.32.0/20",
        RouteProtocol::Connected
    ));
}
