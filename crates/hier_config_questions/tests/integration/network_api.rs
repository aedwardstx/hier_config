//! Integration tests for the ergonomic Rust [`Network`], [`Packet`], and
//! [`StagedNetwork`] API.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::TcpFlags;
use hier_config_ir::{AclAction, LoweringMode};
use hier_config_questions::{HeaderConstraint, Network, Packet};

fn sample_configs() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "r1",
            "\
hostname r1
interface Loopback0
 ip address 10.10.1.1 255.255.255.255
 no shutdown
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.252
 no shutdown
router bgp 65001
 neighbor 10.10.0.2 remote-as 65002
 network 10.10.1.0 mask 255.255.255.0
",
        ),
        (
            "r2",
            "\
hostname r2
interface Loopback0
 ip address 10.10.2.1 255.255.255.255
 no shutdown
interface GigabitEthernet0/0
 ip address 10.10.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.2.1 255.255.255.0
 no shutdown
router bgp 65002
 neighbor 10.10.0.1 remote-as 65001
 network 10.10.2.0 mask 255.255.255.0
",
        ),
        (
            "fw1",
            "\
hostname fw1
ip access-list extended EDGE_IN
 permit ip any any
 deny tcp any any eq 23
ip access-list extended UNUSED_ACL
 permit ip 10.99.0.0 0.0.0.255 any
interface GigabitEthernet0/0
 ip address 10.10.2.2 255.255.255.0
 ip access-group EDGE_IN in
 no shutdown
",
        ),
        (
            "isolated-b",
            "\
hostname isolated-b
interface GigabitEthernet0/0
 ip address 10.200.0.1 255.255.255.252
 no shutdown
",
        ),
    ]
}

#[test]
fn network_namespaces_packet_builders_and_lazy_hydration() {
    let mut net =
        Network::from_configs(sample_configs()).with_lowering_mode(LoweringMode::ActiveOnly);

    assert_eq!(net.stats().hydrated_devices, 0);
    assert_eq!(net.device_names().len(), 4);

    // Security namespace (Tier 0): hydrates ONLY fw1
    let shadowed = net
        .security()
        .shadowed_rules(&["fw1".to_string()])
        .expect("shadowed_rules");
    assert!(!shadowed.rows().is_empty());
    assert!(net.is_hydrated("fw1"));
    assert!(!net.is_hydrated("isolated-b"));
    assert_eq!(net.stats().hydrated_devices, 1);

    let tcp_pkt = Packet::tcp(
        IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 10, 2, 10)),
        443,
    )
    .with_src_port(50_000)
    .with_tcp_flags(TcpFlags::NONE);
    let _ = net
        .security()
        .test_filter(&["fw1".to_string()], Some("EDGE_IN"), tcp_pkt)
        .expect("test_filter");
    let _ = net
        .security()
        .search_filters(
            &["fw1".to_string()],
            Some("EDGE_IN"),
            AclAction::Permit,
            HeaderConstraint::ipv4(),
        )
        .expect("search_filters");

    // Hygiene namespace (Tier 0)
    let unused = net
        .hygiene()
        .unused_structures(&["fw1".to_string()])
        .expect("unused");
    assert!(!unused.rows().is_empty());
    let _ = net
        .hygiene()
        .defined_structures(&["fw1".to_string()])
        .expect("defined");
    let _ = net
        .hygiene()
        .undefined_references(&["fw1".to_string()])
        .expect("undefined");

    // Routing & Topology namespaces (Tier 1): isolated-b stays unhydrated!
    let bgp = net
        .routing()
        .bgp_sessions(&["r1".to_string()])
        .expect("bgp_sessions");
    assert!(!bgp.rows().is_empty());
    let l3 = net
        .topology()
        .layer3_edges(&["r1".to_string()])
        .expect("layer3_edges");
    assert!(!l3.rows().is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // Top-level trace & policy_path (Tier 2): isolated-b still unhydrated!
    let trace = net.trace("r1", tcp_pkt).expect("trace");
    assert!(!trace.rows().is_empty());
    let pp = net.policy_path("r1", tcp_pkt).expect("policy_path");
    assert!(!pp.forward_paths.is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // UDP & ICMP packet helpers
    let udp_pkt = Packet::udp(
        IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 10, 2, 10)),
        53,
    );
    assert_eq!(udp_pkt.into_flow().ip_protocol, 17);
    let icmp_pkt = Packet::icmp(
        IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 10, 2, 10)),
    );
    assert_eq!(icmp_pkt.into_flow().ip_protocol, 1);

    // Tier 3 preload & fleet checks
    let _ = net.routing().routes(&[]).expect("routes");
    let _ = net.routing().loops().expect("loops");
    let _ = net.topology().site_symmetry().expect("site_symmetry");
    assert!(net.is_hydrated("isolated-b"));
}

#[test]
fn staged_network_computes_differential_reachability_and_remediations() {
    let mut net = Network::from_configs(sample_configs());

    let updated_fw1 = "\
hostname fw1
ip access-list extended EDGE_IN
 permit tcp any any eq 443
 deny ip any any
interface GigabitEthernet0/0
 ip address 10.10.2.2 255.255.255.0
 ip access-group EDGE_IN in
 no shutdown
";

    let mut staged = net
        .stage([("fw1", updated_fw1)])
        .expect("stage fw1 override");

    // Verify candidate ACL no longer has shadowed rules
    let shadowed = staged
        .candidate_mut()
        .security()
        .shadowed_rules(&["fw1".to_string()])
        .expect("candidate shadowed");
    assert!(shadowed.rows().is_empty());

    // Differential reachability runs cleanly against baseline
    let _diff = staged
        .diff_reachability(HeaderConstraint::ipv4())
        .expect("diff_reachability");

    // Closed-loop WorkflowRemediation generates minimal vendor CLI + rollback
    let plans = staged.remediations().expect("remediations");
    assert_eq!(plans.len(), 1);
    let fw_plan = plans.get("fw1").expect("fw1 remediation");
    let rem_lines = fw_plan
        .remediation_config()
        .expect("remediation")
        .dump_simple(false);
    assert!(
        rem_lines
            .iter()
            .any(|line| line.contains("no ip access-list extended UNUSED_ACL")),
        "expected remediation to remove UNUSED_ACL, got: {rem_lines:?}"
    );
}
