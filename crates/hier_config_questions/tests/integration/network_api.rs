use std::net::IpAddr;
use std::sync::Arc;

use hier_config_questions::{
    AnswerValue, Network, NetworkAuditSuite, NodeSelector, Packet, Traffic,
};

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
            "fw-01",
            "\
hostname fw-01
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
fn network_shared_ref_globs_device_handle_and_lazy_hydration() {
    let net = Arc::new(Network::from_configs(sample_configs()));
    assert_eq!(net.stats().total_devices, 4);
    assert_eq!(net.stats().hydrated_devices, 0);

    // Tier 0 security + hygiene with glob selector ("fw-*") — zero &mut needed!
    let shadows = net.security().shadowed_rules("fw-*").expect("shadowed");
    assert_eq!(shadows.rows().len(), 1);
    assert!(net.is_hydrated("fw-01"));
    assert!(!net.is_hydrated("isolated-b"));

    let unused = net.hygiene().unused_structures("fw-01").expect("unused");
    assert!(!unused.rows().is_empty());

    // DeviceHandle bridges single-device HConfig & unknowns without hydrating unrelated devices
    let fw = net.device("fw-01");
    assert_eq!(fw.name(), "fw-01");
    assert!(fw.is_hydrated());
    let tree = fw.hconfig().expect("hconfig");
    assert!(!tree.dump_simple(false).is_empty());
    let _verdict = fw.unknowns_verdict().expect("verdict");
    assert!(!net.is_hydrated("isolated-b"));

    // Tier 1 routing & topology with &str selector (zero .to_string() boilerplate)
    let bgp = net.routing().bgp_sessions("r1").expect("bgp");
    assert_eq!(bgp.rows().len(), 1);
    assert!(net.is_hydrated("r1"));
    assert!(net.is_hydrated("r2"));
    assert!(!net.is_hydrated("isolated-b"));

    let l3 = net.topology().layer3_edges(["r1", "r2"]).expect("l3");
    assert!(!l3.rows().is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // Tier 2 trace (typed TraceReport with epistemic verdict) & symbolic Traffic builder
    let src: IpAddr = "10.10.1.1".parse().expect("src ip");
    let dst: IpAddr = "10.10.2.10".parse().expect("dst ip");
    let pkt = Packet::tcp(src, dst, 443);
    let trace = net.trace("r1", pkt).expect("trace");
    assert!(!trace.traces.is_empty());
    assert!(!trace.table.rows().is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // Lazy NetworkAuditSuite: scoped BGP assertion leaves isolated-b unhydrated!
    let suite = NetworkAuditSuite::new().assert_bgp_adjacency("r1-r2-bgp", "r1", "r2", None);
    let report = net.audit(&suite).expect("audit");
    assert!(report.all_passed());
    assert!(!net.is_hydrated("isolated-b"));

    let https = Traffic::tcp().dst("10.10.2.0/24").expect("cidr").dport(443);
    let reach = net.reachability(Some("r1"), https).expect("reach");
    assert!(!reach.rows().is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // Expanded lazy parity queries
    assert!(
        !net.hygiene()
            .node_properties("fw-01")
            .expect("np")
            .rows()
            .is_empty()
    );
    assert!(
        !net.topology()
            .ip_owners("r1")
            .expect("ip_owners")
            .rows()
            .is_empty()
    );
    assert!(!net.is_hydrated("isolated-b"));

    // NodeSelector::all() / .. works seamlessly
    let all_routes = net.routing().routes(..).expect("routes");
    assert!(!all_routes.rows().is_empty());
    let _all_unused = net
        .hygiene()
        .unused_structures(NodeSelector::all())
        .expect("unused");
}

#[test]
fn staged_network_is_cow_lazy_and_supports_stage_cli_and_remediations() {
    let dir = std::env::temp_dir().join(format!("hier_config_network_api_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let configs_dir = dir.join("configs");
    std::fs::create_dir_all(&configs_dir).expect("mkdir");
    for (name, raw) in sample_configs() {
        std::fs::write(configs_dir.join(format!("{name}.cfg")), raw).expect("write");
    }

    let net = Network::open(&dir).expect("open");
    assert_eq!(net.stats().hydrated_devices, 0);

    // True CoW lazy stage_cli: reads ONLY fw-01; isolated-b stays unread & unhydrated!
    let staged_cli = net
        .stage_cli([("fw-01", "no ip access-list extended UNUSED_ACL\n")])
        .expect("stage_cli");
    assert_eq!(staged_cli.candidate().stats().hydrated_devices, 0);
    let unused_after = staged_cli
        .candidate()
        .hygiene()
        .unused_structures("fw-01")
        .expect("unused");
    assert!(
        !unused_after.rows().iter().any(|r| {
            r.get("structure_name") == Some(&AnswerValue::String("UNUSED_ACL".to_string()))
        }),
        "UNUSED_ACL should have been removed by stage_cli"
    );
    assert!(!staged_cli.candidate().is_hydrated("isolated-b"));
    assert!(!net.is_hydrated("isolated-b"));

    let cli_plans = staged_cli.remediations().expect("remediations");
    let fw_cli_rem = cli_plans["fw-01"]
        .remediation_config()
        .expect("rem")
        .dump_simple(false)
        .join("\n");
    assert!(fw_cli_rem.contains("no ip access-list extended UNUSED_ACL"));

    // Stage full tightened ACL and verify Traffic diff_reachability + ensure_no_regressions
    let intended_fw = "\
hostname fw-01
ip access-list extended EDGE_IN
 permit tcp any any eq 443
 deny ip any any
interface GigabitEthernet0/0
 ip address 10.10.2.2 255.255.255.0
 ip access-group EDGE_IN in
 no shutdown
";
    let staged = net.stage([("fw-01", intended_fw)]).expect("stage");
    let shadows = staged
        .candidate()
        .security()
        .shadowed_rules("fw-01")
        .expect("shadows");
    assert!(shadows.rows().is_empty());

    let https = Traffic::tcp().dst("10.10.2.0/24").expect("cidr").dport(443);
    let diff_https = staged.diff_reachability(https).expect("diff");
    diff_https
        .ensure_no_regressions()
        .expect("tcp/443 should remain reachable");
    // Scoped CoW diff_reachability leaves unrelated decoy device isolated-b unhydrated!
    assert!(!staged.candidate().is_hydrated("isolated-b"));

    let all_to_dmz = Traffic::any().dst("10.10.2.0/24").expect("cidr");
    let diff_all = staged.diff_reachability(all_to_dmz).expect("diff all");
    assert!(diff_all.has_regressions());
    assert!(diff_all.ensure_no_regressions().is_err());
    assert!(!staged.candidate().is_hydrated("isolated-b"));

    let _ = std::fs::remove_dir_all(&dir);
}
