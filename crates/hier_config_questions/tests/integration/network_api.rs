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
    assert_eq!(fw.shadowed_rules().expect("fw shadows").rows().len(), 1);
    assert!(!fw.interfaces().expect("fw ifaces").rows().is_empty());
    let _verdict = fw.unknowns_verdict().expect("verdict");
    assert!(!net.is_hydrated("isolated-b"));

    // Tier 1 routing & topology via DeviceHandle and &str selector
    let bgp = net.device("r1").bgp_sessions().expect("bgp");
    assert_eq!(bgp.rows().len(), 1);
    assert!(net.is_hydrated("r1"));
    assert!(net.is_hydrated("r2"));
    assert!(!net.is_hydrated("isolated-b"));

    let l3 = net.topology().layer3_links(["r1", "r2"]).expect("l3");
    assert!(!l3.rows().is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // Tier 2 trace: string-friendly Packet::tcp, VRF NodeTarget, and TraceReport::ensure_accepted
    let pkt = Packet::tcp("10.10.1.1", "10.10.2.10", 443).expect("pkt");
    let trace = net.trace(("r1", "default"), pkt).expect("trace");
    assert!(!trace.traces.is_empty());
    assert!(!trace.table.rows().is_empty());
    assert!(!net.is_hydrated("isolated-b"));

    // Lazy NetworkAuditSuite: scoped BGP assertion leaves isolated-b unhydrated!
    let suite = NetworkAuditSuite::new().assert_bgp_adjacency("r1-r2-bgp", "r1", "r2", None);
    let report = net.audit(&suite).expect("audit");
    assert!(report.all_passed());
    assert!(!net.is_hydrated("isolated-b"));

    let https = Traffic::tcp().dst("10.10.2.0/24").expect("cidr").dport(443);
    let reach = net.reachability_from("r1", https).expect("reach");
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
    // Direct Deref<Target = Network> on StagedNetwork + AnswerTable::ensure_empty()
    let staged = net.stage([("fw-01", intended_fw)]).expect("stage");
    staged
        .security()
        .shadowed_rules("fw-01")
        .expect("shadows")
        .ensure_empty()
        .expect("no shadowed rules");

    // Differential audit on StagedNetwork leaves isolated-b unhydrated
    let suite = NetworkAuditSuite::new().assert_bgp_adjacency("r1-r2", "r1", "r2", None);
    assert!(staged.audit(&suite).expect("diff audit").all_passed());
    assert!(!staged.is_hydrated("isolated-b"));

    let https = Traffic::tcp().dst("10.10.2.0/24").expect("cidr").dport(443);
    let diff_https = staged.diff_reachability(https).expect("diff");
    diff_https
        .ensure_no_regressions()
        .expect("tcp/443 should remain reachable");
    diff_https
        .ensure_no_new_exposures()
        .expect("no new exposures");
    // Scoped CoW diff_reachability leaves unrelated decoy device isolated-b unhydrated!
    assert!(!staged.is_hydrated("isolated-b"));

    let all_to_dmz = Traffic::any().dst("10.10.2.0/24").expect("cidr");
    let diff_all = staged.diff_reachability(all_to_dmz).expect("diff all");
    assert!(diff_all.has_regressions());
    assert!(!diff_all.regressions.is_empty());
    let err_msg = diff_all
        .ensure_no_regressions()
        .expect_err("should fail")
        .to_string();
    assert!(err_msg.contains("->"));
    assert!(!staged.is_hydrated("isolated-b"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scenario_driven_full_network_and_lazy_snapshot_surface() {
    use hier_config_core::Platform;
    use hier_config_ir::{AclAction, LoweringMode};
    use hier_config_questions::{Network, NodeTarget, Packet, Traffic};
    use hier_config_topology::{Layer1Edge, Layer1Topology, NodeInterface, OperationalFactBundle};
    use std::path::PathBuf;
    use std::str::FromStr;

    fn load_scenario_network(filename: &str) -> Network {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/scenarios/native")
            .join(filename);
        let raw = std::fs::read_to_string(&path).expect("read scenario json");
        let val: serde_json::Value = serde_json::from_str(&raw).expect("parse scenario json");
        let mut cfgs: Vec<(String, (Platform, String))> = Vec::new();
        for dev in val["devices"].as_array().expect("devices array") {
            let name = dev["name"].as_str().unwrap().to_string();
            let plat_str = dev["platform"].as_str().unwrap();
            let plat = Platform::from_str(plat_str).expect("valid platform");
            let cfg = dev["config"].as_str().unwrap().to_string();
            cfgs.push((name, (plat, cfg)));
        }
        let mut l1 = Layer1Topology::new();
        if let Some(edges) = val.get("layer1_edges").and_then(|v| v.as_array()) {
            for e in edges {
                l1.add_edge(Layer1Edge::new(
                    NodeInterface::new(e["node1"].as_str().unwrap(), e["iface1"].as_str().unwrap()),
                    NodeInterface::new(e["node2"].as_str().unwrap(), e["iface2"].as_str().unwrap()),
                ));
            }
        }
        Network::from_typed_configs(cfgs)
            .with_layer1(l1)
            .with_facts(OperationalFactBundle::default())
            .with_lowering_mode(LoweringMode::Full)
    }

    // 1. Multi-vendor EVPN / MLAG / IPsec / Firewall / Introspection scenario
    let evpn_net = load_scenario_network("questions_introspection_unknowns_evpn_mcdc.json");
    assert!(!evpn_net.device_names().is_empty());
    let _ = evpn_net.stats();

    let leaf1 = evpn_net.device("leaf-1");
    assert_eq!(leaf1.name(), "leaf-1");
    let _ = leaf1.is_hydrated();
    assert!(leaf1.hconfig().is_ok());
    assert!(leaf1.unknowns().is_ok());
    assert!(leaf1.unknowns_verdict().is_ok());
    assert!(leaf1.lpm("10.10.1.50".parse().unwrap(), None).is_ok());
    assert!(leaf1.routes().is_ok());
    assert!(leaf1.bgp_sessions().is_ok());
    assert!(leaf1.shadowed_rules().is_ok());
    assert!(leaf1.interfaces().is_ok());

    let pkt_tcp = Packet::tcp("10.10.1.50", "198.51.100.20", 443).unwrap();
    let pkt_udp = Packet::udp("10.10.1.50", "198.51.100.20", 53).unwrap();
    let pkt_icmp = Packet::icmp("10.10.1.50", "198.51.100.20").unwrap();
    assert!(leaf1.trace(pkt_tcp.clone()).is_ok());
    assert!(evpn_net.trace("leaf-1", pkt_udp).is_ok());
    assert!(
        evpn_net
            .trace(NodeTarget::interface("leaf-1", "Ethernet1"), pkt_icmp)
            .is_ok()
    );
    assert!(evpn_net.policy_path("leaf-1", pkt_tcp).is_ok());

    let traffic_any = Traffic::any()
        .src("10.10.1.0/24")
        .unwrap()
        .dst("198.51.100.0/24")
        .unwrap();
    let traffic_tcp = Traffic::tcp().dport(443).sport(12345);
    let traffic_udp = Traffic::udp().dport_range(500, 600).unwrap();
    let traffic_icmp = Traffic::icmp();
    let _ = traffic_udp.into_header_constraint();
    let _ = traffic_icmp.into_header_constraint();
    assert!(evpn_net.reachability(None, traffic_any.clone()).is_ok());
    assert!(
        evpn_net
            .reachability_from("leaf-1", traffic_tcp.clone())
            .is_ok()
    );

    // RoutingApi
    let r = evpn_net.routing();
    assert!(r.routes("leaf-*").is_ok());
    assert!(r.bgp_sessions("leaf-*").is_ok());
    assert!(r.ospf_sessions("leaf-*").is_ok());
    assert!(r.loops().is_ok());
    assert!(r.multipath().is_ok());
    assert!(r.evpn_rib(Some("leaf-1")).is_ok());
    assert!(r.bgp_rib(Some("leaf-1"), None).is_ok());
    assert!(r.eigrp_edges().is_ok());
    assert!(r.prefix_tracer("10.10.1.0/24").is_ok());
    assert!(
        r.compare_route_policies("leaf-1", "RM_FABRIC", "RM_FABRIC")
            .is_ok()
    );

    // SecurityApi
    let s = evpn_net.security();
    assert!(s.shadowed_rules("leaf-*").is_ok());
    assert!(
        s.test_filter(
            "leaf-1",
            Some("CORP_FILTER"),
            Packet::tcp("10.10.1.50", "198.51.100.20", 443).unwrap()
        )
        .is_ok()
    );
    assert!(
        s.search_filters(
            "leaf-1",
            Some("CORP_FILTER"),
            AclAction::Permit,
            traffic_tcp
        )
        .is_ok()
    );
    assert!(s.nat_rules("fw-forti").is_ok());
    assert!(s.control_plane().is_ok());
    assert!(s.zone_policies("fw-forti").is_ok());
    assert!(
        s.compare_filters("leaf-1", "CORP_FILTER", "CORP_FILTER")
            .is_ok()
    );

    // TopologyApi
    let t = evpn_net.topology();
    assert!(t.layer3_edges("leaf-*").is_ok());
    assert!(t.layer3_links(..).is_ok());
    assert!(t.interfaces("leaf-*").is_ok());
    assert!(t.stp("leaf-*").is_ok());
    assert!(t.site_symmetry().is_ok());
    assert!(t.resiliency().is_ok());
    assert!(t.ip_owners("leaf-*").is_ok());
    assert!(t.mlag("leaf-*").is_ok());
    assert!(t.vrrp_hsrp("leaf-*").is_ok());
    assert!(t.vxlan_edges().is_ok());
    assert!(t.ipsec_edges("leaf-*").is_ok());
    assert!(t.virtual_servers("leaf-*").is_ok());
    assert!(t.sdwan_paths().is_ok());

    // HygieneApi
    let h = evpn_net.hygiene();
    assert!(h.unused_structures("leaf-*").is_ok());
    assert!(h.undefined_references("leaf-*").is_ok());
    assert!(h.defined_structures("leaf-*").is_ok());
    assert!(h.unknowns("leaf-*").is_ok());
    assert!(h.unknowns_verdict("leaf-*").is_ok());
    assert!(h.node_properties("leaf-*").is_ok());
    assert!(h.outliers().is_ok());
    assert!(h.management_posture("leaf-*", false).is_ok());
    assert!(h.telemetry_and_flow("leaf-*").is_ok());
    assert!(h.vendor_extensions("leaf-*").is_ok());

    // Preload & StagedNetwork diff_reachability + ensure_no_new_exposures
    assert!(evpn_net.preload().is_ok());
    let staged = evpn_net.stage([("leaf-1", "hostname leaf-1\n")]).unwrap();
    let diff = staged.diff_reachability(traffic_any).unwrap();
    let _ = diff.ensure_no_new_exposures();

    // 2. MPLS / IS-IS / TI-LFA scenario
    let mpls_net = load_scenario_network("mpls_sr_cspf_tilfa_mcdc.json");
    let mr = mpls_net.routing();
    assert!(mr.isis_sessions(..).is_ok());
    assert!(mr.isis_edges(..).is_ok());
    assert!(mr.isis_process_config(..).is_ok());
    assert!(mr.mpls_lfib(..).is_ok());
    assert!(mr.ti_lfa_backups(..).is_ok());
    assert!(mr.mpls_te_tunnels(..).is_ok());

    // 3. SRv6 uSID / L3VPN / TI-LFA scenario
    let srv6_net = load_scenario_network("srv6_usid_flexalgo_l3vpn_tilfa_mcdc.json");
    let sr = srv6_net.routing();
    assert!(sr.srv6_locators(..).is_ok());
    assert!(sr.srv6_sid_table(..).is_ok());
    assert!(sr.srv6_te_policies(..).is_ok());
    assert!(sr.srv6_ti_lfa_backups(..).is_ok());
}
