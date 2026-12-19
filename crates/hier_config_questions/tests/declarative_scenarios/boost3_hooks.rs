use super::*;
use hier_config_codecs::{
    MigrationSpec, emit_nftables_ruleset, flatten_panorama_ha_xml_pair, parse_panorama_export_xml,
    translate_device,
};
use hier_config_questions::{
    LazySnapshot, Network, NetworkAuditSuite, NodeSelector, Packet, Traffic,
};

macro_rules! ok_arg {
    ($o:expr, $arg:expr; $($m:ident),+ $(,)?) => {
        $(let _ = $o.$m($arg).expect(stringify!($m));)+
    };
    ($o:expr; $($m:ident),+ $(,)?) => {
        $(let _ = $o.$m().expect(stringify!($m));)+
    };
}

macro_rules! expect_all {
    ($($expr:expr => $msg:literal),+ $(,)?) => {
        $(let _ = ($expr).expect($msg);)+
    };
}

fn load_native_scenario(filename: &str) -> (PathBuf, DeclarativeScenario) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/scenarios/native")
        .join(filename);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let scen = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
    (path, scen)
}

fn build_snap(filename: &str) -> NetworkSnapshot {
    let (path, scen) = load_native_scenario(filename);
    let resolved = resolve_device_configs(&path, &scen);
    build_snapshot_from_resolved(
        filename,
        &scen,
        &resolved,
        &scen.layer1_edges,
        LoweringMode::Full,
        false,
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn boost3_network_and_lazy_snapshot_scenario_hooks() {
    let (_, scenario) = load_native_scenario("boost3_questions_audit_specifiers_mcdc.json");
    let raw_configs: Vec<(String, String)> = scenario
        .devices
        .iter()
        .filter(|d| d.name != "r2")
        .map(|d| (d.name.clone(), d.config.clone().unwrap_or_default()))
        .collect();

    // 1. Network::from_configs + lazy hydration across all domain sub-handles
    let net = Network::from_configs(raw_configs.clone());
    assert_eq!(net.stats().total_devices, raw_configs.len());
    assert_eq!(net.stats().hydrated_devices, 0);
    assert_eq!(net.device_names().len(), raw_configs.len());

    let r1 = net.device("r1");
    assert_eq!(r1.name(), "r1");
    assert!(!r1.is_hydrated());
    assert_ne!(
        r1.hconfig().expect("r1 hconfig").dump_simple(false).len(),
        0
    );
    let _ = r1.interfaces().expect("r1 interfaces");
    assert!(r1.is_hydrated() && !net.is_hydrated("sw2"));
    ok_arg!(r1; shadowed_rules, unknowns_verdict, bgp_sessions);
    let _ = r1
        .lpm(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), None)
        .expect("r1 lpm");

    let (hyg, sec, topo, rtg) = (net.hygiene(), net.security(), net.topology(), net.routing());
    let tcp_pkt = Packet::tcp("10.0.0.1", "10.0.0.3", 443).expect("tcp");
    ok_arg!(hyg, "r1"; node_properties, unused_structures, undefined_references, defined_structures, telemetry_and_flow, vendor_extensions, unknowns, unknowns_verdict);
    ok_arg!(sec, "r1"; nat_rules, zone_policies);
    ok_arg!(topo, "r1"; ip_owners, interfaces, ipsec_edges, virtual_servers);
    ok_arg!(topo, ["sw1", "sw2"]; stp, mlag, vrrp_hsrp);
    ok_arg!(topo; site_symmetry, resiliency, vxlan_edges, sdwan_paths);
    ok_arg!(rtg, "r1"; routes, bgp_sessions, ospf_sessions, isis_sessions, isis_process_config, mpls_lfib, ti_lfa_backups, mpls_te_tunnels, srv6_locators, srv6_sid_table, srv6_te_policies, srv6_ti_lfa_backups, multicast_rpf_audit, multicast_rp_status, mvpn_pmsi_status, evpn_multicast_smet);
    ok_arg!(rtg; loops, multipath, eigrp_edges);
    expect_all!(
        hyg.management_posture("r1", false) => "mgmt",
        hyg.outliers() => "outliers",
        sec.shadowed_rules("r*") => "shadowed",
        sec.control_plane() => "cp_sec",
        sec.compare_filters("r1", "EDGE_IN", "UNUSED_ACL") => "cmp_flt",
        sec.test_filter("r1", Some("EDGE_IN"), tcp_pkt) => "test_flt",
        sec.search_filters("r1", Some("EDGE_IN"), AclAction::Permit, Traffic::tcp()) => "search_flt",
        topo.layer3_links(["r1", "r3"]) => "l3_links",
        rtg.multicast_tree("r1", "10.0.0.1", "239.1.1.1", None, None) => "mtree",
        rtg.evpn_rib(Some("r1")) => "evpn_rib",
        rtg.bgp_rib(Some("r1"), None) => "bgp_rib",
        rtg.prefix_tracer("192.168.100.0/24") => "pfx_trace",
        rtg.compare_route_policies("r1", "RM_EXPORT", "RM_EXPORT") => "cmp_rp",
        rtg.isis_edges(..) => "isis_edges",
    );

    // 2. Packet & Traffic builders + trace / reachability / policy_path / audit
    let _ = (
        Packet::udp("10.0.0.1", "10.0.0.3", 53).expect("udp"),
        Packet::icmp("10.0.0.1", "10.0.0.3").expect("icmp"),
        Traffic::any().into_header_constraint(),
        Traffic::udp()
            .src("10.0.0.0/24")
            .expect("src")
            .dst("10.0.0.3/32")
            .expect("dst")
            .sport(12345)
            .dport_range(50, 60)
            .expect("dport_range")
            .into_header_constraint(),
        Traffic::icmp().into_header_constraint(),
    );

    let tr = net.trace(("r1", "default"), tcp_pkt).expect("trace");
    assert_ne!(tr.traces.len(), 0);
    let _ = (
        tr.ensure_accepted(),
        r1.trace(Packet::icmp("10.0.0.1", "10.0.0.3").expect("icmp2")),
    );

    let https = Traffic::tcp().dst("10.0.0.3/32").expect("dst").dport(443);
    expect_all!(
        net.reachability_from("r1", https.clone()) => "reach_from",
        net.reachability(None, https.clone()) => "reach_all",
        net.policy_path("r1", tcp_pkt) => "policy_path",
    );

    let suite = NetworkAuditSuite::new().assert_bgp_adjacency("r1-r3-bgp", "r1", "r3", None);
    assert!(net.audit(&suite).expect("audit").all_passed());

    // 3. StagedNetwork: stage, stage_cli, stage_neutral, diff_reachability, remediations
    let staged_cli = net
        .stage_cli([("r1", "no ip access-list extended UNUSED_ACL\n")])
        .expect("stage_cli");
    let _ = staged_cli.audit(&suite).expect("staged audit");
    let diff = staged_cli.diff_reachability(https).expect("diff_reach");
    let _ = (
        diff.ensure_no_regressions(),
        diff.ensure_no_new_exposures(),
        staged_cli.remediations().expect("remediations"),
        net.stage([("r3", raw_configs[1].1.clone())])
            .expect("stage_full")
            .candidate()
            .stats(),
    );
    if let Some(r1_dev) = net.preload().expect("preload").device("r1") {
        let _ = net
            .stage_neutral([("r1", r1_dev.clone())])
            .expect("stage_neutral")
            .candidate()
            .stats();
    }

    // 4. Network::open, Network::from_files, Network::from_typed_configs + LazySnapshot
    let dir = std::env::temp_dir().join(format!("hier_config_boost3_net_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let configs_dir = dir.join("configs");
    fs::create_dir_all(&configs_dir).expect("mkdir");
    let file_paths: Vec<PathBuf> = raw_configs
        .iter()
        .map(|(name, cfg)| {
            let p = configs_dir.join(format!("{name}.cfg"));
            fs::write(&p, cfg).expect("write");
            p
        })
        .collect();
    let opened = Network::open(&dir)
        .expect("open")
        .with_layer1(Layer1Topology::default())
        .with_facts(OperationalFactBundle::default())
        .with_lowering_mode(LoweringMode::ActiveOnly);
    assert_eq!(opened.stats().total_devices, raw_configs.len());
    assert_eq!(
        Network::from_files(&file_paths)
            .expect("from_files")
            .stats()
            .total_devices,
        raw_configs.len()
    );
    assert_eq!(
        Network::from_typed_configs(vec![(
            "r1",
            (Platform::CiscoIos, raw_configs[0].1.as_str())
        )])
        .stats()
        .total_devices,
        1
    );

    let mut lazy = LazySnapshot::from_dir(&dir)
        .expect("lazy from_dir")
        .with_layer1_topology(Layer1Topology::default())
        .with_facts(OperationalFactBundle::default())
        .with_lowering_mode(LoweringMode::Full);
    let r1_only = vec!["r1".to_string()];
    ok_arg!(lazy, &r1_only; routes, interface_properties, node_properties, unused_structures, undefined_references, bgp_session_compatibility, ospf_session_compatibility, ip_owners, layer3_edges);
    expect_all!(
        lazy.bgp_rib(Some("r1"), None) => "lazy bgp_rib",
        lazy.management_posture(&r1_only, false) => "lazy mgmt",
        LazySnapshot::from_files(&file_paths) => "lazy from_files",
    );
    let _ = (NodeSelector::all(), fs::remove_dir_all(&dir));
}

#[test]
fn boost3_srv6_bier_nftables_and_panorama_xml_hooks() {
    // 1. SRv6 trace_srv6 (normal + link-failure TI-LFA FRR on & off)
    let srv6_snap = build_snap("srv6_usid_flexalgo_l3vpn_tilfa_mcdc.json");
    let srv6_dp = Dataplane::from_snapshot(&srv6_snap);
    let engine = TracerouteEngine::new(&srv6_dp);
    let start = StartLocation::NodeVrf {
        node: "PE1".to_string(),
        vrf: "CUST_A".to_string(),
    };
    let flow: Flow = Packet::tcp("192.168.10.1", "192.168.20.1", 443)
        .expect("flow")
        .into();
    let failed = [("PE1".to_string(), "GigabitEthernet0/0/0/0".to_string())];
    for (links, frr) in [(&[][..], false), (&failed[..], true), (&failed[..], false)] {
        let _ = engine.trace_srv6(&start, flow, None, links, frr);
    }

    // 2. BIER replicate_packet on boost3_multicast_mvpn_bier_mcdc.json
    let mcast_dp = Dataplane::from_snapshot(&build_snap("boost3_multicast_mvpn_bier_mcdc.json"));
    let _ = mcast_dp
        .multicast()
        .bier
        .replicate_packet("pe1", 0, &[2, 3]);

    // 3. emit_nftables_ruleset + translate_device on boost3_codecs_sros_linux_mgmt_aaa_mcdc.json
    let linux_snap = build_snap("boost3_codecs_sros_linux_mgmt_aaa_mcdc.json");
    let spec = MigrationSpec::new(Platform::AristaEos);
    for dev in linux_snap.devices().values() {
        let _ = (
            emit_nftables_ruleset(&dev.neutral),
            translate_device(dev, &spec, RenderMode::AuditDropResidual),
            translate_device(dev, &spec, RenderMode::Strict),
        );
    }

    // 4. Panorama XML export & HA pair flattening
    let xml_primary = r#"<?xml version="1.0"?>
<config version="10.2.0">
  <shared>
    <address>
      <entry name="NET_CORP"><ip-netmask>10.10.0.0/16</ip-netmask></entry>
      <entry name="HOST_WEB"><ip-netmask>10.20.1.10/32</ip-netmask></entry>
      <entry name="RANGE_DMZ"><ip-range>10.20.2.1-10.20.2.10</ip-range></entry>
      <entry name="FQDN_API"><fqdn>api.example.com</fqdn></entry>
    </address>
    <address-group>
      <entry name="GRP_ALL"><static><member>NET_CORP</member><member>HOST_WEB</member></static></entry>
    </address-group>
    <service>
      <entry name="SVC_HTTPS"><protocol><tcp><port>443</port></tcp></protocol></entry>
      <entry name="SVC_DNS"><protocol><udp><port>53</port></udp></protocol></entry>
    </service>
    <service-group>
      <entry name="SGRP_WEB"><members><member>SVC_HTTPS</member><member>SVC_DNS</member></members></entry>
    </service-group>
    <application-group>
      <entry name="APP_WEB"><members><member>ssl</member><member>web-browsing</member></members></entry>
    </application-group>
    <pre-rulebase>
      <security><rules>
        <entry name="allow-web">
          <from><member>trust</member></from><to><member>untrust</member></to>
          <source><member>GRP_ALL</member></source><destination><member>any</member></destination>
          <application><member>APP_WEB</member></application><service><member>SGRP_WEB</member></service>
          <action>allow</action><log-end>yes</log-end>
        </entry>
      </rules></security>
      <nat><rules>
        <entry name="snat-out">
          <from><member>trust</member></from><to><member>untrust</member></to>
          <source><member>NET_CORP</member></source><destination><member>any</member></destination>
          <source-translation><dynamic-ip-and-port><translated-address><member>HOST_WEB</member></translated-address></dynamic-ip-and-port></source-translation>
        </entry>
      </rules></nat>
    </pre-rulebase>
    <post-rulebase>
      <security><rules>
        <entry name="deny-all">
          <from><member>any</member></from><to><member>any</member></to>
          <source><member>any</member></source><destination><member>any</member></destination>
          <service><member>any</member></service><action>deny</action>
        </entry>
      </rules></security>
    </post-rulebase>
  </shared>
  <devices><entry name="localhost.localdomain">
    <device-group>
      <entry name="DG_DC1">
        <devices><entry name="fw-pa-1"/></devices>
        <pre-rulebase>
          <security><rules>
            <entry name="dg-allow-dns">
              <from><member>trust</member></from><to><member>dmz</member></to>
              <source><member>NET_CORP</member></source><destination><member>RANGE_DMZ</member></destination>
              <service><member>SVC_DNS</member></service><action>allow</action>
            </entry>
          </rules></security>
        </pre-rulebase>
      </entry>
    </device-group>
  </entry></devices>
</config>"#;
    let parsed = parse_panorama_export_xml(xml_primary).expect("parse panorama xml");
    assert!(!parsed.device_groups.is_empty());
    let _ = flatten_panorama_ha_xml_pair(&[xml_primary, xml_primary]);
}
