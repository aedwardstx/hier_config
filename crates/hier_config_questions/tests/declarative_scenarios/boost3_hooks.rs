use super::*;
use hier_config_codecs::{
    MigrationSpec, emit_nftables_ruleset, flatten_panorama_ha_xml_pair, parse_panorama_export_xml,
    translate_device,
};
use hier_config_questions::{
    LazySnapshot, Network, NetworkAuditSuite, NodeSelector, Packet, Traffic,
};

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
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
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
    let tree = r1.hconfig().expect("r1 hconfig");
    assert_ne!(tree.dump_simple(false).len(), 0);

    let _ = r1.interfaces().expect("r1 interfaces");
    assert!(r1.is_hydrated());
    assert!(!net.is_hydrated("sw2"));
    let _ = r1.shadowed_rules().expect("r1 shadowed");
    let _ = r1.unknowns_verdict().expect("r1 unknowns");
    let _ = r1.bgp_sessions().expect("r1 bgp");
    let _ = r1
        .lpm(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), None)
        .expect("r1 lpm");

    let _ = net.hygiene().node_properties("r1").expect("node_props");
    let _ = net.hygiene().unused_structures("r1").expect("unused");
    let _ = net
        .hygiene()
        .undefined_references("r1")
        .expect("undef_refs");
    let _ = net.hygiene().defined_structures("r1").expect("def_structs");
    let _ = net.hygiene().management_posture("r1", false).expect("mgmt");
    let _ = net.hygiene().telemetry_and_flow("r1").expect("telem");
    let _ = net.hygiene().vendor_extensions("r1").expect("vext");
    let _ = net.hygiene().unknowns("r1").expect("unknowns");
    let _ = net.hygiene().unknowns_verdict("r1").expect("verdict");
    let _ = net.hygiene().outliers().expect("outliers");

    let _ = net.security().shadowed_rules("r*").expect("shadowed");
    let _ = net.security().nat_rules("r1").expect("nat");
    let _ = net.security().zone_policies("r1").expect("zone");
    let _ = net.security().control_plane().expect("cp_sec");
    let _ = net
        .security()
        .compare_filters("r1", "EDGE_IN", "UNUSED_ACL")
        .expect("cmp_flt");
    let _ = net
        .security()
        .test_filter(
            "r1",
            Some("EDGE_IN"),
            Packet::tcp("10.0.0.1", "10.0.0.3", 443).expect("pkt"),
        )
        .expect("test_flt");
    let _ = net
        .security()
        .search_filters("r1", Some("EDGE_IN"), AclAction::Permit, Traffic::tcp())
        .expect("search_flt");

    let _ = net.topology().ip_owners("r1").expect("ip_owners");
    let _ = net.topology().interfaces("r1").expect("ifaces");
    let _ = net.topology().stp(["sw1", "sw2"]).expect("stp");
    let _ = net.topology().mlag(["sw1", "sw2"]).expect("mlag");
    let _ = net.topology().vrrp_hsrp(["sw1", "sw2"]).expect("vrrp");
    let _ = net.topology().ipsec_edges("r1").expect("ipsec");
    let _ = net.topology().virtual_servers("r1").expect("vips");
    let _ = net.topology().site_symmetry().expect("sym");
    let _ = net.topology().resiliency().expect("resil");
    let _ = net.topology().vxlan_edges().expect("vxlan");
    let _ = net.topology().sdwan_paths().expect("sdwan");
    let _ = net.topology().layer3_links(["r1", "r3"]).expect("l3_links");

    let _ = net.routing().routes("r1").expect("routes");
    let _ = net.routing().bgp_sessions("r1").expect("bgp_sess");
    let _ = net.routing().ospf_sessions("r1").expect("ospf_sess");
    let _ = net.routing().isis_sessions("r1").expect("isis_sess");
    let _ = net.routing().isis_process_config("r1").expect("isis_proc");
    let _ = net.routing().mpls_lfib("r1").expect("mpls_lfib");
    let _ = net.routing().ti_lfa_backups("r1").expect("ti_lfa");
    let _ = net.routing().mpls_te_tunnels("r1").expect("mpls_te");
    let _ = net.routing().srv6_locators("r1").expect("srv6_loc");
    let _ = net.routing().srv6_sid_table("r1").expect("srv6_sid");
    let _ = net.routing().srv6_te_policies("r1").expect("srv6_te");
    let _ = net.routing().srv6_ti_lfa_backups("r1").expect("srv6_lfa");
    let _ = net.routing().multicast_rpf_audit("r1").expect("mcast_rpf");
    let _ = net.routing().multicast_rp_status("r1").expect("mcast_rp");
    let _ = net.routing().mvpn_pmsi_status("r1").expect("mvpn");
    let _ = net.routing().evpn_multicast_smet("r1").expect("smet");
    let _ = net.routing().loops().expect("loops");
    let _ = net.routing().multipath().expect("mp");
    let _ = net
        .routing()
        .multicast_tree("r1", "10.0.0.1", "239.1.1.1", None, None)
        .expect("mtree");
    let _ = net.routing().evpn_rib(Some("r1")).expect("evpn_rib");
    let _ = net.routing().bgp_rib(Some("r1"), None).expect("bgp_rib");
    let _ = net
        .routing()
        .prefix_tracer("192.168.100.0/24")
        .expect("pfx_trace");
    let _ = net
        .routing()
        .compare_route_policies("r1", "RM_EXPORT", "RM_EXPORT")
        .expect("cmp_rp");
    let _ = net.routing().eigrp_edges().expect("eigrp_edges");
    let _ = net.routing().isis_edges(..).expect("isis_edges");

    // 2. Packet & Traffic builders + trace / reachability / policy_path / audit
    let tcp_pkt = Packet::tcp("10.0.0.1", "10.0.0.3", 443).expect("tcp");
    let _udp_pkt = Packet::udp("10.0.0.1", "10.0.0.3", 53).expect("udp");
    let _icmp_pkt = Packet::icmp("10.0.0.1", "10.0.0.3").expect("icmp");

    let tr = net.trace(("r1", "default"), tcp_pkt).expect("trace");
    assert_ne!(tr.traces.len(), 0);
    let _ = tr.ensure_accepted();
    let _ = r1.trace(Packet::icmp("10.0.0.1", "10.0.0.3").expect("icmp2"));

    let _t_any = Traffic::any().into_header_constraint();
    let _t_udp = Traffic::udp()
        .src("10.0.0.0/24")
        .expect("src")
        .dst("10.0.0.3/32")
        .expect("dst")
        .sport(12345)
        .dport_range(50, 60)
        .expect("dport_range")
        .into_header_constraint();
    let _t_icmp = Traffic::icmp().into_header_constraint();

    let https = Traffic::tcp().dst("10.0.0.3/32").expect("dst").dport(443);
    let _ = net
        .reachability_from("r1", https.clone())
        .expect("reach_from");
    let _ = net.reachability(None, https.clone()).expect("reach_all");
    let _ = net.policy_path("r1", tcp_pkt).expect("policy_path");

    let suite = NetworkAuditSuite::new().assert_bgp_adjacency("r1-r3-bgp", "r1", "r3", None);
    let report = net.audit(&suite).expect("audit");
    assert!(report.all_passed());

    // 3. StagedNetwork: stage, stage_cli, stage_neutral, diff_reachability, remediations
    let staged_cli = net
        .stage_cli([("r1", "no ip access-list extended UNUSED_ACL\n")])
        .expect("stage_cli");
    let _ = staged_cli.audit(&suite).expect("staged audit");
    let diff = staged_cli.diff_reachability(https).expect("diff_reach");
    let _ = diff.ensure_no_regressions();
    let _ = diff.ensure_no_new_exposures();
    let _ = staged_cli.remediations().expect("remediations");

    let staged_full = net
        .stage([("r3", raw_configs[1].1.clone())])
        .expect("stage_full");
    let _ = staged_full.candidate().stats();

    let snap = net.preload().expect("preload");
    if let Some(r1_dev) = snap.device("r1") {
        let staged_neutral = net
            .stage_neutral([("r1", r1_dev.clone())])
            .expect("stage_neutral");
        let _ = staged_neutral.candidate().stats();
    }

    // 4. Network::open, Network::from_files, Network::from_typed_configs, with_layer1/facts/mode
    let dir = std::env::temp_dir().join(format!("hier_config_boost3_net_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let configs_dir = dir.join("configs");
    fs::create_dir_all(&configs_dir).expect("mkdir");
    let mut file_paths = Vec::new();
    for (name, cfg) in &raw_configs {
        let p = configs_dir.join(format!("{name}.cfg"));
        fs::write(&p, cfg).expect("write");
        file_paths.push(p);
    }
    let opened = Network::open(&dir)
        .expect("open")
        .with_layer1(Layer1Topology::default())
        .with_facts(OperationalFactBundle::default())
        .with_lowering_mode(LoweringMode::ActiveOnly);
    assert_eq!(opened.stats().total_devices, raw_configs.len());

    let from_files = Network::from_files(&file_paths).expect("from_files");
    assert_eq!(from_files.stats().total_devices, raw_configs.len());

    let typed = Network::from_typed_configs(vec![(
        "r1",
        (Platform::CiscoIos, raw_configs[0].1.as_str()),
    )]);
    assert_eq!(typed.stats().total_devices, 1);

    // 5. Direct LazySnapshot::from_dir & from_files & from_map
    let mut lazy = LazySnapshot::from_dir(&dir)
        .expect("lazy from_dir")
        .with_layer1_topology(Layer1Topology::default())
        .with_facts(OperationalFactBundle::default())
        .with_lowering_mode(LoweringMode::Full);
    let r1_only = vec!["r1".to_string()];
    let _ = lazy.routes(&r1_only).expect("lazy routes");
    let _ = lazy.bgp_rib(Some("r1"), None).expect("lazy bgp_rib");
    let _ = lazy.interface_properties(&r1_only).expect("lazy ifaces");
    let _ = lazy.node_properties(&r1_only).expect("lazy nodes");
    let _ = lazy.unused_structures(&r1_only).expect("lazy unused");
    let _ = lazy.undefined_references(&r1_only).expect("lazy undef");
    let _ = lazy
        .bgp_session_compatibility(&r1_only)
        .expect("lazy bgp_compat");
    let _ = lazy
        .ospf_session_compatibility(&r1_only)
        .expect("lazy ospf_compat");
    let _ = lazy.ip_owners(&r1_only).expect("lazy ip_owners");
    let _ = lazy.layer3_edges(&r1_only).expect("lazy l3");
    let _ = lazy.management_posture(&r1_only, false).expect("lazy mgmt");
    let _ = LazySnapshot::from_files(&file_paths).expect("lazy from_files");
    let _ = NodeSelector::all();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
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
    let _ = engine.trace_srv6(&start, flow, None, &[], false);
    let _ = engine.trace_srv6(
        &start,
        flow,
        None,
        &[("PE1".to_string(), "GigabitEthernet0/0/0/0".to_string())],
        true,
    );
    let _ = engine.trace_srv6(
        &start,
        flow,
        None,
        &[("PE1".to_string(), "GigabitEthernet0/0/0/0".to_string())],
        false,
    );

    // 2. BIER replicate_packet on boost3_multicast_mvpn_bier_mcdc.json
    let mcast_snap = build_snap("boost3_multicast_mvpn_bier_mcdc.json");
    let mcast_dp = Dataplane::from_snapshot(&mcast_snap);
    let _ = mcast_dp
        .multicast()
        .bier
        .replicate_packet("pe1", 0, &[2, 3]);

    // 3. emit_nftables_ruleset + translate_device on boost3_codecs_sros_linux_mgmt_aaa_mcdc.json
    let linux_snap = build_snap("boost3_codecs_sros_linux_mgmt_aaa_mcdc.json");
    for dev in linux_snap.devices().values() {
        let _ = emit_nftables_ruleset(&dev.neutral);
        let spec = MigrationSpec::new(Platform::AristaEos);
        let _ = translate_device(dev, &spec, RenderMode::AuditDropResidual);
        let _ = translate_device(dev, &spec, RenderMode::Strict);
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
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>GRP_ALL</member></source>
          <destination><member>any</member></destination>
          <application><member>APP_WEB</member></application>
          <service><member>SGRP_WEB</member></service>
          <action>allow</action>
          <log-end>yes</log-end>
        </entry>
      </rules></security>
      <nat><rules>
        <entry name="snat-out">
          <from><member>trust</member></from>
          <to><member>untrust</member></to>
          <source><member>NET_CORP</member></source>
          <destination><member>any</member></destination>
          <source-translation><dynamic-ip-and-port><translated-address><member>HOST_WEB</member></translated-address></dynamic-ip-and-port></source-translation>
        </entry>
      </rules></nat>
    </pre-rulebase>
    <post-rulebase>
      <security><rules>
        <entry name="deny-all">
          <from><member>any</member></from>
          <to><member>any</member></to>
          <source><member>any</member></source>
          <destination><member>any</member></destination>
          <service><member>any</member></service>
          <action>deny</action>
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
              <from><member>trust</member></from>
              <to><member>dmz</member></to>
              <source><member>NET_CORP</member></source>
              <destination><member>RANGE_DMZ</member></destination>
              <service><member>SVC_DNS</member></service>
              <action>allow</action>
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
