//! Vendor-neutral behavioral tests for `hier_config_topology`:
//! `layer1`, `layer2`, `layer3`, `stp`, `snapshot`, `advanced`,
//! `fact_bundle`, `acl_intern`, and `isp`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_VRF, FhrpProtocol,
    FirstHopRedundancyGroup, IpAccessList, MlagDomain, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVlan, StpConfig, StpMode, SwitchportMode, TunnelConfig, TunnelMode,
    VlanSet, VxlanVniConfig, ZonePolicyRule,
};
use hier_config_topology::layer2::parse_svi_vlan;
use hier_config_topology::{
    ArpEntry, ExternalBgpAnnouncement, FleetPolicyStore, HostEndpoint, InterfaceOperStatus,
    IpOwners, Layer1Edge, Layer1Topology, Layer2Topology, Layer3Topology, LldpNeighborEntry,
    MacTableEntry, NetworkSnapshot, NodeInterface, OperationalFactBundle, SnapshotFileParseStatus,
    StpPortRole, StpTopology, apply_isp_configuration_json, canonicalize_interface_name,
    canonicalize_mac_address, deterministic_link_local_ipv6, effective_switchport_settings,
    failed_ipsec_tunnel_interfaces, is_ipsec_tunnel_operationally_up, is_l3_boundary_interface,
    is_svi_operationally_up, is_underlay_ip_reachable_fast, parse_scoped_endpoint,
    resolve_fhrp_active_owners, resolve_l3_endpoint_mtu, resolve_tunnel_underlay_vrf,
    resolve_vtep_ip, synthesize_mlag_pairs, synthesize_tunnel_edges_with_reachability,
    synthesize_tunnel_l3_edges, synthesize_vxlan_edges,
};

fn mk_switch(name: &str, bridge_prio: u16, svi_ip: &str, mtu: u32) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name.to_string());
    cfg.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    cfg.switching_mut().stp = Some(
        StpConfig::new(StpMode::RapidPvst)
            .with_bridge_priority(bridge_prio)
            .with_bridge_mac(format!("00:00:00:00:00:{:02x}", bridge_prio / 4096)),
    );

    let mut po1 =
        NeutralInterface::new("Port-Channel1").with_switchport_mode(SwitchportMode::Trunk);
    po1.l2_mut().allowed_vlans = VlanSet::from([10u16]);
    po1.l2_mut().native_vlan = Some(10);
    cfg.interfaces.insert("Port-Channel1".to_string(), po1);

    let eth1 = NeutralInterface::new("Ethernet1").with_bundle_id("Port-Channel1");
    cfg.interfaces.insert("Ethernet1".to_string(), eth1);

    let mut eth2 = NeutralInterface::new("Ethernet2").with_switchport_mode(SwitchportMode::Trunk);
    eth2.l2_mut().allowed_vlans = VlanSet::from([10u16]);
    cfg.interfaces.insert("Ethernet2".to_string(), eth2);

    let eth3 = NeutralInterface::new("Ethernet3")
        .with_switchport_mode(SwitchportMode::Access)
        .with_access_vlan(10);
    cfg.interfaces.insert("Ethernet3".to_string(), eth3);

    let mut svi = NeutralInterface::new("Vlan10")
        .with_ipv4_address(svi_ip.parse().expect("svi ip"))
        .with_mtu(mtu);
    svi.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 254)),
            priority: if bridge_prio == 4096 { 120 } else { 100 },
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    cfg.interfaces.insert("Vlan10".to_string(), svi);

    let lo0 = NeutralInterface::new("Loopback0").with_ipv4_address(
        format!("10.255.0.{}/32", (bridge_prio / 4096).max(1))
            .parse()
            .expect("lo"),
    );
    cfg.interfaces.insert("Loopback0".to_string(), lo0);

    let mut vni = VxlanVniConfig::l2(10010, 10);
    vni.source_interface = Some("Loopback0".to_string());
    cfg.overlays_mut().vxlan_vnis.insert(10010, vni);

    let mut acl = IpAccessList {
        name: "CORP_ACL".to_string(),
        ..IpAccessList::default()
    };
    acl.lines.push(AclLine::new(AclAction::Permit));
    cfg.security_mut()
        .ipv4_acls
        .insert("CORP_ACL".to_string(), acl);
    cfg.security_mut()
        .zone_policies
        .push(Arc::new(ZonePolicyRule::new(
            "ALLOW_ALL",
            AclAction::Permit,
        )));

    NeutralDeviceConfig::from_neutral(cfg)
}

#[test]
fn topo_layer1_layer2_layer3_stp_and_snapshot_full_pipeline() {
    // Layer1 API
    assert_eq!(canonicalize_interface_name("Gi0/0"), "gigabitethernet0/0");
    let e1 = Layer1Edge::new(
        NodeInterface::new("sw1", "Ethernet1"),
        NodeInterface::new("sw2", "Ethernet1"),
    );
    let e1_rev = e1.reversed();
    assert_eq!(e1_rev.node1.node, "sw2");
    assert_eq!(format!("{}", e1.node1), "sw1[Ethernet1]");

    let mut l1 = Layer1Topology::from_edges([e1, e1_rev])
        .with_edge(Layer1Edge::new(
            NodeInterface::new("sw2", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet2"),
        ))
        .with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet1"),
        );
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("sw3", "Ethernet2"),
        NodeInterface::new("sw2", "Ethernet2"),
    ));
    l1.add_bidirectional_edge(
        NodeInterface::new("sw1", "Ethernet3"),
        NodeInterface::new("h1", "eth0"),
    );
    assert!(!l1.is_empty());
    assert!(l1.len() >= 6);
    assert!(l1.contains(
        &NodeInterface::new("sw1", "Ethernet1"),
        &NodeInterface::new("sw2", "Ethernet1")
    ));
    assert!(!l1.edges().is_empty());

    // Build 3-switch triangle + host + external BGP announcement + MLAG + Tunnel
    let mut sw1 = mk_switch("sw1", 4096, "10.10.0.1/24", 1500);
    let mut sw2 = mk_switch("sw2", 8192, "10.10.0.2/24", 9000); // intentional MTU mismatch
    let sw3 = mk_switch("sw3", 12288, "10.10.0.3/24", 1500);

    // Add MLAG domain on sw1 & sw2
    sw1.neutral.switching_mut().mlag = Some(MlagDomain {
        domain_id: "1".to_string(),
        peer_link: Some("Port-Channel1".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2))),
        local_interface: Some("Vlan10".to_string()),
        system_mac: Some("00:1c:73:00:00:99".to_string()),
        ..MlagDomain::default()
    });
    sw2.neutral.switching_mut().mlag = Some(MlagDomain {
        domain_id: "1".to_string(),
        peer_link: Some("Port-Channel1".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1))),
        local_interface: Some("Vlan10".to_string()),
        system_mac: Some("00:1c:73:00:00:99".to_string()),
        ..MlagDomain::default()
    });

    // Add GRE + IPsec tunnels on sw1 & sw2
    let mut tun1 =
        NeutralInterface::new("Tunnel0").with_ipv4_address("172.16.0.1/30".parse().expect("tun1"));
    tun1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2))),
        ipsec_profile: Some("IPSEC1".to_string()),
        pre_shared_key: None,
        tunnel_key: None,
    }));
    sw1.neutral.interfaces.insert("Tunnel0".to_string(), tun1);

    let mut tun2 =
        NeutralInterface::new("Tunnel0").with_ipv4_address("172.16.0.2/30".parse().expect("tun2"));
    tun2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))),
        ipsec_profile: Some("IPSEC1".to_string()),
        pre_shared_key: None,
        tunnel_key: None,
    }));
    sw2.neutral.interfaces.insert("Tunnel0".to_string(), tun2);

    let host = HostEndpoint::new("h1", "eth0")
        .with_ipv4("10.10.0.100/24".parse().expect("h1 v4"))
        .with_ipv6("2001:db8:10::100/64".parse().expect("h1 v6"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 10, 0, 254))
        .with_gateway_ipv6("2001:db8:10::1".parse().expect("gw6"))
        .with_vrf(DEFAULT_VRF)
        .with_enabled(true);
    assert_eq!(host.node_interface(), NodeInterface::new("h1", "eth0"));

    let mut snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_host(host)
        .with_external_bgp_announcement(ExternalBgpAnnouncement {
            network: "203.0.113.0/24".parse().expect("ext pfx"),
            next_hop_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 250))),
            dst_node: "sw1".to_string(),
            dst_vrf: DEFAULT_VRF.to_string(),
            as_path: vec![65500],
            communities: BTreeSet::new(),
            local_preference: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            is_ebgp: true,
            originator_ip: Ipv4Addr::new(10, 10, 0, 250),
            tag: None,
        });
    snap.insert_devices([
        ("sw1".to_string(), sw1),
        ("sw2".to_string(), sw2),
        ("sw3".to_string(), sw3),
    ]);
    snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "bad.json",
        "json",
        "parse err",
    ));

    // ACL & policy interning + stats + modeling coverage + device helpers
    let _acl_stats = snap.intern_device_acls();
    let _acl_stats2 = snap.acl_memory_stats();
    let _store = snap.acl_store();
    let _pol_stats = snap.intern_device_policies();
    let _pol_stats2 = snap.policy_memory_stats();
    let cov = snap.modeling_coverage();
    assert_eq!(cov.devices.len(), 3);
    assert_eq!(snap.resolve_device_name("SW1"), Some("sw1"));
    assert!(!snap.requires_explicit_vlan_definition("sw1"));
    assert!(snap.is_vlan_active("sw1", 10));
    let ep_eth1 = NodeInterface::new("sw1", "Ethernet1");
    let ep_svi1 = NodeInterface::new("sw1", "Vlan10");
    let ep_svi2 = NodeInterface::new("sw2", "Vlan10");
    assert!(snap.effective_switchport_settings(&ep_eth1).is_some());
    assert!(snap.is_svi_operationally_up(None, &ep_svi1));
    assert!(!snap.interface_dependencies("sw1").is_empty());

    // Standalone Layer1 / Layer2 / Layer3 / STP synthesis & queries
    assert!(snap.synthesize_layer1().is_some());
    let l2 = snap.synthesize_layer2();
    assert!(!l2.is_empty());
    assert!(l2.len() > 0);
    assert!(l2.endpoint_count() > 0);
    assert_eq!(l2.edges_iter().len(), l2.edges().len());
    assert!(l2.logical_interface(&ep_eth1).is_some());
    let domains = l2.broadcast_domains();
    assert!(!domains.is_empty());
    let _ = l2.broadcast_domain_endpoints(0);
    let _ = l2.broadcast_domain_vlan(0);
    let _ = l2.broadcast_domain_id(&ep_svi1);
    assert!(l2.in_same_broadcast_domain(&ep_svi1, &ep_svi2));
    let boundaries = l2.broadcast_domain_boundaries(&snap);
    assert!(!boundaries.is_empty());
    let _ = serde_json::to_string(&l2);
    let _l2_back: Layer2Topology = serde_json::from_str("{}").expect("l2 de empty");
    assert!(Layer2Topology::new().is_empty());
    assert_eq!(parse_svi_vlan("Vlan10"), Some(10));
    assert_eq!(parse_svi_vlan("irb.20"), Some(20));
    assert_eq!(parse_svi_vlan("Ethernet1"), None);
    assert!(is_l3_boundary_interface(
        &snap.devices()["sw1"].neutral.interfaces["Vlan10"]
    ));
    assert!(effective_switchport_settings(&snap, &ep_eth1).is_some());
    assert!(is_svi_operationally_up(&snap, Some(&l2), &ep_svi1));

    // STP queries
    let stp = l2.stp();
    let _stp_arc = l2.stp_arc();
    assert!(!stp.is_empty());
    assert!(stp.vlans().contains_key(&10));
    assert!(stp.vlan(10).is_some());
    assert_eq!(stp.root_bridge(10), Some("sw1"));
    assert!(!stp.all_port_states().is_empty());
    let _ = stp.port_state(10, &NodeInterface::new("sw1", "Port-Channel1"));
    let _ = stp.is_port_blocked(10, &NodeInterface::new("sw3", "Ethernet2"));
    let _ = stp.blocked_ports(10);
    assert!(StpTopology::new().is_empty());
    assert!(StpPortRole::Root.is_forwarding());
    assert!(!StpPortRole::Blocked.is_forwarding());

    // Layer3 queries + MTU mismatch + link-local IPv6
    let l3 = snap.synthesize_layer3();
    assert!(!l3.is_empty());
    assert!(l3.len() > 0);
    assert!(!l3.edges().is_empty());
    assert!(l3.contains_endpoints(&ep_svi1, &ep_svi2));
    assert!(!l3.neighbors(&ep_svi1).is_empty());
    let mismatches = l3.mtu_mismatches(&snap);
    assert!(!mismatches.is_empty());
    let _ = resolve_l3_endpoint_mtu(&snap, &ep_svi1);
    let _ = deterministic_link_local_ipv6("sw1", "Ethernet1");
    assert!(Layer3Topology::new().is_empty());

    // Advanced topology: MLAG, IpOwners, FHRP, VXLAN, Tunnels, Scoped Endpoint
    let mlag = synthesize_mlag_pairs(&snap, snap.raw_layer1());
    assert!(!mlag.is_empty());
    let owners = IpOwners::synthesize(&snap, &l2);
    assert!(
        owners
            .owners_of(DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)))
            .is_some()
    );
    let fhrp = resolve_fhrp_active_owners(&snap, &l2);
    assert!(!fhrp.is_empty());
    let vtep = resolve_vtep_ip(
        &snap.devices()["sw1"].neutral,
        &snap.devices()["sw1"]
            .neutral
            .overlays
            .as_deref()
            .unwrap()
            .vxlan_vnis[&10010],
    );
    assert_eq!(vtep, Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))));
    let _vxlan = synthesize_vxlan_edges(&snap);
    let tun_edges = synthesize_tunnel_edges_with_reachability(&snap, &l3, &owners);
    let _tun_l3 = synthesize_tunnel_l3_edges(&snap, &tun_edges);
    let _failed_ipsec = failed_ipsec_tunnel_interfaces(&snap, &tun_edges);
    let _up =
        is_ipsec_tunnel_operationally_up(&snap, &tun_edges, &NodeInterface::new("sw1", "Tunnel0"));
    let _reach = is_underlay_ip_reachable_fast(
        &l3,
        &owners,
        "sw1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
    );
    let _uvrf = resolve_tunnel_underlay_vrf(
        &snap,
        "sw1",
        "Tunnel0",
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
    );
    assert!(parse_scoped_endpoint("10.0.0.1@BLUE").is_some());
    assert!(parse_scoped_endpoint("10.0.0.1").is_some());

    // FleetPolicyStore standalone
    let mut fps = FleetPolicyStore::new();
    assert!(fps.is_empty());
    let _ =
        fps.intern_zone_policy_rule_arc(&Arc::new(ZonePolicyRule::new("R1", AclAction::Permit)));
    let _ = fps.memory_stats();
}

#[test]
fn topo_fact_bundle_and_isp_modeling() {
    // Fact bundle JSON roundtrip, MAC canonicalization, apply_fact_bundle
    assert_eq!(
        canonicalize_mac_address("0011.2233.4455"),
        "00:11:22:33:44:55"
    );
    assert_eq!(
        canonicalize_mac_address("aa-bb-cc-dd-ee-ff"),
        "aa:bb:cc:dd:ee:ff"
    );

    let mut bundle = OperationalFactBundle::new().with_apply_oper_status(true);
    let dev_fb = bundle.device_mut("r1");
    dev_fb.lldp_neighbors.push(LldpNeighborEntry {
        interface: "Ethernet1".to_string(),
        neighbor_hostname: "r2".to_string(),
        neighbor_interface: "Ethernet1".to_string(),
        neighbor_chassis_id: None,
        protocol: Some("lldp".to_string()),
    });
    dev_fb.arp_table.push(ArpEntry {
        vrf: Some(DEFAULT_VRF.to_string()),
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        mac: "0011.2233.4455".to_string(),
        interface: "Ethernet1".to_string(),
    });
    dev_fb.mac_table.push(MacTableEntry {
        vlan: 10,
        mac: "0011.2233.4455".to_string(),
        interface: "Ethernet1".to_string(),
    });
    dev_fb.interface_status.push(InterfaceOperStatus {
        interface: "Ethernet2".to_string(),
        oper_up: false,
        admin_up: true,
        speed_mbps: None,
    });

    let json = bundle.to_json().expect("fb to_json");
    let _pretty = bundle.to_json_pretty().expect("fb to_json_pretty");
    let back = OperationalFactBundle::from_json(&json).expect("fb from_json");

    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.0.1/30".parse().expect("v4")),
    );
    r1.interfaces.insert(
        "Ethernet2".to_string(),
        NeutralInterface::new("Ethernet2").with_ipv4_address("10.0.1.1/30".parse().expect("v4")),
    );
    let mut bgp = BgpProcess::new(65001);
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut nbr = BgpNeighbor::new(peer);
    nbr.remote_as = Some(65100);
    bgp.neighbors.insert(peer, nbr);
    r1.routing_mut().bgp_processes.push(bgp);

    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("r2".to_string());
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.0.2/30".parse().expect("v4")),
    );

    let mut snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_neutral(r1))
        .with_device("r2", NeutralDeviceConfig::from_neutral(r2));
    let report = snap.apply_fact_bundle(&back);
    assert!(report.lldp_links_added >= 1);

    // ISP configuration JSON modeling
    let isp_json = r#"{
        "borderInterfaces": [
            { "borderInterface": { "hostname": "r1", "interface": "Ethernet1" } }
        ],
        "filter": {
            "onlyRemoteIps": ["10.0.0.2"],
            "onlyRemoteAsns": [65100]
        },
        "ispNodeInfo": [
            {
                "asn": 65100,
                "name": "isp_65100",
                "ispAnnouncements": [
                    { "prefix": "198.51.100.0/24" }
                ]
            }
        ]
    }"#;
    let isp_summary = apply_isp_configuration_json(&mut snap, isp_json).expect("apply isp json");
    assert!(!isp_summary.isp_nodes.is_empty());
}
