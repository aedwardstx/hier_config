//! Targeted vendor-neutral behavioral tests closing remaining uncovered lines
//! in `hier_config_topology` (`snapshot.rs`, `advanced.rs`, `layer2.rs`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::Platform;
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVlan, PortRange, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, SwitchportMode, TunnelConfig, TunnelMode, VxlanVniConfig,
};
use hier_config_topology::layer2::parse_svi_vlan;
use hier_config_topology::{
    DeviceSource, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology, Layer2Node,
    NetworkSnapshot, NodeInterface, RuntimeResolutions, SnapshotFileParseStatus,
    parse_scoped_endpoint,
};

fn routed_dev(name: &str, iface_name: &str, cidr: &str) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.set_hostname(name);
    let mut iface = NeutralInterface::new(iface_name);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(cidr.parse::<Ipv4Prefix>().expect("v4 prefix"));
    cfg.interfaces.insert(iface_name.to_string(), iface);
    NeutralDeviceConfig::from_neutral(cfg)
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b90_topology_snapshot_prune_hydrate_resolve_deps_and_coverage() {
    // 1. HostEndpoint builders + RuntimeResolutions + helper parsers.
    let host = HostEndpoint::new("web-01", "eth0")
        .with_vrf("PROD")
        .with_enabled(true);
    assert_eq!(host.effective_vrf(), "PROD");
    assert_eq!(host.node_interface(), NodeInterface::new("web-01", "eth0"));

    let mut ext = RuntimeResolutions::new();
    assert!(ext.is_empty());
    let pfx: IpPrefix = "198.51.100.0/24".parse().expect("pfx");
    ext.insert_fqdn("api.example.com", vec![pfx]);
    assert!(!ext.is_empty());
    assert_eq!(
        ext.resolve_fqdn("API.EXAMPLE.COM").map(<[IpPrefix]>::len),
        Some(1)
    );
    ext.insert_isdb(
        "Example-Cloud",
        vec![IsdbServiceEndpoint::new(
            pfx,
            IpProtocol::Tcp,
            Some(PortRange::single(443)),
        )],
    );
    assert_eq!(
        ext.resolve_isdb("example-cloud")
            .map(<[IsdbServiceEndpoint]>::len),
        Some(1)
    );

    assert_eq!(parse_svi_vlan("Vlan10"), Some(10));
    assert_eq!(parse_svi_vlan("irb.20"), Some(20));
    assert_eq!(parse_svi_vlan("Ethernet1"), None);
    assert!(parse_scoped_endpoint("192.0.2.1").is_some());
    assert!(parse_scoped_endpoint("192.0.2.1@VRF_A").is_some());
    let l2n = Layer2Node::from_endpoint(&NodeInterface::new("r1", "Eth1"), Some(10));
    assert_eq!(l2n.node_interface(), NodeInterface::new("r1", "Eth1"));
    assert_eq!(Layer2Node::new("r1", "Eth1", Some(10)), l2n);

    // 2. SnapshotFileParseStatus + insert_devices + ACL/policy interning + modeling_coverage.
    let mut r1 = routed_dev("Core-R1", "GigabitEthernet0/1", "192.0.2.1/30");
    let mut r2 = routed_dev("Core-R2", "GigabitEthernet0/1", "192.0.2.2/30");

    let acl = IpAccessList {
        name: "EDGE_IN".to_string(),
        lines: vec![AclLine::new(AclAction::Permit)],
    };
    let pol = RoutePolicy {
        name: "EXPORT_ALL".to_string(),
        statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    };
    r1.neutral
        .security_mut()
        .ipv4_acls
        .insert("EDGE_IN".to_string(), acl.clone());
    r2.neutral
        .security_mut()
        .ipv4_acls
        .insert("EDGE_IN".to_string(), acl);
    r1.neutral
        .policy_mut()
        .route_policies
        .insert("EXPORT_ALL".to_string(), pol.clone());
    r2.neutral
        .policy_mut()
        .route_policies
        .insert("EXPORT_ALL".to_string(), pol);

    // Add subinterface (explicit parent + inferred parent) and LAG member for interface_dependencies.
    let sub_exp = NeutralInterface::new("GigabitEthernet0/1.100");
    r1.neutral
        .interfaces
        .insert("GigabitEthernet0/1.100".to_string(), sub_exp);
    let sub_inf = NeutralInterface::new("Port-Channel1.200");
    r1.neutral
        .interfaces
        .insert("Port-Channel1.200".to_string(), sub_inf);
    let mut lag_mem = NeutralInterface::new("Ethernet1");
    lag_mem.bundle_id = Some(Box::new("Port-Channel1".to_string()));
    r1.neutral
        .interfaces
        .insert("Ethernet1".to_string(), lag_mem);

    // Add VLAN + SVI for VLAN active / SVI operational checks.
    r1.neutral
        .switching_mut()
        .vlans
        .insert(10, NeutralVlan::new(10));
    let mut svi10 = NeutralInterface::new("Vlan10");
    svi10
        .l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/24".parse().expect("svi"));
    r1.neutral.interfaces.insert("Vlan10".to_string(), svi10);
    let mut acc10 = NeutralInterface::new("Ethernet2");
    acc10.l2_mut().mode = Some(SwitchportMode::Access);
    acc10.l2_mut().access_vlan = Some(10);
    r1.neutral.interfaces.insert("Ethernet2".to_string(), acc10);

    let l1 = Layer1Topology::from_edges([Layer1Edge::new(
        NodeInterface::new("Core-R1", "GigabitEthernet0/1"),
        NodeInterface::new("Core-R2", "GigabitEthernet0/1"),
    )]);

    let mut snap = NetworkSnapshot::new().with_layer1(l1).with_host(host);
    snap.insert_devices([("Core-R1".to_string(), r1), ("Core-R2".to_string(), r2)]);
    snap.set_device_source(
        "Core-R1",
        DeviceSource::new(Platform::CiscoIos, "core-r1.cfg"),
    );
    snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "core-r1.cfg",
        "CISCO_IOS",
        vec!["Core-R1".to_string()],
    ));
    snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "broken.cfg",
        "GENERIC",
        "synthetic syntax error",
    ));

    assert!(snap.raw_layer1().is_some());
    let acl_stats = snap.intern_device_acls();
    assert!(acl_stats.unique_acls >= 1);
    let _ = snap.acl_memory_stats();
    let _ = snap.acl_store();
    let _ = snap.intern_device_policies();
    let _ = snap.policy_memory_stats();

    // Device & interface name resolution (exact, case-insensitive, abbreviations).
    assert_eq!(snap.resolve_device_name("core-r1"), Some("Core-R1"));
    assert_eq!(
        snap.resolve_device_name("core-r1.corp.example"),
        Some("Core-R1")
    );
    assert_eq!(snap.resolve_device_name("nonexistent"), None);
    assert_eq!(
        snap.resolve_interface_name("Core-R1", "Gi0/1"),
        Some("GigabitEthernet0/1")
    );
    assert_eq!(
        snap.resolve_interface_name("Core-R1", "Eth1"),
        Some("Ethernet1")
    );
    assert_eq!(
        snap.resolve_interface_name("Core-R1", "Vl10"),
        Some("Vlan10")
    );
    assert_eq!(snap.resolve_interface_name("Core-R1", "Missing99"), None);

    // VLAN / SVI / interface_dependencies / modeling_coverage.
    let _ = snap.requires_explicit_vlan_definition("Core-R1");
    assert!(snap.is_vlan_active("Core-R1", 10));
    let _ = snap.effective_switchport_settings(&NodeInterface::new("Core-R1", "Ethernet2"));
    let l2_r = snap.synthesize_layer2();
    let _ = snap.is_svi_operationally_up(Some(&l2_r), &NodeInterface::new("Core-R1", "Vlan10"));
    let deps = snap.interface_dependencies("Core-R1");
    assert!(
        deps.len() >= 3,
        "expected Bind (explicit + inferred) and Aggregate deps"
    );
    let cov = snap.modeling_coverage();
    assert_eq!(cov.devices.len(), 2);

    // 3. try_prune_routed_link fast path (pure routed link) + fallback None paths.
    let mut pure_snap = NetworkSnapshot::new()
        .with_device("p1", routed_dev("p1", "Ethernet1", "192.0.2.1/30"))
        .with_device("p2", routed_dev("p2", "Ethernet1", "192.0.2.2/30"));
    let synth = pure_snap.synthesize();
    let pruned = synth
        .try_prune_routed_link(&pure_snap, "p1", "Ethernet1", "p2", "Ethernet1")
        .expect("pure routed link must prune incrementally");
    assert!(pruned.layer3.edges().is_empty());

    // Fallback None when endpoint has subinterface, tunnel source IP, or VXLAN source interface.
    let synth_r = snap.synthesize();
    assert!(
        synth_r
            .try_prune_routed_link(
                &snap,
                "Core-R1",
                "GigabitEthernet0/1",
                "Core-R2",
                "GigabitEthernet0/1"
            )
            .is_none(),
        "subinterface child must force full resynthesis"
    );

    // Tunnel source IP fallback.
    let mut tun_if = NeutralInterface::new("Tunnel0");
    tun_if.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        mode: Some(TunnelMode::IpsecIpv4),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    pure_snap
        .devices_mut()
        .get_mut("p1")
        .expect("p1")
        .neutral
        .interfaces
        .insert("Tunnel0".to_string(), tun_if);
    assert!(
        pure_snap
            .synthesize()
            .try_prune_routed_link(&pure_snap, "p1", "Ethernet1", "p2", "Ethernet1")
            .is_none()
    );

    // VXLAN source interface fallback.
    let mut vxlan_snap = NetworkSnapshot::new()
        .with_device("v1", routed_dev("v1", "Ethernet1", "192.0.2.1/30"))
        .with_device("v2", routed_dev("v2", "Ethernet1", "192.0.2.2/30"));
    vxlan_snap
        .devices_mut()
        .get_mut("v1")
        .expect("v1")
        .neutral
        .overlays_mut()
        .vxlan_vnis
        .insert(
            10010,
            VxlanVniConfig {
                vni: 10010,
                is_l3: false,
                vlan: Some(10),
                vrf: None,
                source_interface: Some("Ethernet1".to_string()),
                vtep_ip: None,
                flood_vteps: BTreeSet::new(),
                multicast_group: None,
                udp_port: 4789,
                route_distinguisher: None,
                import_rts: BTreeSet::new(),
                export_rts: BTreeSet::new(),
            },
        );
    assert!(
        vxlan_snap
            .synthesize()
            .try_prune_routed_link(&vxlan_snap, "v1", "Ethernet1", "v2", "Ethernet1")
            .is_none()
    );

    // 4. NetworkSnapshot serde round-trip + PartialEq + hydrate_device_from_residual_or_source
    //    (exercising merge_hydrated_model across security, policy, overlays, and services).
    assert_eq!(NetworkSnapshot::new(), NetworkSnapshot::new());
    let snap_json = serde_json::to_string(&snap).expect("serialize snapshot");
    let snap_rt: NetworkSnapshot = serde_json::from_str(&snap_json).expect("deserialize snapshot");
    assert_eq!(snap, snap_rt);
    assert_ne!(snap, NetworkSnapshot::new());
    let empty_json = serde_json::to_string(&NetworkSnapshot::new()).expect("serialize empty");
    let empty_rt: NetworkSnapshot = serde_json::from_str(&empty_json).expect("deserialize empty");
    assert_eq!(empty_rt, NetworkSnapshot::new());

    let mut promoted_dev = routed_dev("Core-R1", "GigabitEthernet0/1", "192.0.2.1/30");
    promoted_dev.neutral.security_mut().ipv4_acls.insert(
        "PROMOTED_ACL".to_string(),
        IpAccessList {
            name: "PROMOTED_ACL".to_string(),
            lines: vec![AclLine::new(AclAction::Permit)],
        },
    );
    promoted_dev
        .neutral
        .security_mut()
        .network_object_groups
        .insert(
            "NET_GRP_1".to_string(),
            hier_config_ir::NetworkObjectGroup::new("NET_GRP_1"),
        );
    promoted_dev.neutral.policy_mut().route_policies.insert(
        "PROMOTED_POL".to_string(),
        RoutePolicy {
            name: "PROMOTED_POL".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    promoted_dev.neutral.overlays_mut();
    promoted_dev.neutral.services_mut();

    let hydrated_res: Result<_, String> = snap.hydrate_device_from_residual_or_source(
        "Core-R1",
        |_residual| Ok(promoted_dev.clone()),
        |_source| Ok(promoted_dev.clone()),
    );
    assert!(hydrated_res.is_ok());
    let missing_res: Result<_, String> = snap.hydrate_device_from_residual_or_source(
        "NoSuchDev",
        |_| Ok(routed_dev("x", "Eth1", "192.0.2.1/30")),
        |_| Ok(routed_dev("x", "Eth1", "192.0.2.1/30")),
    );
    assert!(missing_res.is_err());
}

#[test]
fn b90_topology_layer2_and_advanced_accessors() {
    use hier_config_ir::VlanSet;
    use hier_config_topology::advanced::mlag_member_l2_edges;
    use hier_config_topology::{Layer2Topology, match_vlan_rewrite_pairs, synthesize_mlag_pairs};

    // 1. Layer2Topology accessors (broadcast domains, VLANs, logical_interface, stp_arc, edges_iter).
    let mut sw1 = NeutralConfig::new();
    sw1.set_hostname("sw1");
    let mut sw2 = NeutralConfig::new();
    sw2.set_hostname("sw2");

    let vlans_10_20: VlanSet = [10u16, 20u16].into_iter().collect();
    for sw in [&mut sw1, &mut sw2] {
        sw.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        sw.switching_mut().vlans.insert(20, NeutralVlan::new(20));
        let mut trk = NeutralInterface::new("Ethernet1");
        trk.l2_mut().mode = Some(SwitchportMode::Trunk);
        trk.l2_mut().allowed_vlans = vlans_10_20.clone();
        trk.l2_mut().native_vlan = Some(10);
        sw.interfaces.insert("Ethernet1".to_string(), trk);

        let mut acc = NeutralInterface::new("Ethernet2");
        acc.l2_mut().mode = Some(SwitchportMode::Access);
        acc.l2_mut().access_vlan = Some(20);
        sw.interfaces.insert("Ethernet2".to_string(), acc);

        let mut po = NeutralInterface::new("Port-Channel1");
        po.l2_mut().mode = Some(SwitchportMode::Trunk);
        po.l2_mut().allowed_vlans = vlans_10_20.clone();
        sw.interfaces.insert("Port-Channel1".to_string(), po);

        let mut mem = NeutralInterface::new("Ethernet3");
        mem.bundle_id = Some(Box::new("Port-Channel1".to_string()));
        sw.interfaces.insert("Ethernet3".to_string(), mem);
    }

    let mut svi_sw1 = NeutralInterface::new("Vlan10");
    svi_sw1
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/30".parse().expect("svi1"));
    sw1.interfaces.insert("Vlan10".to_string(), svi_sw1);
    let mut svi_sw2 = NeutralInterface::new("Vlan10");
    svi_sw2
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.2/30".parse().expect("svi2"));
    sw2.interfaces.insert("Vlan10".to_string(), svi_sw2);

    let l1 = Layer1Topology::from_edges([
        Layer1Edge::new(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        ),
        Layer1Edge::new(
            NodeInterface::new("sw1", "Ethernet3"),
            NodeInterface::new("sw2", "Ethernet3"),
        ),
    ]);

    let snap = NetworkSnapshot::new()
        .with_device("sw1", NeutralDeviceConfig::from_neutral(sw1))
        .with_device("sw2", NeutralDeviceConfig::from_neutral(sw2))
        .with_layer1(l1);

    let l2 = Layer2Topology::synthesize(&snap, snap.raw_layer1());
    assert!(!l2.is_empty());
    assert_eq!(l2.len(), l2.edges().len());
    assert!(l2.endpoint_count() > 0);
    assert_eq!(l2.edges_iter().len(), l2.edges().len());
    assert!(
        l2.logical_interface(&NodeInterface::new("sw1", "Ethernet3"))
            .is_some()
    );
    assert!(l2.broadcast_domain_count() > 0);
    let bds = l2.broadcast_domains();
    assert!(!bds.is_empty());
    let _ = l2.broadcast_domain_vlan(0);
    let _ = l2.broadcast_domain_endpoints(0);
    let ep_a = NodeInterface::new("sw1", "Ethernet2");
    let ep_b = NodeInterface::new("sw2", "Ethernet2");
    let _ = l2.broadcast_domain_id(&ep_a);
    let _ = l2.in_same_broadcast_domain(&ep_a, &ep_b);
    let _ = l2.stp();
    let _ = l2.stp_arc();
    let _ = l2.broadcast_domain_boundaries(&snap);

    let pairs = synthesize_mlag_pairs(&snap, snap.raw_layer1());
    let _ = mlag_member_l2_edges(&snap, &pairs);
    let _ = match_vlan_rewrite_pairs(&snap, &ep_a, &ep_b);
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b95_topology_delta_modeling_coverage_and_canonical_names() {
    use hier_config_ir::{ResidualConfig, SourceProvenance};
    use hier_config_topology::layer1::canonicalize_interface_name;
    use std::sync::Arc;

    // 1. canonicalize_interface_name across all vendor prefixes & edge cases.
    assert_eq!(canonicalize_interface_name(""), "");
    assert_eq!(canonicalize_interface_name("loopback"), "loopback");
    assert_eq!(canonicalize_interface_name("1/1"), "1/1");
    assert_eq!(canonicalize_interface_name("ge-0/0/1"), "ge-0/0/1");
    assert_eq!(
        canonicalize_interface_name("Hu1/0/1"),
        "hundredgigabitethernet1/0/1"
    );
    assert_eq!(
        canonicalize_interface_name("Fo1/0/1"),
        "fortygigabitethernet1/0/1"
    );
    assert_eq!(
        canonicalize_interface_name("Twe1/0/1"),
        "twentyfivegigabitethernet1/0/1"
    );
    assert_eq!(
        canonicalize_interface_name("Te1/0/1"),
        "tengigabitethernet1/0/1"
    );
    assert_eq!(
        canonicalize_interface_name("Fi1/0/1"),
        "fivegigabitethernet1/0/1"
    );
    assert_eq!(
        canonicalize_interface_name("Tw1/0/1"),
        "twogigabitethernet1/0/1"
    );
    assert_eq!(canonicalize_interface_name("Fa0/1"), "fastethernet0/1");
    assert_eq!(canonicalize_interface_name("Be10"), "bundle-ether10");
    assert_eq!(canonicalize_interface_name("Lo0"), "loopback0");
    assert_eq!(canonicalize_interface_name("Mgmt0"), "management0");
    assert_eq!(canonicalize_interface_name("Tu0"), "tunnel0");
    assert_eq!(canonicalize_interface_name("Se0/0"), "serial0/0");
    assert_eq!(
        canonicalize_interface_name("Ap1/0/1"),
        "appgigabitethernet1/0/1"
    );

    // 2. try_apply_topology_delta: no-op edit, pure-L3 link shutdown, node failure, and fallbacks.
    let base = NetworkSnapshot::new()
        .with_device("r1", routed_dev("r1", "Ethernet1", "192.0.2.1/30"))
        .with_device("r2", routed_dev("r2", "Ethernet1", "192.0.2.2/30"));
    let base_synth = base.synthesize();

    // 2a. No-op topology delta (ACL-only edit).
    let mut noop_target = base.clone();
    noop_target
        .devices_mut()
        .get_mut("r1")
        .expect("r1")
        .neutral
        .security_mut()
        .ipv4_acls
        .insert_val(
            "NEW_ACL",
            IpAccessList {
                name: "NEW_ACL".to_string(),
                lines: vec![AclLine::new(AclAction::Permit)],
            },
        );
    let inc_noop = base_synth
        .try_apply_topology_delta(&base, &noop_target)
        .expect("ACL-only edit must use delta fast path");
    assert_eq!(inc_noop, noop_target.synthesize());

    // 2b. Pure-L3 link shutdown (`enabled: true -> false`).
    let mut link_down = base.clone();
    link_down
        .devices_mut()
        .get_mut("r1")
        .expect("r1")
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .expect("e1")
        .enabled = Some(false);
    let inc_down = base_synth
        .try_apply_topology_delta(&base, &link_down)
        .expect("pure-routed link shutdown must use delta fast path");
    assert_eq!(inc_down, link_down.synthesize());
    assert!(inc_down.layer3.edges().is_empty());

    // 2c. Fallback None cases: host change, MTU change, switching change, device count change.
    let with_host = base.clone().with_host(HostEndpoint::new("h1", "eth0"));
    assert!(
        base_synth
            .try_apply_topology_delta(&base, &with_host)
            .is_none()
    );

    let mut mtu_changed = base.clone();
    mtu_changed
        .devices_mut()
        .get_mut("r1")
        .expect("r1")
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .expect("e1")
        .mtu = Some(9000);
    assert!(
        base_synth
            .try_apply_topology_delta(&base, &mtu_changed)
            .is_none()
    );

    let mut sw_changed = base.clone();
    sw_changed
        .devices_mut()
        .get_mut("r1")
        .expect("r1")
        .neutral
        .switching_mut()
        .vlans
        .insert(10, NeutralVlan::new(10));
    assert!(
        base_synth
            .try_apply_topology_delta(&base, &sw_changed)
            .is_none()
    );

    let mut plat_changed = base.clone();
    plat_changed.set_device_source("r1", DeviceSource::new(Platform::AristaEos, "r1.cfg"));
    assert!(
        base_synth
            .try_apply_topology_delta(&base, &plat_changed)
            .is_none()
    );

    // 3. modeling_coverage across all 3 line-count sources (raw_config, raw_non_comment_lines, estimate)
    //    plus residual tree lines.
    let mut d_raw = routed_dev("d-raw", "Ethernet1", "192.0.2.1/30");
    d_raw.provenance = Some(Arc::new(SourceProvenance {
        raw_config: Some(
            "! comment\n# hash\n// slash\n-- dash\n\nhostname d-raw\ninterface Ethernet1\n ip address 192.0.2.1/30\n"
                .to_string(),
        ),
        ..Default::default()
    }));
    let mut residual = ResidualConfig::empty_for_platform(Platform::CiscoIos);
    let root = residual.tree.root;
    let if_node = residual
        .tree
        .add_child(root, "interface Ethernet1", false, false)
        .expect("if_node");
    residual
        .tree
        .add_child(if_node, "custom-knob foo", false, false)
        .expect("knob");
    residual
        .tree
        .add_child(root, "service timestamps debug", false, false)
        .expect("global");
    d_raw.residual = residual;

    let d_src = routed_dev("d-src", "Ethernet1", "192.0.2.2/30");
    let d_est = routed_dev("d-est", "Ethernet1", "192.0.2.5/30");

    let mut cov_snap = NetworkSnapshot::new()
        .with_device("d-raw", d_raw)
        .with_device("d-src", d_src)
        .with_device("d-est", d_est);
    cov_snap.set_device_source(
        "d-src",
        DeviceSource::new(Platform::CiscoIos, "d-src.cfg").with_raw_non_comment_lines(25),
    );
    let summary = cov_snap.modeling_coverage();
    assert_eq!(summary.device_count, 3);
    assert!(summary.residual_lines >= 2);
    assert!(!summary.top_residual_prefixes.is_empty());
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b95_topology_qinq_stp_mstp_mlag_and_l2_mismatch() {
    use hier_config_ir::evpn::MlagDomain;
    use hier_config_ir::{StpConfig, StpMode, VlanSet};
    use hier_config_topology::{Layer2Topology, StpPortRole, StpTopology};

    // 1. 802.1ad Dot1qTunnel QinQ (CE1 -> PE1 -> PE2 -> CE2) + trunk native-VLAN mismatch.
    let mut ce1 = NeutralConfig::new();
    ce1.set_hostname("ce1");
    let mut ce1_e1 = NeutralInterface::new("Ethernet1");
    ce1_e1.l2_mut().mode = Some(SwitchportMode::Trunk);
    ce1_e1.l2_mut().allowed_vlans = [10u16, 20u16].into_iter().collect();
    ce1_e1.l2_mut().native_vlan = Some(10);
    ce1.interfaces.insert("Ethernet1".to_string(), ce1_e1);

    let mut ce2 = NeutralConfig::new();
    ce2.set_hostname("ce2");
    let mut ce2_e1 = NeutralInterface::new("Ethernet1");
    ce2_e1.l2_mut().mode = Some(SwitchportMode::Trunk);
    ce2_e1.l2_mut().allowed_vlans = [10u16, 20u16].into_iter().collect();
    ce2_e1.l2_mut().native_vlan = Some(20); // native mismatch vs ce1
    ce2.interfaces.insert("Ethernet1".to_string(), ce2_e1);

    let mut pe1 = NeutralConfig::new();
    pe1.set_hostname("pe1");
    pe1.switching_mut().vlans.insert(100, NeutralVlan::new(100));
    let mut pe1_uni = NeutralInterface::new("Ethernet1");
    pe1_uni.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
    pe1_uni.l2_mut().access_vlan = Some(100);
    pe1.interfaces.insert("Ethernet1".to_string(), pe1_uni);
    let mut pe1_core = NeutralInterface::new("Ethernet2");
    pe1_core.l2_mut().mode = Some(SwitchportMode::Trunk);
    pe1_core.l2_mut().allowed_vlans = std::iter::once(100u16).collect();
    pe1.interfaces.insert("Ethernet2".to_string(), pe1_core);

    let mut pe2 = NeutralConfig::new();
    pe2.set_hostname("pe2");
    pe2.switching_mut().vlans.insert(100, NeutralVlan::new(100));
    let mut pe2_cust = NeutralInterface::new("Ethernet1");
    pe2_cust.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
    pe2_cust.l2_mut().access_vlan = Some(100);
    pe2.interfaces.insert("Ethernet1".to_string(), pe2_cust);
    let mut pe2_core = NeutralInterface::new("Ethernet2");
    pe2_core.l2_mut().mode = Some(SwitchportMode::Trunk);
    pe2_core.l2_mut().allowed_vlans = std::iter::once(100u16).collect();
    pe2.interfaces.insert("Ethernet2".to_string(), pe2_core);

    let qinq_l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("ce1", "Ethernet1"),
            NodeInterface::new("pe1", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("pe1", "Ethernet2"),
            NodeInterface::new("pe2", "Ethernet2"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("pe2", "Ethernet1"),
            NodeInterface::new("ce2", "Ethernet1"),
        );
    let qinq_snap = NetworkSnapshot::new()
        .with_device("ce1", NeutralDeviceConfig::from_neutral(ce1))
        .with_device("ce2", NeutralDeviceConfig::from_neutral(ce2))
        .with_device("pe1", NeutralDeviceConfig::from_neutral(pe1))
        .with_device("pe2", NeutralDeviceConfig::from_neutral(pe2))
        .with_layer1(qinq_l1);
    let qinq_l2 = Layer2Topology::synthesize(&qinq_snap, qinq_snap.raw_layer1());
    assert!(!qinq_l2.is_empty());
    assert!(
        !qinq_l2
            .broadcast_domain_ids(&NodeInterface::new("ce1", "Ethernet1"))
            .is_empty()
    );

    // 2. 3-switch MSTP triangle with IEEE 802.1t bandwidth_kbps path costs -> blocked port.
    let make_mstp_sw = |name: &str, prio: u16, bw_e1: u64, bw_e2: u64| {
        let mut cfg = NeutralConfig::new();
        cfg.set_hostname(name);
        cfg.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        cfg.switching_mut().vlans.insert(20, NeutralVlan::new(20));
        let mut stp = StpConfig::new(StpMode::Mstp);
        stp.bridge_priority = Some(prio);
        stp.vlan_priorities.insert(10, prio);
        stp.vlan_priorities.insert(20, prio);
        let mut msti_vlans = VlanSet::new();
        msti_vlans.insert(10);
        msti_vlans.insert(20);
        cfg.switching_mut().stp = Some(stp);

        for (ifn, bw) in [("Ethernet1", bw_e1), ("Ethernet2", bw_e2)] {
            let mut iface = NeutralInterface::new(ifn);
            iface.bandwidth_kbps = Some(bw);
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            iface.l2_mut().allowed_vlans = msti_vlans.clone();
            cfg.interfaces.insert(ifn.to_string(), iface);
        }
        NeutralDeviceConfig::from_neutral(cfg)
    };

    let mstp_l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("sw2", "Ethernet2"),
            NodeInterface::new("sw3", "Ethernet2"),
        );
    let mstp_snap = NetworkSnapshot::new()
        .with_device("sw1", make_mstp_sw("sw1", 4096, 10_000_000, 10_000_000))
        .with_device("sw2", make_mstp_sw("sw2", 8192, 10_000_000, 1_000_000))
        .with_device("sw3", make_mstp_sw("sw3", 32768, 10_000_000, 1_000_000))
        .with_layer1(mstp_l1);
    let mstp_l2 = Layer2Topology::synthesize(&mstp_snap, mstp_snap.raw_layer1());
    let stp = mstp_l2.stp();
    assert!(!stp.is_empty());
    assert_eq!(stp.root_bridge(10), Some("sw1"));
    assert_eq!(stp.root_bridge(20), Some("sw1"));
    assert!(stp.vlan(10).is_some());
    assert!(!stp.vlans().is_empty());
    assert!(!stp.blocked_ports(10).is_empty());
    assert!(!stp.all_port_states().is_empty());
    assert!(mstp_l2.stp_blocked_edges_iter().len() > 0);
    assert!(!mstp_l2.stp_blocked_edges().is_empty());
    for st in stp.all_port_states() {
        assert_eq!(st.role.to_string(), st.role.as_str());
        let _ = st.role.is_forwarding();
        assert_eq!(
            stp.is_port_blocked(
                st.vlan,
                &NodeInterface::new(st.node.clone(), st.interface.clone())
            ),
            st.role == StpPortRole::Blocked
        );
    }
    let direct_stp = StpTopology::synthesize(&mstp_snap, &mstp_l2.edges());
    assert!(!direct_stp.is_empty());

    // 3. MLAG dual-homed STP & peer-address matching.
    let make_mlag_peer = |name: &str, local_ip: &str, peer_ip: &str| {
        let mut cfg = NeutralConfig::new();
        cfg.set_hostname(name);
        cfg.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        cfg.switching_mut()
            .vlans
            .insert(4094, NeutralVlan::new(4094));
        let mut member_lags = std::collections::BTreeMap::new();
        member_lags.insert(10, "Port-Channel10".to_string());
        cfg.switching_mut().mlag = Some(MlagDomain {
            domain_id: "100".to_string(),
            peer_link: Some("Port-Channel100".to_string()),
            peer_address: Some(peer_ip.parse().expect("peer ip")),
            local_interface: Some("Vlan4094".to_string()),
            member_lags,
            ..Default::default()
        });
        let mut svi_peer = NeutralInterface::new("Vlan4094");
        svi_peer
            .l3_mut()
            .ipv4_addresses
            .push(local_ip.parse().expect("local ip"));
        cfg.interfaces.insert("Vlan4094".to_string(), svi_peer);

        let mut peer_po = NeutralInterface::new("Port-Channel100");
        peer_po.l2_mut().mode = Some(SwitchportMode::Trunk);
        peer_po.l2_mut().allowed_vlans = [10u16, 4094u16].into_iter().collect();
        cfg.interfaces
            .insert("Port-Channel100".to_string(), peer_po);
        let mut peer_mem = NeutralInterface::new("Ethernet1");
        peer_mem.bundle_id = Some(Box::new("Port-Channel100".to_string()));
        cfg.interfaces.insert("Ethernet1".to_string(), peer_mem);

        let mut down_po = NeutralInterface::new("Port-Channel10");
        down_po.l2_mut().mode = Some(SwitchportMode::Trunk);
        down_po.l2_mut().allowed_vlans = std::iter::once(10u16).collect();
        cfg.interfaces.insert("Port-Channel10".to_string(), down_po);
        let mut down_mem = NeutralInterface::new("Ethernet2");
        down_mem.bundle_id = Some(Box::new("Port-Channel10".to_string()));
        cfg.interfaces.insert("Ethernet2".to_string(), down_mem);

        NeutralDeviceConfig::from_neutral(cfg)
    };

    let mut leaf = NeutralConfig::new();
    leaf.set_hostname("leaf1");
    leaf.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    let mut leaf_po = NeutralInterface::new("Port-Channel1");
    leaf_po.l2_mut().mode = Some(SwitchportMode::Trunk);
    leaf_po.l2_mut().allowed_vlans = std::iter::once(10u16).collect();
    leaf.interfaces.insert("Port-Channel1".to_string(), leaf_po);
    for ifn in ["Ethernet1", "Ethernet2"] {
        let mut m = NeutralInterface::new(ifn);
        m.bundle_id = Some(Box::new("Port-Channel1".to_string()));
        leaf.interfaces.insert(ifn.to_string(), m);
    }

    let mlag_l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("agg1", "Ethernet1"),
            NodeInterface::new("agg2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("agg1", "Ethernet2"),
            NodeInterface::new("leaf1", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("agg2", "Ethernet2"),
            NodeInterface::new("leaf1", "Ethernet2"),
        );
    let mlag_snap = NetworkSnapshot::new()
        .with_device(
            "agg1",
            make_mlag_peer("agg1", "10.255.0.1/30", "10.255.0.2"),
        )
        .with_device(
            "agg2",
            make_mlag_peer("agg2", "10.255.0.2/30", "10.255.0.1"),
        )
        .with_device("leaf1", NeutralDeviceConfig::from_neutral(leaf))
        .with_layer1(mlag_l1);
    let mlag_synth = mlag_snap.synthesize();
    assert_eq!(mlag_synth.mlag_pairs.len(), 1);
    assert!(!mlag_synth.layer2.is_empty());
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b95_topology_l3_rfc5549_unnumbered_pe_ce_and_fhrp_active_gateway() {
    use hier_config_ir::{FhrpProtocol, FirstHopRedundancyGroup, Ipv6Prefix};
    use hier_config_topology::advanced::resolve_fhrp_active_owners_with_checks;

    // 1. RFC 5549 (ipv4_forwarding_enabled + auto link-local fe80::/64) + unnumbered 802.1Q subif
    //    + PE-CE cross-VRF /31 + FhrpProtocol::ActiveGateway + VRRP split-brain/track decrement.
    let mut r1 = NeutralConfig::new();
    r1.set_hostname("r1");
    let mut r1_lo = NeutralInterface::new("Loopback0");
    r1_lo
        .l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/32".parse().expect("lo"));
    r1.interfaces.insert("Loopback0".to_string(), r1_lo);
    let mut r1_e1 = NeutralInterface::new("Ethernet1");
    r1_e1.l3_mut().ipv4_forwarding_enabled = true; // RFC 5549
    r1.interfaces.insert("Ethernet1".to_string(), r1_e1);
    let mut r1_sub = NeutralInterface::new("Ethernet2.100");
    r1_sub.l3_mut().unnumbered_donor = Some("Loopback0".to_string());
    r1_sub.l2_mut().access_vlan = Some(100);
    r1.interfaces.insert("Ethernet2.100".to_string(), r1_sub);
    r1.interfaces
        .insert("Ethernet2".to_string(), NeutralInterface::new("Ethernet2"));
    let mut r1_ce = NeutralInterface::new("Ethernet3");
    r1_ce.l3_mut().vrf = Some("CUST_A".to_string());
    r1_ce
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.0/31".parse().expect("/31"));
    r1.interfaces.insert("Ethernet3".to_string(), r1_ce);

    // FHRP ActiveGateway + VRRP on Vlan10 (with cabled access port so SVI is oper-up).
    r1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    let mut r1_svi = NeutralInterface::new("Vlan10");
    r1_svi
        .l3_mut()
        .ipv4_addresses
        .push("10.10.0.2/24".parse().expect("svi"));
    r1_svi
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::ActiveGateway,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            priority: 100,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1_svi
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 254)),
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert("Vlan10".to_string(), r1_svi);
    let mut r1_acc = NeutralInterface::new("Ethernet4");
    r1_acc.l2_mut().mode = Some(SwitchportMode::Access);
    r1_acc.l2_mut().access_vlan = Some(10);
    r1.interfaces.insert("Ethernet4".to_string(), r1_acc);

    let mut r2 = NeutralConfig::new();
    r2.set_hostname("r2");
    let mut r2_e1 = NeutralInterface::new("Ethernet1");
    r2_e1.l3_mut().ipv4_forwarding_enabled = true; // no loopback -> exercises RFC 3927 fallback!
    r2_e1
        .l3_mut()
        .ipv6_addresses
        .push("fe80::2/64".parse::<Ipv6Prefix>().expect("ll"));
    r2.interfaces.insert("Ethernet1".to_string(), r2_e1);
    let mut r2_lo = NeutralInterface::new("Loopback0");
    r2_lo
        .l3_mut()
        .ipv4_addresses
        .push("198.51.100.2/32".parse().expect("lo"));
    r2.interfaces.insert("Loopback0".to_string(), r2_lo);
    let mut r2_sub = NeutralInterface::new("Ethernet2.100");
    r2_sub.l3_mut().unnumbered_donor = Some("Loopback0".to_string());
    r2_sub.l2_mut().access_vlan = Some(100);
    r2.interfaces.insert("Ethernet2.100".to_string(), r2_sub);
    r2.interfaces
        .insert("Ethernet2".to_string(), NeutralInterface::new("Ethernet2"));
    let mut r2_ce = NeutralInterface::new("Ethernet3");
    r2_ce
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/31".parse().expect("/31")); // default VRF vs CUST_A cross-VRF /31
    r2.interfaces.insert("Ethernet3".to_string(), r2_ce);

    r2.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    let mut r2_svi = NeutralInterface::new("Vlan10");
    r2_svi
        .l3_mut()
        .ipv4_addresses
        .push("10.10.0.3/24".parse().expect("svi"));
    r2_svi
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::ActiveGateway,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            priority: 100,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r2_svi
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 254)),
            priority: 100,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r2.interfaces.insert("Vlan10".to_string(), r2_svi);
    let mut r2_acc = NeutralInterface::new("Ethernet4");
    r2_acc.l2_mut().mode = Some(SwitchportMode::Access);
    r2_acc.l2_mut().access_vlan = Some(10);
    r2.interfaces.insert("Ethernet4".to_string(), r2_acc);

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet1"),
            NodeInterface::new("r2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet2"),
            NodeInterface::new("r2", "Ethernet2"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet3"),
            NodeInterface::new("r2", "Ethernet3"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet4"),
            NodeInterface::new("r2", "Ethernet4"),
        );
    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_neutral(r1))
        .with_device("r2", NeutralDeviceConfig::from_neutral(r2))
        .with_layer1(l1);
    let synth = snap.synthesize();
    assert!(!synth.layer3.edges().is_empty());

    // ActiveGateway yields both active owners; VRRP with hello blocker triggers split-brain.
    let (owners, splits) = resolve_fhrp_active_owners_with_checks(
        &snap,
        &synth.layer2,
        |_node, _tid| true,
        |_a, _b, proto, _vip| (proto == FhrpProtocol::Vrrp).then(|| "ACL blocks VRRP".to_string()),
    );
    assert_eq!(
        owners
            .iter()
            .filter(|o| o.protocol == FhrpProtocol::ActiveGateway)
            .count(),
        2
    );
    assert_eq!(splits.len(), 1);
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b95_topology_cohort_interning_acl_cache_l1_and_fact_bundle() {
    use hier_config_ir::firewall::{ApplicationGroup, ZonePolicyRule};
    use hier_config_ir::{
        AsPathAccessList, AsPathAccessListEntry, CommunityList, CommunityListEntry, Ipv6AccessList,
        Ipv6AclLine, NetworkObjectGroup, PrefixList, PrefixListEntry, ServiceObjectGroup,
    };
    use hier_config_topology::acl_intern::SnapshotAclCache;
    use hier_config_topology::fact_bundle::{
        ArpEntry, DeviceFactBundle, InterfaceOperStatus, LldpNeighborEntry, MacTableEntry,
        OperationalFactBundle, canonicalize_mac_address,
    };

    // 1. Cohort overlay interning (>= 8 entries across 3 devices) exercising 128-bit field hashers.
    let make_templated_dev = |name: &str, unique_idx: u8| {
        let mut cfg = NeutralConfig::new();
        cfg.set_hostname(name);
        cfg.management_mut().identity.domain_name = Some("fleet.example".to_string());
        for i in 0..9u8 {
            let acl_name = format!("SHARED_V4_{i}");
            let mut line = AclLine::new(AclAction::Permit);
            line.sequence = Some(10);
            line.src_prefix = Some(Ipv4Prefix::new(Ipv4Addr::new(10, i, 0, 0), 16).expect("v4"));
            cfg.security_mut().ipv4_acls.insert_val(
                acl_name.clone(),
                IpAccessList {
                    name: acl_name,
                    lines: vec![line],
                },
            );
            let v6_name = format!("SHARED_V6_{i}");
            cfg.security_mut().ipv6_acls.insert_val(
                v6_name.clone(),
                Ipv6AccessList {
                    name: v6_name,
                    lines: vec![Ipv6AclLine::new(AclAction::Permit)],
                },
            );
            let ng_name = format!("NG_{i}");
            cfg.security_mut()
                .network_object_groups
                .insert_val(ng_name.clone(), NetworkObjectGroup::new(ng_name));
            let sg_name = format!("SG_{i}");
            cfg.security_mut()
                .service_object_groups
                .insert_val(sg_name.clone(), ServiceObjectGroup::new(sg_name));
            let pl_name = format!("PL_{i}");
            cfg.policy_mut().prefix_lists.insert_val(
                pl_name.clone(),
                PrefixList {
                    name: pl_name,
                    entries: vec![PrefixListEntry {
                        sequence: Some(10),
                        action: AclAction::Permit,
                        prefix: IpPrefix::V4(
                            Ipv4Prefix::new(Ipv4Addr::new(10, i, 0, 0), 16).expect("v4"),
                        ),
                        min_prefix_len: None,
                        max_prefix_len: None,
                    }],
                },
            );
            let cl_name = format!("CL_{i}");
            cfg.policy_mut().community_lists.insert_val(
                cl_name.clone(),
                CommunityList {
                    name: cl_name,
                    expanded: false,
                    entries: vec![CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec![format!("65001:{i}")],
                    }],
                },
            );
            let ap_name = format!("AP_{i}");
            cfg.policy_mut().as_path_lists.insert_val(
                ap_name.clone(),
                AsPathAccessList {
                    name: ap_name,
                    entries: vec![AsPathAccessListEntry {
                        action: AclAction::Permit,
                        regex: format!("_{i}_"),
                    }],
                },
            );
            let rp_name = format!("RP_{i}");
            cfg.policy_mut().route_policies.insert_val(
                rp_name.clone(),
                RoutePolicy {
                    name: rp_name,
                    statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
                },
            );
        }
        // Per-device delta entry so overlay has overrides too.
        let uniq_acl = format!("LOCAL_V4_{unique_idx}");
        cfg.security_mut().ipv4_acls.insert_val(
            uniq_acl.clone(),
            IpAccessList {
                name: uniq_acl,
                lines: vec![AclLine::new(AclAction::Deny)],
            },
        );
        cfg.security_mut()
            .application_groups
            .insert("WEB".to_string(), ApplicationGroup::new("WEB"));
        cfg.security_mut()
            .zone_policies
            .push(std::sync::Arc::new(ZonePolicyRule::new(
                "ALLOW",
                AclAction::Permit,
            )));
        let mut iface = NeutralInterface::new("Ethernet1");
        iface
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, unique_idx), 24).expect("v4"));
        cfg.interfaces.insert("Ethernet1".to_string(), iface);
        NeutralDeviceConfig::from_neutral(cfg)
    };

    let mut snap = NetworkSnapshot::new()
        .with_device("d1", make_templated_dev("d1", 1))
        .with_device("d2", make_templated_dev("d2", 2))
        .with_device("d3", make_templated_dev("d3", 3));
    let pol_stats = snap.intern_device_policies();
    assert!(pol_stats.unique_route_policies >= 9);
    let acl_stats = snap.intern_device_acls();
    assert!(acl_stats.unique_ipv4_acls >= 9);
    assert!(acl_stats.unique_ipv6_acls >= 9);

    // Direct SnapshotAclCache API: intern_ipv4/v6, intern_canonical_ipv4/v6, get_ipv4/v6, PartialEq.
    let mut cache = SnapshotAclCache::new();
    let v4 = IpAccessList {
        name: "TEST_V4".to_string(),
        lines: vec![AclLine::new(AclAction::Permit)],
    };
    let c4 = cache.intern_ipv4("d1", &v4);
    let _ = cache.intern_canonical_ipv4("d2", &c4);
    assert!(cache.get_ipv4("d1", "TEST_V4").is_some());
    assert!(cache.get_ipv4("d2", "TEST_V4").is_some());
    let v6 = Ipv6AccessList {
        name: "TEST_V6".to_string(),
        lines: vec![Ipv6AclLine::new(AclAction::Permit)],
    };
    let c6 = cache.intern_ipv6("d1", &v6);
    let _ = cache.intern_canonical_ipv6("d2", &c6);
    assert!(cache.get_ipv6("d1", "TEST_V6").is_some());
    assert!(cache.get_ipv6("d2", "TEST_V6").is_some());
    assert_eq!(cache, SnapshotAclCache::new());
    assert!(cache.store().unique_count() >= 2);
    assert_eq!(cache.memory_stats().total_bindings, 4);

    // 2. Layer1Topology operations & scoped_to_nodes.
    let e_ab = Layer1Edge::new(
        NodeInterface::new("d1", "Ethernet1"),
        NodeInterface::new("d2", "Ethernet1"),
    );
    let e_ba = e_ab.reversed();
    let mut l1 = Layer1Topology::new()
        .with_edge(e_ab.clone())
        .with_edge(e_ba);
    l1.add_edge(e_ab); // existing endpoints fast path
    l1.add_bidirectional_edge(
        NodeInterface::new("d2", "Ethernet1"),
        NodeInterface::new("d3", "Ethernet1"),
    );
    assert!(l1.contains(
        &NodeInterface::new("d1", "Ethernet1"),
        &NodeInterface::new("d2", "Ethernet1")
    ));
    assert!(
        !l1.neighbors(&NodeInterface::new("d1", "Ethernet1"))
            .is_empty()
    );
    assert!(
        l1.neighbors(&NodeInterface::new("missing", "Eth0"))
            .is_empty()
    );
    let l1_json = serde_json::to_string(&l1).expect("ser l1");
    let l1_rt: Layer1Topology = serde_json::from_str(&l1_json).expect("de l1");
    assert_eq!(l1, l1_rt);
    let scoped_empty = l1.scoped_to_nodes(&BTreeSet::new());
    assert!(scoped_empty.is_empty());
    let scoped_d1_d2 = l1.scoped_to_nodes(&BTreeSet::from(["d1".to_string(), "d2".to_string()]));
    assert_eq!(scoped_d1_d2.len(), 2);
    let pruned_l1 = l1.without_endpoints(
        &NodeInterface::new("d3", "Ethernet1"),
        &NodeInterface::new("missing", "Eth0"),
    );
    assert_eq!(pruned_l1.len(), 2);

    // 3. OperationalFactBundle + apply_fact_bundle + canonicalize_mac_address.
    assert_eq!(
        canonicalize_mac_address("AA-BB-CC-DD-EE-FF"),
        "aa:bb:cc:dd:ee:ff"
    );
    assert_eq!(canonicalize_mac_address("invalid-mac"), "invalid-mac");
    let mut bundle = OperationalFactBundle::new().with_apply_oper_status(true);
    let d1_facts = bundle.device_mut("d1");
    d1_facts.lldp_neighbors.push(LldpNeighborEntry {
        interface: "Ethernet1".to_string(),
        neighbor_hostname: "d2".to_string(),
        neighbor_interface: "Ethernet1".to_string(),
        neighbor_chassis_id: None,
        protocol: Some("lldp".to_string()),
    });
    d1_facts.interface_status.push(InterfaceOperStatus {
        interface: "Ethernet1".to_string(),
        oper_up: true,
        admin_up: true,
        speed_mbps: Some(1000),
    });
    d1_facts.arp_table.push(ArpEntry {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
        mac: "0011.2233.4455".to_string(),
        interface: "Ethernet1".to_string(),
        vrf: None,
    });
    d1_facts.mac_table.push(MacTableEntry {
        mac: "00:11:22:33:44:55".to_string(),
        vlan: 10,
        interface: "Ethernet1".to_string(),
    });
    let bundle = bundle.with_device("d3", DeviceFactBundle::default());
    let b_json = bundle.to_json().expect("to_json");
    let _ = bundle.to_json_pretty().expect("to_json_pretty");
    let b_rt = OperationalFactBundle::from_json(&b_json).expect("from_json");
    assert_eq!(bundle, b_rt);
    let report = snap.apply_fact_bundle(&bundle);
    assert_eq!(report.lldp_links_added, 1);
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b96_topology_targeted_uncovered_blocks() {
    use std::collections::BTreeMap;
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    use hier_config_ir::evpn::MlagDomain;
    use hier_config_ir::firewall::{FilterInterfaceMatch, SecurityZone, ZonePolicyRule};
    use hier_config_ir::policy_fwd::{NatPool, PbrPolicy};
    use hier_config_ir::vendor_ext::{PlatformExtensionData, VendorExtension};
    use hier_config_ir::{
        Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, MetricOp, NetworkObjectGroup, RouteMetricMatch,
        RouteSourceProtocol, ServiceObjectGroup, StructureId, StructureKind, TermFlow,
    };
    use hier_config_topology::Layer2Topology;
    use hier_config_topology::advanced::{
        mlag_member_l2_edges, resolve_tunnel_underlay_vrf, synthesize_mlag_pairs,
    };

    // 1. parse_scoped_endpoint all syntactic forms.
    assert!(parse_scoped_endpoint("").is_none());
    assert!(parse_scoped_endpoint("fe80::1%").is_none());
    assert_eq!(
        parse_scoped_endpoint("fe80::1%Ethernet1@rtr1"),
        Some((
            IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("v6")),
            Some("Ethernet1".to_string()),
            Some("rtr1".to_string()),
        ))
    );
    assert_eq!(
        parse_scoped_endpoint("fe80::1%rtr1[Ethernet1]"),
        Some((
            IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("v6")),
            Some("Ethernet1".to_string()),
            Some("rtr1".to_string()),
        ))
    );
    assert_eq!(
        parse_scoped_endpoint("fe80::1%Ethernet1"),
        Some((
            IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("v6")),
            Some("Ethernet1".to_string()),
            None,
        ))
    );
    assert_eq!(
        parse_scoped_endpoint("2001:db8::1@rtr1"),
        Some((
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6")),
            None,
            Some("rtr1".to_string()),
        ))
    );

    // 2. snapshot.rs: has_other_vrf_overlap (IPv4 + IPv6) during try_apply_topology_delta.
    let mut ov_r1 = NeutralConfig::new();
    ov_r1.set_hostname("ov-r1");
    let mut ov_r1_e1 = NeutralInterface::new("Ethernet1");
    ov_r1_e1.l3_mut().vrf = Some("VRF_A".to_string());
    ov_r1_e1
        .l3_mut()
        .ipv4_addresses
        .push("10.50.0.1/24".parse().expect("v4"));
    ov_r1_e1
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:50::1/64".parse().expect("v6"));
    ov_r1.interfaces.insert("Ethernet1".to_string(), ov_r1_e1);

    let mut ov_r2 = NeutralConfig::new();
    ov_r2.set_hostname("ov-r2");
    let mut ov_r2_e1 = NeutralInterface::new("Ethernet1");
    ov_r2_e1.l3_mut().vrf = Some("VRF_B".to_string());
    ov_r2_e1
        .l3_mut()
        .ipv4_addresses
        .push("10.50.0.2/24".parse().expect("v4"));
    ov_r2_e1
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:50::2/64".parse().expect("v6"));
    ov_r2.interfaces.insert("Ethernet1".to_string(), ov_r2_e1);

    let ov_base = NetworkSnapshot::new()
        .with_device("ov-r1", NeutralDeviceConfig::from_neutral(ov_r1))
        .with_device("ov-r2", NeutralDeviceConfig::from_neutral(ov_r2));
    let ov_synth = ov_base.synthesize();
    let mut ov_target = ov_base.clone();
    ov_target
        .devices_mut()
        .get_mut("ov-r1")
        .expect("ov-r1")
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .expect("e1")
        .enabled = Some(false);
    // Overlapping IPv4 subnet in another VRF forces fallback to None.
    assert!(
        ov_synth
            .try_apply_topology_delta(&ov_base, &ov_target)
            .is_none()
    );

    // IPv6-only overlap across VRFs.
    let mut v6_r1 = NeutralConfig::new();
    v6_r1.set_hostname("v6-r1");
    let mut v6_r1_e1 = NeutralInterface::new("Ethernet1");
    v6_r1_e1.l3_mut().vrf = Some("VRF_A".to_string());
    v6_r1_e1
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:60::1/64".parse().expect("v6"));
    v6_r1.interfaces.insert("Ethernet1".to_string(), v6_r1_e1);
    let mut v6_r2 = NeutralConfig::new();
    v6_r2.set_hostname("v6-r2");
    let mut v6_r2_e1 = NeutralInterface::new("Ethernet1");
    v6_r2_e1.l3_mut().vrf = Some("VRF_B".to_string());
    v6_r2_e1
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:60::2/64".parse().expect("v6"));
    v6_r2.interfaces.insert("Ethernet1".to_string(), v6_r2_e1);
    let v6_base = NetworkSnapshot::new()
        .with_device("v6-r1", NeutralDeviceConfig::from_neutral(v6_r1))
        .with_device("v6-r2", NeutralDeviceConfig::from_neutral(v6_r2));
    let v6_synth = v6_base.synthesize();
    let mut v6_target = v6_base.clone();
    v6_target
        .devices_mut()
        .get_mut("v6-r1")
        .expect("v6-r1")
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .expect("e1")
        .enabled = Some(false);
    assert!(
        v6_synth
            .try_apply_topology_delta(&v6_base, &v6_target)
            .is_none()
    );

    // 3. snapshot.rs: policy_memory_stats before interning + hydrate_device_from_residual_or_source
    //    (non-empty residual -> merge_hydrated_model, empty residual with DeviceSource, and missing source Err).
    let mut dev_res = routed_dev("hyd-res", "Ethernet1", "192.0.2.1/30");
    dev_res
        .neutral
        .security_mut()
        .network_object_groups
        .insert_val("NG_BASE", NetworkObjectGroup::new("NG_BASE"));
    dev_res
        .neutral
        .security_mut()
        .service_object_groups
        .insert_val("SG_BASE", ServiceObjectGroup::new("SG_BASE"));
    dev_res
        .neutral
        .dormant_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, "DORMANT_1"));
    let root_id = dev_res.residual.tree.root;
    dev_res
        .residual
        .tree
        .add_child(root_id, "ip access-list extended DORMANT_1", false, false)
        .expect("res child");

    let mut dev_src = routed_dev("hyd-src", "Ethernet1", "192.0.2.2/30");
    dev_src
        .neutral
        .dormant_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, "DORMANT_2"));

    let mut dev_nosrc = routed_dev("hyd-nosrc", "Ethernet1", "192.0.2.5/30");
    dev_nosrc
        .neutral
        .dormant_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, "DORMANT_3"));

    let mut hyd_snap = NetworkSnapshot::new()
        .with_device("hyd-res", dev_res)
        .with_device("hyd-src", dev_src)
        .with_device("hyd-nosrc", dev_nosrc);
    hyd_snap.set_device_source(
        "hyd-src",
        DeviceSource::new(Platform::CiscoIos, "hyd-src.cfg"),
    );

    // Call policy_memory_stats BEFORE interning to hit the uninterned fold path.
    let pre_stats = hyd_snap.policy_memory_stats();
    assert_eq!(pre_stats.total_object_group_bindings, 1);
    assert_eq!(pre_stats.total_service_group_bindings, 1);
    assert_eq!(pre_stats.dormant_structures_count, 3);

    let mut promoted = routed_dev("hyd-res", "Ethernet1", "192.0.2.1/30");
    {
        let sec = promoted.neutral.security_mut();
        sec.nat_pools.insert(
            "P1".to_string(),
            NatPool {
                name: "P1".to_string(),
                start_ip: Ipv4Addr::new(198, 51, 100, 1),
                end_ip: Ipv4Addr::new(198, 51, 100, 5),
                prefix_len: 24,
            },
        );
        sec.security_zones
            .insert("trust".to_string(), SecurityZone::new("trust"));
        sec.ipv4_acls.insert_val(
            "DORMANT_1",
            IpAccessList {
                name: "DORMANT_1".to_string(),
                lines: vec![AclLine::new(AclAction::Permit)],
            },
        );
        sec.zone_policies
            .push(Arc::new(ZonePolicyRule::new("Z1", AclAction::Permit)));
    }
    promoted.neutral.policy_mut().route_policies.insert_val(
        "RP_HYD",
        RoutePolicy {
            name: "RP_HYD".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    promoted
        .neutral
        .overlays_mut()
        .pbr_policies
        .insert("PBR1".to_string(), PbrPolicy::new("PBR1"));
    promoted.neutral.services_mut().nac_global_enabled = true;

    let count_res: Result<usize, String> = hyd_snap.hydrate_device_from_residual_or_source(
        "hyd-res",
        |_| Ok(promoted.clone()),
        |_| Err("unexpected source".to_string()),
    );
    assert_eq!(count_res, Ok(1));

    let count_src: Result<usize, String> = hyd_snap.hydrate_device_from_residual_or_source(
        "hyd-src",
        |_| Err("unexpected residual".to_string()),
        |_| Ok(routed_dev("hyd-src", "Ethernet1", "192.0.2.2/30")),
    );
    assert_eq!(count_src, Ok(1));

    let err_nosrc: Result<usize, String> = hyd_snap.hydrate_device_from_residual_or_source(
        "hyd-nosrc",
        |_| Ok(routed_dev("hyd-nosrc", "Ethernet1", "192.0.2.5/30")),
        |_| Ok(routed_dev("hyd-nosrc", "Ethernet1", "192.0.2.5/30")),
    );
    assert!(err_nosrc.is_err());

    // 4. layer2.rs: routed dot1q subinterfaces (`native_vlan = Some(100)`) + trunk with empty allowed_vlans.
    let mut sub_r1 = NeutralConfig::new();
    sub_r1.set_hostname("sub-r1");
    sub_r1
        .switching_mut()
        .vlans
        .insert(100, NeutralVlan::new(100));
    let mut inactive_v = NeutralVlan::new(200);
    inactive_v.active = Some(false);
    sub_r1.switching_mut().vlans.insert(200, inactive_v);
    sub_r1
        .interfaces
        .insert("Ethernet1".to_string(), NeutralInterface::new("Ethernet1"));
    let mut sub100 = NeutralInterface::new("Ethernet1.100");
    sub100.l2_mut().native_vlan = Some(100);
    sub100
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/30".parse().expect("v4"));
    sub_r1
        .interfaces
        .insert("Ethernet1.100".to_string(), sub100);
    let mut sub200 = NeutralInterface::new("Ethernet1.200");
    sub200.l2_mut().native_vlan = Some(200); // inactive VLAN -> early return in register_dot1q_subinterface
    sub_r1
        .interfaces
        .insert("Ethernet1.200".to_string(), sub200);

    let mut sub_sw = NeutralConfig::new();
    sub_sw.set_hostname("sub-sw");
    sub_sw
        .switching_mut()
        .vlans
        .insert(100, NeutralVlan::new(100));
    let mut trk_all = NeutralInterface::new("Ethernet1");
    trk_all.l2_mut().mode = Some(SwitchportMode::Trunk); // empty allowed_vlans -> active_trunk_vlans None branch
    sub_sw.interfaces.insert("Ethernet1".to_string(), trk_all);

    let dot1q_l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("sub-r1", "Ethernet1"),
        NodeInterface::new("sub-sw", "Ethernet1"),
    );
    let sub_snap = NetworkSnapshot::new()
        .with_device("sub-r1", NeutralDeviceConfig::from_neutral(sub_r1))
        .with_device("sub-sw", NeutralDeviceConfig::from_neutral(sub_sw))
        .with_layer1(dot1q_l1);
    let dot1q_l2 = Layer2Topology::synthesize(&sub_snap, sub_snap.raw_layer1());
    assert!(!dot1q_l2.is_empty());

    // 5. advanced.rs: MLAG matching via shared control subnet (no L1, no peer_address)
    //    + mlag_member_l2_edges on Access, Dot1qTunnel, and Trunk LAGs
    //    + vendor_ext tunnel source IP & underlay VRF.
    let make_sub_mlag = |name: &str, svi_cidr: &str| {
        let mut cfg = NeutralConfig::new();
        cfg.set_hostname(name);
        cfg.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        cfg.switching_mut().vlans.insert(100, NeutralVlan::new(100));
        cfg.switching_mut()
            .vlans
            .insert(4094, NeutralVlan::new(4094));
        let mut member_lags = BTreeMap::new();
        member_lags.insert(1, "Port-Channel1".to_string());
        member_lags.insert(2, "Port-Channel2".to_string());
        member_lags.insert(3, "Port-Channel3".to_string());
        cfg.switching_mut().mlag = Some(MlagDomain {
            domain_id: "200".to_string(),
            peer_link: Some("Port-Channel100".to_string()),
            peer_address: None,
            local_interface: Some("Vlan4094".to_string()),
            member_lags,
            ..Default::default()
        });
        let mut svi = NeutralInterface::new("Vlan4094");
        svi.l3_mut()
            .ipv4_addresses
            .push(svi_cidr.parse().expect("cidr"));
        cfg.interfaces.insert("Vlan4094".to_string(), svi);
        cfg.interfaces.insert(
            "Port-Channel100".to_string(),
            NeutralInterface::new("Port-Channel100"),
        );

        let mut po1 = NeutralInterface::new("Port-Channel1");
        po1.l2_mut().mode = Some(SwitchportMode::Access);
        po1.l2_mut().access_vlan = Some(10);
        cfg.interfaces.insert("Port-Channel1".to_string(), po1);

        let mut po2 = NeutralInterface::new("Port-Channel2");
        po2.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
        po2.l2_mut().access_vlan = Some(100);
        po2.l2_mut().allowed_vlans = [10u16, 100u16].into_iter().collect();
        cfg.interfaces.insert("Port-Channel2".to_string(), po2);

        let mut po3 = NeutralInterface::new("Port-Channel3");
        po3.l2_mut().mode = Some(SwitchportMode::Trunk);
        po3.l2_mut().native_vlan = Some(10);
        cfg.interfaces.insert("Port-Channel3".to_string(), po3);

        NeutralDeviceConfig::from_neutral(cfg)
    };
    let mlag_sub_snap = NetworkSnapshot::new()
        .with_device("m1", make_sub_mlag("m1", "10.254.0.1/30"))
        .with_device("m2", make_sub_mlag("m2", "10.254.0.2/30"));
    let mlag_pairs = synthesize_mlag_pairs(&mlag_sub_snap, None);
    assert_eq!(mlag_pairs.len(), 1);
    let mlag_edges = mlag_member_l2_edges(&mlag_sub_snap, &mlag_pairs);
    assert!(!mlag_edges.is_empty());

    // Vendor-ext tunnel source IP (both IP literal and interface name) + tunnel vrf.
    let mut tun_dev = routed_dev("tun-r1", "Loopback0", "198.51.100.1/32");
    let mut tun0 = NeutralInterface::new("Tunnel0");
    tun0.tunnel = Some(Box::new(TunnelConfig {
        source_ip: None,
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        mode: Some(TunnelMode::IpsecIpv4),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    tun_dev
        .neutral
        .interfaces
        .insert("Tunnel0".to_string(), tun0);
    let mut ext_data = PlatformExtensionData::default();
    ext_data.interface_extra_kv.insert(
        "Tunnel0".to_string(),
        BTreeMap::from([
            ("tunnel source".to_string(), "Loopback0".to_string()),
            ("tunnel vrf".to_string(), "UNDERLAY".to_string()),
        ]),
    );
    tun_dev.vendor_ext = Some(Arc::new(VendorExtension::CiscoIos(ext_data)));
    let tun_snap = NetworkSnapshot::new().with_device("tun-r1", tun_dev);
    assert_eq!(
        resolve_tunnel_underlay_vrf(
            &tun_snap,
            "tun-r1",
            "Tunnel0",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))
        ),
        "UNDERLAY"
    );
    let _ = tun_snap.synthesize();

    // 6. layer3.rs: RFC 5549 with NO loopback (RFC 3927 fallback) + VRF loopback fallback.
    let mut r_nolo = NeutralConfig::new();
    r_nolo.set_hostname("r-nolo");
    let mut nolo_e1 = NeutralInterface::new("Ethernet1");
    nolo_e1.l3_mut().ipv4_forwarding_enabled = true;
    r_nolo.interfaces.insert("Ethernet1".to_string(), nolo_e1);

    let mut r_vrflo = NeutralConfig::new();
    r_vrflo.set_hostname("r-vrflo");
    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut()
        .ipv4_addresses
        .push("198.51.100.9/32".parse().expect("lo"));
    r_vrflo.interfaces.insert("Loopback0".to_string(), lo0);
    let mut vrflo_e1 = NeutralInterface::new("Ethernet1");
    vrflo_e1.l3_mut().vrf = Some("TENANT".to_string());
    vrflo_e1.l3_mut().ipv4_forwarding_enabled = true;
    r_vrflo.interfaces.insert("Ethernet1".to_string(), vrflo_e1);

    let rfc_l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("r-nolo", "Ethernet1"),
        NodeInterface::new("r-vrflo", "Ethernet1"),
    );
    let rfc_snap = NetworkSnapshot::new()
        .with_device("r-nolo", NeutralDeviceConfig::from_neutral(r_nolo))
        .with_device("r-vrflo", NeutralDeviceConfig::from_neutral(r_vrflo))
        .with_layer1(rfc_l1);
    let rfc_synth = rfc_snap.synthesize();
    assert!(!rfc_synth.layer3.edges().is_empty());

    // 7. acl_intern.rs: rich RoutePolicy + Ipv6Acl + FilterInterfaceMatch field hashers.
    let mut rich_cfg = NeutralConfig::new();
    rich_cfg.set_hostname("rich-1");
    let mut st1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st1.sequence = Some(10);
    st1.set_next_hop = Some(IpAddr::V6("2001:db8::1".parse().expect("v6")));
    st1.set_metric_op = Some(MetricOp::Set(10));
    st1.set_local_preference_op = Some(MetricOp::Add(20));
    st1.set_default_action = Some(RoutePolicyAction::Deny);
    st1.match_metric = Some(RouteMetricMatch {
        target: 50,
        deviation: 5,
        external_only: false,
    });
    st1.match_source_protocols = vec![
        RouteSourceProtocol::Connected,
        RouteSourceProtocol::Static,
        RouteSourceProtocol::Bgp,
        RouteSourceProtocol::Ospf,
        RouteSourceProtocol::Rip,
        RouteSourceProtocol::EigrpInternal,
        RouteSourceProtocol::EigrpExternal,
        RouteSourceProtocol::Isis,
    ];
    st1.on_match = TermFlow::NextTerm {
        target_seq: Some(20),
        match_original: true,
    };
    let mut st2 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    st2.sequence = Some(20);
    st2.set_metric_op = Some(MetricOp::Subtract(5));
    st2.on_match = TermFlow::NextPolicy {
        match_original: false,
    };
    rich_cfg.policy_mut().route_policies.insert_val(
        "RICH_POL",
        RoutePolicy {
            name: "RICH_POL".to_string(),
            statements: vec![st1, st2],
        },
    );
    let mut v6_acl_line = Ipv6AclLine::new(AclAction::Permit);
    v6_acl_line.src_prefix = Some("2001:db8::/32".parse::<Ipv6Prefix>().expect("v6"));
    v6_acl_line.interface_match = Some(FilterInterfaceMatch {
        interfaces: BTreeSet::from(["ge-0/0/*".to_string()]),
        interface_groups: BTreeSet::from([1u8, 2u8]),
        interface_group_except: BTreeSet::from([3u8]),
        named_interface_groups: BTreeSet::from(["EDGE".to_string()]),
        named_interface_group_except: BTreeSet::from(["MGMT".to_string()]),
    });
    rich_cfg.security_mut().ipv6_acls.insert_val(
        "RICH_V6",
        Ipv6AccessList {
            name: "RICH_V6".to_string(),
            lines: vec![v6_acl_line],
        },
    );
    let mut rich_snap = NetworkSnapshot::new()
        .with_device(
            "rich-1",
            NeutralDeviceConfig::from_neutral(rich_cfg.clone()),
        )
        .with_device("rich-2", NeutralDeviceConfig::from_neutral(rich_cfg));
    let _ = rich_snap.intern_device_policies();
    let _ = rich_snap.intern_device_acls();
}
