//! Round-trip, cross-vendor, and `ConfigView` parity tests for
//! [`AristaEosCodec`] and [`JuniperJunosCodec`].

use hier_config_codecs::platforms::arista_eos::{
    canonicalize_eos_interface_name, canonicalize_port_token,
};
use hier_config_codecs::{codec_for_platform, lower_tree, render_tree};
use hier_config_core::view::InterfaceDot1qMode;
use hier_config_core::{Platform, Tree, config_view};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, IpProtocol, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    PortRange, REDACTION_PLACEHOLDER, RenderError, RenderMode, StaticRoute, StaticRouteNextHop,
    StructureId, StructureKind, SwitchportMode,
};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn assert_lossless_same_vendor_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let source = Tree::from_str(platform, raw).expect("parse source config");
    let codec = codec_for_platform(platform).expect("registered codec");
    let canonical = codec.canonicalize_tree(&source).expect("canonicalize tree");

    let lowered = lower_tree(&source).expect("lower tree");
    let rendered =
        render_tree(&lowered, platform, RenderMode::Strict).expect("same-vendor strict render");
    assert!(rendered.dropped_residual.is_none());

    let forward_diff = canonical
        .config_to_get_to(&rendered.tree)
        .expect("forward remediation diff");
    assert!(
        forward_diff.is_empty(),
        "expected empty canonical -> rendered diff for {platform:?}, got:\n{:?}\n--- canonical ---\n{:?}\n--- rendered ---\n{:?}",
        forward_diff.lines(forward_diff.root, false),
        canonical.lines(canonical.root, false),
        rendered.tree.lines(rendered.tree.root, false),
    );

    let reverse_diff = rendered
        .tree
        .config_to_get_to(&canonical)
        .expect("reverse remediation diff");
    assert!(
        reverse_diff.is_empty(),
        "expected empty rendered -> canonical diff for {platform:?}, got:\n{:?}",
        reverse_diff.lines(reverse_diff.root, false),
    );

    let relowered = lower_tree(&rendered.tree).expect("re-lower rendered tree");
    assert_eq!(relowered.neutral, lowered.neutral);

    lowered
}

#[test]
fn eos_r2_fixture_lossless_roundtrip() {
    let path = repo_root().join("testdata/batfish/static_l3_ios_eos_junos/configs/r2-eos.cfg");
    let raw = std::fs::read_to_string(&path).expect("read r2-eos.cfg");

    let lowered = assert_lossless_same_vendor_roundtrip(Platform::AristaEos, &raw);
    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("r2-eos"));
    assert_eq!(lowered.neutral.interfaces.len(), 3);
    assert_eq!(lowered.neutral.routing.static_routes.len(), 7);
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1"].switchport_mode(),
        Some(SwitchportMode::Routed)
    );
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1"].ipv4_addresses(),
        vec!["198.51.100.2/30".parse::<Ipv4Prefix>().unwrap()]
    );
    assert!(
        lowered
            .neutral
            .routing
            .static_routes
            .iter()
            .any(|r| r.next_hop == StaticRouteNextHop::Discard)
    );
    // `ip routing` and `ipv6 unicast-routing` are preserved as residuals.
    assert_eq!(lowered.residual.leaf_lineages().len(), 2);
}

#[test]
fn eos_sw1_vlan_lag_vrf_fixture_lossless_roundtrip() {
    let path = repo_root().join("testdata/batfish/vlan_lag_vrf/configs/sw1-eos.cfg");
    let raw = std::fs::read_to_string(&path).expect("read sw1-eos.cfg");

    let lowered = assert_lossless_same_vendor_roundtrip(Platform::AristaEos, &raw);
    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("sw1-eos"));
    assert!(
        lowered.residual.is_empty(),
        "expected zero residuals on sw1-eos.cfg, got: {:?}",
        lowered.residual.leaf_lineages()
    );
    assert_eq!(
        lowered
            .neutral
            .vlans()
            .map_or(0, std::collections::BTreeMap::len),
        2
    );
    assert_eq!(
        lowered.neutral.vlans().unwrap()[&10].name.as_deref(),
        Some("BLUE_NET")
    );
    assert_eq!(
        lowered.neutral.vlans().unwrap()[&20].name.as_deref(),
        Some("RED_NET")
    );
    assert!(lowered.neutral.vrfs.contains_key("BLUE"));
    assert!(lowered.neutral.vrfs.contains_key("RED"));
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1"].bundle_id(),
        Some("Port-Channel1")
    );
    assert_eq!(
        lowered.neutral.interfaces["Port-Channel1"]
            .allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20]))
    );
    assert_eq!(lowered.neutral.interfaces["Vlan10"].vrf(), Some("BLUE"));
    assert!(
        lowered
            .neutral
            .defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&StructureId::new(StructureKind::Vrf, "BLUE")))
    );
    assert!(
        lowered
            .neutral
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| r.target == StructureId::new(StructureKind::Interface, "Port-Channel1"))
    );
}

#[test]
fn junos_r3_fixture_lossless_roundtrip() {
    let path = repo_root().join("testdata/batfish/static_l3_ios_eos_junos/configs/r3-junos.cfg");
    let raw = std::fs::read_to_string(&path).expect("read r3-junos.cfg");

    let lowered = assert_lossless_same_vendor_roundtrip(Platform::JuniperJunos, &raw);
    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("r3-junos"));
    assert!(
        lowered.residual.is_empty(),
        "expected zero residuals on r3-junos.cfg, got: {:?}",
        lowered.residual.leaf_lineages()
    );
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/0"]
            .description
            .as_deref(),
        Some("Transit link to r2-eos")
    );
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/0.0"].ipv4_addresses(),
        vec!["198.51.100.6/30".parse::<Ipv4Prefix>().unwrap()]
    );
    assert_eq!(lowered.neutral.routing.static_routes.len(), 3);
}

#[test]
fn eos_abbreviations_and_port_aliases_canonicalize() {
    let iface_cases = [
        ("Et1/1", "Ethernet1/1"),
        ("Po10", "Port-Channel10"),
        ("Lo0", "Loopback0"),
        ("Vl100", "Vlan100"),
        ("Ma1", "Management1"),
    ];
    for (input, expected) in iface_cases {
        assert_eq!(canonicalize_eos_interface_name(input), expected);
    }

    let port_cases = [
        ("ftp-data", "20"),
        ("ftp", "21"),
        ("ssh", "22"),
        ("telnet", "23"),
        ("smtp", "25"),
        ("domain", "53"),
        ("bootps", "67"),
        ("bootpc", "68"),
        ("tftp", "69"),
        ("www", "80"),
        ("pop3", "110"),
        ("ntp", "123"),
        ("snmp", "161"),
        ("snmptrap", "162"),
        ("bgp", "179"),
        ("ldap", "389"),
        ("https", "443"),
        ("syslog", "514"),
        ("ldaps", "636"),
    ];
    for (alias, numeric) in port_cases {
        assert_eq!(canonicalize_port_token(alias), numeric);
    }
}

#[test]
fn eos_canonicalization_acls_and_mixed_residuals_roundtrip() {
    let raw = "\
hostname eos-edge
!
vlan 10
   name USERS
!
vlan 20
   name SUSPENDED
   state suspend
!
vrf instance CUST
   description Customer VRF
   rd 65001:100
   route-target import 65001:100
   route-target export 65001:100
   custom-vrf-knob enabled
!
ip access-list INGRESS_V4
   10 permit tcp host 192.0.2.10 eq ssh 198.51.100.0/24 eq www syn ack log
   20 permit udp 10.0.0.0/8 range 1000 2000 any eq domain
   30 permit tcp any gt 1023 any lt 1024
   40 permit icmp any any 8 0
   50 deny ip any any log
   remark preserved as residual
!
ipv6 access-list INGRESS_V6
   10 permit tcp host 2001:db8::1 any eq https
   20 deny ipv6 any any log
!
interface Et1
   description Uplink
   vrf forwarding CUST
   mtu 9000
   no switchport
   ip address 192.0.2.1 255.255.255.252
   ip address 192.0.2.5/30 secondary
   ipv6 address 2001:db8:1::1/64
   ip access-group INGRESS_V4 in
   ip access-group INGRESS_V4 out
   ipv6 access-group INGRESS_V6 in
   ipv6 access-group INGRESS_V6 out
   storm-control broadcast level 10
   no shutdown
!
interface Et2
   switchport
   switchport access vlan 10
!
interface Po1
   switchport mode trunk
   switchport trunk native vlan 10
   switchport trunk allowed vlan 10,11,12,20
   shutdown
!
interface Lo0
   ip address 198.51.100.1/32
!
interface Ma1
   description OOB
!
ip routing vrf CUST
ip route vrf CUST 0.0.0.0 0.0.0.0 192.0.2.2 10 tag 42
ip route 203.0.113.0/24 Et1 192.0.2.2
ip route 203.0.113.128/25 Lo0
ipv6 route vrf CUST 2001:db8:2::/64 2001:db8:1::2 20 tag 99
ipv6 route 2001:db8:3::/64 Null0
spanning-tree mode mstp
";

    let lowered = assert_lossless_same_vendor_roundtrip(Platform::AristaEos, raw);
    assert_eos_mixed_residuals_model(&lowered);
}

fn assert_eos_mixed_residuals_model(lowered: &NeutralDeviceConfig) {
    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("eos-edge"));
    for iface in [
        "Ethernet1",
        "Ethernet2",
        "Port-Channel1",
        "Loopback0",
        "Management1",
    ] {
        assert!(lowered.neutral.interfaces.contains_key(iface));
    }
    assert!(!lowered.neutral.interfaces["Port-Channel1"].enabled);
    assert_eq!(
        lowered.neutral.interfaces["Ethernet2"].switchport_mode(),
        Some(SwitchportMode::Access)
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["INGRESS_V4"]
            .lines
            .len(),
        5
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["INGRESS_V4"].lines[0].dst_ports,
        vec![PortRange::single(80)]
    );
    assert_eq!(
        lowered.neutral.ipv6_acls().unwrap()["INGRESS_V6"]
            .lines
            .len(),
        2
    );

    assert_eq!(
        lowered.neutral.stp().map(|s| s.mode),
        Some(hier_config_ir::StpMode::Mstp)
    );

    let residual_lineages = lowered.residual.leaf_lineages();
    assert_eq!(residual_lineages.len(), 3);
    for expected in [
        vec!["interface Ethernet1", "storm-control broadcast level 10"],
        vec!["vrf instance CUST", "custom-vrf-knob enabled"],
        vec!["ip access-list INGRESS_V4", "remark preserved as residual"],
    ] {
        assert!(residual_lineages.iter().any(|l| l == &expected));
    }
}

#[test]
fn junos_full_feature_and_mixed_residuals_roundtrip() {
    let raw = r#"
! RANCID-CONTENT-TYPE: juniper
set system host-name junos-core
set vlans CORP vlan-id 10
set vlans GUEST vlan-id 20
set interfaces ge-0/0/0 description "Core Uplink"
set interfaces ge-0/0/0 mtu 9000
set interfaces ge-0/0/0 unit 0 description "Unit Zero"
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64
set interfaces ge-0/0/0 unit 0 family inet filter input EDGE_IN
set interfaces ge-0/0/0 unit 0 family inet filter output EDGE_OUT
set interfaces ge-0/0/0 unit 0 family inet6 filter input EDGE_V6_IN
set interfaces ge-0/0/0 unit 0 family inet6 filter output EDGE_V6_OUT
set interfaces ge-0/0/1 ether-options 802.3ad ae0
set interfaces ge-0/0/2 disable
set interfaces ge-0/0/3 unit 10 vlan-id 10
set interfaces ge-0/0/4 unit 0 family ethernet-switching port-mode access
set interfaces ge-0/0/4 unit 0 family ethernet-switching vlan members 10
set interfaces ge-0/0/5 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/5 unit 0 family ethernet-switching native-vlan-id 10
set interfaces ge-0/0/5 unit 0 family ethernet-switching vlan members 10
set interfaces ge-0/0/5 unit 0 family ethernet-switching vlan members 20
set routing-options static route 198.51.100.0/24 next-hop 192.0.2.2
set routing-options static route 198.51.100.0/24 preference 15
set routing-options static route 198.51.100.0/24 tag 100
set routing-options static route 203.0.113.0/24 reject
set routing-options rib inet6.0 static route 2001:db8:2::/64 next-hop 2001:db8::2
set routing-instances CUST instance-type virtual-router
set routing-instances CUST description "Customer VRF"
set routing-instances CUST route-distinguisher 65001:200
set routing-instances CUST interface ge-0/0/3.10
set routing-instances CUST routing-options static route 10.10.0.0/16 next-hop 192.0.2.2
set routing-instances CUST routing-options rib CUST.inet6.0 static route 2001:db8:99::/64 discard
set firewall family inet filter EDGE_IN term allow-web from protocol tcp
set firewall family inet filter EDGE_IN term allow-web from source-address 192.0.2.0/24
set firewall family inet filter EDGE_IN term allow-web from destination-address 198.51.100.0/24
set firewall family inet filter EDGE_IN term allow-web from source-port 1024-65535
set firewall family inet filter EDGE_IN term allow-web from destination-port https
set firewall family inet filter EDGE_IN term allow-web from tcp-flags syn|ack
set firewall family inet filter EDGE_IN term allow-web then log
set firewall family inet filter EDGE_IN term allow-web then accept
set firewall family inet filter EDGE_IN term drop-icmp from protocol icmp
set firewall family inet filter EDGE_IN term drop-icmp from icmp-type 8
set firewall family inet filter EDGE_IN term drop-icmp from icmp-code 0
set firewall family inet filter EDGE_IN term drop-icmp then reject
set firewall family inet6 filter EDGE_V6_IN term allow-v6 from next-header tcp
set firewall family inet6 filter EDGE_V6_IN term allow-v6 from source-address 2001:db8::/32
set firewall family inet6 filter EDGE_V6_IN term allow-v6 from destination-port 443
set firewall family inet6 filter EDGE_V6_IN term allow-v6 then accept
set system services ssh root-login deny
"#;

    let lowered = assert_lossless_same_vendor_roundtrip(Platform::JuniperJunos, raw);
    assert_junos_full_feature_model(&lowered);
}

fn assert_junos_full_feature_model(lowered: &NeutralDeviceConfig) {
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("junos-core")
    );
    assert_eq!(
        lowered
            .neutral
            .vlans()
            .map_or(0, std::collections::BTreeMap::len),
        2
    );
    assert!(lowered.neutral.vrfs.contains_key("CUST"));
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/1"].bundle_id(),
        Some("ae0")
    );
    assert!(!lowered.neutral.interfaces["ge-0/0/2"].enabled);
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/4.0"].switchport_mode(),
        Some(SwitchportMode::Access)
    );
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/4.0"].access_vlan(),
        Some(10)
    );
    assert_eq!(
        lowered.neutral.interfaces["ge-0/0/5.0"]
            .allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20]))
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_IN"].lines.len(),
        2
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_IN"].lines[0].action,
        AclAction::Permit
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_IN"].lines[1].action,
        AclAction::Deny
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_IN"].lines[0].protocol,
        IpProtocol::Tcp
    );
    assert_eq!(
        lowered.neutral.ipv6_acls().unwrap()["EDGE_V6_IN"]
            .lines
            .len(),
        1
    );
    assert_eq!(
        lowered.residual.leaf_lineages(),
        vec![vec!["set system services ssh root-login deny"]]
    );
}

#[test]
fn cross_vendor_eos_to_junos_residual_free() {
    let eos_raw = "\
hostname xlat-rtr
!
vlan 10
   name BLUE
!
vrf instance CUST
   description Customer VRF
   rd 65001:10
!
ip access-list EDGE_IN
   10 permit tcp 192.0.2.0/24 any eq 443 log
   20 deny ip any any
!
interface Ethernet1
   description Uplink
   ip address 192.0.2.1/30
   ipv6 address 2001:db8:1::1/64
   ip access-group EDGE_IN in
!
interface Ethernet2
   vrf CUST
   ip address 10.0.0.1/24
!
ip routing vrf CUST
ip route 198.51.100.0/24 192.0.2.2
ip route 203.0.113.0/24 Null0
ipv6 route 2001:db8:2::/64 2001:db8:1::2
";
    let eos_tree = Tree::from_str(Platform::AristaEos, eos_raw).expect("parse eos");
    let eos_lowered = lower_tree(&eos_tree).expect("lower eos");
    assert!(
        eos_lowered.residual.is_empty(),
        "unexpected eos residuals: {:?}",
        eos_lowered.residual.leaf_lineages()
    );

    let junos_rendered = render_tree(&eos_lowered, Platform::JuniperJunos, RenderMode::Strict)
        .expect("EOS -> Junos strict render");
    assert!(junos_rendered.dropped_residual.is_none());
    assert_eq!(junos_rendered.tree.driver.platform, Platform::JuniperJunos);

    let junos_relowered = lower_tree(&junos_rendered.tree).expect("lower translated junos");
    assert!(junos_relowered.residual.is_empty());
    assert_eq!(
        junos_relowered.neutral.system.hostname.as_deref(),
        Some("xlat-rtr")
    );
    assert_eq!(
        junos_relowered
            .neutral
            .vlans()
            .map_or(0, std::collections::BTreeMap::len),
        1
    );
    assert!(junos_relowered.neutral.vrfs.contains_key("CUST"));
    assert_eq!(junos_relowered.neutral.routing.static_routes.len(), 3);
    assert_eq!(
        junos_relowered.neutral.ipv4_acls().unwrap()["EDGE_IN"]
            .lines
            .len(),
        2
    );
}

#[test]
fn cross_vendor_junos_to_eos_residual_free() {
    let r3_path = repo_root().join("testdata/batfish/static_l3_ios_eos_junos/configs/r3-junos.cfg");
    let r3_raw = std::fs::read_to_string(&r3_path).expect("read r3-junos.cfg");
    let junos_tree = Tree::from_str(Platform::JuniperJunos, &r3_raw).expect("parse r3-junos");
    let junos_lowered = lower_tree(&junos_tree).expect("lower r3-junos");
    assert!(junos_lowered.residual.is_empty());

    let eos_rendered = render_tree(&junos_lowered, Platform::AristaEos, RenderMode::Strict)
        .expect("Junos -> EOS strict render");
    assert!(eos_rendered.dropped_residual.is_none());
    assert_eq!(eos_rendered.tree.driver.platform, Platform::AristaEos);

    let eos_relowered = lower_tree(&eos_rendered.tree).expect("lower translated eos");
    assert!(eos_relowered.residual.is_empty());
    assert_eq!(
        eos_relowered.neutral.system.hostname.as_deref(),
        Some("r3-junos")
    );
    // Junos IP next-hop static routes default to non-recursive (`no_resolve: true`,
    // LV#45), whereas EOS `ip route <pfx> <nh>` is always recursive (`no_resolve: false`).
    let expected_eos_statics: Vec<_> = junos_lowered
        .neutral
        .routing
        .static_routes
        .iter()
        .cloned()
        .map(|mut sr| {
            sr.no_resolve = false;
            sr
        })
        .collect();
    assert_eq!(
        eos_relowered.neutral.routing.static_routes,
        expected_eos_statics
    );
    assert_eq!(
        eos_relowered.neutral.interfaces["ge-0/0/0.0"].ipv4_addresses(),
        junos_lowered.neutral.interfaces["ge-0/0/0.0"].ipv4_addresses()
    );
}

#[test]
fn cross_vendor_strict_errors_and_audit_drop_reports_residuals() {
    // EOS with unmodeled lines + secret -> Junos
    let eos_raw = "\
hostname eos-with-res
enable secret 5 $1$secret$hashvalue
ip routing
interface Ethernet1
   ip address 192.0.2.1/30
";
    let eos_tree = Tree::from_str(Platform::AristaEos, eos_raw).expect("parse eos");
    let eos_lowered = lower_tree(&eos_tree).expect("lower eos");
    assert_eq!(eos_lowered.residual.leaf_lineages().len(), 2);

    let err = render_tree(&eos_lowered, Platform::JuniperJunos, RenderMode::Strict)
        .expect_err("strict cross-vendor must fail when residuals exist");
    let display = err.to_string();
    assert!(!display.contains("$1$secret$hashvalue"));
    assert!(display.contains(REDACTION_PLACEHOLDER));
    match err {
        RenderError::UnmodeledVendorResiduals {
            source_platform,
            target_platform,
            residual_count,
            sample_lineages,
        } => {
            assert_eq!(source_platform, Some(Platform::AristaEos));
            assert_eq!(target_platform, Platform::JuniperJunos);
            assert_eq!(residual_count, 2);
            assert_eq!(sample_lineages.len(), 2);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let audit = render_tree(
        &eos_lowered,
        Platform::JuniperJunos,
        RenderMode::AuditDropResidual,
    )
    .expect("audit mode must succeed");
    let dropped = audit
        .dropped_residual
        .expect("audit mode must return dropped residual tree");
    assert_eq!(dropped, *eos_lowered.residual.tree);

    // Junos with unmodeled command -> EOS
    let junos_raw = "\
set system host-name junos-with-res
set system services ssh root-login deny
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/30
";
    let junos_tree = Tree::from_str(Platform::JuniperJunos, junos_raw).expect("parse junos");
    let junos_lowered = lower_tree(&junos_tree).expect("lower junos");

    let junos_err = render_tree(&junos_lowered, Platform::AristaEos, RenderMode::Strict)
        .expect_err("strict Junos -> EOS must fail with residuals");
    assert!(matches!(
        junos_err,
        RenderError::UnmodeledVendorResiduals {
            source_platform: Some(Platform::JuniperJunos),
            target_platform: Platform::AristaEos,
            residual_count: 1,
            ..
        }
    ));

    let junos_audit = render_tree(
        &junos_lowered,
        Platform::AristaEos,
        RenderMode::AuditDropResidual,
    )
    .expect("audit Junos -> EOS must succeed");
    assert_eq!(
        junos_audit.dropped_residual.as_ref(),
        Some(junos_lowered.residual.tree.as_ref())
    );
}

#[test]
fn unsupported_next_vrf_static_route_returns_error() {
    let mut model = NeutralConfig::new();
    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4("10.0.0.0/8".parse::<Ipv4Prefix>().unwrap()),
        next_hop: StaticRouteNextHop::NextVrf {
            vrf: "OTHER".to_string(),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let dev = NeutralDeviceConfig::from_model(model);

    for target in [Platform::AristaEos, Platform::JuniperJunos] {
        let err = render_tree(&dev, target, RenderMode::Strict)
            .expect_err("next-vrf static route should return UnsupportedFeature");
        assert!(matches!(
            err,
            RenderError::UnsupportedFeature { platform, .. } if platform == target
        ));
    }
}

#[test]
fn arista_eos_differential_parity_with_config_view() {
    let path = repo_root().join("testdata/batfish/vlan_lag_vrf/configs/sw1-eos.cfg");
    let raw = std::fs::read_to_string(&path).expect("read sw1-eos.cfg");
    let tree = Tree::from_str(Platform::AristaEos, &raw).expect("parse sw1-eos");

    let lowered = lower_tree(&tree).expect("lower sw1-eos");
    let view = config_view(&tree).expect("Arista EOS ConfigView must exist");

    // 1. Hostname parity (AristaEosConfigOps lowercases hostname).
    assert_eq!(
        lowered
            .neutral
            .system
            .hostname
            .as_deref()
            .map(str::to_lowercase),
        view.hostname()
    );

    // 2. VLAN parity (ConfigView also synthesizes implicit default VLAN 1).
    let view_vlans: BTreeSet<(u16, Option<String>)> = view
        .vlans()
        .into_iter()
        .filter(|v| v.id != 1 || v.name.is_some())
        .map(|v| (u16::try_from(v.id).expect("vlan id u16"), v.name))
        .collect();
    let model_vlans: BTreeSet<(u16, Option<String>)> = lowered
        .neutral
        .vlans()
        .into_iter()
        .flat_map(|m| m.values())
        .map(|v| (v.id, v.name.clone()))
        .collect();
    assert_eq!(model_vlans, view_vlans);

    // 3. Per-interface parity on overlapping fields.
    for iface_view in view.interface_views() {
        let name = iface_view.name();
        let neutral_iface = lowered
            .neutral
            .interfaces
            .get(name)
            .unwrap_or_else(|| panic!("missing interface {name} in NeutralConfig"));

        assert_eq!(
            neutral_iface.description.as_deref().unwrap_or(""),
            iface_view.description(),
            "description mismatch on {name}"
        );
        assert_eq!(
            neutral_iface.enabled,
            iface_view.enabled(),
            "enabled mismatch on {name}"
        );
        assert_eq!(
            neutral_iface.vrf().unwrap_or(""),
            iface_view.vrf(),
            "vrf mismatch on {name}"
        );
        assert_eq!(
            neutral_iface.bundle_id(),
            iface_view.bundle_name().as_deref(),
            "bundle_name mismatch on {name}"
        );

        let view_v4: Vec<Ipv4Prefix> = iface_view
            .ipv4_interfaces()
            .into_iter()
            .map(|ip| Ipv4Prefix::new(ip.address, ip.prefix_len).expect("valid prefix"))
            .collect();
        assert_eq!(
            neutral_iface.ipv4_addresses(),
            view_v4,
            "ipv4_addresses mismatch on {name}"
        );

        match iface_view.dot1q_mode() {
            Some(InterfaceDot1qMode::Access) if neutral_iface.bundle_id.is_none() => {
                assert_eq!(
                    neutral_iface.switchport_mode(),
                    Some(SwitchportMode::Access),
                    "dot1q_mode mismatch on {name}"
                );
                assert_eq!(
                    neutral_iface.access_vlan().map(u32::from),
                    iface_view.native_vlan(),
                    "access vlan mismatch on {name}"
                );
            }
            Some(InterfaceDot1qMode::Tagged) => {
                assert_eq!(
                    neutral_iface.switchport_mode(),
                    Some(SwitchportMode::Trunk),
                    "dot1q_mode mismatch on {name}"
                );
                let view_tagged: BTreeSet<u16> = iface_view
                    .tagged_vlans()
                    .into_iter()
                    .map(|v| u16::try_from(v).expect("vlan u16"))
                    .collect();
                assert_eq!(
                    neutral_iface
                        .allowed_vlans()
                        .map(|v| v.iter().collect::<BTreeSet<_>>()),
                    Some(view_tagged),
                    "tagged_vlans mismatch on {name}"
                );
            }
            _ => {}
        }
    }
}
