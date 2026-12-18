//! Phase 2 test suite for bidirectional `CiscoIosCodec`:
//! - Interface name and L4 port alias canonicalization
//! - Mixed modeled + residual round-trips under abbreviated headers (`Gi0/1`)
//! - Batfish IOS fixture round-trips (`r1-ios.cfg`, `fw1-ios.cfg`, `vlan_lag_vrf`)
//! - `proptest` algebraic round-trip laws
//! - Differential parity against `hier_config_core::config_view`

use hier_config_codecs::platforms::cisco_ios::{canonicalize_interface_name, canonicalize_l4_port};
use hier_config_codecs::{CISCO_IOS_CODEC, codec_for_platform, lower_tree, render_tree};
use hier_config_core::{InterfaceDot1qMode, Platform, Tree, config_view};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
    Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    NeutralVlan, NeutralVrf, PlatformCodec, PortRange, REDACTION_PLACEHOLDER, RenderError,
    RenderMode, SecretValue, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    SwitchportMode, TcpFlags,
};
use proptest::prelude::*;
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn load_ios_fixture(rel_path: &str) -> Tree {
    let full = repo_root().join(rel_path);
    let raw = fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", full.display()));
    Tree::from_str(Platform::CiscoIos, &raw).expect("parse IOS fixture")
}

fn assert_lossless_ios_roundtrip(source: &Tree) -> NeutralDeviceConfig {
    let canonical = CISCO_IOS_CODEC
        .canonicalize_tree(source)
        .expect("canonicalize source");
    let lowered = lower_tree(source).expect("lower source");
    let rendered =
        render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render same-vendor");
    assert!(rendered.dropped_residual.is_none());

    let remediation = canonical
        .config_to_get_to(&rendered.tree)
        .expect("compute remediation");
    let rem_lines = remediation.lines(remediation.root, false);
    assert!(
        rem_lines.is_empty(),
        "expected zero remediation lines between canonicalized source and rendered tree, got:\n{}\n--- canonical ---\n{}\n--- rendered ---\n{}",
        rem_lines.join("\n"),
        canonical.lines(canonical.root, false).join("\n"),
        rendered.tree.lines(rendered.tree.root, false).join("\n"),
    );

    let re_lowered = lower_tree(&rendered.tree).expect("re-lower rendered");
    assert_eq!(
        re_lowered.neutral, lowered.neutral,
        "lower(render(lower(source))) must equal lower(source)"
    );
    lowered
}

#[test]
fn codec_registry_returns_cisco_ios_codec() {
    let codec = codec_for_platform(Platform::CiscoIos).expect("CiscoIos codec registered");
    assert_eq!(codec.platform(), Platform::CiscoIos);
}

#[test]
fn canonicalize_interface_name_expands_all_standard_ios_prefixes() {
    let cases = [
        ("Fa0/1", "FastEthernet0/1"),
        ("fa0/1.10", "FastEthernet0/1.10"),
        ("Gi0/1", "GigabitEthernet0/1"),
        ("Gig1/0/24", "GigabitEthernet1/0/24"),
        ("Te1/1/1", "TenGigabitEthernet1/1/1"),
        ("Twe1/0/1", "TwentyFiveGigE1/0/1"),
        ("Fo1/0/1", "FortyGigabitEthernet1/0/1"),
        ("Hu1/0/1", "HundredGigE1/0/1"),
        ("Po1", "Port-channel1"),
        ("Port-Channel1.10", "Port-channel1.10"),
        ("Lo0", "Loopback0"),
        ("Vl100", "Vlan100"),
        ("Tu0", "Tunnel0"),
        ("Eth0/0", "Ethernet0/0"),
        ("null0", "Null0"),
        ("CustomIf", "CustomIf"),
        ("Unknown0/1", "Unknown0/1"),
    ];
    for (input, expected) in cases {
        assert_eq!(
            canonicalize_interface_name(input),
            expected,
            "input={input}"
        );
    }
}

#[test]
fn canonicalize_l4_port_resolves_aliases_and_numbers() {
    let cases = [
        ("80", Some(80)),
        ("www", Some(80)),
        ("WWW", Some(80)),
        ("https", Some(443)),
        ("ssh", Some(22)),
        ("telnet", Some(23)),
        ("domain", Some(53)),
        ("bgp", Some(179)),
        ("ftp", Some(21)),
        ("ftp-data", Some(20)),
        ("smtp", Some(25)),
        ("ntp", Some(123)),
        ("snmp", Some(161)),
        ("snmptrap", Some(162)),
        ("isakmp", Some(500)),
        ("syslog", Some(514)),
        ("radius", Some(1812)),
        ("echo", Some(7)),
        ("tftp", Some(69)),
        ("pop3", Some(110)),
        ("imap", Some(143)),
        ("ldp", Some(646)),
        ("non500-isakmp", Some(4500)),
        ("not-a-port", None),
        ("70000", None),
    ];
    for (token, expected) in cases {
        assert_eq!(canonicalize_l4_port(token), expected, "token={token}");
    }
}

#[test]
fn mixed_modeled_and_residual_under_abbreviated_gi0_1_no_split_stanzas() {
    let raw = "\
hostname edge-r1
!
interface Gi0/1
 description Uplink with residual QoS
 ip address 192.0.2.1 255.255.255.252
 service-policy output WAN_QOS
 storm-control broadcast level 10.00
 no shutdown
!
";
    let source = Tree::from_str(Platform::CiscoIos, raw).expect("parse IOS config");
    let lowered = assert_lossless_ios_roundtrip(&source);

    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("edge-r1"));
    assert!(
        lowered
            .neutral
            .interfaces
            .contains_key("GigabitEthernet0/1")
    );
    assert!(!lowered.neutral.interfaces.contains_key("Gi0/1"));

    // Residual must hold only the two unmodeled children under canonical header.
    let lineages = lowered.residual.leaf_lineages();
    assert_eq!(
        lineages,
        vec![
            vec![
                "interface GigabitEthernet0/1".to_string(),
                "service-policy output WAN_QOS".to_string(),
            ],
            vec![
                "interface GigabitEthernet0/1".to_string(),
                "storm-control broadcast level 10.00".to_string(),
            ],
        ]
    );

    // Ensure rendered tree has exactly one `interface GigabitEthernet0/1` stanza.
    let rendered =
        render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render IOS");
    let iface_headers: Vec<_> = rendered
        .tree
        .arena
        .iter()
        .filter(|(_, node)| node.text.starts_with("interface "))
        .map(|(_, node)| node.text.as_ref())
        .collect();
    assert_eq!(iface_headers, vec!["interface GigabitEthernet0/1"]);
}

#[test]
fn fixture_static_l3_r1_ios_roundtrips_losslessly() {
    let source = load_ios_fixture("testdata/batfish/static_l3_ios_eos_junos/configs/r1-ios.cfg");
    let lowered = assert_lossless_ios_roundtrip(&source);

    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("r1-ios"));
    assert_eq!(lowered.neutral.interfaces.len(), 3);
    assert!(lowered.residual.is_empty(), "all lines in r1-ios modeled");

    let g0 = &lowered.neutral.interfaces["GigabitEthernet0/0"];
    assert_eq!(g0.description.as_deref(), Some("Access segment to host1"));
    assert_eq!(g0.ipv4_addresses(), vec!["192.0.2.1/26".parse().unwrap()]);
    assert_eq!(
        g0.ipv6_addresses(),
        vec!["2001:db8:1::1/64".parse().unwrap()]
    );
    assert!(g0.enabled);

    assert_eq!(lowered.neutral.routing.static_routes.len(), 4);
    assert_eq!(lowered.neutral.routing.static_routes[0].vrf, DEFAULT_VRF);
}

#[test]
fn fixture_acl_shadowing_fw1_ios_roundtrips_losslessly() {
    let source = load_ios_fixture("testdata/batfish/acl_shadowing_ios/configs/fw1-ios.cfg");
    let lowered = assert_lossless_ios_roundtrip(&source);

    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("fw1-ios"));
    assert!(lowered.residual.is_empty(), "all lines in fw1-ios modeled");
    assert_fw1_acls(&lowered.neutral);
    assert_fw1_interfaces_and_refs(&lowered.neutral);
}

fn assert_fw1_acls(model: &NeutralConfig) {
    let std_mgmt = &model.ipv4_acls().unwrap()["STD_MGMT"];
    assert_eq!(std_mgmt.lines.len(), 3);
    assert_eq!(std_mgmt.lines[0].action, AclAction::Permit);
    assert_eq!(
        std_mgmt.lines[1].src_prefix,
        Some("192.0.2.10/32".parse().unwrap())
    );
    assert_eq!(std_mgmt.lines[2].src_prefix, None);

    let ext = &model.ipv4_acls().unwrap()["EXT_EDGE_IN"];
    assert_eq!(ext.lines.len(), 5);
    assert_eq!(ext.lines[0].dst_ports, vec![PortRange::single(443)]);
    assert_eq!(
        ext.lines[1].dst_ports,
        vec![PortRange::new(80, 443).unwrap()]
    );
    assert_eq!(ext.lines[3].protocol, IpProtocol::Icmp);

    let v6 = &model.ipv6_acls().unwrap()["V6_EDGE_IN"];
    assert_eq!(v6.lines.len(), 3);
    assert_eq!(v6.lines[0].dst_ports, vec![PortRange::single(443)]);
}

fn assert_fw1_interfaces_and_refs(model: &NeutralConfig) {
    let g0 = &model.interfaces["GigabitEthernet0/0"];
    assert_eq!(g0.ingress_ipv4_acl(), Some("EXT_EDGE_IN"));
    assert_eq!(g0.ingress_ipv6_acl(), Some("V6_EDGE_IN"));

    assert!(
        model
            .defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&StructureId::new(StructureKind::Ipv4Acl, "EXT_EDGE_IN")))
    );
    assert!(
        model
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| r.target == StructureId::new(StructureKind::Ipv4Acl, "EXT_EDGE_IN"))
    );
}

#[test]
fn fixture_vlan_lag_vrf_r1_and_r2_ios_roundtrip_losslessly() {
    let r1 = load_ios_fixture("testdata/batfish/vlan_lag_vrf/configs/r1-ios.cfg");
    let lowered_r1 = assert_lossless_ios_roundtrip(&r1);

    assert_eq!(
        lowered_r1.neutral.system.hostname.as_deref(),
        Some("r1-ios")
    );
    assert!(lowered_r1.neutral.vrfs.contains_key("BLUE"));
    assert!(lowered_r1.neutral.vrfs.contains_key("RED"));
    // `address-family ipv4` under `vrf definition BLUE/RED` is now modeled cleanly.
    assert!(lowered_r1.residual.is_empty());

    let po1_10 = &lowered_r1.neutral.interfaces["Port-channel1.10"];
    assert_eq!(po1_10.native_vlan(), Some(10));
    assert_eq!(po1_10.vrf(), Some("BLUE"));

    let g01 = &lowered_r1.neutral.interfaces["GigabitEthernet0/1"];
    assert_eq!(g01.bundle_id(), Some("Port-channel1"));

    let r2 = load_ios_fixture("testdata/batfish/vlan_lag_vrf/configs/r2-ios.cfg");
    let lowered_r2 = assert_lossless_ios_roundtrip(&r2);

    assert_eq!(
        lowered_r2.neutral.system.hostname.as_deref(),
        Some("r2-ios")
    );
    assert_eq!(lowered_r2.neutral.routing.static_routes.len(), 2);
    assert_eq!(lowered_r2.neutral.routing.static_routes[0].vrf, "BLUE");
    assert_eq!(lowered_r2.neutral.routing.static_routes[1].vrf, "RED");
}

#[test]
fn comprehensive_ios_features_and_secrets_roundtrip() {
    let raw = "\
hostname core-sw1
enable secret 5 $1$abc$hashed
username admin secret 5 $1$xyz$adminhash
username ops password 7 0822455D0A16
!
ip vrf CORP
 description Corporate VRF
 rd 65001:100
 route-target both 65001:100
!
vlan 10
 name USERS
 no shutdown
!
vlan 20
 name GUEST
 shutdown
!
access-list 10 permit 10.0.0.0 0.0.0.255
access-list 10 deny host 10.0.0.99 log
access-list 100 permit tcp any eq www 192.0.2.0 0.0.0.255 eq https syn ack log
access-list 100 permit udp any gt 1023 any lt 1024
access-list 100 deny tcp any any neq ssh
access-list 100 permit icmp any any 8 0
!
ipv6 access-list V6_FILTER
 permit tcp host 2001:db8::1 eq domain 2001:db8:2::/64 eq bgp log
 permit icmp any any 128 0
!
interface Gi0/1
 description Trunk uplink
 mtu 9000
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20-22
 switchport trunk allowed vlan add 23,30
 channel-group 5 mode active
 ip access-group 100 in
 ip access-group 10 out
 ipv6 traffic-filter V6_FILTER out
!
interface Fa0/2
 switchport mode access
 switchport access vlan 20
 shutdown
!
interface Vl10
 ip vrf forwarding CORP
 ip address 10.10.10.1 255.255.255.0
 ip address 10.10.11.1 255.255.255.0 secondary
!
interface Te1/0/1
 no switchport
 ip address 198.51.100.1/30
!
ip route vrf CORP 0.0.0.0 0.0.0.0 10.10.10.254 200 tag 42
ip route 192.0.2.0 255.255.255.0 Gi0/1 192.0.2.2
ip route 203.0.113.0 255.255.255.0 Null0
ip route 198.51.100.64 255.255.255.192 Tu0
ipv6 route vrf CORP 2001:db8:99::/48 2001:db8:1::2 150 tag 7
ipv6 route 2001:db8:dead::/48 Null0
ipv6 route 2001:db8:aa::/48 Gi0/1 2001:db8:1::3
ipv6 route 2001:db8:bb::/48 Tu0
";
    let source = Tree::from_str(Platform::CiscoIos, raw).expect("parse comprehensive IOS");
    let lowered = assert_lossless_ios_roundtrip(&source);

    assert!(lowered.residual.is_empty());
    assert_comprehensive_secrets(&lowered);
    assert_comprehensive_vrf_vlan_and_acl(&lowered.neutral);
}

fn assert_comprehensive_secrets(lowered: &NeutralDeviceConfig) {
    let redacted_json = lowered.to_json(false).expect("redacted json");
    assert!(!redacted_json.contains("$1$abc$hashed"));
    assert!(!redacted_json.contains("0822455D0A16"));
    assert!(redacted_json.contains(REDACTION_PLACEHOLDER));

    let revealed_json = lowered.to_json(true).expect("revealed json");
    assert!(revealed_json.contains("$1$abc$hashed"));
}

fn assert_comprehensive_vrf_vlan_and_acl(model: &NeutralConfig) {
    let corp = &model.vrfs["CORP"];
    assert_eq!(corp.route_distinguisher.as_deref(), Some("65001:100"));
    assert!(corp.import_route_targets.contains("65001:100"));
    assert!(corp.export_route_targets.contains("65001:100"));

    assert!(model.vlans().unwrap()[&10].active);
    assert!(!model.vlans().unwrap()[&20].active);
    let g01 = &model.interfaces["GigabitEthernet0/1"];
    assert_eq!(
        g01.allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20, 21, 22, 23, 30]))
    );
    assert_eq!(g01.bundle_id(), Some("Port-channel5"));

    let vl10 = &model.interfaces["Vlan10"];
    assert_eq!(vl10.ipv4_addresses().len(), 2);
    assert_eq!(vl10.vrf(), Some("CORP"));

    let acl100 = &model.ipv4_acls().unwrap()["100"];
    assert_eq!(acl100.lines[0].src_ports, vec![PortRange::single(80)]);
    assert_eq!(acl100.lines[0].dst_ports, vec![PortRange::single(443)]);
    assert_eq!(
        acl100.lines[0].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::SYN | TcpFlags::ACK))
    );
    assert_eq!(acl100.lines[3].icmp_type, Some(8));
    assert_eq!(acl100.lines[3].icmp_code, Some(0));
}

#[test]
fn emit_rejects_unsupported_next_vrf_static_route() {
    let mut model = NeutralConfig::new();
    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: "10.0.0.0/8".parse().unwrap(),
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
    let err = CISCO_IOS_CODEC.emit(&model, None).expect_err("must reject");
    assert_eq!(
        err,
        RenderError::UnsupportedFeature {
            platform: Platform::CiscoIos,
            feature: "static_route.next_vrf".to_string(),
        }
    );
}

#[test]
fn differential_parity_with_config_view_on_ios_overlapping_fields() {
    let raw = "\
hostname Dist-Switch-01
!
vlan 10
 name DATA
!
vlan 20
 name VOICE
!
vlan 30
 name MGMT
!
interface Loopback0
 description Loopback interface
 ip address 192.0.2.254 255.255.255.255
!
interface GigabitEthernet0/1
 description Access port
 switchport mode access
 switchport access vlan 10
!
interface GigabitEthernet0/2
 description Trunk with allowed list
 switchport mode trunk
 switchport trunk native vlan 30
 switchport trunk allowed vlan 10,20,30
!
interface GigabitEthernet0/3
 description Trunk all VLANs
 switchport mode trunk
!
interface GigabitEthernet0/4
 description Routed VRF uplink
 no switchport
 ip vrf forwarding PROD
 ip address 198.51.100.1 255.255.255.252
 ip address 198.51.100.5 255.255.255.252 secondary
!
interface GigabitEthernet0/5
 description LAG member 1
 channel-group 10 mode active
!
interface GigabitEthernet0/6
 description Shutdown port
 switchport mode access
 switchport access vlan 20
 shutdown
!
interface Port-channel10
 description Uplink bundle
 switchport mode trunk
 switchport trunk allowed vlan 10,20
!
interface Port-channel10.30
 description Subinterface 30
 encapsulation dot1Q 30
 ip vrf forwarding MGMT
 ip address 203.0.113.1 255.255.255.0
!
interface Vlan10
 description Data SVI
 ip address 10.10.10.1 255.255.255.0
!
";
    let tree = Tree::from_str(Platform::CiscoIos, raw).expect("parse parity config");
    let view = config_view(&tree).expect("CiscoIos ConfigView");
    let lowered = assert_lossless_ios_roundtrip(&tree);
    let model = &lowered.neutral;

    // 1. Hostname parity (ConfigView lowercases IOS hostnames).
    assert_eq!(
        model.system.hostname.as_deref().map(str::to_lowercase),
        view.hostname()
    );

    // 2. Explicit VLAN parity (IDs and names).
    for v in view.vlans() {
        let id = u16::try_from(v.id).expect("vlan fits u16");
        if let Some(neutral_vlan) = model.vlans().and_then(|m| m.get(&id)) {
            assert_eq!(neutral_vlan.name, v.name, "vlan {id} name mismatch");
        }
    }
    for (&id, neutral_vlan) in model.vlans().into_iter().flat_map(|m| m.iter()) {
        let view_vlan = view
            .vlans()
            .into_iter()
            .find(|v| v.id == u32::from(id))
            .unwrap_or_else(|| panic!("vlan {id} missing from ConfigView"));
        assert_eq!(neutral_vlan.name, view_vlan.name);
    }

    // 3. Per-interface parity: description, enabled, vrf, ipv4_interfaces, dot1q_mode, bundle_id.
    for iv in view.interface_views() {
        let iface = model
            .interfaces
            .get(iv.name())
            .unwrap_or_else(|| panic!("interface {} missing from NeutralConfig", iv.name()));
        assert_interface_view_parity(iface, &iv);
    }
}

fn assert_interface_view_parity(
    iface: &NeutralInterface,
    iv: &hier_config_core::InterfaceView<'_>,
) {
    assert_eq!(
        iface.description.as_deref().unwrap_or(""),
        iv.description(),
        "description mismatch on {}",
        iv.name()
    );
    assert_eq!(
        iface.enabled,
        iv.enabled(),
        "enabled mismatch on {}",
        iv.name()
    );
    assert_eq!(
        iface.vrf().unwrap_or(""),
        iv.vrf(),
        "vrf mismatch on {}",
        iv.name()
    );

    let neutral_v4: Vec<(Ipv4Addr, u8)> = iface
        .ipv4_addresses()
        .iter()
        .map(|p| (p.addr(), p.prefix_len()))
        .collect();
    let view_v4: Vec<(Ipv4Addr, u8)> = iv
        .ipv4_interfaces()
        .into_iter()
        .map(|ip| (ip.address, ip.prefix_len))
        .collect();
    assert_eq!(
        neutral_v4,
        view_v4,
        "ipv4_interfaces mismatch on {}",
        iv.name()
    );

    assert_eq!(
        iface.bundle_id(),
        iv.bundle_name().as_deref(),
        "bundle_name mismatch on {}",
        iv.name()
    );
    let neutral_bundle_num = iface
        .bundle_id
        .as_deref()
        .and_then(|b| b.strip_prefix("Port-channel"));
    assert_eq!(
        neutral_bundle_num,
        iv.bundle_id().as_deref(),
        "bundle_id mismatch on {}",
        iv.name()
    );

    let expected_dot1q = derive_dot1q_mode_from_neutral(iface);
    assert_eq!(
        expected_dot1q,
        iv.dot1q_mode(),
        "dot1q_mode mismatch on {}",
        iv.name()
    );
}

fn derive_dot1q_mode_from_neutral(iface: &NeutralInterface) -> Option<InterfaceDot1qMode> {
    let is_svi = iface.name.starts_with("Vlan");
    let is_loopback = iface.name.starts_with("Loopback");
    let is_subif = iface.name.contains('.');

    if iface.switchport_mode() == Some(SwitchportMode::Trunk) {
        if iface
            .allowed_vlans()
            .is_none_or(hier_config_ir::VlanSet::is_empty)
        {
            return Some(InterfaceDot1qMode::TaggedAll);
        }
        return Some(InterfaceDot1qMode::Tagged);
    }
    if !iface
        .allowed_vlans()
        .is_none_or(hier_config_ir::VlanSet::is_empty)
    {
        return Some(InterfaceDot1qMode::Tagged);
    }
    if is_subif && iface.native_vlan().is_some() {
        return Some(InterfaceDot1qMode::Access);
    }
    if iface.switchport_mode() == Some(SwitchportMode::Routed)
        || !iface.ipv4_addresses().is_empty()
        || is_loopback
        || is_svi
    {
        return None;
    }
    if iface.switchport_mode() == Some(SwitchportMode::Access) || iface.access_vlan().is_some() {
        return Some(InterfaceDot1qMode::Access);
    }
    // IOS switchport defaults to access VLAN 1 when neither routed nor trunk.
    Some(InterfaceDot1qMode::Access)
}

// ---------------------------------------------------------------------------
// Proptest algebraic round-trip property suite
// ---------------------------------------------------------------------------

fn arb_hostname() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{1,12}"
}

fn arb_abbrev_iface_name() -> impl Strategy<Value = String> {
    prop_oneof![
        (0_u8..4, 0_u8..8).prop_map(|(s, p)| format!("Gi{s}/{p}")),
        (0_u8..4, 0_u8..8).prop_map(|(s, p)| format!("Fa{s}/{p}")),
        (1_u8..3, 0_u8..4).prop_map(|(s, p)| format!("Te{s}/0/{p}")),
        (1_u8..16).prop_map(|id| format!("Po{id}")),
        (0_u8..16).prop_map(|id| format!("Lo{id}")),
        (2_u16..100).prop_map(|id| format!("Vl{id}")),
    ]
}

fn arb_ipv4_prefix() -> impl Strategy<Value = Ipv4Prefix> {
    (1_u8..223, 0_u8..255, 0_u8..255, 1_u8..254, 8_u8..=30).prop_map(|(a, b, c, d, len)| {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4")
    })
}

fn arb_ipv6_prefix() -> impl Strategy<Value = Ipv6Prefix> {
    (
        1_u16..0xfff,
        1_u16..0xffff,
        prop_oneof![Just(64_u8), Just(128_u8)],
    )
        .prop_map(|(sub, host, len)| {
            let addr = Ipv6Addr::new(0x2001, 0x0db8, sub, 0, 0, 0, 0, host);
            Ipv6Prefix::new(addr, len).expect("valid v6")
        })
}

fn arb_port_alias() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("www"),
        Just("https"),
        Just("ssh"),
        Just("telnet"),
        Just("domain"),
        Just("bgp"),
        Just("8080"),
        Just("443"),
    ]
}

fn arb_mixed_ios_config() -> impl Strategy<Value = String> {
    (
        arb_hostname(),
        arb_abbrev_iface_name(),
        arb_ipv4_prefix(),
        any::<bool>(),
        any::<bool>(),
        arb_port_alias(),
        10_u16..200,
    )
        .prop_map(
            |(host, iface_name, ip, shutdown, with_residual, port_tok, vlan_id)| {
                let mut lines = vec![
                    format!("hostname {host}"),
                    format!("ip vrf VRF_{vlan_id}"),
                    format!(" rd 65001:{vlan_id}"),
                    format!("vlan {vlan_id}"),
                    format!(" name VLAN_{vlan_id}"),
                    "ip access-list extended EDGE_IN".to_string(),
                    format!(" 10 permit tcp any any eq {port_tok}"),
                    " 20 deny ip any any".to_string(),
                    format!("interface {iface_name}"),
                    format!(" description Link {vlan_id}"),
                    format!(" ip address {} {}", ip.addr(), ip.mask()),
                    " ip access-group EDGE_IN in".to_string(),
                ];
                if shutdown {
                    lines.push(" shutdown".to_string());
                } else {
                    lines.push(" no shutdown".to_string());
                }
                if with_residual {
                    lines.push(" storm-control broadcast level 5.00".to_string());
                }
                lines.push(format!(
                    "ip route {} {} Null0 200 tag {vlan_id}",
                    ip.network(),
                    ip.mask()
                ));
                lines.join("\n")
            },
        )
}

fn arb_neutral_config() -> impl Strategy<Value = NeutralConfig> {
    (
        arb_hostname(),
        arb_ipv4_prefix(),
        arb_ipv6_prefix(),
        2_u16..500,
        any::<bool>(),
        1_u16..65000,
    )
        .prop_map(|(host, v4, v6, vlan_id, enabled, dst_port)| {
            build_arb_neutral_config(host, v4, v6, vlan_id, enabled, dst_port)
        })
}

fn build_arb_neutral_config(
    host: String,
    v4: Ipv4Prefix,
    v6: Ipv6Prefix,
    vlan_id: u16,
    enabled: bool,
    dst_port: u16,
) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(host);

    let vrf_name = format!("TENANT_{vlan_id}");
    model.vrfs.insert(
        vrf_name.clone(),
        NeutralVrf {
            name: vrf_name.clone(),
            description: Some(format!("Tenant {vlan_id}")),
            route_distinguisher: Some(format!("65000:{vlan_id}")),
            import_route_targets: BTreeSet::from([format!("65000:{vlan_id}")]),
            export_route_targets: BTreeSet::from([format!("65000:{vlan_id}")]),
            max_ecmp_paths: None,
            leak_policy: None,
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, &vrf_name));

    let mut vlan = NeutralVlan::new(vlan_id);
    vlan.name = Some(format!("VL_{vlan_id}"));
    model.switching_mut().vlans.insert(vlan_id, vlan);
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vlan, vlan_id.to_string()));

    populate_arb_acls(&mut model, v4, v6, dst_port);

    let mut iface = NeutralInterface::new("GigabitEthernet0/1");
    iface.set_description("Generated interface".to_string());
    iface.enabled = enabled;
    iface.l3_mut().ipv4_addresses.push(v4);
    iface.l3_mut().ipv6_addresses.push(v6);
    model.interfaces.insert(iface.name.clone(), iface);
    model.defined_structures_mut().insert(StructureId::new(
        StructureKind::Interface,
        "GigabitEthernet0/1",
    ));

    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(v4.canonical()),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        },
        admin_distance: Some(10),
        tag: Some(u32::from(vlan_id)),
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    model
        .secrets_mut()
        .insert("enable_secret".to_string(), SecretValue::new("5 $1$test"));
    model
}

fn populate_arb_acls(model: &mut NeutralConfig, v4: Ipv4Prefix, v6: Ipv6Prefix, dst_port: u16) {
    let acl_name = "FILTER_V4".to_string();
    model.security_mut().ipv4_acls.insert(
        acl_name.clone(),
        IpAccessList {
            name: acl_name.clone(),
            lines: vec![
                AclLine {
                    name: None,
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some(v4.canonical()),
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: vec![PortRange::single(dst_port)],
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
                AclLine {
                    name: None,
                    sequence: Some(20),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: true,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
            ],
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, &acl_name));

    let v6_acl_name = "FILTER_V6".to_string();
    model.security_mut().ipv6_acls.insert(
        v6_acl_name.clone(),
        Ipv6AccessList {
            name: v6_acl_name.clone(),
            lines: vec![Ipv6AclLine {
                name: None,
                sequence: None,
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v6.canonical()),
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(dst_port)],
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            }],
        },
    );
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv6Acl, &v6_acl_name));
}

proptest! {
    #[test]
    fn prop_mixed_ios_config_roundtrips_with_empty_remediation(raw in arb_mixed_ios_config()) {
        let source = Tree::from_str(Platform::CiscoIos, &raw).expect("parse generated IOS");
        let canonical = CISCO_IOS_CODEC.canonicalize_tree(&source).expect("canonicalize");
        let lowered = lower_tree(&source).expect("lower");
        let rendered = render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict)
            .expect("render");
        let rem = canonical
            .config_to_get_to(&rendered.tree)
            .expect("compute remediation");
        prop_assert!(
            rem.is_empty(),
            "remediation not empty: {:?}",
            rem.lines(rem.root, false)
        );
        let re_lowered = lower_tree(&rendered.tree).expect("re-lower");
        prop_assert_eq!(re_lowered.neutral, lowered.neutral);
    }

    #[test]
    fn prop_lower_of_render_equals_neutral(neutral in arb_neutral_config()) {
        let envelope = NeutralDeviceConfig::from_model(neutral.clone());
        let rendered = render_tree(&envelope, Platform::CiscoIos, RenderMode::Strict)
            .expect("render neutral");
        let re_lowered = lower_tree(&rendered.tree).expect("lower rendered");
        prop_assert_eq!(re_lowered.neutral, neutral);
        prop_assert!(re_lowered.residual.is_empty());
    }
}
