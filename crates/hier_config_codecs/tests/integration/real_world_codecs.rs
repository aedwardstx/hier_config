//! Real-world configuration preprocessor, IOS-XR RPL detection, and
//! Cisco NX-OS / Arista EOS / Aruba AOS-CX codec upgrade tests.
//!
//! All IPv4/IPv6 addresses use RFC 5737 / RFC 3849 documentation ranges.

use hier_config_codecs::{
    codec_for_platform, detect_platform_override, lower_tree, preprocess_config_text, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, FhrpProtocol, IpPrefix, Ipv4Prefix, NeutralDeviceConfig, RenderMode,
    StaticRouteNextHop, StpMode, SwitchportMode,
};
use std::net::{IpAddr, Ipv4Addr};

fn assert_lossless_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let source = Tree::from_str(platform, raw).expect("parse source config");
    let codec = codec_for_platform(platform).expect("registered codec");
    let canonical = codec.canonicalize_tree(&source).expect("canonicalize tree");
    let lowered = lower_tree(&source).expect("lower tree");
    let rendered =
        render_tree(&lowered, platform, RenderMode::Strict).expect("same-vendor strict render");
    assert!(rendered.dropped_residual.is_none());

    let forward_diff = canonical
        .config_to_get_to(&rendered.tree)
        .expect("forward diff");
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
        .expect("reverse diff");
    assert!(
        reverse_diff.is_empty(),
        "expected empty rendered -> canonical diff for {platform:?}, got:\n{:?}",
        reverse_diff.lines(reverse_diff.root, false),
    );

    let relowered = lower_tree(&rendered.tree).expect("re-lower rendered tree");
    assert_eq!(relowered.neutral, lowered.neutral);

    lowered
}

// ---------------------------------------------------------------------------
// Rec #4: Tolerant Preprocessor + IOS-XR Platform Detection
// ---------------------------------------------------------------------------

#[test]
fn preprocess_nxos_merges_duplicate_vsan_database_and_snmp_traps() {
    let raw = "\
hostname nxos-leaf-01
vsan database
  vsan 10
  vsan 20
snmp-server enable traps link linkDown
snmp-server enable traps link linkUp
snmp-server enable traps link linkDown
vsan database
  vsan 20
  vsan 30
";

    let cleaned = preprocess_config_text(Platform::CiscoNxos, raw);
    let tree = Tree::from_str(Platform::CiscoNxos, &cleaned)
        .expect("preprocessed NX-OS config must parse without DuplicateChild");
    let lines = tree.lines(tree.root, false);

    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "vsan database")
            .count(),
        1
    );
    assert!(lines.iter().any(|l| l.trim() == "vsan 10"));
    assert!(lines.iter().any(|l| l.trim() == "vsan 20"));
    assert!(lines.iter().any(|l| l.trim() == "vsan 30"));
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "snmp-server enable traps link linkDown")
            .count(),
        1
    );
}

#[test]
fn preprocess_ios_disambiguates_duplicate_redaction_placeholders_and_ipv6_tracking() {
    let raw = "\
hostname ios-edge-01
ipv6 neighbor tracking auto-source override
ipv6 neighbor tracking auto-source override
*:redacted secret-line
*:redacted secret-line
interface GigabitEthernet0/1
 description Uplink
 <REDACTED>
 <REDACTED>
";

    let cleaned = preprocess_config_text(Platform::CiscoIos, raw);
    assert!(cleaned.contains("*:redacted secret-line #1"));
    assert!(cleaned.contains("*:redacted secret-line #2"));
    assert!(cleaned.contains("<REDACTED> #1"));
    assert!(cleaned.contains("<REDACTED> #2"));

    let tree = Tree::from_str(Platform::CiscoIos, &cleaned)
        .expect("preprocessed IOS config must parse without DuplicateChild");
    let lines = tree.lines(tree.root, false);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "ipv6 neighbor tracking auto-source override")
            .count(),
        1
    );
}

#[test]
fn preprocess_closes_unterminated_banner_at_eof() {
    let raw = "\
hostname ios-banner-01
banner motd ^C
Authorized access only.
Disconnect immediately if unauthorized.";

    let cleaned = preprocess_config_text(Platform::CiscoIos, raw);
    assert!(cleaned.ends_with("^C"));

    let tree = Tree::from_str(Platform::CiscoIos, &cleaned)
        .expect("preprocessed config with closed banner must parse");
    let lines = tree.lines(tree.root, false);
    assert!(lines.iter().any(|l| l.starts_with("banner motd")));
}

#[test]
fn detect_platform_override_upgrades_ios_to_xr_on_rpl_markers() {
    let rpl_set = "\
prefix-set RFC5737_NETS
  192.0.2.0/24
end-set
";
    assert_eq!(
        detect_platform_override(Platform::CiscoIos, rpl_set),
        Platform::CiscoXr
    );

    let rpl_policy = "\
route-policy PASS_ALL
  pass
end-policy
";
    assert_eq!(
        detect_platform_override(Platform::CiscoIos, rpl_policy),
        Platform::CiscoXr
    );

    let xr_header = "!! IOS XR Configuration 7.5.2\nhostname xr-core-01\n";
    assert_eq!(
        detect_platform_override(Platform::CiscoIos, xr_header),
        Platform::CiscoXr
    );

    let classic_ios =
        "hostname ios-sw-01\ninterface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n";
    assert_eq!(
        detect_platform_override(Platform::CiscoIos, classic_ios),
        Platform::CiscoIos
    );

    // Non-IOS platforms are never overridden.
    assert_eq!(
        detect_platform_override(Platform::AristaEos, rpl_set),
        Platform::AristaEos
    );
}

#[test]
fn preprocess_nxos_merges_duplicate_fc_interface_blocks() {
    let raw = "\
hostname nxos-san-01
interface fc1/1
  description Storage-Port-A
  switchport mode E
  no shutdown
interface fc1/2
  description Storage-Port-B
  no shutdown
interface fc1/1
  switchport speed 16000
  no shutdown
";

    let cleaned = preprocess_config_text(Platform::CiscoNxos, raw);
    let tree = Tree::from_str(Platform::CiscoNxos, &cleaned)
        .expect("preprocessed NX-OS config with duplicate interface fc1/1 must parse");
    let lines = tree.lines(tree.root, false);

    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "interface fc1/1")
            .count(),
        1
    );
    assert!(
        lines
            .iter()
            .any(|l| l.trim() == "description Storage-Port-A")
    );
    assert!(lines.iter().any(|l| l.trim() == "switchport mode E"));
    assert!(lines.iter().any(|l| l.trim() == "switchport speed 16000"));
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "interface fc1/2")
            .count(),
        1
    );
}

#[test]
fn preprocess_disambiguates_indented_redaction_placeholders() {
    let raw = "\
hostname ios-scrub-01
crypto pki certificate chain LAB-TP
 certificate self-signed 01
  *:redacted quit
  *:redacted quit
  scrub:redacted quit
  scrub:redacted quit
";

    let cleaned = preprocess_config_text(Platform::CiscoIos, raw);
    assert!(cleaned.contains("  *:redacted quit #1"));
    assert!(cleaned.contains("  *:redacted quit #2"));
    assert!(cleaned.contains("  scrub:redacted quit #1"));
    assert!(cleaned.contains("  scrub:redacted quit #2"));

    Tree::from_str(Platform::CiscoIos, &cleaned)
        .expect("preprocessed config with indented redaction placeholders must parse");
}

#[test]
fn preprocess_iosxr_deduplicates_prefix_set_entries() {
    let raw = "\
hostname xr-edge-01
prefix-set RFC5737_NETS
  192.0.2.0/24,
  198.51.100.0/24,
  192.0.2.0/24,
  203.0.113.0/24
end-set
";

    let cleaned = preprocess_config_text(Platform::CiscoXr, raw);
    let tree = Tree::from_str(Platform::CiscoXr, &cleaned)
        .expect("preprocessed IOS-XR config with duplicate prefix-set entries must parse");
    let lines = tree.lines(tree.root, false);

    assert_eq!(
        lines.iter().filter(|l| l.trim() == "192.0.2.0/24,").count(),
        1
    );
    assert!(lines.iter().any(|l| l.trim() == "198.51.100.0/24,"));
    assert!(lines.iter().any(|l| l.trim() == "203.0.113.0/24"));
    assert!(cleaned.contains("end-set"));
}

// ---------------------------------------------------------------------------
// Rec #5a: Cisco NX-OS Codec Upgrades
// ---------------------------------------------------------------------------

#[test]
fn nxos_prefix_list_and_community_list_roundtrip() {
    let raw = "\
hostname nxos-policy-01
ip prefix-list EDGE_OUT seq 10 permit 192.0.2.0/24 ge 25 le 28
ip prefix-list EDGE_OUT seq 20 deny 198.51.100.0/24
ip community-list standard CUST_COMM seq 10 permit 65001:100 65001:200
ip community-list expanded REGEX_COMM seq 10 permit 65001:.*
";

    let lowered = assert_lossless_roundtrip(Platform::CiscoNxos, raw);
    let model = &lowered.neutral;

    let pl = model
        .policy
        .prefix_lists
        .get("EDGE_OUT")
        .expect("EDGE_OUT prefix-list");
    assert_eq!(pl.entries.len(), 2);
    assert_eq!(pl.entries[0].sequence, Some(10));
    assert_eq!(pl.entries[0].action, AclAction::Permit);
    assert_eq!(pl.entries[0].min_prefix_len, Some(25));
    assert_eq!(pl.entries[0].max_prefix_len, Some(28));
    assert_eq!(pl.entries[1].action, AclAction::Deny);

    let std_cl = model
        .policy
        .community_lists
        .get("CUST_COMM")
        .expect("CUST_COMM community-list");
    assert!(!std_cl.expanded);
    assert_eq!(
        std_cl.entries[0].communities,
        vec!["65001:100".to_string(), "65001:200".to_string()]
    );

    let exp_cl = model
        .policy
        .community_lists
        .get("REGEX_COMM")
        .expect("REGEX_COMM community-list");
    assert!(exp_cl.expanded);
    assert_eq!(exp_cl.entries[0].communities, vec!["65001:.*".to_string()]);
}

#[test]
fn nxos_static_route_and_hsrp_v2_roundtrip() {
    let raw = "\
hostname nxos-dist-01
interface Vlan100
  description Tenant Gateway
  ip address 192.0.2.2/24
  hsrp version 2
  hsrp 100
    preempt delay minimum 60
    priority 110
    ip 192.0.2.1
    authentication md5 key-string 7 0123456789
ip route 198.51.100.0/24 192.0.2.254 tag 100 50
ip route 203.0.113.0/24 Null0 200
";

    let lowered = assert_lossless_roundtrip(Platform::CiscoNxos, raw);
    let model = &lowered.neutral;

    assert_eq!(model.routing.static_routes.len(), 2);
    assert_eq!(model.routing.static_routes[0].vrf, DEFAULT_VRF);
    assert_eq!(model.routing.static_routes[0].tag, Some(100));
    assert_eq!(model.routing.static_routes[0].admin_distance, Some(50));
    assert_eq!(
        model.routing.static_routes[0].next_hop,
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254))
        }
    );
    assert_eq!(
        model.routing.static_routes[1].next_hop,
        StaticRouteNextHop::Discard
    );
    assert_eq!(model.routing.static_routes[1].admin_distance, Some(200));

    let svi = model.interfaces.get("Vlan100").expect("Vlan100 interface");
    assert_eq!(svi.fhrp_groups().len(), 1);
    let hsrp = &svi.fhrp_groups()[0];
    assert_eq!(hsrp.protocol, FhrpProtocol::Hsrp);
    assert_eq!(hsrp.group_id, 100);
    assert_eq!(hsrp.virtual_ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(hsrp.priority, 110);
    assert!(hsrp.preempt);
}

// ---------------------------------------------------------------------------
// Rec #5b: Arista EOS Codec Upgrades
// ---------------------------------------------------------------------------

#[test]
fn eos_evpn_vlan_anycast_gateway_vrf_route_and_community_list_roundtrip() {
    let raw = "\
hostname eos-leaf-01
vlan 100
   name TENANT_100
vrf instance TENANT_A
ip routing vrf TENANT_A
ip community-list TRANSIT_IN permit 65001:100
ip community-list regexp AS_MATCH permit 65001:.*
interface Vlan100
   vrf TENANT_A
   ip address virtual 192.0.2.1/24
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 100 vni 10100
router bgp 65001
   router-id 198.51.100.1
   vlan 100
      rd 65001:10100
      route-target both 65001:10100
      redistribute learned
ip route vrf TENANT_A 203.0.113.0/24 192.0.2.254
";

    let lowered = assert_lossless_roundtrip(Platform::AristaEos, raw);
    let model = &lowered.neutral;

    assert!(
        lowered.residual.is_empty(),
        "expected empty residual for EOS EVPN config, got: {:?}",
        lowered.residual
    );

    // EVPN MAC-VRF vlan stanza lowered into vxlan_vnis
    let vni = model
        .vxlan_vnis()
        .and_then(|m| m.get(&10100))
        .expect("VNI 10100");
    assert_eq!(vni.vlan, Some(100));
    assert_eq!(vni.route_distinguisher.as_deref(), Some("65001:10100"));
    assert!(vni.import_rts.contains("65001:10100"));
    assert!(vni.export_rts.contains("65001:10100"));

    // Anycast gateway `ip address virtual`
    let svi = model.interfaces.get("Vlan100").expect("Vlan100 SVI");
    assert_eq!(svi.vrf(), Some("TENANT_A"));
    assert_eq!(
        svi.ipv4_addresses(),
        vec!["192.0.2.1/24".parse::<Ipv4Prefix>().expect("prefix")]
    );

    // VRF-scoped static route
    assert_eq!(model.routing.static_routes.len(), 1);
    assert_eq!(model.routing.static_routes[0].vrf, "TENANT_A");
    assert_eq!(
        model.routing.static_routes[0].prefix,
        "203.0.113.0/24".parse::<IpPrefix>().expect("prefix")
    );

    // Community lists
    let cl = model
        .policy
        .community_lists
        .get("TRANSIT_IN")
        .expect("TRANSIT_IN community-list");
    assert!(!cl.expanded);
    assert_eq!(cl.entries[0].communities, vec!["65001:100".to_string()]);
    let exp = model
        .policy
        .community_lists
        .get("AS_MATCH")
        .expect("AS_MATCH community-list");
    assert!(exp.expanded);
}

// ---------------------------------------------------------------------------
// Rec #5c: Aruba AOS-CX Codec Upgrades
// ---------------------------------------------------------------------------

#[test]
fn aoscx_vsx_vlans_and_stp_roundtrip() {
    let raw = "\
hostname aoscx-core-01
vlan 10
    name USERS
vlan 20
    name SERVERS
spanning-tree
spanning-tree vlan 10 priority 4096
spanning-tree vlan 20
vsx
    inter-switch-link lag 256
    keepalive peer 192.0.2.2
    vsx-sync vlans stp-global
";

    let lowered = assert_lossless_roundtrip(Platform::ArubaAoscx, raw);
    let model = &lowered.neutral;
    assert!(lowered.residual.is_empty());

    assert_eq!(model.vlans().map_or(0, std::collections::BTreeMap::len), 2);
    assert_eq!(model.vlans().unwrap()[&10].name.as_deref(), Some("USERS"));
    assert_eq!(model.vlans().unwrap()[&20].name.as_deref(), Some("SERVERS"));

    let stp = model.stp().expect("STP config");
    assert_eq!(stp.mode, StpMode::RapidPvst);
    assert_eq!(stp.vlan_priorities.get(&10), Some(&4096));
    assert!(stp.vlan_priorities.contains_key(&20));

    let mlag = model.mlag().expect("MLAG/VSX config");
    assert_eq!(mlag.peer_link.as_deref(), Some("lag 256"));
    assert_eq!(
        mlag.peer_address,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(mlag.domain_id, "vsx-sync vlans stp-global");
}

#[test]
fn aoscx_lag_vlan_trunk_and_disable_roundtrip() {
    let raw = "\
hostname aoscx-leaf-01
interface 1/1/1
    description LAG Member
    no shutdown
    no routing
    lag 1
interface 1/1/2
    description Disabled Port
    disable
interface lag 1
    description Core Trunk
    no shutdown
    no routing
    vlan trunk native 10
    vlan trunk allowed 10,20
interface vlan 10
    description Users SVI
    ip address 192.0.2.1/24
    ipv6 address 2001:db8:10::1/64
";

    let lowered = assert_lossless_roundtrip(Platform::ArubaAoscx, raw);
    let model = &lowered.neutral;
    assert!(lowered.residual.is_empty());

    let p1 = model.interfaces.get("1/1/1").expect("1/1/1");
    assert!(p1.is_enabled());
    assert_eq!(p1.switchport_mode(), Some(SwitchportMode::Access));
    assert_eq!(p1.bundle_id(), Some("lag 1"));

    let p2 = model.interfaces.get("1/1/2").expect("1/1/2");
    assert!(!p2.is_enabled());

    let lag1 = model.interfaces.get("lag 1").expect("lag 1");
    assert_eq!(lag1.switchport_mode(), Some(SwitchportMode::Trunk));
    assert_eq!(lag1.native_vlan(), Some(10));
    assert!(lag1.allowed_vlans().is_some_and(|v| v.contains(&10)));
    assert!(lag1.allowed_vlans().is_some_and(|v| v.contains(&20)));

    let svi10 = model.interfaces.get("vlan 10").expect("vlan 10");
    assert_eq!(
        svi10.ipv4_addresses(),
        vec!["192.0.2.1/24".parse::<Ipv4Prefix>().expect("prefix")]
    );
    assert_eq!(svi10.ipv6_addresses().len(), 1);
}
