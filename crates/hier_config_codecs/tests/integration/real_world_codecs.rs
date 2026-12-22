//! Real-world configuration preprocessor, IOS-XR RPL detection, and
//! Cisco NX-OS / Arista EOS / Aruba AOS-CX codec upgrade tests.
//!
//! All IPv4/IPv6 addresses use RFC 5737 / RFC 3849 documentation ranges.

use crate::common::{
    assert_all, assert_contains_all, assert_eqs, assert_lossless_roundtrip, assert_zero_residual,
    ip_pfx, ip4, nh_ip, strs, tree_lines, v4_pfx,
};
use hier_config_codecs::{detect_platform_override, preprocess_config_text};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, FhrpProtocol, StaticRouteNextHop, StpMode, SwitchportMode,
};

fn preprocess_and_lines(platform: Platform, raw: &str) -> (String, Vec<String>) {
    let cleaned = preprocess_config_text(platform, raw);
    let tree = Tree::from_str(platform, &cleaned)
        .unwrap_or_else(|e| panic!("preprocessed {platform:?} config must parse: {e}"));
    (cleaned, tree_lines(&tree))
}

// Rec #4: Tolerant Preprocessor + IOS-XR Platform Detection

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

    let (_, lines) = preprocess_and_lines(Platform::CiscoNxos, raw);

    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "vsan database")
            .count(),
        1
    );
    for v in ["vsan 10", "vsan 20", "vsan 30"] {
        assert!(lines.iter().any(|l| l.trim() == v), "{v}");
    }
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

    let (cleaned, lines) = preprocess_and_lines(Platform::CiscoIos, raw);
    assert_contains_all(
        &cleaned,
        &[
            "*:redacted secret-line #1",
            "*:redacted secret-line #2",
            "<REDACTED> #1",
            "<REDACTED> #2",
        ],
    );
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

    let (cleaned, lines) = preprocess_and_lines(Platform::CiscoIos, raw);
    assert!(cleaned.ends_with("^C"));
    assert!(lines.iter().any(|l| l.starts_with("banner motd")));
}

#[test]
fn detect_platform_override_upgrades_ios_to_xr_on_rpl_markers() {
    let rpl_set = "prefix-set RFC5737_NETS\n  192.0.2.0/24\nend-set\n";
    let rpl_policy = "route-policy PASS_ALL\n  pass\nend-policy\n";
    let xr_header = "!! IOS XR Configuration 7.5.2\nhostname xr-core-01\n";
    let classic_ios =
        "hostname ios-sw-01\ninterface GigabitEthernet0/1\n ip address 192.0.2.1 255.255.255.0\n";

    for (platform, cfg, expected) in [
        (Platform::CiscoIos, rpl_set, Platform::CiscoXr),
        (Platform::CiscoIos, rpl_policy, Platform::CiscoXr),
        (Platform::CiscoIos, xr_header, Platform::CiscoXr),
        (Platform::CiscoIos, classic_ios, Platform::CiscoIos),
        (Platform::AristaEos, rpl_set, Platform::AristaEos),
    ] {
        assert_eq!(detect_platform_override(platform, cfg), expected);
    }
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

    let (_, lines) = preprocess_and_lines(Platform::CiscoNxos, raw);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "interface fc1/1")
            .count(),
        1
    );
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.as_str() == "interface fc1/2")
            .count(),
        1
    );
    for expected in [
        "description Storage-Port-A",
        "switchport mode E",
        "switchport speed 16000",
    ] {
        assert!(lines.iter().any(|l| l.trim() == expected), "{expected}");
    }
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

    let (cleaned, _) = preprocess_and_lines(Platform::CiscoIos, raw);
    assert_contains_all(
        &cleaned,
        &[
            "  *:redacted quit #1",
            "  *:redacted quit #2",
            "  scrub:redacted quit #1",
            "  scrub:redacted quit #2",
        ],
    );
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

    let (cleaned, lines) = preprocess_and_lines(Platform::CiscoXr, raw);
    assert_eq!(
        lines.iter().filter(|l| l.trim() == "192.0.2.0/24,").count(),
        1
    );
    assert!(lines.iter().any(|l| l.trim() == "198.51.100.0/24,"));
    assert!(lines.iter().any(|l| l.trim() == "203.0.113.0/24"));
    assert!(cleaned.contains("end-set"));
}

// Rec #5a: Cisco NX-OS Codec Upgrades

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
    let m = &lowered.neutral;
    let pl = &m.policy.prefix_lists["EDGE_OUT"];
    let (std_cl, exp_cl) = (
        &m.policy.community_lists["CUST_COMM"],
        &m.policy.community_lists["REGEX_COMM"],
    );
    assert_all!(!std_cl.expanded; exp_cl.expanded);
    assert_eqs!(
        pl.entries.len() => 2; pl.entries[0].sequence => Some(10); pl.entries[0].action => AclAction::Permit;
        pl.entries[0].min_prefix_len => Some(25); pl.entries[0].max_prefix_len => Some(28);
        pl.entries[1].action => AclAction::Deny;
        std_cl.entries[0].communities => strs(&["65001:100", "65001:200"]);
        exp_cl.entries[0].communities => strs(&["65001:.*"]);
    );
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
    let sr = &lowered.neutral.routing.static_routes;
    let svi = &lowered.neutral.interfaces["Vlan100"];
    let hsrp = &svi.fhrp_groups()[0];
    assert!(hsrp.preempt);
    assert_eqs!(
        sr.len() => 2; sr[0].vrf => DEFAULT_VRF; sr[0].tag => Some(100); sr[0].admin_distance => Some(50);
        sr[0].next_hop => nh_ip(ip4(192, 0, 2, 254));
        sr[1].next_hop => StaticRouteNextHop::Discard; sr[1].admin_distance => Some(200);
        svi.fhrp_groups().len() => 1; hsrp.protocol => FhrpProtocol::Hsrp;
        hsrp.group_id => 100; hsrp.virtual_ip => ip4(192, 0, 2, 1); hsrp.priority => 110;
    );
}

// Rec #5b: Arista EOS Codec Upgrades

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
    let m = &lowered.neutral;
    assert_zero_residual(&lowered, "EOS EVPN");
    let vni = &m.vxlan_vnis().unwrap()[&10100];
    let svi = &m.interfaces["Vlan100"];
    let (cl, exp) = (
        &m.policy.community_lists["TRANSIT_IN"],
        &m.policy.community_lists["AS_MATCH"],
    );
    assert_all!(vni.import_rts.contains("65001:10100"); vni.export_rts.contains("65001:10100"); !cl.expanded; exp.expanded);
    assert_eqs!(
        vni.vlan => Some(100); vni.route_distinguisher.as_deref() => Some("65001:10100");
        svi.vrf() => Some("TENANT_A"); svi.ipv4_addresses() => vec![v4_pfx("192.0.2.1/24")];
        m.routing.static_routes.len() => 1; m.routing.static_routes[0].vrf => "TENANT_A";
        m.routing.static_routes[0].prefix => ip_pfx("203.0.113.0/24");
        cl.entries[0].communities => strs(&["65001:100"]);
    );
}

// Rec #5c: Aruba AOS-CX Codec Upgrades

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
    let m = &lowered.neutral;
    let (stp, mlag) = (m.stp().expect("STP"), m.mlag().expect("MLAG/VSX"));
    assert_all!(lowered.residual.is_empty(); stp.vlan_priorities.contains_key(&20));
    assert_eqs!(
        m.vlans().map_or(0, std::collections::BTreeMap::len) => 2;
        m.vlans().unwrap()[&10].name.as_deref() => Some("USERS");
        m.vlans().unwrap()[&20].name.as_deref() => Some("SERVERS");
        stp.mode => StpMode::RapidPvst; stp.vlan_priorities.get(&10) => Some(&4096);
        mlag.peer_link.as_deref() => Some("lag 256"); mlag.peer_address => Some(ip4(192, 0, 2, 2));
        mlag.domain_id => "vsx";
        mlag.sync_features => vec!["vlans".to_string(), "stp-global".to_string()];
    );
}

#[test]
fn aoscx_vsx_system_mac_role_keepalive_source_vrf_and_sync_features_roundtrip() {
    let raw = "\
hostname ar-navyeb-idf-dsw-10
vsx
    system-mac 54:80:28:fc:b9:00
    inter-switch-link lag 1
    role secondary
    keepalive peer 1.1.1.0 source 1.1.1.1 vrf KEEPALIVE
    vsx-sync aaa copp-policy dns lldp mclag-interfaces qos-global sflow-global snmp ssh static-routes stp-global time vsx-global
";
    let lowered = assert_lossless_roundtrip(Platform::ArubaAoscx, raw);
    assert!(
        lowered.residual.is_empty(),
        "unexpected residual: {:?}",
        lowered.residual
    );
    let mlag = lowered.neutral.mlag().expect("VSX MLAG domain");
    assert_eqs!(
        mlag.domain_id => "54:80:28:fc:b9:00";
        mlag.system_mac.as_deref() => Some("54:80:28:fc:b9:00");
        mlag.role.as_deref() => Some("secondary");
        mlag.peer_link.as_deref() => Some("lag 1");
        mlag.peer_address => Some(ip4(1, 1, 1, 0));
        mlag.keepalive_source => Some(ip4(1, 1, 1, 1));
        mlag.keepalive_vrf.as_deref() => Some("KEEPALIVE");
        mlag.sync_features.len() => 13;
        mlag.sync_features.first().map(String::as_str) => Some("aaa");
        mlag.sync_features.last().map(String::as_str) => Some("vsx-global");
    );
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
    let m = &lowered.neutral;
    let (p1, p2, lag1, svi10) = (
        &m.interfaces["1/1/1"],
        &m.interfaces["1/1/2"],
        &m.interfaces["lag 1"],
        &m.interfaces["vlan 10"],
    );
    assert_all!(
        lowered.residual.is_empty(); p1.is_enabled(); !p2.is_enabled();
        lag1.allowed_vlans().is_some_and(|v| v.contains(&10) && v.contains(&20));
    );
    assert_eqs!(
        p1.switchport_mode() => Some(SwitchportMode::Access); p1.bundle_id() => Some("lag 1");
        lag1.switchport_mode() => Some(SwitchportMode::Trunk); lag1.native_vlan() => Some(10);
        svi10.ipv4_addresses() => vec![v4_pfx("192.0.2.1/24")]; svi10.ipv6_addresses().len() => 1;
    );
}
