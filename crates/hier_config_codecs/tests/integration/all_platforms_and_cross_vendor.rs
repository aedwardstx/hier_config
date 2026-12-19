//! Exhaustive Phase 12 tests for all 14 `Platform` codecs, the 6-pair Tier-1
//! cross-vendor translation matrix (`IOS <-> EOS <-> Junos`), and `ConfigView`
//! differential parity for Cisco NX-OS and Cisco IOS-XR.

use hier_config_codecs::platforms::cisco_nxos::canonicalize_nxos_interface_name;
use hier_config_codecs::platforms::cisco_xr::canonicalize_xr_interface_name;
use hier_config_codecs::{codec_for_platform, lower_tree, render_tree};
use hier_config_core::{Platform, Tree, config_view};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, IpProtocol, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    RenderError, RenderMode, StaticRoute, StaticRouteNextHop, SwitchportMode,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;

const ALL_PLATFORMS: [Platform; 14] = [
    Platform::AristaEos,
    Platform::ArubaAoscx,
    Platform::CiscoIos,
    Platform::CiscoNxos,
    Platform::CiscoXr,
    Platform::FortinetFortios,
    Platform::Generic,
    Platform::HpComware5,
    Platform::HpProcurve,
    Platform::HuaweiVrp,
    Platform::JuniperJunos,
    Platform::NokiaSrl,
    Platform::RuckusFastiron,
    Platform::Vyos,
];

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
    assert_eq!(codec.platform(), platform);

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

// ---------------------------------------------------------------------------
// 1. All 6 ordered Tier-1 cross-vendor translation pairs (IOS <-> EOS <-> Junos)
// ---------------------------------------------------------------------------

fn sample_tier1_config(platform: Platform) -> &'static str {
    match platform {
        Platform::CiscoIos => {
            "\
hostname edge-tier1
vrf definition TENANT
 description Customer VRF
 rd 65001:100
vlan 10
 name USERS
ip access-list extended EDGE_IN
 10 permit tcp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443 log
 20 deny ip any any
interface GigabitEthernet0/1
 description WAN Uplink
 vrf forwarding TENANT
 ip address 192.0.2.1 255.255.255.252
 ip access-group EDGE_IN in
interface GigabitEthernet0/2
 description Disabled Port
 shutdown
ip route 0.0.0.0 0.0.0.0 192.0.2.2
ip route 203.0.113.0 255.255.255.0 Null0
"
        }
        Platform::AristaEos => {
            "\
hostname edge-tier1
vrf instance TENANT
 description Customer VRF
 rd 65001:100
vlan 10
 name USERS
ip access-list EDGE_IN
 10 permit tcp 192.0.2.0/24 198.51.100.0/24 eq 443 log
 20 deny ip any any
interface Ethernet1
 description WAN Uplink
 vrf TENANT
 ip address 192.0.2.1/30
 ip access-group EDGE_IN in
interface Ethernet2
 description Disabled Port
 shutdown
ip routing vrf TENANT
ip route 0.0.0.0/0 192.0.2.2
ip route 203.0.113.0/24 Null0
"
        }
        Platform::JuniperJunos => {
            "\
set system host-name edge-tier1
set routing-instances TENANT instance-type virtual-router
set routing-instances TENANT description \"Customer VRF\"
set routing-instances TENANT route-distinguisher 65001:100
set routing-instances TENANT interface ge-0/0/0.0
set vlans USERS vlan-id 10
set firewall family inet filter EDGE_IN term t1 from protocol tcp
set firewall family inet filter EDGE_IN term t1 from source-address 192.0.2.0/24
set firewall family inet filter EDGE_IN term t1 from destination-address 198.51.100.0/24
set firewall family inet filter EDGE_IN term t1 from destination-port 443
set firewall family inet filter EDGE_IN term t1 then accept
set firewall family inet filter EDGE_IN term t1 then log
set firewall family inet filter EDGE_IN term t2 then discard
set interfaces ge-0/0/0 unit 0 description \"WAN Uplink\"
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30
set interfaces ge-0/0/0 unit 0 family inet filter input EDGE_IN
set interfaces ge-0/0/1 unit 0 description \"Disabled Port\"
set interfaces ge-0/0/1 unit 0 disable
set routing-options static route 0.0.0.0/0 next-hop 192.0.2.2
set routing-options static route 203.0.113.0/24 discard
"
        }
        other => panic!("unexpected Tier-1 platform: {other:?}"),
    }
}

#[test]
fn tier1_all_six_ordered_cross_vendor_translation_pairs() {
    let pairs = [
        (Platform::CiscoIos, Platform::AristaEos),
        (Platform::CiscoIos, Platform::JuniperJunos),
        (Platform::AristaEos, Platform::CiscoIos),
        (Platform::AristaEos, Platform::JuniperJunos),
        (Platform::JuniperJunos, Platform::CiscoIos),
        (Platform::JuniperJunos, Platform::AristaEos),
    ];

    for (src_platform, dst_platform) in pairs {
        assert_tier1_translation_pair(src_platform, dst_platform);
    }
}

fn assert_tier1_translation_pair(src_platform: Platform, dst_platform: Platform) {
    let raw = sample_tier1_config(src_platform);
    let src_tree = Tree::from_str(src_platform, raw).expect("parse source");
    let lowered = lower_tree(&src_tree).expect("lower source");
    assert!(
        lowered.residual.is_empty(),
        "expected residual-free Tier-1 config for {src_platform:?}, got: {:?}",
        lowered.residual.leaf_lineages()
    );

    let rendered = render_tree(&lowered, dst_platform, RenderMode::Strict)
        .unwrap_or_else(|e| panic!("translation {src_platform:?} -> {dst_platform:?} failed: {e}"));
    assert_eq!(rendered.tree.driver.platform, dst_platform);
    assert!(rendered.dropped_residual.is_none());

    let relowered = lower_tree(&rendered.tree)
        .unwrap_or_else(|e| panic!("re-lower on {dst_platform:?} failed: {e}"));
    assert!(
        relowered.residual.is_empty(),
        "re-lowered {src_platform:?} -> {dst_platform:?} had residuals: {:?}",
        relowered.residual.leaf_lineages()
    );

    assert_tier1_model_preserved(&lowered.neutral, &relowered.neutral);
}

fn assert_tier1_model_preserved(expected: &NeutralConfig, actual: &NeutralConfig) {
    assert_eq!(actual.system.hostname, expected.system.hostname);
    assert_eq!(actual.vlans(), expected.vlans());
    assert_eq!(
        actual.vrfs.keys().collect::<Vec<_>>(),
        expected.vrfs.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        actual.vrfs["TENANT"].description,
        expected.vrfs["TENANT"].description
    );
    assert_eq!(
        actual.vrfs["TENANT"].route_distinguisher,
        expected.vrfs["TENANT"].route_distinguisher
    );
    assert_eq!(
        actual.routing.static_routes.len(),
        expected.routing.static_routes.len()
    );
    assert_eq!(actual.ipv4_acls().unwrap()["EDGE_IN"].lines.len(), 2);
    assert_eq!(
        actual.ipv4_acls().unwrap()["EDGE_IN"].lines[0].action,
        AclAction::Permit
    );
    assert_eq!(
        actual.ipv4_acls().unwrap()["EDGE_IN"].lines[0].protocol,
        IpProtocol::Tcp
    );
    assert!(actual.ipv4_acls().unwrap()["EDGE_IN"].lines[0].log);
    assert_eq!(
        actual.ipv4_acls().unwrap()["EDGE_IN"].lines[1].action,
        AclAction::Deny
    );
    assert_tier1_interfaces_preserved(actual);
}

fn assert_tier1_interfaces_preserved(actual: &NeutralConfig) {
    assert!(
        actual
            .interfaces
            .values()
            .any(|i| i.vrf() == Some("TENANT"))
    );
    assert!(
        actual
            .interfaces
            .values()
            .any(|i| i.ipv4_addresses() == ["192.0.2.1/30".parse::<Ipv4Prefix>().unwrap()])
    );
    assert!(
        actual
            .interfaces
            .values()
            .any(|i| i.ingress_ipv4_acl() == Some("EDGE_IN"))
    );
    assert!(actual.interfaces.values().any(|i| !i.is_enabled()));
}

// ---------------------------------------------------------------------------
// 2. Exhaustive 14-platform codec registration & lossless round-trip matrix
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
const fn sample_mixed_config_for_platform(platform: Platform) -> &'static str {
    match platform {
        Platform::CiscoIos => {
            "\
hostname ios-r1
interface Gi0/1
 description Uplink
 ip address 192.0.2.1 255.255.255.252
 storm-control broadcast level 10
 no shutdown
ntp server 10.0.0.1
"
        }
        Platform::AristaEos => {
            "\
hostname eos-r1
interface Et1
 description Uplink
 ip address 192.0.2.1/30
 storm-control broadcast level 10
 no shutdown
lldp timer 30
ntp server 10.0.0.1
"
        }
        Platform::JuniperJunos => {
            "\
set system host-name junos-r1
set system ntp server 10.0.0.1
set protocols lldp advertisement-interval 30
set interfaces ge-0/0/0 unit 0 description Uplink
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30
"
        }
        Platform::CiscoNxos => {
            "\
hostname nxos-r1
feature bgp
interface Eth1/1
 description Uplink
 no switchport
 ip address 192.0.2.1/30
 storm-control broadcast level 10
 no shutdown
ntp server 10.0.0.1 use-vrf default
"
        }
        Platform::CiscoXr => {
            "\
hostname xr-r1
interface Gi0/0/0/0
 description Uplink
 ipv4 address 192.0.2.1 255.255.255.252
 lldp
 no shutdown
router static
 address-family ipv4 unicast
  0.0.0.0/0 192.0.2.2
ntp
 server 10.0.0.1
"
        }
        Platform::Vyos => {
            "\
set system host-name vyos-r1
set interfaces ethernet eth0 description \"WAN Uplink\"
set interfaces ethernet eth0 address 192.0.2.1/30
set protocols static route 0.0.0.0/0 next-hop 192.0.2.2
set system ntp server 10.0.0.1
set system conntrack table-size 262144
"
        }
        Platform::FortinetFortios => {
            "\
config system global
  set hostname \"fortios-fw1\"
config system interface
  edit \"wan1\"
    set ip 192.0.2.1 255.255.255.252
    set description \"WAN Uplink\"
    set allowaccess ping https ssh
  next
config router static
  edit 1
    set dst 0.0.0.0 0.0.0.0
    set gateway 192.0.2.2
    set device \"wan1\"
  next
config system ntp
  set ntpsync enable
"
        }
        Platform::NokiaSrl => {
            "\
set system name host-name srl-r1
set interface ethernet-1/1 description Uplink
set interface ethernet-1/1 subinterface 0 ipv4 address 192.0.2.1/30
set interface ethernet-1/1 subinterface 0 ipv6 address 2001:db8::1/64
set interface ethernet-1/2 admin-state disable
set interface ethernet-1/2 subinterface 0 description Down-Sub
set interface ethernet-1/2 subinterface 0 admin-state disable
set system ntp admin-state enable
"
        }
        Platform::ArubaAoscx => {
            "\
hostname aoscx-sw1
interface 1/1/1
 description Uplink
 mtu 9000
 ip address 192.0.2.1/30
 ipv6 address 2001:db8::1/64
 no shutdown
 no routing
interface 1/1/2
 shutdown
ntp server 10.0.0.1
lldp timer 30
"
        }
        Platform::HpProcurve => {
            "\
hostname \"procurve-sw1\"
interface 1
 name \"Uplink\"
 ip address 192.0.2.1 255.255.255.252
 untagged vlan 10
interface 2
 name \"Old Port\"
 disable
sntp server 10.0.0.1
"
        }
        Platform::HpComware5 => {
            "\
sysname comware-sw1
interface GigabitEthernet1/0/1
 description Uplink
 mtu 1500
 ip address 192.0.2.1 255.255.255.252
 port link-mode route
interface GigabitEthernet1/0/2
 shutdown
ntp-service unicast-server 10.0.0.1
lldp global enable
"
        }
        Platform::HuaweiVrp => {
            "\
sysname huawei-r1
interface GigabitEthernet0/0/0
 description Uplink
 mtu 1500
 ip address 192.0.2.1 255.255.255.252
 port link-type trunk
interface GigabitEthernet0/0/1
 shutdown
ntp-service unicast-server 10.0.0.1
lldp enable
"
        }
        Platform::RuckusFastiron => {
            "\
hostname fastiron-sw1
interface ethernet 1/1/1
 port-name Uplink
 ip address 192.0.2.1 255.255.255.252
 speed-duplex 1000-full-master
interface ethernet 1/1/2
 disable
ntp
 server 10.0.0.1
"
        }
        Platform::Generic => {
            "\
hostname generic-r1
interface eth0
 description Uplink
 mtu 1500
 ip address 192.0.2.1/30
 ipv6 address 2001:db8::1/64
 custom-knob enabled
interface eth1
 shutdown
ntp server 10.0.0.1
"
        }
    }
}

#[test]
fn exhaustive_all_14_platforms_registered_and_lossless_roundtrip() {
    assert_eq!(ALL_PLATFORMS.len(), 14);

    for platform in ALL_PLATFORMS {
        assert!(
            codec_for_platform(platform).is_some(),
            "missing codec for {platform:?}"
        );
        let raw = sample_mixed_config_for_platform(platform);
        let lowered = assert_lossless_same_vendor_roundtrip(platform, raw);
        assert!(
            lowered.neutral.system.hostname.is_some(),
            "hostname should be lowered for {platform:?}"
        );
        assert!(
            !lowered.neutral.interfaces.is_empty(),
            "interfaces should be lowered for {platform:?}"
        );
        assert!(
            !lowered.residual.is_empty(),
            "mixed sample config should retain residual commands for {platform:?}"
        );
    }
}

#[test]
fn integration_fixtures_lossless_roundtrip_across_platforms() {
    let fixture_cases = [
        (Platform::CiscoNxos, "nxos_running.conf"),
        (Platform::CiscoXr, "iosxr_running.conf"),
        (Platform::Vyos, "vyos_running.conf"),
        (Platform::FortinetFortios, "fortios_running.conf"),
        (Platform::ArubaAoscx, "aruba_aoscx_running.conf"),
        (Platform::HpComware5, "comware5_running.conf"),
        (Platform::HpProcurve, "procurve_running.conf"),
        (Platform::RuckusFastiron, "fastiron_l3_running.conf"),
    ];

    for (platform, filename) in fixture_cases {
        let path = repo_root()
            .join("tests/integration/fixtures")
            .join(filename);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {filename}: {e}"));
        let lowered = assert_lossless_same_vendor_roundtrip(platform, &raw);
        assert!(
            lowered.neutral.system.hostname.is_some(),
            "expected hostname from {filename}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Detailed feature tests for NX-OS, IOS-XR, VyOS, and FortiOS
// ---------------------------------------------------------------------------

#[test]
fn cisco_nxos_interface_name_canonicalization() {
    assert_eq!(canonicalize_nxos_interface_name("Eth1/1"), "Ethernet1/1");
    assert_eq!(canonicalize_nxos_interface_name("Po10"), "port-channel10");
    assert_eq!(canonicalize_nxos_interface_name("Lo0"), "loopback0");
    assert_eq!(canonicalize_nxos_interface_name("Vl100"), "Vlan100");
    assert_eq!(canonicalize_nxos_interface_name("mgmt0"), "mgmt0");
}

#[test]
fn cisco_nxos_full_feature_roundtrip_and_canonicalization() {
    let raw = "\
hostname nxos-core
vlan 10
 name USERS
vlan 20
 name SUSPENDED
 shutdown
vrf context CUST_A
 description Customer A
 rd 65001:100
 ip route 10.20.0.0/16 192.0.2.2 110 tag 42
 ipv6 route 2001:db8:20::/48 2001:db8::2
 custom-vrf-line enabled
ip access-list IN_V4
 permit tcp host 192.0.2.10 eq ssh 198.51.100.0/24 eq https syn ack log
 20 permit udp 10.0.0.0/8 range 1000 2000 any lt 1024
 30 permit tcp any gt 1023 any established
 40 permit icmp any any 8 0
 50 deny ip any any log
 remark keep-as-residual
ipv6 access-list IN_V6
 permit tcp host 2001:db8::1 any eq 443
 20 deny ipv6 any any log
interface Eth1/1
 description Uplink
 vrf member CUST_A
 mtu 9216
 no switchport
 ip address 192.0.2.1 255.255.255.252
 ip address 192.0.2.5/30 secondary
 ipv6 address 2001:db8:1::1/64
 ip access-group IN_V4 in
 ip access-group IN_V4 out
 ipv6 access-group IN_V6 in
 ipv6 traffic-filter IN_V6 out
 no shutdown
interface Eth1/2
 switchport
 switchport access vlan 10
 channel-group 1 mode on
interface Po1
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20
 switchport trunk allowed vlan add 30-32
interface Lo0
 ip address 10.255.0.1/32
ip route 0.0.0.0 0.0.0.0 192.0.2.2
ip route 198.51.100.0/24 Null0 200 tag 99
ip route 172.16.0.0/16 Eth1/1 192.0.2.2
ipv6 route ::/0 Eth1/1
";
    let lowered = assert_lossless_same_vendor_roundtrip(Platform::CiscoNxos, raw);
    assert_eq!(
        lowered
            .neutral
            .vlans()
            .map_or(0, std::collections::BTreeMap::len),
        2
    );
    assert!(!lowered.neutral.vlans().unwrap()[&20].is_active());
    assert_eq!(
        lowered.neutral.vrfs["CUST_A"]
            .route_distinguisher
            .as_deref(),
        Some("65001:100")
    );
    assert_eq!(lowered.neutral.interfaces["Ethernet1/1"].mtu, Some(9216));
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/1"]
            .ipv4_addresses()
            .len(),
        2
    );
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/2"].bundle_id(),
        Some("port-channel1")
    );
    assert_eq!(
        lowered.neutral.interfaces["port-channel1"]
            .allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20, 30, 31, 32]))
    );
    assert_eq!(lowered.neutral.ipv4_acls().unwrap()["IN_V4"].lines.len(), 5);
    assert_eq!(lowered.neutral.ipv6_acls().unwrap()["IN_V6"].lines.len(), 2);
    assert_eq!(lowered.neutral.routing.static_routes.len(), 6);
}

#[test]
fn cisco_xr_full_feature_roundtrip_and_canonicalization() {
    assert_eq!(
        canonicalize_xr_interface_name("Gi0/0/0/0"),
        "GigabitEthernet0/0/0/0"
    );
    assert_eq!(
        canonicalize_xr_interface_name("Te0/0/0/1"),
        "TenGigE0/0/0/1"
    );
    assert_eq!(
        canonicalize_xr_interface_name("Hu0/0/0/0"),
        "HundredGigE0/0/0/0"
    );
    assert_eq!(canonicalize_xr_interface_name("BE10"), "Bundle-Ether10");
    assert_eq!(canonicalize_xr_interface_name("Lo0"), "Loopback0");

    let raw = "\
hostname xr-core
vrf TENANT_A
 description Tenant A VRF
 address-family ipv4 unicast
  import route-target
   65001:100
ipv4 access-list EDGE_V4
 permit tcp host 192.0.2.10 eq ssh 198.51.100.0/24 eq https syn ack log
 20 permit udp 10.0.0.0/8 range 1000 2000 any lt 1024
 30 permit tcp any gt 1023 any established
 40 permit icmp any any 8 0
 50 deny ipv4 any any log
 remark xr-residual
ipv6 access-list EDGE_V6
 permit tcp host 2001:db8::1 any eq 443
 20 deny ipv6 any any log
interface Gi0/0/0/0
 description Core Uplink
 vrf TENANT_A
 mtu 9000
 ipv4 address 192.0.2.1/30
 ipv4 address 192.0.2.5 255.255.255.252 secondary
 ipv6 address 2001:db8:1::1/64
 ipv4 access-group EDGE_V4 ingress
 ipv4 access-group EDGE_V4 egress
 ipv6 access-group EDGE_V6 ingress
 ipv6 access-group EDGE_V6 egress
 no shutdown
interface Gi0/0/0/1.100
 encapsulation dot1q 100
 ipv4 address 10.100.0.1 255.255.255.0
interface Te0/0/0/2
 bundle id 10 mode on
interface BE10
 description Aggregated Link
 shutdown
router static
 address-family ipv4 unicast
  0.0.0.0/0 192.0.2.2
  198.51.100.0/24 Null0 200 tag 77
  172.16.0.0/16 Gi0/0/0/0 192.0.2.2
 address-family ipv6 unicast
  ::/0 Gi0/0/0/0
 vrf TENANT_A
  address-family ipv4 unicast
   10.20.0.0/16 192.0.2.2 120 tag 55
  address-family ipv6 unicast
   2001:db8:20::/48 2001:db8:1::2
";
    let lowered = assert_lossless_same_vendor_roundtrip(Platform::CiscoXr, raw);
    assert_eq!(
        lowered.neutral.vrfs["TENANT_A"].description.as_deref(),
        Some("Tenant A VRF")
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet0/0/0/0"]
            .ipv4_addresses()
            .len(),
        2
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet0/0/0/1.100"].native_vlan(),
        Some(100)
    );
    assert_eq!(
        lowered.neutral.interfaces["TenGigE0/0/0/2"]
            .bundle_id
            .as_deref(),
        Some("Bundle-Ether10")
    );
    assert!(!lowered.neutral.interfaces["Bundle-Ether10"].is_enabled());
    assert_eq!(lowered.neutral.routing.static_routes.len(), 6);
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_V4"].lines.len(),
        5
    );
    assert_eq!(
        lowered.neutral.ipv6_acls().unwrap()["EDGE_V6"].lines.len(),
        2
    );
}

#[test]
fn vyos_full_feature_roundtrip() {
    let raw = "\
set system host-name vyos-edge
set vrf name CUST description \"Customer VRF\"
set interfaces ethernet eth0 description \"WAN Uplink\"
set interfaces ethernet eth0 address 192.0.2.1/30
set interfaces ethernet eth0 address 2001:db8:1::1/64
set interfaces ethernet eth0 mtu 9000
set interfaces ethernet eth0 vrf CUST
set interfaces ethernet eth0 firewall in name EDGE_V4
set interfaces ethernet eth0 firewall out name EDGE_V4
set interfaces ethernet eth0 firewall in ipv6-name EDGE_V6
set interfaces ethernet eth0 firewall out ipv6-name EDGE_V6
set interfaces ethernet eth0 vif 100 description \"VLAN 100\"
set interfaces ethernet eth0 vif 100 address 10.100.0.1/24
set interfaces loopback lo address 10.255.0.1/32
set interfaces bonding bond0 disable
set protocols static route 0.0.0.0/0 next-hop 192.0.2.2 distance 10
set protocols static route 198.51.100.0/24 blackhole distance 200
set protocols static route 172.16.0.0/16 interface eth0
set protocols static route6 ::/0 next-hop 2001:db8:1::2
set vrf name CUST protocols static route 10.20.0.0/16 next-hop 192.0.2.2
set firewall name EDGE_V4 rule 10 action accept
set firewall name EDGE_V4 rule 10 protocol tcp
set firewall name EDGE_V4 rule 10 source address 192.0.2.0/24
set firewall name EDGE_V4 rule 10 source port 1024-65535
set firewall name EDGE_V4 rule 10 destination address 198.51.100.0/24
set firewall name EDGE_V4 rule 10 destination port 443
set firewall name EDGE_V4 rule 10 log enable
set firewall name EDGE_V4 rule 20 action reject
set firewall ipv6-name EDGE_V6 rule 10 action accept
set firewall ipv6-name EDGE_V6 rule 10 protocol tcp
set firewall ipv6-name EDGE_V6 rule 10 source address 2001:db8::/32
set firewall ipv6-name EDGE_V6 rule 10 destination port 443
set firewall ipv6-name EDGE_V6 rule 20 action drop
set system ntp server 10.0.0.1
set system conntrack table-size 262144
";
    let lowered = assert_lossless_same_vendor_roundtrip(Platform::Vyos, raw);
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("vyos-edge")
    );
    assert_eq!(
        lowered.neutral.vrfs["CUST"].description.as_deref(),
        Some("Customer VRF")
    );
    assert_eq!(lowered.neutral.interfaces["eth0"].mtu, Some(9000));
    assert_eq!(
        lowered.neutral.interfaces["eth0.100"]
            .ipv4_addresses()
            .len(),
        1
    );
    assert!(!lowered.neutral.interfaces["bond0"].is_enabled());
    assert_eq!(lowered.neutral.routing.static_routes.len(), 5);
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_V4"].lines.len(),
        2
    );
    assert_eq!(
        lowered.neutral.ipv6_acls().unwrap()["EDGE_V6"].lines.len(),
        2
    );
    assert_eq!(lowered.residual.leaf_lineages().len(), 1);
}

#[test]
fn fortios_full_feature_roundtrip() {
    let raw = "\
config system global
  set hostname \"fg-edge-01\"
  set timezone 04
end
config system interface
  edit \"wan1\"
    set vdom \"root\"
    set ip 203.0.113.1/30
    set description \"WAN Link\"
    set mtu 1500
    set status up
    set allowaccess ping https
  next
  edit \"lan2\"
    set ip 10.2.2.1 255.255.255.0
    set description \"Disabled LAN\"
    set status down
  next
end
config router static
  edit 10
    set dst 0.0.0.0 0.0.0.0
    set gateway 203.0.113.2
    set device \"wan1\"
    set distance 10
  next
  edit 20
    set dst 198.51.100.0/24
    set blackhole enable
    set distance 200
  next
  edit 30
    set dst 172.16.0.0 255.255.0.0
    set device \"lan2\"
  next
  edit 40
    set dst 10.99.0.0 255.255.0.0
    set gateway 203.0.113.2
  next
end
config router static6
  edit 1
    set dst ::/0
    set gateway 2001:db8::1
    set device \"wan1\"
  next
end
";
    let lowered = assert_lossless_same_vendor_roundtrip(Platform::FortinetFortios, raw);
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("fg-edge-01")
    );
    assert_eq!(lowered.neutral.interfaces["wan1"].vrf(), Some("root"));
    assert_eq!(lowered.neutral.interfaces["wan1"].mtu, Some(1500));
    assert!(!lowered.neutral.interfaces["lan2"].is_enabled());
    assert_eq!(lowered.neutral.routing.static_routes.len(), 5);
    assert!(
        lowered
            .neutral
            .routing
            .static_routes
            .iter()
            .any(|r| r.next_hop == StaticRouteNextHop::Discard)
    );
}

#[test]
fn unsupported_next_vrf_static_route_rejected_on_new_codecs() {
    let mut model = NeutralConfig::new();
    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4("10.0.0.0/8".parse::<Ipv4Prefix>().expect("v4")),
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

    for target in [
        Platform::CiscoNxos,
        Platform::CiscoXr,
        Platform::Vyos,
        Platform::FortinetFortios,
    ] {
        let err = render_tree(&dev, target, RenderMode::Strict)
            .expect_err("NextVrf static route must return UnsupportedFeature");
        assert!(matches!(
            err,
            RenderError::UnsupportedFeature { platform, .. } if platform == target
        ));
    }
}

// ---------------------------------------------------------------------------
// 4. ConfigView differential parity tests for Cisco NX-OS and Cisco IOS-XR
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn cisco_nxos_differential_parity_with_config_view() {
    let raw = "\
hostname NEXUS-CORE-01
vlan 100
  name DATA_VLAN
vlan 200
  name VOICE_VLAN
vrf context PROD
interface Ethernet1/1
  description Uplink Port
  no switchport
  vrf member PROD
  ip address 172.16.1.1/24
  no shutdown
interface Ethernet1/2
  description Access Port
  switchport mode access
  switchport access vlan 100
  no shutdown
interface Ethernet1/3
  description Bundle Member
  channel-group 10 mode active
  no shutdown
interface Ethernet1/4
  description Disabled Port
  shutdown
interface port-channel10
  description Trunk LAG
  switchport mode trunk
  switchport trunk native vlan 100
  switchport trunk allowed vlan 100,200
interface Vlan100
  description Data SVI
  ip address 10.100.1.1/24
ip route 0.0.0.0/0 172.16.1.254
";
    let tree = Tree::from_str(Platform::CiscoNxos, raw).expect("parse nxos");
    let lowered = lower_tree(&tree).expect("lower nxos");
    let view = config_view(&tree).expect("Cisco NX-OS ConfigView must exist");

    // 1. Hostname parity (CiscoNxosConfigOps lowercases hostname).
    assert_eq!(
        lowered
            .neutral
            .system
            .hostname
            .as_deref()
            .map(str::to_lowercase),
        view.hostname()
    );

    // 2. Default gateway parity.
    let model_default_gw = lowered.neutral.routing.static_routes.iter().find_map(|r| {
        if r.vrf == DEFAULT_VRF
            && r.prefix.to_string() == "0.0.0.0/0"
            && let StaticRouteNextHop::Ip {
                address: std::net::IpAddr::V4(v4),
            } = r.next_hop
        {
            return Some(v4);
        }
        None
    });
    assert_eq!(model_default_gw, view.ipv4_default_gw());
    assert_eq!(model_default_gw, Some(Ipv4Addr::new(172, 16, 1, 254)));

    // 3. Per-interface parity.
    for iv in view.interface_views() {
        let name = iv.name();
        let iface = lowered
            .neutral
            .interfaces
            .get(name)
            .unwrap_or_else(|| panic!("interface {name} missing from NeutralConfig"));

        assert_eq!(
            iface.description.as_deref().unwrap_or(""),
            iv.description(),
            "description mismatch on {name}"
        );
        assert_eq!(
            iface.is_enabled(),
            iv.enabled(),
            "enabled mismatch on {name}"
        );
        assert_eq!(
            iface.vrf().unwrap_or(""),
            iv.vrf(),
            "vrf mismatch on {name}"
        );
        assert_eq!(
            iface.bundle_id(),
            iv.bundle_name().as_deref(),
            "bundle_name mismatch on {name}"
        );

        let view_v4: Vec<Ipv4Prefix> = iv
            .ipv4_interfaces()
            .into_iter()
            .map(|ip| Ipv4Prefix::new(ip.address, ip.prefix_len).expect("valid v4"))
            .collect();
        assert_eq!(
            iface.ipv4_addresses(),
            view_v4,
            "ipv4_addresses mismatch on {name}"
        );
    }

    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/1"].switchport_mode(),
        Some(SwitchportMode::Routed)
    );
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/2"].switchport_mode(),
        Some(SwitchportMode::Access)
    );
    assert_eq!(
        lowered.neutral.interfaces["port-channel10"].switchport_mode(),
        Some(SwitchportMode::Trunk)
    );
}

#[test]
fn cisco_xr_differential_parity_with_config_view() {
    let raw = "\
hostname XR-ROUTER-01
vrf CORE
interface GigabitEthernet0/0/0/0
  description WAN Interface
  vrf CORE
  ipv4 address 203.0.113.1 255.255.255.252
  no shutdown
interface GigabitEthernet0/0/0/1.100
  description Tagged Subinterface
  encapsulation dot1q 100
  ipv4 address 10.100.1.1 255.255.255.0
  no shutdown
interface GigabitEthernet0/0/0/2
  description Disabled Interface
  ipv4 address 10.2.2.1 255.255.255.0
  shutdown
interface TenGigE0/0/0/3
  description Bundle Member
  bundle id 20 mode active
interface Bundle-Ether20
  description Core LAG
router static
  address-family ipv4 unicast
    0.0.0.0/0 203.0.113.2
    10.10.0.0/16 10.100.1.254
";
    let tree = Tree::from_str(Platform::CiscoXr, raw).expect("parse iosxr");
    let lowered = lower_tree(&tree).expect("lower iosxr");
    let view = config_view(&tree).expect("Cisco IOS-XR ConfigView must exist");

    // 1. Hostname parity (CiscoXrConfigOps lowercases hostname).
    assert_eq!(
        lowered
            .neutral
            .system
            .hostname
            .as_deref()
            .map(str::to_lowercase),
        view.hostname()
    );

    // 2. Default gateway parity.
    let model_default_gw = lowered.neutral.routing.static_routes.iter().find_map(|r| {
        if r.vrf == DEFAULT_VRF
            && r.prefix.to_string() == "0.0.0.0/0"
            && let StaticRouteNextHop::Ip {
                address: std::net::IpAddr::V4(v4),
            } = r.next_hop
        {
            return Some(v4);
        }
        None
    });
    assert_eq!(model_default_gw, view.ipv4_default_gw());
    assert_eq!(model_default_gw, Some(Ipv4Addr::new(203, 0, 113, 2)));

    // 3. Per-interface parity.
    for iv in view.interface_views() {
        let name = iv.name();
        let iface = lowered
            .neutral
            .interfaces
            .get(name)
            .unwrap_or_else(|| panic!("interface {name} missing from NeutralConfig"));

        assert_eq!(
            iface.description.as_deref().unwrap_or(""),
            iv.description(),
            "description mismatch on {name}"
        );
        assert_eq!(
            iface.is_enabled(),
            iv.enabled(),
            "enabled mismatch on {name}"
        );
        assert_eq!(
            iface.vrf().unwrap_or(""),
            iv.vrf(),
            "vrf mismatch on {name}"
        );
        assert_eq!(
            iface.bundle_id(),
            iv.bundle_name().as_deref(),
            "bundle_name mismatch on {name}"
        );
        assert_eq!(
            iface.native_vlan().map(u32::from),
            iv.native_vlan(),
            "native_vlan mismatch on {name}"
        );

        let view_v4: Vec<Ipv4Prefix> = iv
            .ipv4_interfaces()
            .into_iter()
            .map(|ip| Ipv4Prefix::new(ip.address, ip.prefix_len).expect("valid v4"))
            .collect();
        assert_eq!(
            iface.ipv4_addresses(),
            view_v4,
            "ipv4_addresses mismatch on {name}"
        );
    }
}
