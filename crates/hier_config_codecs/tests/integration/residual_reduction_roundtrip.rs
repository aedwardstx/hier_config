//! Lossless bidirectional round-trip tests for Ring 1 & Ring 2 stanza families
//! across `HP_PROCURVE`, `CISCO_IOS`, `ARISTA_EOS`, `CISCO_NXOS`, `ARUBA_AOSCX`,
//! and `CISCO_XR`.
//!
//! Every test asserts:
//! 1. Zero residual lines for all newly modeled stanzas.
//! 2. Exact `lower(emit(model)) == model` reversibility.
//! 3. Lossless `render_tree(Strict)` round-trip with empty remediation diff.
//! 4. Idempotent second emit (`emit(lower(emit(model))) == emit(model)`).

use hier_config_codecs::{codec_for_platform, lower_tree, lower_tree_model_only_ref, render_tree};
use hier_config_core::remediation::config_to_get_to;
use hier_config_core::{Platform, Tree};
use hier_config_ir::{NeutralDeviceConfig, RenderMode};

fn tree_lines(tree: &Tree) -> Vec<String> {
    tree.lines(tree.root, false)
}

fn assert_zero_residual_and_lossless(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let codec = codec_for_platform(platform).expect("codec registered");
    let tree = Tree::from_str(platform, raw).expect("parse synthetic config");
    let lowered = lower_tree(&tree).expect("lower synthetic config");

    assert!(
        lowered.residual.is_empty(),
        "{platform:?}: expected 0 residual lines, got:\n{}",
        tree_lines(&lowered.residual.tree).join("\n")
    );

    // 1. Model-only reversibility.
    let emitted = codec
        .emit(&lowered.neutral, lowered.vendor_ext.as_deref())
        .expect("emit model");
    let re_lowered = lower_tree_model_only_ref(&emitted).expect("re-lower emitted");
    assert_eq!(
        re_lowered.neutral,
        lowered.neutral,
        "{platform:?}: lower(emit(model)) != model\n--- emitted ---\n{}",
        tree_lines(&emitted).join("\n")
    );
    assert_eq!(
        re_lowered.vendor_ext,
        lowered.vendor_ext,
        "{platform:?}: lower(emit(vendor_ext)) != vendor_ext\n--- emitted ---\n{}",
        tree_lines(&emitted).join("\n")
    );

    // 2. Strict same-vendor round-trip + empty remediation diff.
    let rendered = render_tree(&lowered, platform, RenderMode::Strict).expect("render strict");
    assert!(rendered.dropped_residual.is_none());
    let round_tripped = lower_tree(&rendered.tree).expect("re-lower strict render");
    assert_eq!(round_tripped.neutral, lowered.neutral);
    assert!(round_tripped.residual.is_empty());

    // 3. Idempotent second emit + empty remediation diff between first & second emit.
    let second_emit = codec
        .emit(&re_lowered.neutral, re_lowered.vendor_ext.as_deref())
        .expect("second emit");
    assert_eq!(tree_lines(&second_emit), tree_lines(&emitted));
    let rem = config_to_get_to(&emitted, &second_emit).expect("remediation");
    assert!(
        tree_lines(&rem).is_empty(),
        "{platform:?}: non-empty remediation diff between emits"
    );

    lowered
}

#[test]
fn hp_procurve_nac_poe_stp_and_vendor_stanzas_roundtrip_zero_residual() {
    let raw = r#"
hostname "procurve-access-01"
no autorun
no dhcp config-file-update
no dhcp image-file-update
no tftp server
no telnet-server
no web-management
encrypt-credentials
fastboot
allow-unsupported-transceiver
timesync ntp
ntp enable
ntp unicast
time timezone -360
time daylight-time-rule continental-us-and-canada
activate provision disable
activate software-update disable
console idle-timeout 900
console idle-timeout serial-usb 900
ip default-gateway 192.0.2.1
ip dns domain-name "example.net"
ip dns server-address priority 1 198.51.100.53
ip source-interface syslog vlan 10
ip source-interface tacacs vlan 10
logging 198.51.100.10 udp 514
tacacs-server timeout 5
no ip ssh cipher aes128-cbc
no ip ssh mac hmac-sha1
aaa authentication login privilege-mode
aaa authentication ssh login tacacs
aaa authentication ssh enable tacacs
aaa accounting session-id common
aaa authorization commands auto
spanning-tree
spanning-tree force-version rstp-operation
spanning-tree vlan 10 priority 4
spanning-tree bpdu-protection-timeout 60
spanning-tree 1 bpdu-filter
aaa authorization user-role name "EMPLOYEE"
  vlan-id 10
  cached-reauth-period 86400
aaa port-access authenticator active
aaa port-access authenticator 1
aaa port-access authenticator 1 supplicant-timeout 15
aaa port-access authenticator 1 client-limit 4
aaa port-access mac-based 1
aaa port-access mac-based 1 logoff-period 300
aaa port-access mac-based 1 addr-limit 4
interface 1
  name "Access Port"
  no power-over-ethernet
class ipv4 "VOICE_CLASS"
  10 match udp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 5060
stacking
  member 1 type "JL075A" mac-address 00005e-005301
  member 1 priority 255
device-profile name "AP_PROFILE"
  tagged-vlan 20
oobm
  no ip address
  member 1
    no ip address
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::HpProcurve, raw);
    let nac = lowered.neutral.interfaces["1"]
        .nac_policy()
        .expect("NAC policy on port 1");
    assert_eq!(nac.supplicant_timeout_secs, Some(15));
    assert_eq!(nac.client_limit, Some(4));
    assert_eq!(nac.logoff_period_secs, Some(300));
    assert_eq!(nac.addr_limit, Some(4));
    assert_eq!(
        lowered
            .neutral
            .services
            .as_deref()
            .expect("services")
            .nac_user_roles["EMPLOYEE"]
            .cached_reauth_period_secs,
        Some(86400)
    );
    assert_eq!(
        lowered.neutral.interfaces["1"]
            .services()
            .and_then(|s| s.poe_enabled),
        Some(false)
    );
    assert!(
        lowered.neutral.interfaces["1"]
            .stp()
            .is_some_and(|s| s.bpdu_filter)
    );
    let stp = lowered.neutral.stp().expect("STP config");
    assert_eq!(stp.vlan_priorities.get(&10), Some(&16_384));
    assert_eq!(stp.bpdu_protection_timeout_secs, Some(60));
    let ext = lowered.vendor_ext.as_deref().expect("ProCurve vendor_ext");
    assert!(ext.data().stanzas.contains_key("stacking"));
    assert!(ext.data().stanzas.contains_key("oobm"));
    assert!(
        ext.data()
            .stanzas
            .contains_key("class ipv4 \"VOICE_CLASS\"")
    );
}

#[test]
fn cisco_ios_nac_voice_vlan_helper_class_map_and_traps_roundtrip_zero_residual() {
    let raw = r#"
hostname ios-access-01
aaa new-model
aaa session-id common
aaa accounting update newinfo
tacacs-server timeout 5
tacacs-server directed-request
no ip gratuitous-arps
clock summer-time CDT recurring
ip ssh server algorithm encryption aes256-ctr
errdisable recovery cause bpduguard
snmp-server enable traps config
snmp-server enable traps syslog
switch 1 provision ws-c3850-48p
hw-switch switch 1 logging onboard message
wsma agent exec
 profile httplistener
class-map match-any VOICE_SIGNALING
 description Voice control traffic
 match dscp cs3
 match cos 3
interface GigabitEthernet1/0/1
 switchport
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
 authentication host-mode multi-auth
 authentication order mab dot1x
 authentication timer reauthenticate server
 authentication port-control auto
 authentication periodic
 mab
 dot1x pae authenticator
 spanning-tree portfast trunk
 udld port aggressive
 no ip redirects
 service-policy input QOS_IN
 service-policy output QOS_OUT
 nmsp attachment suppress
 negotiation auto
 trust device cisco-phone
 auto qos voip cisco-phone
interface Vlan10
 ip address 192.0.2.1 255.255.255.0
 ip helper-address 198.51.100.67
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let gi1 = &lowered.neutral.interfaces["GigabitEthernet1/0/1"];
    let nac = gi1.nac_policy().expect("NAC policy");
    assert_eq!(nac.host_mode.as_deref(), Some("multi-auth"));
    assert_eq!(nac.auth_order, vec!["mab", "dot1x"]);
    assert!(nac.reauth_server);
    assert!(gi1.stp().is_some_and(|s| s.portfast_trunk));
    let svc = gi1.services().expect("services");
    assert_eq!(svc.voice_vlan, Some(20));
    assert_eq!(svc.udld_mode.as_deref(), Some("aggressive"));
    assert_eq!(svc.ip_redirects, Some(false));
    assert_eq!(svc.service_policy_in.as_deref(), Some("QOS_IN"));
    assert_eq!(svc.service_policy_out.as_deref(), Some("QOS_OUT"));
    let vlan10_svc = lowered.neutral.interfaces["Vlan10"]
        .services()
        .expect("Vlan10 services");
    assert_eq!(vlan10_svc.dhcp_helpers.len(), 1);
    let cm = &lowered
        .neutral
        .services
        .as_deref()
        .expect("services")
        .qos_class_maps["VOICE_SIGNALING"];
    assert_eq!(cm.description.as_deref(), Some("Voice control traffic"));
    assert_eq!(cm.clauses.len(), 2);
}

#[test]
fn arista_eos_helpers_pim_sflow_tcam_and_traffic_policies_roundtrip_zero_residual() {
    let raw = r#"
hostname eos-leaf-01
alias shv show version
transceiver qsfp default-mode 4x10G
vlan internal order ascending range 1006 1199
no aaa root
no logging console
no logging monitor
logging facility syslog
logging trap notifications
snmp-server enable traps
ip address virtual source-nat vrf default 192.0.2.254
monitor session MON1 source Ethernet1
hardware tcam
 profile CUSTOM_PROF
  feature acl port ip
   sequence 10
   key size 160
traffic-policies
 field-set ipv4 prefix CORP_NETS
  source controller
interface Ethernet1
 sflow enable
 speed forced 10000full
 port-channel lacp fallback individual
 port-channel lacp fallback timeout 90
 storm-control broadcast level 10
interface Vlan10
 ip address 192.0.2.1/24
 ip helper-address 198.51.100.67 source-interface Loopback0
 pim ipv4 sparse-mode
 pim ipv4 local-interface Loopback0
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, raw);
    let eth1 = lowered.neutral.interfaces["Ethernet1"]
        .services()
        .expect("Eth1 services");
    assert_eq!(eth1.sflow_enabled, Some(true));
    assert_eq!(eth1.speed.as_deref(), Some("forced 10000full"));
    assert_eq!(eth1.lacp_fallback_mode.as_deref(), Some("individual"));
    assert_eq!(eth1.lacp_fallback_timeout, Some(90));
    assert_eq!(
        eth1.storm_control.get("broadcast").map(String::as_str),
        Some("10")
    );
    let vlan10 = lowered.neutral.interfaces["Vlan10"]
        .services()
        .expect("Vlan10 services");
    assert_eq!(vlan10.dhcp_helpers.len(), 1);
    assert_eq!(
        vlan10.dhcp_helpers[0].source_interface.as_deref(),
        Some("Loopback0")
    );
    let vlan10_mc = lowered
        .neutral
        .multicast()
        .and_then(|m| m.interfaces.get("Vlan10"))
        .expect("Vlan10 multicast");
    assert_eq!(vlan10_mc.pim_local_interface.as_deref(), Some("Loopback0"));
}

#[test]
fn cisco_nxos_dhcp_relay_redirects_speed_pim_and_vsan_roundtrip_zero_residual() {
    let raw = r#"
hostname nxos-leaf-01
aaa authentication login error-enable
no snmp-server protocol enable
rmon event 1 description High CPU
vsan database
 vsan 10 interface fc1/1
interface Ethernet1/1
 speed 10000
 switchport mode fex-fabric
 fex associate 101
 logging event port link-status
interface Vlan10
 ip address 192.0.2.1/24
 ip dhcp relay address 198.51.100.67
 no ip redirects
 no ipv6 redirects
 ip pim sparse-mode
 ip flow monitor NETFLOW_MON input
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoNxos, raw);
    let eth = lowered.neutral.interfaces["Ethernet1/1"]
        .services()
        .expect("Eth1/1 services");
    assert_eq!(eth.speed.as_deref(), Some("10000"));
    assert_eq!(
        lowered
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().interface_extra_kv.get("Ethernet1/1"))
            .and_then(|kv| kv.get("fex associate"))
            .map(String::as_str),
        Some("101")
    );
    let vlan = lowered.neutral.interfaces["Vlan10"]
        .services()
        .expect("Vlan10 services");
    assert_eq!(vlan.dhcp_helpers.len(), 1);
    assert_eq!(vlan.ip_redirects, Some(false));
    assert_eq!(vlan.ipv6_redirects, Some(false));
    assert!(
        lowered
            .neutral
            .multicast()
            .is_some_and(|m| m.interfaces.contains_key("Vlan10"))
    );
    assert_eq!(
        vlan.flow_monitors,
        vec!["ip flow monitor NETFLOW_MON input"]
    );
}

#[test]
fn aruba_aoscx_helper_pim_igmp_active_gateway_and_loop_protect_roundtrip_zero_residual() {
    let raw = r#"
hostname aoscx-core-01
ntp enable
spanning-tree mode rpvst
spanning-tree vlan 10 hello-time 2
interface vlan 10
 ip mtu 1500
 ip address 192.0.2.1/24
 ip helper-address 198.51.100.67
 ip pim-sparse enable
 ip igmp enable
 active-gateway ip 192.0.2.254
 active-gateway ip mac 00:00:5e:00:53:01
 vsx-sync active-gateways policies
interface lag 10
 no routing
 loop-protect
 loop-protect vlan 10-20
 qos trust dscp
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    assert_eq!(
        lowered
            .neutral
            .stp()
            .and_then(|s| s.vlan_hello_times.get(&10)),
        Some(&2)
    );
    let vlan10_iface = &lowered.neutral.interfaces["vlan 10"];
    let vlan10 = vlan10_iface.services().expect("vlan 10 services");
    assert_eq!(vlan10.dhcp_helpers.len(), 1);
    let vlan10_mc = lowered
        .neutral
        .multicast()
        .and_then(|m| m.interfaces.get("vlan 10"))
        .expect("vlan 10 multicast");
    assert_eq!(vlan10_mc.pim_mode, Some(hier_config_ir::PimMode::Sparse));
    assert!(vlan10_mc.igmp_enabled);
    let ag = vlan10_iface
        .fhrp_groups()
        .iter()
        .find(|g| g.protocol == hier_config_ir::FhrpProtocol::ActiveGateway)
        .expect("active-gateway FHRP group");
    assert_eq!(
        ag.virtual_ip,
        std::net::IpAddr::V4("192.0.2.254".parse().expect("v4"))
    );
    assert_eq!(ag.virtual_mac.as_deref(), Some("00:00:5e:00:53:01"));
    assert_eq!(
        lowered
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().interface_extra_kv.get("vlan 10"))
            .and_then(|kv| kv.get("ip mtu"))
            .map(String::as_str),
        Some("1500")
    );
    let lag10 = lowered.neutral.interfaces["lag 10"]
        .services()
        .expect("lag 10 services");
    assert!(lag10.loop_protect);
    assert_eq!(lag10.loop_protect_vlans.as_deref(), Some("10-20"));
    assert_eq!(lag10.qos_trust.as_deref(), Some("dscp"));
}

#[test]
fn cisco_xr_flow_monitor_cdp_and_traps_roundtrip_zero_residual() {
    let raw = r#"
hostname xr-edge-01
cdp
cdp holdtime 180
snmp-server traps bgp
aaa accounting update newinfo
flow exporter-map EXP1
 destination 198.51.100.20
 transport udp 2055
flow monitor-map MON1
 record ipv4
 exporter EXP1
interface GigabitEthernet0/0/0/0
 ipv4 address 192.0.2.1/30
 flow ipv4 monitor MON1 sampler SAMP1 ingress
 cdp
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);
    let gi = lowered.neutral.interfaces["GigabitEthernet0/0/0/0"]
        .services()
        .expect("Gi0/0/0/0 services");
    assert_eq!(
        gi.flow_monitors,
        vec!["flow ipv4 monitor MON1 sampler SAMP1 ingress"]
    );
    assert_eq!(gi.cdp_enabled, Some(true));
}

#[test]
fn secret_bearing_lines_never_enter_vendor_extension() {
    let raw = r#"
hostname "procurve-sec"
tacacs-server host 198.51.100.5 encrypted-key "FAKE_SECRET_DO_NOT_LEAK"
"#;
    let tree = Tree::from_str(Platform::HpProcurve, raw).expect("parse");
    let lowered = lower_tree(&tree).expect("lower");
    if let Some(ext) = lowered.vendor_ext.as_deref() {
        let json = serde_json::to_string(ext).expect("serialize vendor_ext");
        assert!(
            !json.contains("FAKE_SECRET_DO_NOT_LEAK"),
            "secret leaked into VendorExtension: {json}"
        );
    }
    // Verify the secret is properly stored in Ring 1b ManagementConfig and redacted on default JSON serialize.
    let mgmt = lowered
        .neutral
        .management
        .as_deref()
        .expect("management populated");
    let mgmt_json = serde_json::to_string(mgmt).expect("serialize management");
    assert!(
        !mgmt_json.contains("FAKE_SECRET_DO_NOT_LEAK"),
        "secret leaked in default ManagementConfig JSON: {mgmt_json}"
    );
    assert_eq!(
        mgmt.aaa.server_groups["tacacs+"].servers[0]
            .key
            .as_ref()
            .map(hier_config_ir::SecretValue::reveal),
        Some("FAKE_SECRET_DO_NOT_LEAK")
    );
}

#[test]
fn wave2_hp_procurve_snmpv3_radius_tacacs_ssh_and_vlan_ipv6_roundtrip_zero_residual() {
    let raw = r#"
hostname "procurve-wave2-01"
password non-plaintext-sha256
snmpv3 enable
snmpv3 only
snmpv3 user "netops_ro"
snmpv3 group managerpriv user "netops_ro" sec-model ver3
snmp-server listen data
radius-server host 198.51.100.10 encrypted-key "FAKE_RAD_KEY_01"
radius-server host 198.51.100.10 dyn-authorization
radius-server host 198.51.100.10 time-window plus-or-minus-time-window
radius-server host 198.51.100.10 time-window 30
tacacs-server host 198.51.100.11 encrypted-key "FAKE_TAC_KEY_01"
aaa server-group radius "cppm" host 198.51.100.10
ip ssh listen data
ip ssh filetransfer
telnet-server listen data
web-management listen data
web-management ssl
tftp server listen data
no tftp client
hpe-anw-central disable
ip client-tracker
ip client-tracker probe-delay 30
aaa authorization user-role enable
aaa port-access authenticator eap-id-compliance
vlan 20
  name "VOICE"
  voice
  ipv6 enable
  ipv6 address dhcp full
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::HpProcurve, raw);
    let mgmt = lowered.neutral.management.as_deref().expect("management");
    assert!(mgmt.observability.snmp.v3_enabled);
    assert!(mgmt.observability.snmp.v3_only);
    assert_eq!(mgmt.observability.snmp.listen_mode.as_deref(), Some("data"));
    assert_eq!(mgmt.observability.snmp.v3_users.len(), 1);
    assert_eq!(mgmt.observability.snmp.v3_users[0].group, "managerpriv");
    assert_eq!(
        mgmt.aaa.password_policy.as_deref(),
        Some("non-plaintext-sha256")
    );
    assert!(mgmt.aaa.server_groups["radius"].servers[0].dyn_authorization);
    assert_eq!(
        mgmt.aaa.server_groups["radius"].servers[0].time_windows,
        vec!["plus-or-minus-time-window", "30"]
    );
    let red_json = serde_json::to_string(&lowered.neutral).expect("redacted json");
    assert!(!red_json.contains("FAKE_RAD_KEY_01"));
    assert!(!red_json.contains("FAKE_TAC_KEY_01"));
    assert!(
        lowered.neutral.vlans().expect("vlans")[&20]
            .extensions
            .as_deref()
            .is_some_and(|e| e.voice)
    );
    let svi20 = lowered.neutral.interfaces["Vlan20"]
        .services()
        .expect("Vlan20 services");
    assert!(svi20.ipv6_enabled);
    assert_eq!(svi20.ipv6_dhcp_mode.as_deref(), Some("full"));
}

#[test]
fn wave2_cisco_ios_lines_aaa_enable_and_crypto_pki_roundtrip_zero_residual() {
    let raw = r#"
hostname ios-wave2-01
aaa authentication enable default group ACS enable
ip ssh authentication-retries 3
no service pad
no ip source-route
lldp run
no ip http server
no ip http secure-server
no ip domain lookup
vtp mode transparent
line con 0
 exec-timeout 15 0
 logging synchronous
 stopbits 1
line vty 0 4
 exec-timeout 15 0
 logging synchronous
 transport input ssh
 transport output ssh
crypto pki trustpoint TP-TEST-01
 enrollment selfsigned
 subject-name cn=ios-wave2-01.example.net
 revocation-check none
 rsakeypair TP-TEST-01
crypto pki certificate chain TP-TEST-01
 certificate ca 01
  3082010A02820101 quit
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let mgmt = lowered.neutral.management.as_deref().expect("management");
    assert_eq!(mgmt.aaa.enable_lists.len(), 1);
    assert_eq!(
        mgmt.access.ssh.as_ref().and_then(|s| s.auth_retries),
        Some(3)
    );
    assert!(
        mgmt.access
            .console
            .as_ref()
            .is_some_and(|c| c.logging_synchronous && c.stopbits == Some(1))
    );
    assert_eq!(mgmt.access.vty_lines[0].transport_output, vec!["ssh"]);
    let pki = mgmt.pki.as_deref().expect("pki populated");
    assert_eq!(pki.trustpoints.len(), 2);
}

#[test]
fn wave2_arista_eos_vlan_trunk_group_mgmt_ssh_and_ssl_profile_roundtrip_zero_residual() {
    let raw = r#"
hostname eos-wave2-01
dns domain example.net
service unsupported-transceiver EXAMPLE 12345678
tacacs-server timeout 5
snmp-server engineID local 800075710300005e005301
vlan 100
   name SERVERS
   trunk group MLAG
management ssh
   idle-timeout 15
   key-exchange curve25519-sha256@libssh.org
   mac hmac-sha2-512-etm@openssh.com
   shutdown
   vrf management
      no shutdown
management security
   ssl profile TLS_1_2
      tls versions 1.2
      cipher-list ECDHE-RSA-AES256-GCM-SHA384
      certificate server.crt key server.key
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, raw);
    assert_eq!(
        lowered.neutral.vlans().expect("vlans")[&100]
            .extensions
            .as_deref()
            .map(|e| e.trunk_groups.as_slice()),
        Some(&["MLAG".to_string()][..])
    );
    let mgmt = lowered.neutral.management.as_deref().expect("management");
    assert_eq!(mgmt.identity.domain_name.as_deref(), Some("example.net"));
    let ssh = mgmt.access.ssh.as_ref().expect("ssh");
    assert_eq!(ssh.idle_timeout_secs, Some(15));
    assert!(!ssh.enabled);
    assert_eq!(ssh.vrf_overrides, vec![("management".to_string(), true)]);
    let pki = mgmt.pki.as_deref().expect("pki");
    assert_eq!(pki.ssl_profiles.len(), 1);
    assert_eq!(pki.ssl_profiles[0].name, "TLS_1_2");
}

#[test]
fn wave2_cisco_nxos_pvlan_users_hsrp_auth_and_bgp_soft_reconfig_roundtrip_zero_residual() {
    let raw = r#"
hostname nxos-wave2-01
tacacs-server timeout 30
tacacs-server key 7 FAKE_TACACS_GLOBAL_KEY
aaa group server tacacs+ EMPTY_GRP
username admin password 5 FAKE_USER_HASH_01 role network-admin
snmp-server user netmon network-operator
snmp-server user snmpv3op network-admin auth sha FAKE_SNMP_AUTH priv aes-128 FAKE_SNMP_PRIV localizedkey
vlan 300
  name PVLAN_PRIMARY
  private-vlan primary
  private-vlan association 301-302
vlan 301
  name PVLAN_COMM
  private-vlan community
interface Vlan300
  no shutdown
  ip address 192.0.2.2/24
  hsrp version 2
  hsrp 30
    preempt
    priority 110
    ip 192.0.2.1
    authentication text FAKE_HSRP_AUTH
interface Ethernet1/1
  switchport mode access
  switchport access vlan 300
  switchport description Access-Server-01
router bgp 65001
  neighbor 198.51.100.1
    remote-as 65002
    address-family ipv4 unicast
      soft-reconfiguration inbound always
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoNxos, raw);
    let red_json = serde_json::to_string(&lowered.neutral).expect("redacted json");
    for secret in [
        "FAKE_TACACS_GLOBAL_KEY",
        "FAKE_USER_HASH_01",
        "FAKE_SNMP_AUTH",
        "FAKE_SNMP_PRIV",
        "FAKE_HSRP_AUTH",
    ] {
        assert!(
            !red_json.contains(secret),
            "secret {secret} leaked in redacted JSON"
        );
    }
    assert_eq!(
        lowered.neutral.vlans().expect("vlans")[&300]
            .extensions
            .as_deref()
            .and_then(|e| e.private_vlan_mode.as_deref()),
        Some("primary")
    );
    assert_eq!(
        lowered.neutral.interfaces["Ethernet1/1"]
            .services()
            .and_then(|s| s.switchport_description.as_deref()),
        Some("Access-Server-01")
    );
    assert!(
        lowered.neutral.routing.bgp_processes[0]
            .neighbors
            .values()
            .next()
            .expect("neighbor")
            .soft_reconfiguration_inbound_always
    );
}

#[test]
fn wave2_aruba_aoscx_igmp_snooping_aaa_snmpv3_and_pki_roundtrip_zero_residual() {
    let raw = r#"
hostname aoscx-wave2-01
domain-name example.net
tacacs-server timeout 60
tacacs-server host 198.51.100.10 key ciphertext FAKE_AOSCX_TAC_KEY
aaa group server tacacs CPPM
    server 198.51.100.10 priority 2
user admin group administrators password ciphertext FAKE_AOSCX_USER_HASH
snmp-server vrf default
snmp-server snmpv3-only
snmpv3 user netops auth sha auth-pass ciphertext FAKE_AOSCX_SNMP_AUTH priv aes priv-pass ciphertext FAKE_AOSCX_SNMP_PRIV
crypto pki application https-server ta-profile root-ca-v1
crypto pki ta-profile root-ca-v1
    ocsp enforcement-level optional
    ocsp vrf default
    ta-certificate
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
        END_OF_CERTIFICATE
vlan 40
    name MULTICAST_VLAN
    ip igmp snooping enable
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    let red_json = serde_json::to_string(&lowered.neutral).expect("redacted json");
    for secret in [
        "FAKE_AOSCX_TAC_KEY",
        "FAKE_AOSCX_USER_HASH",
        "FAKE_AOSCX_SNMP_AUTH",
        "FAKE_AOSCX_SNMP_PRIV",
    ] {
        assert!(!red_json.contains(secret), "secret {secret} leaked");
    }
    assert!(
        lowered
            .neutral
            .multicast()
            .and_then(|m| m.igmp_snooping_vlans.get(&40))
            .is_some_and(|s| s.enabled)
    );
    let pki = lowered
        .neutral
        .management
        .as_deref()
        .and_then(|m| m.pki.as_deref())
        .expect("pki");
    assert_eq!(pki.trustpoints.len(), 1);
    assert_eq!(pki.applications.len(), 1);
}

#[test]
fn wave2_cisco_xr_bgp_ebgp_communities_ntp_and_telemetry_roundtrip_zero_residual() {
    let raw = r#"
hostname xr-wave2-01
ntp
 server 198.51.100.123 source Loopback0
telemetry model-driven
 destination-group TELEM_COLLECTOR
  address-family ipv4 198.51.100.200 port 50007
   encoding self-describing-gpb
   protocol tcp
 sensor-group TELEM_SENSORS
  sensor-path Cisco-IOS-XR-cdp-oper:cdp/nodes
  sensor-path Cisco-IOS-XR-wdsysmon-fd-oper:system-monitoring/cpu-utilization
router bgp 65010
 neighbor 192.0.2.2
  remote-as 65020
  address-family ipv4 unicast
   send-community-ebgp
   send-extended-community-ebgp
   soft-reconfiguration inbound always
"#;

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);
    let nbr = lowered.neutral.routing.bgp_processes[0]
        .neighbors
        .values()
        .next()
        .expect("neighbor");
    assert!(nbr.send_community);
    assert!(nbr.send_extended_community);
    assert!(nbr.soft_reconfiguration_inbound);
    assert!(nbr.soft_reconfiguration_inbound_always);
    let mgmt = lowered.neutral.management.as_deref().expect("management");
    assert_eq!(mgmt.time_and_naming.ntp_servers.len(), 1);
    assert_eq!(mgmt.observability.telemetry_destination_groups.len(), 1);
    assert_eq!(mgmt.observability.telemetry_sensor_groups.len(), 1);
    assert_eq!(
        mgmt.observability.telemetry_sensor_groups[0]
            .sensor_paths
            .len(),
        2
    );
}
