//! Lossless bidirectional round-trip tests for Ring 1 & Ring 2 stanza families
//! across `HP_PROCURVE`, `CISCO_IOS`, `ARISTA_EOS`, `CISCO_NXOS`, `ARUBA_AOSCX`,
//! and `CISCO_XR`.
//!
//! Every test asserts:
//! 1. Zero residual lines for all newly modeled stanzas.
//! 2. Exact `lower(emit(model)) == model` reversibility.
//! 3. Lossless `render_tree(Strict)` round-trip with empty remediation diff.
//! 4. Idempotent second emit (`emit(lower(emit(model))) == emit(model)`).

use crate::common::{
    assert_all, assert_eqs, assert_has_stanzas, assert_secrets_not_leaked,
    assert_zero_residual_and_lossless, bgp0, lower_raw, mgmt, svc,
};
use hier_config_core::Platform;

#[test]
#[allow(clippy::too_many_lines)]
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
    let m = &lowered.neutral;
    let p1 = &m.interfaces["1"];
    let nac = p1.nac_policy().expect("NAC policy on port 1");
    let stp = m.stp().expect("STP config");
    assert_eqs!(
        nac.supplicant_timeout_secs => Some(15),
        nac.client_limit => Some(4),
        nac.logoff_period_secs => Some(300),
        nac.addr_limit => Some(4),
        svc(m).nac_user_roles["EMPLOYEE"].cached_reauth_period_secs => Some(86400),
        p1.services().and_then(|s| s.poe_enabled) => Some(false),
        stp.vlan_priorities.get(&10) => Some(&16_384),
        stp.bpdu_protection_timeout_secs => Some(60),
    );
    assert!(p1.stp().is_some_and(|s| s.bpdu_filter));
    assert_has_stanzas(
        &lowered,
        &["stacking", "oobm", "class ipv4 \"VOICE_CLASS\""],
    );
}

#[test]
fn cisco_ios_nac_voice_vlan_helper_class_map_and_traps_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let m = &lowered.neutral;
    let gi1 = &m.interfaces["GigabitEthernet1/0/1"];
    let nac = gi1.nac_policy().expect("NAC policy");
    let gi_svc = gi1.services().expect("services");
    let vlan10 = m.interfaces["Vlan10"].services().expect("Vlan10 services");
    let cm = &svc(m).qos_class_maps["VOICE_SIGNALING"];
    assert_all!(
        nac.reauth_server,
        gi1.stp().is_some_and(|s| s.portfast_trunk)
    );
    assert_eqs!(
        nac.host_mode.as_deref() => Some("multi-auth"),
        nac.auth_order => vec!["mab", "dot1x"],
        gi_svc.voice_vlan => Some(20),
        gi_svc.udld_mode.as_deref() => Some("aggressive"),
        gi_svc.ip_redirects => Some(false),
        gi_svc.service_policy_in.as_deref() => Some("QOS_IN"),
        gi_svc.service_policy_out.as_deref() => Some("QOS_OUT"),
        vlan10.dhcp_helpers.len() => 1,
        cm.description.as_deref() => Some("Voice control traffic"),
        cm.clauses.len() => 2,
    );
}

#[test]
fn arista_eos_helpers_pim_sflow_tcam_and_traffic_policies_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, raw);
    let m = &lowered.neutral;
    let eth1 = m.interfaces["Ethernet1"].services().expect("Eth1 services");
    let vlan10 = m.interfaces["Vlan10"].services().expect("Vlan10 services");
    assert_eqs!(
        eth1.sflow_enabled => Some(true),
        eth1.speed.as_deref() => Some("forced 10000full"),
        eth1.lacp_fallback_mode.as_deref() => Some("individual"),
        eth1.lacp_fallback_timeout => Some(90),
        eth1.storm_control.get("broadcast").map(String::as_str) => Some("10"),
        vlan10.dhcp_helpers.len() => 1,
        vlan10.dhcp_helpers[0].source_interface.as_deref() => Some("Loopback0"),
        m.multicast()
            .and_then(|mc| mc.interfaces.get("Vlan10"))
            .and_then(|i| i.pim_local_interface.as_deref()) => Some("Loopback0"),
    );
    assert!(
        m.multicast()
            .is_some_and(|mc| mc.interfaces.contains_key("Vlan10"))
    );
}

#[test]
fn cisco_nxos_dhcp_relay_redirects_speed_pim_and_vsan_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoNxos, raw);
    let m = &lowered.neutral;
    let eth = m.interfaces["Ethernet1/1"]
        .services()
        .expect("Eth1/1 services");
    let vlan = m.interfaces["Vlan10"].services().expect("Vlan10 services");
    assert_eqs!(
        eth.speed.as_deref() => Some("10000"),
        lowered
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().interface_extra_kv.get("Ethernet1/1"))
            .and_then(|kv| kv.get("fex associate"))
            .map(String::as_str) => Some("101"),
        vlan.dhcp_helpers.len() => 1,
        vlan.ip_redirects => Some(false),
        vlan.ipv6_redirects => Some(false),
        vlan.flow_monitors => vec!["ip flow monitor NETFLOW_MON input"],
    );
    assert!(
        m.multicast()
            .is_some_and(|mc| mc.interfaces.contains_key("Vlan10"))
    );
}

#[test]
fn aruba_aoscx_helper_pim_igmp_active_gateway_and_loop_protect_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    let m = &lowered.neutral;
    let vlan10 = m.interfaces["vlan 10"]
        .services()
        .expect("vlan 10 services");
    let lag10 = m.interfaces["lag 10"].services().expect("lag 10 services");
    let vlan10_mc = m
        .multicast()
        .and_then(|mc| mc.interfaces.get("vlan 10"))
        .expect("vlan 10 multicast");
    let vlan10_ag = m.interfaces["vlan 10"]
        .fhrp_groups()
        .iter()
        .find(|g| g.protocol == hier_config_ir::FhrpProtocol::ActiveGateway)
        .expect("vlan 10 active-gateway");
    assert_all!(
        vlan10_mc.pim_mode == Some(hier_config_ir::PimMode::Sparse),
        vlan10_mc.igmp_enabled,
        lag10.loop_protect
    );
    assert_eqs!(
        m.stp().and_then(|s| s.vlan_hello_times.get(&10)) => Some(&2),
        vlan10.dhcp_helpers.len() => 1,
        vlan10_ag.virtual_ip => "192.0.2.254".parse::<std::net::IpAddr>().expect("v4"),
        vlan10_ag.virtual_mac.as_deref() => Some("00:00:5e:00:53:01"),
        lag10.loop_protect_vlans.as_deref() => Some("10-20"),
        lag10.qos_trust.as_deref() => Some("dscp"),
    );
}

#[test]
fn cisco_xr_flow_monitor_cdp_and_traps_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);
    let gi = lowered.neutral.interfaces["GigabitEthernet0/0/0/0"]
        .services()
        .expect("Gi0/0/0/0 services");
    assert_eqs!(
        gi.flow_monitors => vec!["flow ipv4 monitor MON1 sampler SAMP1 ingress"],
        gi.cdp_enabled => Some(true),
    );
}

#[test]
fn secret_bearing_lines_never_enter_vendor_extension() {
    let raw = r#"
hostname "procurve-sec"
tacacs-server host 198.51.100.5 encrypted-key "FAKE_SECRET_DO_NOT_LEAK"
"#;
    let lowered = lower_raw(Platform::HpProcurve, raw);
    if let Some(ext) = lowered.vendor_ext.as_deref() {
        let json = serde_json::to_string(ext).expect("serialize vendor_ext");
        assert!(
            !json.contains("FAKE_SECRET_DO_NOT_LEAK"),
            "secret leaked into VendorExtension: {json}"
        );
    }
    let m = mgmt(&lowered.neutral);
    let mgmt_json = serde_json::to_string(m).expect("serialize management");
    assert!(
        !mgmt_json.contains("FAKE_SECRET_DO_NOT_LEAK"),
        "secret leaked in ManagementConfig JSON: {mgmt_json}"
    );
    let key = m.aaa.server_groups["tacacs+"].servers[0].key.as_ref();
    assert_eq!(
        key.map(hier_config_ir::SecretValue::reveal),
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
    let m = mgmt(&lowered.neutral);
    let snmp = &m.observability.snmp;
    let rad0 = &m.aaa.server_groups["radius"].servers[0];
    let svi20 = lowered.neutral.interfaces["Vlan20"]
        .services()
        .expect("Vlan20 services");
    assert_all!(
        snmp.v3_enabled,
        snmp.v3_only,
        rad0.dyn_authorization,
        lowered.neutral.vlans().expect("vlans")[&20]
            .extensions
            .as_deref()
            .is_some_and(|e| e.voice),
        svi20.ipv6_enabled,
    );
    assert_eqs!(
        snmp.listen_mode.as_deref() => Some("data"),
        snmp.v3_users.len() => 1,
        snmp.v3_users[0].group => "managerpriv",
        m.aaa.password_policy.as_deref() => Some("non-plaintext-sha256"),
        rad0.time_windows => vec!["plus-or-minus-time-window", "30"],
        svi20.ipv6_dhcp_mode.as_deref() => Some("full"),
    );
    assert_secrets_not_leaked(&lowered, &["FAKE_RAD_KEY_01", "FAKE_TAC_KEY_01"]);
}

#[test]
fn wave2_cisco_ios_lines_aaa_enable_and_crypto_pki_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let m = mgmt(&lowered.neutral);
    assert!(
        m.access
            .console
            .as_ref()
            .is_some_and(|c| c.logging_synchronous && c.stopbits == Some(1))
    );
    assert_eqs!(
        m.aaa.enable_lists.len() => 1,
        m.access.ssh.as_ref().and_then(|s| s.auth_retries) => Some(3),
        m.access.vty_lines[0].transport_output => vec!["ssh"],
        m.pki.as_deref().expect("pki populated").trustpoints.len() => 2,
    );
}

#[test]
fn wave2_arista_eos_vlan_trunk_group_mgmt_ssh_and_ssl_profile_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, raw);
    let m = mgmt(&lowered.neutral);
    let ssh = m.access.ssh.as_ref().expect("ssh");
    let pki = m.pki.as_deref().expect("pki");
    let vlan100 = lowered.neutral.vlans().expect("vlans")[&100]
        .extensions
        .as_deref();
    assert!(!ssh.enabled);
    assert_eqs!(
        vlan100.map(|e| e.trunk_groups.as_slice()) => Some(&["MLAG".to_string()][..]),
        m.identity.domain_name.as_deref() => Some("example.net"),
        ssh.idle_timeout_secs => Some(15),
        ssh.vrf_overrides => vec![("management".to_string(), true)],
        pki.ssl_profiles.len() => 1,
        pki.ssl_profiles[0].name => "TLS_1_2",
    );
}

#[test]
fn wave2_cisco_nxos_pvlan_users_hsrp_auth_and_bgp_soft_reconfig_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoNxos, raw);
    assert_secrets_not_leaked(
        &lowered,
        &[
            "FAKE_TACACS_GLOBAL_KEY",
            "FAKE_USER_HASH_01",
            "FAKE_SNMP_AUTH",
            "FAKE_SNMP_PRIV",
            "FAKE_HSRP_AUTH",
        ],
    );
    let m = &lowered.neutral;
    let pvlan = m.vlans().expect("vlans")[&300].extensions.as_deref();
    let eth_desc = m.interfaces["Ethernet1/1"]
        .services()
        .and_then(|s| s.switchport_description.as_deref());
    assert_eqs!(
        pvlan.and_then(|e| e.private_vlan_mode.as_deref()) => Some("primary"),
        eth_desc => Some("Access-Server-01"),
    );
    assert!(
        bgp0(m)
            .neighbors
            .values()
            .next()
            .expect("neighbor")
            .soft_reconfiguration_inbound_always
    );
}

#[test]
fn wave2_aruba_aoscx_igmp_snooping_aaa_snmpv3_and_pki_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    assert_secrets_not_leaked(
        &lowered,
        &[
            "FAKE_AOSCX_TAC_KEY",
            "FAKE_AOSCX_USER_HASH",
            "FAKE_AOSCX_SNMP_AUTH",
            "FAKE_AOSCX_SNMP_PRIV",
        ],
    );
    assert!(
        lowered
            .neutral
            .multicast()
            .and_then(|m| m.igmp_snooping_vlans.get(&40))
            .is_some_and(|s| s.enabled)
    );
    let pki = mgmt(&lowered.neutral).pki.as_deref().expect("pki");
    assert_eqs!(pki.trustpoints.len() => 1, pki.applications.len() => 1);
}

#[test]
fn wave2_cisco_xr_bgp_ebgp_communities_ntp_and_telemetry_roundtrip_zero_residual() {
    let raw = r"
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
";

    let lowered = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);
    let nbr = bgp0(&lowered.neutral)
        .neighbors
        .values()
        .next()
        .expect("neighbor");
    assert_all!(
        nbr.send_community,
        nbr.send_extended_community,
        nbr.soft_reconfiguration_inbound,
        nbr.soft_reconfiguration_inbound_always,
    );
    let m = mgmt(&lowered.neutral);
    assert_eqs!(
        m.time_and_naming.ntp_servers.len() => 1,
        m.observability.telemetry_destination_groups.len() => 1,
        m.observability.telemetry_sensor_groups.len() => 1,
        m.observability.telemetry_sensor_groups[0].sensor_paths.len() => 2,
    );
}

#[test]
fn bgp_maximum_prefix_roundtrip_zero_residual_across_vendors() {
    use hier_config_ir::{BgpMaximumPrefix, SwitchportMode, TunnelMode};
    use std::net::IpAddr;

    // Cisco IOS: neighbor + peer-group + IPv6 AF maximum-prefix with threshold, restart, warning-only.
    let ios_raw = r"
hostname ios-maxpfx-01
interface Tunnel5
  ip address 10.99.0.1 255.255.255.0
  tunnel source 10.50.0.11
  tunnel mode gre multipoint
  tunnel key 500
interface GigabitEthernet0/4
  switchport mode dot1q-tunnel
  switchport access vlan 30
router bgp 65000
  neighbor PG_EDGE peer-group
  neighbor PG_EDGE remote-as 65100
  neighbor PG_EDGE maximum-prefix 2000 80 warning-only
  neighbor 172.16.1.2 peer-group PG_EDGE
  neighbor 172.16.2.2 remote-as 65102
  neighbor 172.16.2.2 maximum-prefix 1000 75 restart 5
  neighbor 172.16.0.2 remote-as 65000
  neighbor 172.16.0.2 maximum-prefix 5000
  neighbor 2001:db8::2 remote-as 65102
  address-family ipv6 unicast
    neighbor 2001:db8::2 activate
    neighbor 2001:db8::2 maximum-prefix 500 90 warning-only
    exit-address-family
";
    let ios = assert_zero_residual_and_lossless(Platform::CiscoIos, ios_raw);
    let m = &ios.neutral;
    assert_eq!(
        m.interfaces["Tunnel5"]
            .tunnel
            .as_deref()
            .and_then(|t| t.mode),
        Some(TunnelMode::GreMultipoint)
    );
    assert_eq!(
        m.interfaces["GigabitEthernet0/4"].switchport_mode(),
        Some(SwitchportMode::Dot1qTunnel)
    );
    let bgp = bgp0(m);
    assert_eq!(
        bgp.peer_groups["PG_EDGE"].maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 2000,
            threshold_pct: Some(80),
            warning_only: true,
            restart_minutes: None,
        })
    );
    assert_eq!(
        bgp.neighbors[&"172.16.2.2".parse::<IpAddr>().expect("ip")].maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 1000,
            threshold_pct: Some(75),
            warning_only: false,
            restart_minutes: Some(5),
        })
    );
    assert_eq!(
        bgp.neighbors[&"172.16.0.2".parse::<IpAddr>().expect("ip")].maximum_prefix,
        Some(BgpMaximumPrefix::new(5000))
    );
    let v6_nbr = &bgp
        .ipv6_unicast
        .as_ref()
        .expect("v6 af")
        .activated_neighbors[0];
    assert_eq!(
        v6_nbr.maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 500,
            threshold_pct: Some(90),
            warning_only: true,
            restart_minutes: None,
        })
    );

    // Arista EOS: maximum-prefix + mGRE tunnel + dot1q-tunnel.
    let eos_raw = r"
hostname eos-maxpfx-01
interface Tunnel5
  ip address 10.99.0.1/24
  tunnel source 10.50.0.11
  tunnel mode gre multipoint
  tunnel key 500
interface Ethernet4
  switchport mode dot1q-tunnel
  switchport access vlan 30
router bgp 65000
  neighbor 172.16.1.2 remote-as 65101
  neighbor 172.16.1.2 maximum-prefix 1000
  neighbor 172.16.2.2 remote-as 65102
  neighbor 172.16.2.2 maximum-prefix 1000 80 warning-only
";
    let eos = assert_zero_residual_and_lossless(Platform::AristaEos, eos_raw);
    assert_eq!(
        eos.neutral.interfaces["Tunnel5"]
            .tunnel
            .as_deref()
            .and_then(|t| t.mode),
        Some(TunnelMode::GreMultipoint)
    );
    assert_eq!(
        eos.neutral.interfaces["Ethernet4"].switchport_mode(),
        Some(SwitchportMode::Dot1qTunnel)
    );
    assert_eq!(
        bgp0(&eos.neutral).neighbors[&"172.16.1.2".parse::<IpAddr>().expect("ip")].maximum_prefix,
        Some(BgpMaximumPrefix::new(1000))
    );

    // Cisco NX-OS: maximum-prefix + mGRE tunnel + dot1q-tunnel.
    let nxos_raw = r"
hostname nxos-maxpfx-01
interface Tunnel5
  ip address 10.99.0.1/24
  tunnel source 10.50.0.11
  tunnel mode gre multipoint
  tunnel key 500
interface Ethernet1/4
  switchport mode dot1q-tunnel
  switchport access vlan 30
router bgp 65000
  neighbor 172.16.1.2
    remote-as 65101
    address-family ipv4 unicast
      maximum-prefix 1000 80 restart 10
";
    let nxos = assert_zero_residual_and_lossless(Platform::CiscoNxos, nxos_raw);
    assert_eq!(
        nxos.neutral.interfaces["Tunnel5"]
            .tunnel
            .as_deref()
            .and_then(|t| t.mode),
        Some(TunnelMode::GreMultipoint)
    );
    assert_eq!(
        nxos.neutral.interfaces["Ethernet1/4"].switchport_mode(),
        Some(SwitchportMode::Dot1qTunnel)
    );
    assert_eq!(
        bgp0(&nxos.neutral).neighbors[&"172.16.1.2".parse::<IpAddr>().expect("ip")].maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 1000,
            threshold_pct: Some(80),
            warning_only: false,
            restart_minutes: Some(10),
        })
    );

    // Cisco IOS-XR: maximum-prefix under neighbor and neighbor-group.
    let xr_raw = r"
hostname xr-maxpfx-01
router bgp 65000
  neighbor-group PG_TRANSIT
    remote-as 65100
    address-family ipv4 unicast
      maximum-prefix 4000 85 warning-only
  neighbor 172.16.1.2
    remote-as 65101
    address-family ipv4 unicast
      maximum-prefix 1000 75 restart 5
";
    let xr = assert_zero_residual_and_lossless(Platform::CiscoXr, xr_raw);
    assert_eq!(
        bgp0(&xr.neutral).peer_groups["PG_TRANSIT"].maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 4000,
            threshold_pct: Some(85),
            warning_only: true,
            restart_minutes: None,
        })
    );
    assert_eq!(
        bgp0(&xr.neutral).neighbors[&"172.16.1.2".parse::<IpAddr>().expect("ip")].maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 1000,
            threshold_pct: Some(75),
            warning_only: false,
            restart_minutes: Some(5),
        })
    );

    // Juniper Junos: prefix-limit maximum + teardown + idle-timeout.
    let junos_raw = r"
set system host-name junos-maxpfx-01
set routing-options autonomous-system 65000
set protocols bgp group EBGP peer-as 65101
set protocols bgp group EBGP neighbor 172.16.1.2 family inet unicast prefix-limit maximum 1000
set protocols bgp group EBGP neighbor 172.16.1.2 family inet unicast prefix-limit teardown 80 idle-timeout 5
";
    let junos = assert_zero_residual_and_lossless(Platform::JuniperJunos, junos_raw);
    assert_eq!(
        bgp0(&junos.neutral).neighbors[&"172.16.1.2".parse::<IpAddr>().expect("ip")].maximum_prefix,
        Some(BgpMaximumPrefix {
            limit: 1000,
            threshold_pct: Some(80),
            warning_only: false,
            restart_minutes: Some(5),
        })
    );
}

#[test]
fn qinq_dot1q_tunnel_roundtrip_zero_residual_aoscx_and_procurve() {
    use hier_config_ir::SwitchportMode;

    let aoscx_raw = r"
hostname aoscx-qinq-01
interface 1/1/4
    no routing
    qinq
    vlan access 30
";
    let aoscx = assert_zero_residual_and_lossless(Platform::ArubaAoscx, aoscx_raw);
    assert_eq!(
        aoscx.neutral.interfaces["1/1/4"].switchport_mode(),
        Some(SwitchportMode::Dot1qTunnel)
    );
    assert_eq!(aoscx.neutral.interfaces["1/1/4"].access_vlan(), Some(30));

    let procurve_raw = r#"
hostname "procurve-qinq-01"
interface 4
  qinq port-type customer-network
  untagged vlan 30
"#;
    let procurve = assert_zero_residual_and_lossless(Platform::HpProcurve, procurve_raw);
    assert_eq!(
        procurve.neutral.interfaces["4"].switchport_mode(),
        Some(SwitchportMode::Dot1qTunnel)
    );
    assert_eq!(procurve.neutral.interfaces["4"].access_vlan(), Some(30));
}

#[test]
fn user_reported_examples_and_scenarios_have_zero_target_residual() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(std::path::Path::parent)
        .expect("repo root");

    // 1. Example 5 isp-core1 (Arista EOS): zero residual!
    let isp_core1 = std::fs::read_to_string(
        repo_root
            .join("examples/05_site_symmetry_resiliency_and_bgp_security/configs/isp-core1.cfg"),
    )
    .expect("read isp-core1.cfg");
    let isp_lowered = lower_raw(Platform::AristaEos, &isp_core1);
    assert!(
        isp_lowered.residual.is_empty(),
        "expected zero residual on Example 5 isp-core1.cfg, got: {:?}",
        isp_lowered.residual.leaf_lineages()
    );

    // 2. topology_sessions_specifiers_deep_mcdc rtr-ios1: Tunnel5 `tunnel mode gre multipoint` zero residual!
    let mcdc_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            repo_root.join("testdata/scenarios/native/topology_sessions_specifiers_deep_mcdc.json"),
        )
        .expect("read topology_sessions_specifiers_deep_mcdc.json"),
    )
    .expect("parse mcdc json");
    let rtr_ios1_cfg = mcdc_json["devices"]
        .as_array()
        .expect("devices array")
        .iter()
        .find(|d| d["name"] == "rtr-ios1")
        .and_then(|d| d["config"].as_str())
        .expect("rtr-ios1 config");
    let rtr_lowered = lower_raw(Platform::CiscoIos, rtr_ios1_cfg);
    assert!(
        !rtr_lowered
            .residual
            .leaf_lineages()
            .iter()
            .any(|l| l.iter().any(|s| s.contains("tunnel mode gre multipoint"))),
        "tunnel mode gre multipoint should not be residual: {:?}",
        rtr_lowered.residual.leaf_lineages()
    );
    assert_eq!(
        rtr_lowered.neutral.interfaces["Tunnel5"]
            .tunnel
            .as_deref()
            .and_then(|t| t.mode),
        Some(hier_config_ir::TunnelMode::GreMultipoint)
    );

    // 3. topology_ir_core_w3_mcdc sw-l2-a: GigabitEthernet0/4 `switchport mode dot1q-tunnel` zero residual!
    let w3_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            repo_root.join("testdata/scenarios/native/topology_ir_core_w3_mcdc.json"),
        )
        .expect("read topology_ir_core_w3_mcdc.json"),
    )
    .expect("parse w3 json");
    let sw_cfg = w3_json["devices"]
        .as_array()
        .expect("devices array")
        .iter()
        .find(|d| d["name"] == "sw-l2-a")
        .and_then(|d| d["config"].as_str())
        .expect("sw-l2-a config");
    let sw_lowered = lower_raw(Platform::CiscoIos, sw_cfg);
    assert!(
        sw_lowered.residual.is_empty(),
        "expected zero residual on sw-l2-a, got: {:?}",
        sw_lowered.residual.leaf_lineages()
    );
    assert_eq!(
        sw_lowered.neutral.interfaces["GigabitEthernet0/4"].switchport_mode(),
        Some(hier_config_ir::SwitchportMode::Dot1qTunnel)
    );
}

#[test]
fn examples_01_through_10_configs_residual_audit() {
    use hier_config_codecs::preprocess::detect_platform_override;

    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(std::path::Path::parent)
        .expect("repo root");
    let examples_dir = repo_root.join("examples");

    let mut unexpected_residuals: Vec<(String, Vec<Vec<String>>)> = Vec::new();
    let mut checked = 0_usize;
    let mut stack = vec![examples_dir];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("cfg") {
                let raw = std::fs::read_to_string(&path).expect("read cfg");
                let rel = path
                    .strip_prefix(repo_root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                let default_platform = if raw.lines().any(|l| l.trim_start().starts_with("set ")) {
                    Platform::JuniperJunos
                } else if raw.contains("interface Ethernet") && !raw.contains("Ethernet1/") {
                    Platform::AristaEos
                } else {
                    Platform::CiscoIos
                };
                let platform = detect_platform_override(default_platform, &raw);
                checked += 1;
                let lowered = lower_raw(platform, &raw);
                let is_intentional_residual_demo = matches!(
                    rel.as_str(),
                    "examples/01_multivendor_change_impact/configs/leaf-a.cfg"
                        | "examples/08_cross_vendor_conversion/configs/edge-cisco-ios.cfg"
                        | "examples/09_load_modify_render_remediate/configs/dc1-leaf-ios.cfg"
                );
                if !is_intentional_residual_demo && !lowered.residual.is_empty() {
                    unexpected_residuals.push((rel, lowered.residual.leaf_lineages()));
                }
            }
        }
    }
    assert!(
        checked >= 15,
        "expected to audit >= 15 example configs, got {checked}"
    );
    assert!(
        unexpected_residuals.is_empty(),
        "found unexpected residual lines in examples/01..10 configs: {unexpected_residuals:#?}"
    );
}

#[test]
fn scenario_and_example_residual_reduction_lossless_roundtrip() {
    // Cisco IOS: IPv6 prefix-lists, IPv6 object-groups, IPv6 route-map match/next-hop,
    // CIDR OSPF network, NAT inside/outside, BGP cluster-id/timers/soft-reconfig,
    // IS-IS SR-MPLS, archive/redundancy Ring 2 stanzas, and ipv6 unicast-routing.
    let ios_raw = "\
hostname ios-scen-01
ipv6 unicast-routing
archive
 path bootflash:cfg-backup
redundancy
 mode sso
object-group network OG_V6_NET
 2001:db8:10::/48
ipv6 prefix-list PL_V6 seq 10 permit 2001:db8:10::/48 le 64
route-map RM_V6 permit 10
 match ipv6 address prefix-list PL_V6
 match interface GigabitEthernet0/0
 set ipv6 next-hop 2001:db8:50::2
 set origin egp 65100
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip nat inside
 no shutdown
interface GigabitEthernet0/1
 ip address 198.51.100.1 255.255.255.252
 ip nat outside
 no shutdown
router ospf 1
 router-id 10.255.0.1
 network 10.0.12.0/30 area 0.0.0.0
 maximum-paths 4
router isis CORE
 net 49.0001.0102.5500.0001.00
 segment-routing mpls
router bgp 65100
 bgp router-id 10.255.0.1
 bgp cluster-id 10.255.0.1
 timers bgp 60 180
 aggregate-address 10.90.0.0 255.255.0.0 summary-only as-set
 neighbor 10.0.12.2 remote-as 65101
 neighbor 10.0.12.2 soft-reconfiguration inbound
";
    let ios = assert_zero_residual_and_lossless(Platform::CiscoIos, ios_raw);
    assert!(ios.neutral.policy.prefix_lists.contains_key("PL_V6"));
    assert!(
        !ios.neutral
            .security
            .as_deref()
            .expect("security")
            .network_object_groups["OG_V6_NET"]
            .ipv6_prefixes
            .is_empty()
    );

    // Arista EOS: ip routing, ipv6 unicast-routing, system jumbomtu, management ssh,
    // ip address unnumbered, ipv6 enable, EVPN neighbor activate, OSPF maximum-paths.
    let eos_raw = "\
hostname eos-scen-01
ip routing
ipv6 unicast-routing
system jumbomtu 9214
management ssh
 protocol version 2
interface Loopback0
 ip address 10.255.0.2/32
interface Ethernet1
 no switchport
 ip address unnumbered Loopback0
 ipv6 enable
interface Ethernet1.100
 encapsulation dot1q vlan 100
router ospf 1
 router-id 10.255.0.2
 maximum-paths 4
router bgp 65101
 router-id 10.255.0.2
 bgp cluster-id 10.255.0.2
 neighbor 10.100.0.2 remote-as 65102
 address-family evpn
  neighbor 10.100.0.2 activate
";
    let eos = assert_zero_residual_and_lossless(Platform::AristaEos, eos_raw);
    assert_eq!(
        eos.neutral.interfaces["Ethernet1"].unnumbered_donor(),
        Some("Loopback0")
    );

    // Cisco NX-OS: nv overlay evpn, as-path list, NVE host-reachability & ingress-replication,
    // HSRP ipv4, IS-IS, vPC domain knobs.
    let nxos_raw = "\
hostname nxos-scen-01
nv overlay evpn
spanning-tree loopguard default
ip as-path access-list NX_ASP permit _65100_
vpc domain 10
 auto-recovery
 peer-gateway
 role priority 100
 system-priority 100
interface Ethernet1/1
 no switchport
 ip address 10.30.1.1/24
 ip router isis CORE
 isis network point-to-point
 hsrp 10 ipv4
  ip 10.30.1.253
  priority 120
  preempt
interface nve1
 source-interface loopback0
 host-reachability protocol bgp
 member vni 10100
  ingress-replication protocol bgp
router isis CORE
 net 49.0001.0102.5500.0003.00
 is-type level-2
";
    let nxos = assert_zero_residual_and_lossless(Platform::CiscoNxos, nxos_raw);
    assert!(nxos.neutral.policy.as_path_lists.contains_key("NX_ASP"));

    // Cisco IOS-XR: nested SR-TE dynamic metric/type, SRv6 policy dynamic metric/type,
    // IS-IS TE/flex-algo/BFD/timers, class-map match-any, interface ipv4 unnumbered.
    let xr_raw = "\
hostname xr-scen-01
interface GigabitEthernet0/0/0/3
 ipv4 unnumbered Loopback0
 bandwidth 100000
class-map match-any CM_XR_NEG
 description negated qos criteria
 match any
 match not dscp ef
router isis CORE_SR
 net 49.0001.0102.5500.0004.00
 address-family ipv4 unicast
  mpls traffic-eng level-2-only
  maximum-paths 8
segment-routing
 traffic-eng
  policy POL_SR1
   color 100 end-point ipv4 10.255.0.9
   candidate-paths
    preference 200
     dynamic
      metric
       type te
       margin relative 10
";
    let _xr = assert_zero_residual_and_lossless(Platform::CiscoXr, xr_raw);

    // Juniper Junos: bare BGP neighbor, groups/apply-groups, IKE/IPsec, route-filter,
    // aggregated-ether-options lacp, applications.
    let junos_raw = "\
set system host-name junos-scen-01
set routing-options autonomous-system 65200
set routing-options router-id 10.255.0.5
set protocols bgp group EBGP peer-as 65201
set protocols bgp group EBGP neighbor 10.1.12.2
set interfaces ae0 aggregated-ether-options lacp active
set interfaces ae0 esi 00:11:22:33:44:55:66:77:88:99
set interfaces ae0 esi all-active
set security ike policy ike-pol mode main
set security ipsec policy ipsec-pol proposals esp-aes256
set applications application APP_WEB protocol tcp
set applications application APP_WEB destination-port 8443
";
    let junos = assert_zero_residual_and_lossless(Platform::JuniperJunos, junos_raw);
    assert!(junos.neutral.routing.bgp_processes.iter().any(|p| {
        p.neighbors
            .contains_key(&"10.1.12.2".parse::<std::net::IpAddr>().expect("ip"))
    }));

    // Fortinet FortiOS: address6, TCP/UDP/SCTP service, BGP password (SecretValue),
    // policy NAT/ippool/comments, central-snat-map, router policy.
    let fortios_raw = "\
config system global
 set hostname \"fgt-scen-01\"
end
config system interface
 edit \"port1\"
  set ip 10.90.1.1 255.255.255.0
  set mtu-override enable
 next
end
config firewall address6
 edit \"lan-v6\"
  set ip6 2001:db8:10::/48
 next
end
config firewall service custom
 edit \"APP-HTTPS\"
  set protocol TCP/UDP/SCTP
  set tcp-portrange 8443
 next
end
config firewall policy
 edit 1
  set srcintf \"port1\"
  set dstintf \"port1\"
  set srcaddr \"all\"
  set dstaddr \"all\"
  set action accept
  set service \"APP-HTTPS\"
  set nat enable
  set ippool enable
  set poolname \"SNAT_POOL\"
  set comments \"Allow app traffic\"
 next
end
config router bgp
 set as 65900
 set router-id 10.255.9.1
 config neighbor
  edit \"10.90.1.254\"
   set remote-as 65901
   set password ENC testsecret123
  next
 end
end
";
    let fgt = assert_zero_residual_and_lossless(Platform::FortinetFortios, fortios_raw);
    assert!(
        !fgt.neutral
            .security
            .as_deref()
            .expect("security")
            .network_object_groups["lan-v6"]
            .ipv6_prefixes
            .is_empty()
    );
    assert!(
        fgt.neutral.routing.bgp_processes[0].neighbors
            [&"10.90.1.254".parse::<std::net::IpAddr>().expect("ip")]
            .password
            .is_some()
    );

    // Secret-token guard: Ring 2 must NEVER absorb secret-bearing lines.
    let secret_junos = "\
set system host-name junos-secret-guard
set security ike gateway gw1 pre-shared-key ascii-text TopSecretKey123
";
    let lowered_secret = lower_raw(Platform::JuniperJunos, secret_junos);
    assert!(
        !lowered_secret.residual.is_empty(),
        "secret-bearing Junos line must stay in Ring 3 residual, never Ring 2"
    );
}

#[test]
fn ios_c85_tunnel_static_vrf_bgp_community_and_ip_sla_roundtrip() {
    let raw = "\
hostname ios-edge-c85-syn
ip bgp-community new-format
vrf definition EDGE1
 rd 65001:100
vrf definition MGMT
 rd 65001:999
interface Tunnel1
 description Uplink_Edge_1
 vrf forwarding EDGE1
 ip flow monitor NetFlowMon input
 ip flow monitor NetFlowMon output
 ip address 10.255.1.2 255.255.255.252
 ip mtu 1476
 ip tcp adjust-mss 1436
 shutdown
 ntp disable
 keepalive 5 3
 tunnel source TenGigabitEthernet0/0/2
 tunnel destination 198.51.100.10
 tunnel path-mtu-discovery
 tunnel vrf EDGE1
ip route vrf MGMT 0.0.0.0 0.0.0.0 192.0.2.1 name oob_gw
ip route vrf EDGE1 203.0.113.0 255.255.255.0 Null0 name blackhole_blk
ip route vrf EDGE1 198.51.100.10 255.255.255.255 TenGigabitEthernet0/0/2 198.51.100.1 name tun_underlay
ipv6 route vrf EDGE1 2001:db8:cafe::/48 2001:db8:1::1 name v6_edge_rt
ip sla 1
 icmp-echo 198.51.100.10 source-interface TenGigabitEthernet0/0/2
  vrf EDGE1
  tag EDGE-SLA-1
  threshold 300
  timeout 500
  frequency 1
ip sla schedule 1 life forever start-time now
ip sla 100
ip sla responder
";
    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let tun1 = &lowered.neutral.interfaces["Tunnel1"];
    assert_eq!(
        tun1.tunnel.as_ref().and_then(|t| t.destination_ip),
        Some("198.51.100.10".parse().expect("ip"))
    );
    let ext_data = lowered.vendor_ext.as_ref().expect("vendor_ext").data();
    let tun_kv = &ext_data.interface_extra_kv["Tunnel1"];
    assert_eq!(
        tun_kv.get("tunnel source").map(String::as_str),
        Some("TenGigabitEthernet0/0/2")
    );
    assert_eq!(tun_kv.get("tunnel vrf").map(String::as_str), Some("EDGE1"));
    assert_eq!(tun_kv.get("ip mtu").map(String::as_str), Some("1476"));
    assert_eq!(
        tun_kv.get("ip tcp adjust-mss").map(String::as_str),
        Some("1436")
    );
    assert_eq!(tun_kv.get("keepalive").map(String::as_str), Some("5 3"));
    let tun_flags = &ext_data.interface_extra_flags["Tunnel1"];
    assert!(tun_flags.contains("tunnel path-mtu-discovery"));
    assert!(tun_flags.contains("ntp disable"));

    assert_eq!(lowered.neutral.routing.static_routes.len(), 4);
    assert!(
        ext_data
            .features
            .contains("cmd:ip bgp-community new-format")
    );
    assert!(ext_data.stanzas.contains_key("ip sla 1"));
    assert!(
        ext_data
            .features
            .contains("cmd:ip sla schedule 1 life forever start-time now")
    );
    assert!(ext_data.features.contains("cmd:ip sla 100"));
    assert!(ext_data.features.contains("cmd:ip sla responder"));

    let rendered = hier_config_codecs::render_tree(
        &lowered,
        Platform::CiscoIos,
        hier_config_ir::RenderMode::Strict,
    )
    .expect("render strict");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l.trim() == "ip flow monitor NetFlowMon input")
    );
    assert!(
        lines
            .iter()
            .any(|l| l.trim() == "ip flow monitor NetFlowMon output")
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "ip route vrf MGMT 0.0.0.0 0.0.0.0 192.0.2.1 name oob_gw")
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "ipv6 route vrf EDGE1 2001:db8:cafe::/48 2001:db8:1::1 name v6_edge_rt")
    );
}

#[test]
fn ios_c85_extended_acl_remarks_preserve_exact_ordering() {
    let raw = "\
hostname ios-acl-remark-syn
ip access-list extended EDGE_IN
 10 remark block snmp discovery
 10 permit udp host 192.0.2.10 198.51.100.0 0.0.0.255 eq 161
 20 remark mid-acl comment A
 25 remark mid-acl comment B
 30 deny udp any any eq 161
 40 permit ip any any
 50 remark trailing remark after last rule
";
    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let rendered = hier_config_codecs::render_tree(
        &lowered,
        Platform::CiscoIos,
        hier_config_ir::RenderMode::Strict,
    )
    .expect("render strict");
    let acl_id = rendered
        .tree
        .get_child_by_text(rendered.tree.root, "ip access-list extended EDGE_IN")
        .expect("EDGE_IN ACL header");
    let acl_children: Vec<&str> = rendered.tree.arena[acl_id]
        .children
        .iter()
        .map(|cid| rendered.tree.arena[cid].text.as_ref())
        .collect();
    assert_eq!(
        acl_children,
        vec![
            "10 remark block snmp discovery",
            "10 permit udp host 192.0.2.10 198.51.100.0 0.0.0.255 eq 161",
            "20 remark mid-acl comment A",
            "25 remark mid-acl comment B",
            "30 deny udp any any eq 161",
            "40 permit ip any any",
            "50 remark trailing remark after last rule",
        ]
    );

    let mut tree = hier_config_core::Tree::for_platform(Platform::CiscoIos);
    let unnum_acl = tree
        .add_child(
            tree.root,
            "ip access-list extended UNNUM_REMARK",
            false,
            false,
        )
        .expect("acl");
    tree.add_child(unnum_acl, "remark header comment", false, false)
        .expect("r0");
    tree.add_child(unnum_acl, "10 permit ip any any", false, false)
        .expect("p1");
    tree.add_child(unnum_acl, "remark footer comment", false, false)
        .expect("r1");
    let unnum_lowered = hier_config_codecs::lower_tree(&tree).expect("lower unnum");
    assert!(unnum_lowered.residual.is_empty());
    let unnum_rendered = hier_config_codecs::render_tree(
        &unnum_lowered,
        Platform::CiscoIos,
        hier_config_ir::RenderMode::Strict,
    )
    .expect("render unnum");
    let unnum_id = unnum_rendered
        .tree
        .get_child_by_text(
            unnum_rendered.tree.root,
            "ip access-list extended UNNUM_REMARK",
        )
        .expect("unnum acl");
    let unnum_children: Vec<&str> = unnum_rendered.tree.arena[unnum_id]
        .children
        .iter()
        .map(|cid| unnum_rendered.tree.arena[cid].text.as_ref())
        .collect();
    assert_eq!(
        unnum_children,
        vec![
            "remark header comment",
            "10 permit ip any any",
            "remark footer comment",
        ]
    );
}

#[test]
fn ios_c85_tacacs_server_and_source_interface_secret_redaction() {
    let raw = "\
hostname ios-tacacs-syn
ip tacacs source-interface GigabitEthernet0 vrf MGMT
tacacs server TAC_PRIMARY
 address ipv4 192.0.2.50
 port 49
 key 7 SYNTH_TACACS_SECRET_7
 timeout 60
tacacs server TAC_V6
 address ipv6 2001:db8::50
 key SYNTH_PLAIN_KEY
";
    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let ext_data = lowered.vendor_ext.as_ref().expect("vendor_ext").data();
    assert!(
        ext_data
            .features
            .contains("cmd:ip tacacs source-interface GigabitEthernet0 vrf MGMT")
    );

    let mgmt = lowered.neutral.management.as_deref().expect("management");
    let tac_primary = &mgmt.aaa.server_groups["tacacs-server:TAC_PRIMARY"];
    assert_eq!(tac_primary.servers[0].host, "192.0.2.50");
    assert_eq!(tac_primary.servers[0].port, Some(49));
    assert_eq!(tac_primary.servers[0].timeout_secs, Some(60));
    assert_eq!(tac_primary.servers[0].key_type.as_deref(), Some("7"));
    assert_eq!(
        tac_primary.servers[0]
            .key
            .as_ref()
            .map(hier_config_ir::SecretValue::reveal),
        Some("SYNTH_TACACS_SECRET_7")
    );
    let tac_v6 = &mgmt.aaa.server_groups["tacacs-server:TAC_V6"];
    assert_eq!(tac_v6.servers[0].host, "2001:db8::50");
    assert_eq!(
        tac_v6.servers[0]
            .key
            .as_ref()
            .map(hier_config_ir::SecretValue::reveal),
        Some("SYNTH_PLAIN_KEY")
    );

    let full_json = serde_json::to_string(&lowered).expect("serialize full ndc");
    assert!(
        !full_json.contains("SYNTH_TACACS_SECRET_7") && !full_json.contains("SYNTH_PLAIN_KEY"),
        "TACACS keys must be redacted by SecretValue in serialized IR JSON"
    );
    let ext_json = serde_json::to_string(&lowered.vendor_ext).expect("serialize vendor_ext");
    assert!(
        !ext_json.contains("SYNTH_TACACS_SECRET_7")
            && !ext_json.contains("SYNTH_PLAIN_KEY")
            && !ext_json.contains("tacacs server"),
        "TACACS server secrets must NEVER enter Ring 2 VendorExtension"
    );
}

#[test]
fn ntb_residual_50_procurve_eos_ios_nxos_aoscx_roundtrip_zero_residual() {
    // 1. HP ProCurve: policy user redirect, partial user-role stanzas, interface/vlan Ring 2.
    let procurve_raw = r#"
hostname "procurve-ntb-50"
snmpv3 restricted-access
aaa port-access mac-based 1 quiet-period 30
power-over-ethernet pre-std-detect ports 1-2
policy user "guest-policy"
 10 class ipv4 "allowall" action permit
 40 class ipv4 "web-traffic" action redirect captive-portal
aaa authorization user-role name "guest-role"
 vlan-id 60
 vlan-id-tagged 70
 captive-portal-profile "use-radius-vsa"
 logoff-period 21600
 reauth-period 3600
vlan 10
 name "MGMT"
 ip address dhcp-bootp
interface 1
 name "Uplink"
 dhcp-snooping trust
 speed-duplex auto-1000
"#;
    let pc = assert_zero_residual_and_lossless(Platform::HpProcurve, procurve_raw);
    assert!(
        pc.neutral
            .services
            .as_deref()
            .and_then(|s| s.nac_user_roles.get("guest-policy"))
            .and_then(|r| r.policy.as_deref())
            .is_some_and(|p| p.contains("action redirect captive-portal"))
    );
    let pc_ext = pc.vendor_ext.as_deref().expect("procurve vendor_ext");
    assert!(
        pc_ext
            .data()
            .stanzas
            .get("aaa authorization user-role name \"guest-role\"")
            .is_some_and(|lines| {
                lines.iter().any(|l| l == "vlan-id-tagged 70")
                    && lines
                        .iter()
                        .any(|l| l == "captive-portal-profile \"use-radius-vsa\"")
                    && lines.iter().any(|l| l == "logoff-period 21600")
            })
    );

    // 2. Arista EOS: multi-VLAN range + name, Ring 2 stanzas, partial interface/route-map/BGP.
    let eos_raw = r"
hostname eos-ntb-50
no service interface inactive port-id allocation disabled
logging vrf management host 192.0.2.50 514
logging vrf management source-interface Management1
snmp-server vrf management local-interface Management1
ip tacacs vrf management source-interface Management1
ntp local-interface vrf management Management1
no spanning-tree vlan-id 4094
hardware counter feature traffic-policy in
queue-monitor length
queue-monitor length tx-latency
no ip routing
spanning-tree mst 0 priority 4096
vlan 10-11
 name DummySVI
router multicast
 ipv4
  software-forwarding kernel
 ipv6
  software-forwarding kernel
router pim sparse-mode
 ipv4
  bfd
router bfd
 multihop interval 300 min-rx 300 multiplier 3
dhcp relay
 tunnel requests disabled
queue-monitor
 no shutdown
interface Vlan10
 ip address 192.0.2.1/24
 no autostate
interface Port-Channel4094
 switchport mode trunk
 switchport trunk group MLAG
route-map RM-MLAG-IN permit 10
 description Prefer local routes
 set local-preference 200
router bgp 65001
 router-id 192.0.2.1
 no bgp default ipv4-unicast
 graceful-restart
 graceful-restart restart-time 300
";
    let eos = assert_zero_residual_and_lossless(Platform::AristaEos, eos_raw);
    let vlans = &eos.neutral.switching.as_deref().expect("switching").vlans;
    assert_eq!(vlans[&10].name.as_deref(), Some("DummySVI"));
    assert_eq!(vlans[&11].name.as_deref(), Some("DummySVI"));

    // 3. Cisco IOS: call-home, transceiver, wsma, OS commands, partial interface stanzas.
    let ios_raw = r"
hostname ios-ntb-50
boot-start-marker
boot system switch all flash:packages.conf
boot-end-marker
no platform punt-keepalive disable-kernel-core
no platform management port rate-limit-enabled
no service dhcp
no logging console
logging console emergencies
ip radius source-interface Loopback0
ip http active-session-modules none
ip http secure-active-session-modules none
ip ssh dh min size 2048
ip scp server enable
radius-server dead-criteria time 20 tries 4
radius-server attribute 11 default direction in
memory free low-watermark processor 682660
ntp access-group peer 96
no errdisable detect cause gbic-invalid
aaa authentication dot1x default group radius
dot1x critical eapol
authentication mac-move permit
spanning-tree backbonefast
spanning-tree uplinkfast
spanning-tree portfast bpduguard default
no device-tracking logging theft
license boot level ipbasek9
policy-map system-cpp-policy
transceiver type all
 monitoring
wsma profile listener http
 transport http
call-home
 contact-email-addr netops@example.net
 profile CiscoTAC-1
  active
  destination transport-method http
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 device-tracking
 authentication control-direction in
 speed nonegotiate
 no ip proxy-arp
 ip flow monitor NETFLOW_IN input
 switchport nonegotiate
 switchport protected
 no negotiation auto
 no ip route-cache
";
    let _ios = assert_zero_residual_and_lossless(Platform::CiscoIos, ios_raw);

    // 4. Cisco NX-OS: bare channel-group, Ring 2 stanzas, partial interface/line/vpc/vlan.
    let nxos_raw = r"
hostname nxos-ntb-50
ip as-path access-list AL_ONLY seq 10 permit ^65001_
fex 101
 pinning max-links 1
slot 1
 port 47-48 type fc
monitor session 1
 source interface Ethernet1/1 both
flow exporter EXP1
 description NetFlow Exporter
 destination 192.0.2.50
configure dual-stage
 sleep instance 1 60
vlan 10
 name APP
 fcoe vsan 2
vlan configuration 10
 ip igmp snooping querier 192.0.2.1
vpc domain 1
 peer-keepalive destination 192.0.2.2
 delay restore 150
line console
 exec-timeout 15
line vty
 exec-timeout 60
interface Ethernet1/1
 channel-group 100
 no lacp suspend-individual
 no buffer-boost
 fec off
 duplex full
 flowcontrol send on
 udld disable
 no lldp transmit
 no lldp receive
interface Vlan10
 ip address 192.0.2.1/24
 no autostate
 no ip passive-interface eigrp 1
 ip eigrp 1 bfd
 hsrp use-bia
";
    let nx = assert_zero_residual_and_lossless(Platform::CiscoNxos, nxos_raw);
    assert_eq!(
        nx.neutral.interfaces["Ethernet1/1"].bundle_id(),
        Some("port-channel100")
    );

    // 5. Aruba AOS-CX: interface ip dhcp partial stanza.
    let aoscx_raw = r"
hostname aoscx-ntb-50
interface 1/1/1
 no shutdown
 ip dhcp
";
    let _aoscx = assert_zero_residual_and_lossless(Platform::ArubaAoscx, aoscx_raw);

    // 6. Secret-token guard: secret-bearing lines must NEVER enter Ring 2 VendorExtension.
    let ios_secret_raw = "\
hostname ios-secret-guard
call-home
 contact-email-addr netops@example.net
 password SuperSecretCallHomeKey
";
    let lowered_ios_secret = lower_raw(Platform::CiscoIos, ios_secret_raw);
    assert!(
        !lowered_ios_secret.residual.is_empty(),
        "secret-bearing call-home stanza must stay in Ring 3 residual, never Ring 2"
    );
    assert!(
        lowered_ios_secret
            .vendor_ext
            .as_deref()
            .is_none_or(|ve| !ve.data().stanzas.contains_key("call-home"))
    );
}
