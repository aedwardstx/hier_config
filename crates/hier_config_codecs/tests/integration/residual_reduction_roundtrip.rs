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
    let emitted = codec.emit(&lowered.model).expect("emit model");
    let re_lowered = lower_tree_model_only_ref(&emitted).expect("re-lower emitted");
    assert_eq!(
        re_lowered,
        lowered.model,
        "{platform:?}: lower(emit(model)) != model\n--- emitted ---\n{}",
        tree_lines(&emitted).join("\n")
    );

    // 2. Strict same-vendor round-trip + empty remediation diff.
    let rendered = render_tree(&lowered, platform, RenderMode::Strict).expect("render strict");
    assert!(rendered.dropped_residual.is_none());
    let round_tripped = lower_tree(&rendered.tree).expect("re-lower strict render");
    assert_eq!(round_tripped.model, lowered.model);
    assert!(round_tripped.residual.is_empty());

    // 3. Idempotent second emit + empty remediation diff between first & second emit.
    let second_emit = codec.emit(&re_lowered).expect("second emit");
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
    let nac = lowered.model.interfaces["1"]
        .nac_policy
        .as_ref()
        .expect("NAC policy on port 1");
    assert_eq!(nac.supplicant_timeout_secs, Some(15));
    assert_eq!(nac.client_limit, Some(4));
    assert_eq!(nac.logoff_period_secs, Some(300));
    assert_eq!(nac.addr_limit, Some(4));
    assert_eq!(
        lowered.model.nac_user_roles["EMPLOYEE"].cached_reauth_period_secs,
        Some(86400)
    );
    assert_eq!(
        lowered.model.interfaces["1"]
            .services
            .as_deref()
            .and_then(|s| s.poe_enabled),
        Some(false)
    );
    assert!(
        lowered.model.interfaces["1"]
            .stp
            .is_some_and(|s| s.bpdu_filter)
    );
    let stp = lowered.model.stp.as_ref().expect("STP config");
    assert_eq!(stp.vlan_priorities.get(&10), Some(&16_384));
    assert_eq!(stp.bpdu_protection_timeout_secs, Some(60));
    let ext = lowered
        .model
        .vendor_ext
        .as_deref()
        .expect("ProCurve vendor_ext");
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
    let gi1 = &lowered.model.interfaces["GigabitEthernet1/0/1"];
    let nac = gi1.nac_policy.as_ref().expect("NAC policy");
    assert_eq!(nac.host_mode.as_deref(), Some("multi-auth"));
    assert_eq!(nac.auth_order, vec!["mab", "dot1x"]);
    assert!(nac.reauth_server);
    assert!(gi1.stp.is_some_and(|s| s.portfast_trunk));
    let svc = gi1.services.as_deref().expect("services");
    assert_eq!(svc.voice_vlan, Some(20));
    assert_eq!(svc.udld_mode.as_deref(), Some("aggressive"));
    assert_eq!(svc.ip_redirects, Some(false));
    assert_eq!(svc.service_policy_in.as_deref(), Some("QOS_IN"));
    assert_eq!(svc.service_policy_out.as_deref(), Some("QOS_OUT"));
    let vlan10_svc = lowered.model.interfaces["Vlan10"]
        .services
        .as_deref()
        .expect("Vlan10 services");
    assert_eq!(vlan10_svc.dhcp_helpers.len(), 1);
    let cm = &lowered.model.qos_class_maps["VOICE_SIGNALING"];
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
    let eth1 = lowered.model.interfaces["Ethernet1"]
        .services
        .as_deref()
        .expect("Eth1 services");
    assert_eq!(eth1.sflow_enabled, Some(true));
    assert_eq!(eth1.speed.as_deref(), Some("forced 10000full"));
    assert_eq!(eth1.lacp_fallback_mode.as_deref(), Some("individual"));
    assert_eq!(eth1.lacp_fallback_timeout, Some(90));
    assert_eq!(
        eth1.storm_control.get("broadcast").map(String::as_str),
        Some("10")
    );
    let vlan10 = lowered.model.interfaces["Vlan10"]
        .services
        .as_deref()
        .expect("Vlan10 services");
    assert_eq!(vlan10.dhcp_helpers.len(), 1);
    assert_eq!(
        vlan10.dhcp_helpers[0].source_interface.as_deref(),
        Some("Loopback0")
    );
    assert!(
        lowered
            .model
            .multicast
            .as_deref()
            .is_some_and(|m| m.interfaces.contains_key("Vlan10"))
    );
    assert_eq!(vlan10.pim_local_interface.as_deref(), Some("Loopback0"));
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
    let eth = lowered.model.interfaces["Ethernet1/1"]
        .services
        .as_deref()
        .expect("Eth1/1 services");
    assert_eq!(eth.speed.as_deref(), Some("10000"));
    assert_eq!(
        eth.extra_kv.get("fex associate").map(String::as_str),
        Some("101")
    );
    let vlan = lowered.model.interfaces["Vlan10"]
        .services
        .as_deref()
        .expect("Vlan10 services");
    assert_eq!(vlan.dhcp_helpers.len(), 1);
    assert_eq!(vlan.ip_redirects, Some(false));
    assert_eq!(vlan.ipv6_redirects, Some(false));
    assert!(
        lowered
            .model
            .multicast
            .as_deref()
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
            .model
            .stp
            .as_ref()
            .and_then(|s| s.vlan_hello_times.get(&10)),
        Some(&2)
    );
    let vlan10 = lowered.model.interfaces["vlan 10"]
        .services
        .as_deref()
        .expect("vlan 10 services");
    assert_eq!(vlan10.dhcp_helpers.len(), 1);
    assert!(vlan10.pim_sparse_mode);
    assert!(vlan10.igmp_enabled);
    assert_eq!(
        vlan10.active_gateway_ip,
        Some("192.0.2.254".parse().expect("v4"))
    );
    assert_eq!(
        vlan10.active_gateway_mac.as_deref(),
        Some("00:00:5e:00:53:01")
    );
    let lag10 = lowered.model.interfaces["lag 10"]
        .services
        .as_deref()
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
    let gi = lowered.model.interfaces["GigabitEthernet0/0/0/0"]
        .services
        .as_deref()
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
    if let Some(ext) = lowered.model.vendor_ext.as_deref() {
        let json = serde_json::to_string(ext).expect("serialize vendor_ext");
        assert!(
            !json.contains("FAKE_SECRET_DO_NOT_LEAK"),
            "secret leaked into VendorExtension: {json}"
        );
    }
}
