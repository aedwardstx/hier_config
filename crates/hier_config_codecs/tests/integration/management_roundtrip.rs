//! Lossless Ring 1b (`ManagementConfig`) & Ring 2 (`VendorExtension`) round-trip
//! integration tests across all 14 built-in `Platform` variants, plus
//! `LoweringMode::ForwardingOnly` zero-management-allocation verification.

use hier_config_codecs::{lower_tree, lower_tree_with_opts, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{LoweringOptions, RenderMode};

const ALL_14_CASES: &[(Platform, &str)] = &[
    (
        Platform::CiscoIos,
        "\
hostname ios-mgmt-1
ip domain-name corp.example
ip domain-list dc1.corp.example
clock timezone UTC 0 0
banner login ^C
Authorized access only
^C
ntp source Loopback0
ntp authentication-key 1 md5 SYNTHETIC_NTP_KEY_1
ntp server vrf MGMT 192.0.2.10 prefer key 1
ip name-server vrf MGMT 192.0.2.53
aaa group server tacacs+ TAC_CORP
 ip vrf forwarding MGMT
 source-interface Loopback0
 server 192.0.2.49 key SYNTHETIC_TAC_KEY
aaa authentication login default group TAC_CORP local
aaa authorization exec default group TAC_CORP local
aaa accounting exec default start-stop group TAC_CORP
username breakglass privilege 15 secret 9 SYNTHETIC_HASH_1
ip ssh version 2
ip ssh source-interface Loopback0
ip ssh time-out 60
line vty 0 4
 transport input ssh
 access-class MGMT_VTY_IN in vrf-also
 login authentication default
 exec-timeout 10 0
netconf-yang
restconf
logging buffered 65536
logging source-interface Loopback0
logging host vrf MGMT 192.0.2.514 transport udp port 514
snmp-server location DC1-Rack42
snmp-server contact noc@corp.example
snmp-server source-interface traps Loopback0
snmp-server view ISO_VIEW iso included
snmp-server group NOC_V3 v3 priv read ISO_VIEW access SNMP_IN
snmp-server user mon_user NOC_V3 v3 auth sha SYNTHETIC_AUTH_1 priv aes128 SYNTHETIC_PRIV_1 access SNMP_IN
snmp-server host 192.0.2.162 vrf MGMT version 3 mon_user
flow exporter NF_CORP
 destination 192.0.2.205 vrf MGMT
 transport udp 2055
 source Loopback0
 export-protocol ipfix
control-plane
 service-policy input COPP_POLICY
 ip access-group COPP_V4_IN in
service timestamps log datetime msec
sdm prefer routing
system mtu jumbo 9216
",
    ),
    (
        Platform::CiscoXr,
        "\
hostname xr-mgmt-1
domain name corp.example
domain list dc1.corp.example
clock timezone UTC 0
ntp server vrf MGMT 192.0.2.10 prefer
domain name-server vrf MGMT 192.0.2.53
ssh server v2
ssh server vrf MGMT ipv4 MGMT_SSH_IN
logging host vrf MGMT 192.0.2.514
snmp-server location DC1-Core
snmp-server contact noc@corp.example
snmp-server view ISO_VIEW 1.3.6.1 included
snmp-server group NOC_V3 v3 priv read ISO_VIEW
snmp-server user mon_user NOC_V3 v3 auth sha SYNTHETIC_AUTH_1 priv aes128 SYNTHETIC_PRIV_1
telemetry model-driven
 subscription BGP_SUB
  sample-interval 30000
  sensor-path openconfig-bgp:bgp/neighbors
  destination 192.0.2.99:57500
hw-module profile tcam format access-list ipv4
fpd auto-upgrade enable
",
    ),
    (
        Platform::CiscoNxos,
        "\
hostname nxos-mgmt-1
ip domain-name corp.example
ntp server 192.0.2.10 use-vrf management prefer
ip name-server vrf management 192.0.2.53
username breakglass role network-admin secret 5 SYNTHETIC_NXOS_HASH
ip ssh version 2
logging host vrf management 192.0.2.514
snmp-server location DC1-Spine
snmp-server contact noc@corp.example
snmp-server view ISO_VIEW iso included
snmp-server group NOC_V3 v3 priv read ISO_VIEW
snmp-server user mon_user NOC_V3 v3 auth sha SYNTHETIC_AUTH_1 priv aes128 SYNTHETIC_PRIV_1
feature bgp
feature nv overlay
system jumbomtu 9216
hardware access-list tcam region ing-racl 512
",
    ),
    (
        Platform::AristaEos,
        "\
hostname eos-mgmt-1
ip domain-name corp.example
clock timezone UTC
ntp server vrf MGMT 192.0.2.10 prefer
ip name-server vrf MGMT 192.0.2.53
username breakglass privilege 15 role network-admin secret sha512 SYNTHETIC_EOS_HASH
ip ssh version 2
management api gnmi
 port 6030
 vrf MGMT
logging host vrf MGMT 192.0.2.514
snmp-server location DC1-Leaf
snmp-server contact noc@corp.example
snmp-server view ISO_VIEW iso included
snmp-server group NOC_V3 v3 priv read ISO_VIEW
snmp-server user mon_user NOC_V3 v3 auth sha SYNTHETIC_AUTH_1 priv aes128 SYNTHETIC_PRIV_1
sflow destination 192.0.2.63 6343 vrf MGMT
sflow sample 4096
sflow source-interface Loopback0
service routing protocols model multi-agent
hardware tcam
 system profile vxlan-routing
daemon TerminAttr
 exec /usr/bin/TerminAttr -cvaddr=192.0.2.50:9910
 no shutdown
",
    ),
    (
        Platform::JuniperJunos,
        "\
set system host-name junos-mgmt-1
set system domain-name corp.example
set system time-zone UTC
set system login message \"Authorized access only\"
set system ntp server 192.0.2.10 prefer routing-instance mgmt_junos
set system name-server 192.0.2.53 routing-instance mgmt_junos
set system tacplus-server 192.0.2.49 secret \"SYNTHETIC_JUNOS_TAC\" routing-instance mgmt_junos
set system login user breakglass class super-user
set system login user breakglass authentication encrypted-password \"SYNTHETIC_JUNOS_HASH\"
set system services ssh protocol-version v2
set system services netconf ssh
set system services rest https port 443
set system syslog host 192.0.2.514 any info routing-instance mgmt_junos
set snmp location \"DC1-Edge\"
set snmp contact \"noc@corp.example\"
set snmp view ISO_VIEW oid .1 include
set snmp v3 usm local-engine user mon_user authentication-sha authentication-key \"SYNTHETIC_AUTH_1\"
set snmp v3 usm local-engine user mon_user privacy-aes128 privacy-key \"SYNTHETIC_PRIV_1\"
set snmp v3 vacm security-to-group security-model usm security-name mon_user group NOC_V3
set snmp v3 vacm access group NOC_V3 default-context-prefix security-model usm security-level privacy read-view ISO_VIEW
set protocols sflow collector 192.0.2.63 udp-port 6343
set chassis aggregated-devices ethernet device-count 16
",
    ),
    (
        Platform::ArubaAoscx,
        "\
hostname aoscx-mgmt-1
ip domain-name corp.example
ntp server vrf mgmt 192.0.2.10 prefer
ip name-server vrf mgmt 192.0.2.53
https-server vrf mgmt
logging host vrf mgmt 192.0.2.514
snmp-server location DC1-Access
snmp-server contact noc@corp.example
snmp-server community SYNTHETIC_COMM
sflow destination 192.0.2.63 6343 vrf mgmt
profile l3-agg
",
    ),
    (
        Platform::FortinetFortios,
        "\
config system global
  set hostname \"forti-mgmt-1\"
  set admintimeout 15
config system dns
  set domain \"corp.example\"
  set primary 192.0.2.53
config system ntp
  set ntpsync enable
  config ntpserver
    edit 1
      set server \"192.0.2.10\"
config system admin
  edit \"breakglass\"
    set accprofile \"super_admin\"
    set password SYNTHETIC_FORTI_HASH
config log syslogd setting
  set status enable
  set server \"192.0.2.514\"
  set port 514
config system snmp sysinfo
  set status enable
  set location \"DC1-FW\"
  set contact-info \"noc@corp.example\"
config system snmp user
  edit \"mon_user\"
    set auth-proto sha256
    set auth-pwd SYNTHETIC_AUTH_1
    set priv-proto aes256
    set priv-pwd SYNTHETIC_PRIV_1
config system netflow
  set collector-ip 192.0.2.205
  set collector-port 2055
",
    ),
    (
        Platform::Generic,
        "\
hostname generic-mgmt-1
ip domain-name corp.example
ntp server 192.0.2.10 prefer
ip name-server 192.0.2.53
ip ssh version 2
logging host 192.0.2.514
snmp-server location Lab-Rack1
snmp-server contact noc@corp.example
",
    ),
    (
        Platform::HpComware5,
        "\
sysname comware-mgmt-1
dns domain corp.example
dns server 192.0.2.53
ntp-service unicast-server 192.0.2.10
stelnet server enable
user-interface vty 0 4
 protocol inbound ssh
 acl 2000 inbound
 authentication-mode scheme
info-center loghost 192.0.2.514
snmp-agent sys-info location DC1-Comware
snmp-agent sys-info contact noc@corp.example
snmp-agent mib-view included ISO_VIEW iso
snmp-agent group v3 NOC_V3 privacy read-view ISO_VIEW
snmp-agent usm-user v3 mon_user NOC_V3 authentication-mode sha SYNTHETIC_AUTH_1 privacy-mode aes128 SYNTHETIC_PRIV_1
irf mac-address persistent timer
",
    ),
    (
        Platform::HpProcurve,
        "\
hostname \"procurve-mgmt-1\"
ip domain-name corp.example
ntp server 192.0.2.10
ip name-server 192.0.2.53
ip ssh version 2
logging host 192.0.2.514
snmp-server location DC1-ProCurve
snmp-server contact noc@corp.example
jumbo max-frame-size 9216
",
    ),
    (
        Platform::HuaweiVrp,
        "\
sysname huawei-mgmt-1
dns domain corp.example
dns server 192.0.2.53
clock timezone UTC add 00:00:00
ntp-service unicast-server 192.0.2.10 vpn-instance MGMT
hwtacacs-template TAC_CORP
 hwtacacs-server authentication 192.0.2.49
 hwtacacs-server shared-key SYNTHETIC_VRP_KEY
stelnet server enable
snetconf server enable
user-interface vty 0 4
 protocol inbound ssh
 acl 2000 inbound
 authentication-mode aaa
info-center loghost 192.0.2.514 vpn-instance MGMT
snmp-agent sys-info location DC1-VRP
snmp-agent sys-info contact noc@corp.example
snmp-agent mib-view included ISO_VIEW iso
snmp-agent group v3 NOC_V3 privacy read-view ISO_VIEW
snmp-agent usm-user v3 mon_user NOC_V3 authentication-mode sha SYNTHETIC_AUTH_1 privacy-mode aes128 SYNTHETIC_PRIV_1
sflow collector 1 ip 192.0.2.63 port 6343
cpu-defend policy COPP_VRP
",
    ),
    (
        Platform::NokiaSrl,
        "\
set system name host-name srl-mgmt-1
set / system clock timezone UTC
set / system banner login-banner \"Authorized access only\"
set / system dns search-list [ corp.example ]
set / system dns network-instance mgmt server-list [ 192.0.2.53 ]
set / system ntp network-instance mgmt server 192.0.2.10
set / system ssh-server mgmt network-instance mgmt admin-state enable
set / system gnmi-server network-instance mgmt admin-state enable port 57400 tls-profile MGMT_TLS
set / system logging network-instance mgmt remote-server 192.0.2.514 remote-port 514
set / system snmp location \"DC1-SRL\"
set / system snmp contact \"noc@corp.example\"
set / system sflow collector 1 collector-address 192.0.2.63 port 6343 network-instance mgmt
set / acl cpm-filter ipv4-filter CPM_V4_IN
set / platform resource-monitoring threshold 85
",
    ),
    (
        Platform::RuckusFastiron,
        "\
hostname fastiron-mgmt-1
ip domain-name corp.example
clock timezone UTC
ntp server 192.0.2.10
ip name-server 192.0.2.53
ip ssh version 2
logging host 192.0.2.514
snmp-server location DC1-ICX
snmp-server contact noc@corp.example
snmp-server community SYNTHETIC_COMM ro
system-max vlan 4095
",
    ),
    (
        Platform::Vyos,
        "\
set system host-name vyos-mgmt-1
set system domain-name 'corp.example'
set system time-zone 'UTC'
set system login banner pre-login 'Authorized access only'
set system ntp server 192.0.2.10 prefer
set system name-server 192.0.2.53
set system login user breakglass authentication encrypted-password 'SYNTHETIC_VYOS_HASH'
set service ssh vrf MGMT
set service https port 443
set system syslog host 192.0.2.514 facility all level info
set service snmp location 'DC1-VyOS'
set service snmp contact 'noc@corp.example'
set service snmp v3 view ISO_VIEW oid 1.3.6.1
set service snmp v3 group NOC_V3 view ISO_VIEW
set service snmp v3 user mon_user group NOC_V3
set service snmp v3 user mon_user auth encrypted-password 'SYNTHETIC_AUTH_1'
set service snmp v3 user mon_user privacy encrypted-password 'SYNTHETIC_PRIV_1'
set system sflow server 192.0.2.63 port 6343
set system sysctl parameter net.ipv4.ip_forward value 1
",
    ),
];

#[test]
fn all_14_platforms_zero_residual_management_and_vendor_ext_roundtrip() {
    assert_eq!(ALL_14_CASES.len(), 14);
    for &(platform, raw) in ALL_14_CASES {
        let tree = Tree::from_str(platform, raw).expect("parse management config");
        let lowered = lower_tree(&tree).expect("lower management config");

        assert!(
            lowered.residual.is_empty(),
            "expected zero residual for {platform:?}, got: {:?}",
            lowered
                .residual
                .tree
                .lines(lowered.residual.tree.root, false)
        );
        assert!(
            lowered.model.management.is_some(),
            "expected Ring 1b ManagementConfig populated for {platform:?}"
        );

        let rendered =
            render_tree(&lowered, platform, RenderMode::Strict).expect("render management config");
        let relowered = lower_tree(&rendered.tree).expect("re-lower rendered management config");
        assert_eq!(
            relowered.model.management, lowered.model.management,
            "Ring 1b ManagementConfig mismatch on round-trip for {platform:?}"
        );
        assert_eq!(
            relowered.model.vendor_ext, lowered.model.vendor_ext,
            "Ring 2 VendorExtension mismatch on round-trip for {platform:?}"
        );

        // Verify default JSON serialization redacts all synthetic secrets.
        let json = serde_json::to_string(&lowered.model).expect("serialize model");
        assert!(
            !json.contains("SYNTHETIC_"),
            "secret leaked in default JSON for {platform:?}: {json}"
        );
    }
}

#[test]
fn forwarding_only_mode_skips_ring1b_and_ring2_allocation() {
    let (_, ios_raw) = ALL_14_CASES[0];
    let tree = Tree::from_str(Platform::CiscoIos, ios_raw).expect("parse ios");
    let fwd = lower_tree_with_opts(&tree, LoweringOptions::forwarding_only())
        .expect("forwarding_only lower");
    assert!(
        fwd.model.management.is_none(),
        "ForwardingOnly must not allocate ManagementConfig"
    );
    assert!(
        fwd.model.vendor_ext.is_none(),
        "ForwardingOnly must not allocate VendorExtension"
    );
}
