//! Bidirectional reversibility invariant tests across all 14 built-in
//! `Platform` codecs.
//!
//! Enforces three core invariants on rich representative vendor configurations:
//! 1. **Model-only reversibility (`lower(emit(model)) == model`)**: every field
//!    that enters `NeutralConfig` must survive `emit()` -> `lower()` without
//!    silent loss or mutation.
//! 2. **Full lossless same-vendor round-trip (`render_tree(Strict)`)**: lowering
//!    with residuals, rendering back under `RenderMode::Strict`, and re-lowering
//!    preserves both `model` and `residual` identically.
//! 3. **Idempotent second emit**: `emit(lower(emit(model)))` produces the exact
//!    same lines as `emit(model)`.

use hier_config_codecs::{codec_for_platform, lower_tree, lower_tree_model_only_ref, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{NeutralDeviceConfig, RenderMode, ResidualConfig};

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

#[allow(clippy::too_many_lines)]
const fn rich_sample_config(platform: Platform) -> &'static str {
    match platform {
        Platform::CiscoIos => {
            "\
hostname ios-reversibility-1
vrf definition TENANT
 description Customer VRF
 rd 65001:100
vlan 10
 name USERS
vlan 20
 name SERVERS
spanning-tree mode rapid-pvst
spanning-tree priority 8192
spanning-tree vlan 10 priority 4096
object-group network INTERNAL_NETS
 host 192.0.2.10
 198.51.100.0 255.255.255.0
object-group service WEB_SVC
 tcp eq www
 tcp eq https
ip access-list extended EDGE_IN
 10 permit object-group WEB_SVC object-group INTERNAL_NETS any
 20 permit tcp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443 log
 30 deny ip any any log
ip access-list extended NAT_MATCH
 10 permit ip 192.0.2.0 0.0.0.255 any
ipv6 access-list EDGE_IN_V6
 10 permit tcp host 2001:db8::1 any eq 443
 20 deny ipv6 any any log
ip prefix-list CUST_NETS seq 10 permit 10.10.0.0/16 ge 24 le 24
ip prefix-list CUST_NETS seq 20 deny 0.0.0.0/0 le 32
ip community-list standard GOLD permit 65001:100
ip as-path access-list FROM_65002 permit _65002_
route-map IN_POLICY permit 10
 match ip address prefix-list CUST_NETS
 match community GOLD
 match as-path FROM_65002
 set local-preference 250
 set metric 50
 set ip next-hop 10.0.12.2
 set as-path prepend 65001 65001
 set community 65001:999 additive
route-map OUT_POLICY permit 10
 set community 65001:200
route-map OUT_POLICY deny 20
zone security INSIDE
zone security OUTSIDE
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0
 ip router isis CORE
 isis passive
interface Port-channel1
 description Core LAG
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20
 spanning-tree guard root
interface GigabitEthernet0/1
 description WAN Uplink
 mtu 9000
 vrf forwarding TENANT
 ip address 192.0.2.1 255.255.255.252
 ipv6 address 2001:db8:1::1/64
 ip access-group EDGE_IN in
 ipv6 traffic-filter EDGE_IN_V6 in
 standby 10 ip 192.0.2.3
 standby 10 priority 120
 standby 10 preempt
 zone-member security OUTSIDE
interface GigabitEthernet0/2
 description Core OSPF/ISIS Link
 ip address 10.0.12.1 255.255.255.252
 ip ospf cost 25
 ip ospf network point-to-point
 ip router isis CORE
 isis circuit-type level-1
 isis metric 20
 isis network point-to-point
 zone-member security INSIDE
interface GigabitEthernet0/3
 description Access Port
 switchport mode access
 switchport access vlan 10
 channel-group 1 mode active
 spanning-tree portfast
 spanning-tree bpduguard enable
interface GigabitEthernet0/4
 description Disabled Port
 shutdown
router ospf 1
 router-id 10.255.0.1
 passive-interface default
 no passive-interface GigabitEthernet0/2
 network 10.0.12.0 0.0.0.3 area 0.0.0.0
 area 1 stub
 redistribute connected
 redistribute static
router isis CORE
 net 49.0001.1921.6800.1001.00
 is-type level-1-2
 passive-interface Loopback0
 redistribute connected
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 description Upstream
 neighbor 10.0.12.2 update-source Loopback0
 neighbor 10.0.12.2 ebgp-multihop 2
 neighbor 10.0.12.2 route-map IN_POLICY in
 neighbor 10.0.12.2 route-map OUT_POLICY out
 neighbor 10.0.12.2 next-hop-self
 network 10.255.0.1/32
 redistribute connected route-map OUT_POLICY
 redistribute static
 address-family ipv4 vrf TENANT
  neighbor 192.0.2.2 remote-as 65100
ip nat pool PUB_POOL 203.0.113.10 203.0.113.20 netmask 255.255.255.0
ip nat inside source static 192.0.2.10 203.0.113.10
ip nat inside source list NAT_MATCH pool PUB_POOL overload
ip route 0.0.0.0 0.0.0.0 10.0.12.2
ip route vrf TENANT 203.0.113.0 255.255.255.0 192.0.2.2
ipv6 route 2001:db8:20::/48 2001:db8:1::2
ntp server 10.0.0.1
lldp timer 30
"
        }
        Platform::AristaEos => {
            "\
hostname eos-reversibility-1
vlan 10
 name USERS
vlan 20
 name SERVERS
spanning-tree mode mst
spanning-tree priority 4096
spanning-tree vlan 10 priority 4096
vrf instance TENANT
 description Customer VRF
 rd 65001:100
ip access-list EDGE_IN
 10 permit tcp 192.0.2.0/24 198.51.100.0/24 eq 443 log
 20 deny ip any any log
ipv6 access-list EDGE_IN_V6
 10 permit tcp host 2001:db8::1 any eq 443
 20 deny ipv6 any any log
ip prefix-list CUST_NETS seq 10 permit 10.10.0.0/16 ge 24 le 24
ip prefix-list CUST_NETS seq 20 deny 0.0.0.0/0 le 32
ip community-list GOLD permit 65001:100
ip as-path access-list FROM_65002 permit _65002_ any
route-map IN_POLICY permit 10
 match ip address prefix-list CUST_NETS
 match community GOLD
 match as-path FROM_65002
 set local-preference 250
 set metric 50
 set ip next-hop 10.0.12.2
 set as-path prepend 65001 65001
 set community 65001:999 additive
route-map OUT_POLICY permit 10
 set community 65001:200
route-map OUT_POLICY deny 20
interface Loopback0
 ip address 10.255.0.1/32
 ip ospf area 0.0.0.0
 isis enable CORE
 isis passive
interface Port-Channel1
 description Core LAG
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20
 spanning-tree guard root
interface Ethernet1
 description WAN Uplink
 mtu 9000
 no switchport
 vrf TENANT
 ip address 192.0.2.1/30
 ipv6 address 2001:db8:1::1/64
 ip access-group EDGE_IN in
 ipv6 access-group EDGE_IN_V6 in
 vrrp 10 ipv4 192.0.2.3
 vrrp 10 priority-level 120
interface Ethernet2
 description Core OSPF/ISIS Link
 no switchport
 ip address 10.0.12.1/30
 ip ospf cost 25
 ip ospf network point-to-point
 isis enable CORE
 isis circuit-type level-1
 isis metric 20
 isis network point-to-point
interface Ethernet3
 description Access Port
 switchport mode access
 switchport access vlan 10
 channel-group 1 mode active
 spanning-tree portfast
 spanning-tree bpduguard enable
interface Ethernet4
 description Disabled Port
 shutdown
ip routing vrf TENANT
router ospf 1
 router-id 10.255.0.1
 passive-interface default
 no passive-interface Ethernet2
 network 10.0.12.0/30 area 0.0.0.0
 area 1 stub
 redistribute connected
 redistribute static
router isis CORE
 net 49.0001.1921.6800.1001.00
 is-type level-1-2
 redistribute connected
router bgp 65001
 router-id 10.255.0.1
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 description Upstream
 neighbor 10.0.12.2 update-source Loopback0
 neighbor 10.0.12.2 ebgp-multihop 2
 neighbor 10.0.12.2 route-map IN_POLICY in
 neighbor 10.0.12.2 route-map OUT_POLICY out
 neighbor 10.0.12.2 next-hop-self
 network 10.255.0.1/32
 redistribute connected route-map OUT_POLICY
 redistribute static
 vrf TENANT
  neighbor 192.0.2.2 remote-as 65100
ip route 0.0.0.0/0 10.0.12.2
ip route vrf TENANT 203.0.113.0/24 192.0.2.2
ipv6 route 2001:db8:20::/48 2001:db8:1::2
ntp server 10.0.0.1
lldp timer 30
"
        }
        Platform::JuniperJunos => {
            "\
set system host-name junos-reversibility-1
set system ntp server 10.0.0.1
set protocols lldp advertisement-interval 30
set interfaces lo0 unit 0 family inet address 10.255.0.1/32
set interfaces ge-0/0/0 description \"WAN Uplink\"
set interfaces ge-0/0/0 mtu 9000
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64
set interfaces ge-0/0/0 unit 0 family inet filter input EDGE_IN
set interfaces ge-0/0/0 unit 0 family inet6 filter input EDGE_IN_V6
set interfaces ge-0/0/1 description \"Core Routing\"
set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/2 description \"Access Port\"
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members 10
set interfaces ge-0/0/3 description \"Disabled Port\"
set interfaces ge-0/0/3 unit 0 disable
set vlans USERS vlan-id 10
set vlans SERVERS vlan-id 20
set routing-options router-id 10.255.0.1
set routing-options autonomous-system 65001
set routing-options static route 0.0.0.0/0 next-hop 10.0.12.2
set routing-options rib inet6.0 static route 2001:db8:20::/48 next-hop 2001:db8:1::2
set routing-instances TENANT instance-type virtual-router
set routing-instances TENANT description \"Customer VRF\"
set routing-instances TENANT route-distinguisher 65001:100
set routing-instances TENANT interface ge-0/0/0.0
set routing-instances TENANT routing-options static route 203.0.113.0/24 next-hop 192.0.2.2
set policy-options prefix-list CUST_NETS 10.10.0.0/16
set policy-options community GOLD members 65001:100
set policy-options policy-statement IN_POLICY term t1 from prefix-list CUST_NETS
set policy-options policy-statement IN_POLICY term t1 from community GOLD
set policy-options policy-statement IN_POLICY term t1 then local-preference 250
set policy-options policy-statement IN_POLICY term t1 then metric 50
set policy-options policy-statement IN_POLICY term t1 then accept
set policy-options policy-statement OUT_POLICY term t1 then accept
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 metric 25
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p
set protocols ospf area 0.0.0.0 interface lo0.0 passive
set protocols isis interface lo0.0 passive
set protocols isis interface ge-0/0/1.0 point-to-point
set protocols isis interface ge-0/0/1.0 level 1 metric 20
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 10.0.12.2 description Upstream
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
set protocols bgp group EBGP neighbor 10.0.12.2 import IN_POLICY
set protocols bgp group EBGP neighbor 10.0.12.2 export OUT_POLICY
set protocols rstp bridge-priority 8k
set protocols rstp interface ge-0/0/2 edge
set firewall family inet filter EDGE_IN term t1 from protocol tcp
set firewall family inet filter EDGE_IN term t1 from source-address 192.0.2.0/24
set firewall family inet filter EDGE_IN term t1 from destination-address 198.51.100.0/24
set firewall family inet filter EDGE_IN term t1 from destination-port 443
set firewall family inet filter EDGE_IN term t1 then accept
set firewall family inet filter EDGE_IN term t1 then log
set firewall family inet filter EDGE_IN term t2 then discard
set firewall family inet6 filter EDGE_IN_V6 term t1 from next-header tcp
set firewall family inet6 filter EDGE_IN_V6 term t1 from source-address 2001:db8::1/128
set firewall family inet6 filter EDGE_IN_V6 term t1 from destination-port 443
set firewall family inet6 filter EDGE_IN_V6 term t1 then accept
set firewall family inet6 filter EDGE_IN_V6 term t2 then discard
"
        }
        Platform::CiscoNxos => {
            "\
hostname nxos-reversibility-1
feature bgp
vlan 10
 name USERS
vlan 20
 name SERVERS
spanning-tree mode pvst
spanning-tree vlan 10 priority 4096
vrf context TENANT
 description Customer VRF
 rd 65001:100
 ip route 203.0.113.0/24 192.0.2.2
 ipv6 route 2001:db8:20::/48 2001:db8:1::2
ip access-list EDGE_IN
 10 permit tcp 192.0.2.0/24 198.51.100.0/24 eq 443 log
 20 deny ip any any log
ipv6 access-list EDGE_IN_V6
 10 permit tcp host 2001:db8::1 any eq 443
 20 deny ipv6 any any log
ip prefix-list CUST_NETS seq 10 permit 10.10.0.0/16 ge 24 le 24
ip community-list standard GOLD seq 10 permit 65001:100
route-map IN_POLICY permit 10
 match ip address prefix-list CUST_NETS
 set local-preference 250
 set metric 50
 set origin igp
 set tag 44
interface loopback0
 ip address 10.255.0.1/32
 ip router ospf 1 area 0.0.0.0
interface port-channel1
 description Core LAG
 switchport
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20
interface Ethernet1/1
 description WAN Uplink
 mtu 9000
 no switchport
 vrf member TENANT
 ip address 192.0.2.1/30
 ipv6 address 2001:db8:1::1/64
 ip access-group EDGE_IN in
 ipv6 traffic-filter EDGE_IN_V6 in
 no shutdown
interface Ethernet1/2
 description Core OSPF
 no switchport
 ip address 10.0.12.1/30
 ip router ospf 1 area 0.0.0.0
 ip ospf cost 25
 ip ospf network point-to-point
 no shutdown
interface Ethernet1/3
 description Access Port
 switchport
 switchport mode access
 switchport access vlan 10
 channel-group 1 mode active
 spanning-tree port type edge
 spanning-tree bpduguard enable
 no shutdown
interface Ethernet1/4
 description Disabled Port
 shutdown
router ospf 1
 router-id 10.255.0.1
 passive-interface default
router bgp 65001
 router-id 10.255.0.1
 neighbor 10.0.12.2
  remote-as 65002
  description Upstream
  update-source loopback0
  address-family ipv4 unicast
   route-map IN_POLICY in
ip route 0.0.0.0/0 10.0.12.2
ntp server 10.0.0.1 use-vrf default
lldp timer 30
"
        }
        Platform::CiscoXr => {
            "\
hostname xr-reversibility-1
vrf TENANT
 description Customer VRF
ipv4 access-list EDGE_IN
 10 permit tcp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443 log
 20 deny ipv4 any any log
ipv6 access-list EDGE_IN_V6
 10 permit tcp host 2001:db8::1 any eq 443
 20 deny ipv6 any any log
prefix-set CUST_NETS
 10.10.0.0/16 ge 24 le 24
end-set
route-policy IN_POLICY
 if destination in CUST_NETS then
  set local-preference 250
  set med 50
  pass
 else
  drop
 endif
end-policy
interface Loopback0
 ipv4 address 10.255.0.1 255.255.255.255
interface GigabitEthernet0/0/0/0
 description WAN Uplink
 mtu 9000
 vrf TENANT
 ipv4 address 192.0.2.1 255.255.255.252
 ipv6 address 2001:db8:1::1/64
 ipv4 access-group EDGE_IN ingress
 ipv6 access-group EDGE_IN_V6 ingress
interface GigabitEthernet0/0/0/1
 description Disabled Port
 shutdown
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.0.12.2
  remote-as 65002
  description Upstream
  update-source Loopback0
  address-family ipv4 unicast
   route-policy IN_POLICY in
router static
 address-family ipv4 unicast
  0.0.0.0/0 10.0.12.2
 address-family ipv6 unicast
  2001:db8:20::/48 2001:db8:1::2
 vrf TENANT
  address-family ipv4 unicast
   203.0.113.0/24 192.0.2.2
ntp
 server 10.0.0.1
"
        }
        Platform::FortinetFortios => {
            "\
config system global
  set hostname \"fortios-reversibility-1\"
config system interface
  edit \"wan1\"
    set vdom \"root\"
    set ip 192.0.2.1 255.255.255.252
    set description \"WAN Uplink\"
    set mtu-override enable
    set mtu 1500
    set allowaccess ping https ssh
  next
  edit \"lan1\"
    set vdom \"root\"
    set ip 10.10.0.1 255.255.255.0
    set description \"LAN\"
  next
  edit \"port3\"
    set status down
    set description \"Disabled Port\"
  next
config system zone
  edit \"TRUST\"
    set interface \"lan1\"
  next
  edit \"UNTRUST\"
    set interface \"wan1\"
  next
config router static
  edit 1
    set dst 0.0.0.0 0.0.0.0
    set gateway 192.0.2.2
    set device \"wan1\"
  next
config router static6
  edit 1
    set dst 2001:db8:20::/48
    set gateway 2001:db8:1::2
    set device \"wan1\"
  next
config firewall policy
  edit 1
    set name \"ALLOW_WEB\"
    set srcintf \"TRUST\"
    set dstintf \"UNTRUST\"
    set srcaddr \"all\"
    set dstaddr \"all\"
    set action accept
    set service \"HTTPS\"
    set logtraffic all
  next
config system ntp
  set ntpsync enable
"
        }
        Platform::ArubaAoscx => {
            "\
hostname aoscx-reversibility-1
vlan 10
 name USERS
vlan 20
 name SERVERS
spanning-tree
spanning-tree priority 4096
spanning-tree vlan 10 priority 4096
vsx
 inter-switch-link lag 1
 keepalive peer 192.0.2.2
interface lag 1
 description VSX ISL
 no routing
 vlan trunk native 10
 vlan trunk allowed 10,20
interface 1/1/1
 description WAN Uplink
 mtu 9000
 ip address 192.0.2.1/30
 ipv6 address 2001:db8:1::1/64
interface 1/1/2
 description Access Port
 no routing
 vlan access 10
 spanning-tree port-type admin-edge
 spanning-tree bpdu-guard
interface 1/1/3
 description LAG Member
 no routing
 lag 1
interface 1/1/4
 description Disabled Port
 shutdown
ntp server 10.0.0.1
"
        }
        Platform::HpProcurve => {
            "\
hostname \"procurve-reversibility-1\"
ip routing
spanning-tree
spanning-tree priority 2
vlan 10
 name \"USERS\"
 untagged 1
 tagged 2
 ip address 192.0.2.1 255.255.255.0
vlan 20
 name \"SERVERS\"
 tagged 2
interface 1
 name \"Access Port\"
interface 2
 name \"Trunk Port\"
interface 3
 name \"Disabled Port\"
 disable
ip route 0.0.0.0 0.0.0.0 192.0.2.254
router ospf
 router-id 10.255.0.1
 area 0.0.0.0
sntp server 10.0.0.1
"
        }
        Platform::Vyos => {
            "\
set system host-name vyos-reversibility-1
set system ntp server 10.0.0.1
set system conntrack table-size 262144
set vrf name TENANT description \"Customer VRF\"
set vrf name TENANT protocols static route 203.0.113.0/24 next-hop 192.0.2.2
set interfaces loopback lo address 10.255.0.1/32
set interfaces ethernet eth0 description \"WAN Uplink\"
set interfaces ethernet eth0 mtu 9000
set interfaces ethernet eth0 vrf TENANT
set interfaces ethernet eth0 address 192.0.2.1/30
set interfaces ethernet eth0 address 2001:db8:1::1/64
set interfaces ethernet eth0 firewall in name EDGE_IN
set interfaces ethernet eth0 firewall in ipv6-name EDGE_IN_V6
set interfaces ethernet eth1 description \"Disabled Port\"
set interfaces ethernet eth1 disable
set protocols static route 0.0.0.0/0 next-hop 10.0.12.2
set protocols static route6 2001:db8:20::/48 next-hop 2001:db8:1::2
set firewall name EDGE_IN rule 10 action accept
set firewall name EDGE_IN rule 10 protocol tcp
set firewall name EDGE_IN rule 10 source address 192.0.2.0/24
set firewall name EDGE_IN rule 10 destination address 198.51.100.0/24
set firewall name EDGE_IN rule 10 destination port 443
set firewall name EDGE_IN rule 10 log enable
set firewall name EDGE_IN rule 20 action drop
set firewall ipv6-name EDGE_IN_V6 rule 10 action accept
set firewall ipv6-name EDGE_IN_V6 rule 10 protocol tcp
set firewall ipv6-name EDGE_IN_V6 rule 10 source address 2001:db8::1/128
set firewall ipv6-name EDGE_IN_V6 rule 10 destination port 443
set firewall ipv6-name EDGE_IN_V6 rule 20 action drop
"
        }
        Platform::NokiaSrl => {
            "\
set system name host-name srl-reversibility-1
set system ntp admin-state enable
set interface ethernet-1/1 description Uplink
set interface ethernet-1/1 subinterface 0 ipv4 address 192.0.2.1/30
set interface ethernet-1/1 subinterface 0 ipv6 address 2001:db8:1::1/64
set interface ethernet-1/2 admin-state disable
set interface ethernet-1/2 subinterface 0 description Down-Sub
set interface ethernet-1/2 subinterface 0 admin-state disable
"
        }
        Platform::HpComware5 => {
            "\
sysname comware-reversibility-1
interface GigabitEthernet1/0/1
 description Uplink
 mtu 1500
 ip address 192.0.2.1 255.255.255.252
 port link-mode route
interface GigabitEthernet1/0/2
 description Disabled Port
 shutdown
ntp-service unicast-server 10.0.0.1
lldp global enable
"
        }
        Platform::HuaweiVrp => {
            "\
sysname huawei-reversibility-1
interface GigabitEthernet0/0/0
 description Uplink
 mtu 1500
 ip address 192.0.2.1 255.255.255.252
 port link-type trunk
interface GigabitEthernet0/0/1
 description Disabled Port
 shutdown
ntp-service unicast-server 10.0.0.1
lldp enable
"
        }
        Platform::RuckusFastiron => {
            "\
hostname fastiron-reversibility-1
interface ethernet 1/1/1
 port-name Uplink
 ip address 192.0.2.1 255.255.255.252
 speed-duplex 1000-full-master
interface ethernet 1/1/2
 port-name Disabled Port
 disable
ntp
 server 10.0.0.1
"
        }
        Platform::Generic => {
            "\
hostname generic-reversibility-1
interface eth0
 description Uplink
 mtu 1500
 ip address 192.0.2.1/30
 ipv6 address 2001:db8:1::1/64
 custom-knob enabled
interface eth1
 description Disabled Port
 shutdown
ntp server 10.0.0.1
"
        }
    }
}

fn assert_reversibility_invariants(platform: Platform, raw: &str) {
    let codec = codec_for_platform(platform).expect("codec registered");
    assert_eq!(codec.platform(), platform);

    let source_tree = Tree::from_str(platform, raw).expect("parse vendor config");

    // -------------------------------------------------------------------------
    // Invariant 1: Model-only reversibility — lower(emit(model)) == model
    // -------------------------------------------------------------------------
    let model = lower_tree_model_only_ref(&source_tree).expect("lower model only");
    assert!(
        model.neutral.system.hostname.is_some(),
        "expected hostname lowered for {platform:?}"
    );
    assert!(
        !model.neutral.interfaces.is_empty(),
        "expected interfaces lowered for {platform:?}"
    );

    let emitted = codec
        .emit(&model.neutral, model.vendor_ext.as_deref())
        .expect("emit model");
    let relowered_model = lower_tree_model_only_ref(&emitted).expect("re-lower emitted model tree");

    assert_eq!(
        relowered_model,
        model,
        "Model-only reversibility invariant violated for {platform:?}: lower(emit(model)) != model\n\
         --- emitted lines ---\n{}",
        emitted.lines(emitted.root, false).join("\n")
    );

    // Also verify render_tree with empty residual matches codec.emit() reversibility.
    let model_only_device = NeutralDeviceConfig {
        neutral: model.neutral.clone(),
        vendor_ext: model.vendor_ext.clone(),
        residual: ResidualConfig::empty_for_platform(platform),
        provenance: None,
    };
    let rendered_model_only = render_tree(&model_only_device, platform, RenderMode::Strict)
        .expect("render model-only device strict");
    let relowered_via_render = lower_tree_model_only_ref(&rendered_model_only.tree)
        .expect("re-lower rendered model-only tree");
    assert_eq!(
        relowered_via_render, model,
        "render_tree(empty residual) reversibility mismatch for {platform:?}"
    );

    // -------------------------------------------------------------------------
    // Invariant 2: Full lossless same-vendor round-trip (render_tree Strict)
    // -------------------------------------------------------------------------
    let lowered_full = lower_tree(&source_tree).expect("full lower_tree");
    assert_eq!(
        lowered_full.neutral, model.neutral,
        "lower_tree().neutral diverged from lower_tree_model_only_ref() for {platform:?}"
    );
    assert!(
        !lowered_full.residual.is_empty(),
        "rich sample config for {platform:?} should include at least one residual command"
    );

    let rendered_full = render_tree(&lowered_full, platform, RenderMode::Strict)
        .expect("full same-vendor Strict render");
    assert!(
        rendered_full.dropped_residual.is_none(),
        "Strict same-vendor render must not drop residuals for {platform:?}"
    );

    let relowered_full =
        lower_tree(&rendered_full.tree).expect("re-lower full Strict rendered tree");
    assert_eq!(
        relowered_full.neutral,
        lowered_full.neutral,
        "Full lossless round-trip model mismatch for {platform:?}\n\
         --- rendered lines ---\n{}",
        rendered_full
            .tree
            .lines(rendered_full.tree.root, false)
            .join("\n")
    );
    assert_eq!(
        relowered_full.residual,
        lowered_full.residual,
        "Full lossless round-trip residual mismatch for {platform:?}\n\
         --- original residual ---\n{}\n--- relowered residual ---\n{}",
        lowered_full
            .residual
            .tree
            .lines(lowered_full.residual.tree.root, false)
            .join("\n"),
        relowered_full
            .residual
            .tree
            .lines(relowered_full.residual.tree.root, false)
            .join("\n"),
    );

    // -------------------------------------------------------------------------
    // Invariant 3: Idempotent second emit — emit(lower(emit(model))) == emit(model)
    // -------------------------------------------------------------------------
    let emitted_second = codec
        .emit(
            &relowered_model.neutral,
            relowered_model.vendor_ext.as_deref(),
        )
        .expect("second emit");
    let first_lines = emitted.lines(emitted.root, false);
    let second_lines = emitted_second.lines(emitted_second.root, false);
    assert_eq!(
        second_lines,
        first_lines,
        "Idempotent second emit violated for {platform:?}\n\
         --- first emit ---\n{}\n--- second emit ---\n{}",
        first_lines.join("\n"),
        second_lines.join("\n"),
    );
}

#[test]
fn all_14_platforms_reversibility_invariants() {
    assert_eq!(ALL_PLATFORMS.len(), 14);
    for platform in ALL_PLATFORMS {
        assert_reversibility_invariants(platform, rich_sample_config(platform));
    }
}

#[test]
fn reversibility_arista_eos() {
    assert_reversibility_invariants(Platform::AristaEos, rich_sample_config(Platform::AristaEos));
}

#[test]
fn reversibility_aruba_aoscx() {
    assert_reversibility_invariants(
        Platform::ArubaAoscx,
        rich_sample_config(Platform::ArubaAoscx),
    );
}

#[test]
fn reversibility_cisco_ios() {
    assert_reversibility_invariants(Platform::CiscoIos, rich_sample_config(Platform::CiscoIos));
}

#[test]
fn reversibility_cisco_nxos() {
    assert_reversibility_invariants(Platform::CiscoNxos, rich_sample_config(Platform::CiscoNxos));
}

#[test]
fn reversibility_cisco_xr() {
    assert_reversibility_invariants(Platform::CiscoXr, rich_sample_config(Platform::CiscoXr));
}

#[test]
fn reversibility_fortinet_fortios() {
    assert_reversibility_invariants(
        Platform::FortinetFortios,
        rich_sample_config(Platform::FortinetFortios),
    );
}

#[test]
fn reversibility_generic() {
    assert_reversibility_invariants(Platform::Generic, rich_sample_config(Platform::Generic));
}

#[test]
fn reversibility_hp_comware5() {
    assert_reversibility_invariants(
        Platform::HpComware5,
        rich_sample_config(Platform::HpComware5),
    );
}

#[test]
fn reversibility_hp_procurve() {
    assert_reversibility_invariants(
        Platform::HpProcurve,
        rich_sample_config(Platform::HpProcurve),
    );
}

#[test]
fn reversibility_huawei_vrp() {
    assert_reversibility_invariants(Platform::HuaweiVrp, rich_sample_config(Platform::HuaweiVrp));
}

#[test]
fn reversibility_juniper_junos() {
    assert_reversibility_invariants(
        Platform::JuniperJunos,
        rich_sample_config(Platform::JuniperJunos),
    );
}

#[test]
fn reversibility_nokia_srl() {
    assert_reversibility_invariants(Platform::NokiaSrl, rich_sample_config(Platform::NokiaSrl));
}

#[test]
fn reversibility_ruckus_fastiron() {
    assert_reversibility_invariants(
        Platform::RuckusFastiron,
        rich_sample_config(Platform::RuckusFastiron),
    );
}

#[test]
fn reversibility_vyos() {
    assert_reversibility_invariants(Platform::Vyos, rich_sample_config(Platform::Vyos));
}

#[test]
fn cisco_xr_nested_rpl_statements_survive_reversibility() {
    let source =
        Tree::from_str(Platform::CiscoXr, rich_sample_config(Platform::CiscoXr)).expect("parse xr");
    let model = lower_tree_model_only_ref(&source).expect("lower xr");
    let policy = &model.neutral.policy.route_policies["IN_POLICY"];
    assert_eq!(policy.statements.len(), 2);
    assert_eq!(policy.statements[0].set_local_preference, Some(250));
    assert_eq!(policy.statements[0].set_metric, Some(50));
    assert_eq!(
        policy.statements[0].action,
        hier_config_ir::RoutePolicyAction::Permit
    );
    assert_eq!(
        policy.statements[1].action,
        hier_config_ir::RoutePolicyAction::Deny
    );
}
