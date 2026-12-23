//! Lossless round-trip tests for ACL object-groups, NAT rules/pools, and PBR
//! bindings across Cisco IOS, Arista EOS, Cisco NX-OS, and Cisco IOS-XR codecs.

use crate::common::{
    assert_all, assert_eqs, assert_zero_residual, assert_zero_residual_roundtrip, ip4, ipv4_acl,
    lower_raw, net_group, render_and_relower, strs, svc_group,
};
use hier_config_core::Platform;
use hier_config_ir::{NatDirection, NatKind};
use std::net::Ipv4Addr;

fn assert_ios_policy_fwd_fields(m: &hier_config_ir::NeutralConfig) {
    assert_ios_obj_groups_and_acl(m);
    assert_ios_nat_and_pbr(m);
}

fn assert_ios_obj_groups_and_acl(m: &hier_config_ir::NeutralConfig) {
    let sec = m.security.as_deref().expect("security");
    let internal = net_group(m, "INTERNAL_SUBNETS");
    let acl_line = &ipv4_acl(m, "EDGE_IN").lines[0];
    assert_eqs!(
        sec.network_object_groups.len() => 2; internal.prefixes().len() => 2;
        internal.nested_groups() => strs(&["EXTRA_NETS"]);
        sec.service_object_groups.len() => 2; svc_group(m, "WEB_SERVICES").entries.len() => 8;
        acl_line.service_object_group.as_deref() => Some("WEB_SERVICES");
        acl_line.src_object_group.as_deref() => Some("INTERNAL_SUBNETS");
        acl_line.dst_object_group => None;
    );
}

fn assert_ios_nat_and_pbr(m: &hier_config_ir::NeutralConfig) {
    let (pools, rules, pbr) = (
        m.nat_pools().unwrap(),
        m.nat_rules(),
        &m.pbr_policies().unwrap()["PBR_STEER"],
    );
    assert_all!(rules[1].overload; pbr.entries[2].drop);
    assert_eqs!(
        (pools.len(), pools["PUB_POOL"].start_ip, pools["ALT_POOL"].prefix_len)
            => (2, Ipv4Addr::new(203, 0, 113, 10), 24);
        rules.len() => 4;
        (rules[0].direction, rules[0].kind) => (NatDirection::Source, NatKind::Static);
        (rules[1].direction, rules[1].kind, rules[1].vrf.as_deref())
            => (NatDirection::Source, NatKind::DynamicPool, Some("CORP"));
        (rules[2].interface.as_deref(), rules[3].direction)
            => (Some("GigabitEthernet0/1"), NatDirection::Destination);
        (m.interfaces["GigabitEthernet0/0"].pbr_policy(), pbr.entries.len())
            => (Some("PBR_STEER"), 3);
        (pbr.entries[0].set_next_hop, pbr.entries[1].set_next_vrf.as_deref())
            => (Some(ip4(198, 51, 100, 2)), Some("ALT_VRF"));
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn cisco_ios_object_groups_nat_and_pbr_roundtrip() {
    let cfg = "\
hostname edge-r1
object-group network INTERNAL_SUBNETS
 host 192.0.2.10
 198.51.100.0 255.255.255.0
 group-object EXTRA_NETS
object-group network EXTRA_NETS
 203.0.113.0 255.255.255.0
object-group service WEB_SERVICES
 tcp eq www
 tcp range 8000 8080
 udp source eq 1024 destination eq domain
 icmp echo
 icmp echo-reply
 icmp 3 1
 tcp gt 1023
 tcp lt 1024
 group-object EXTRA_SERVICES
object-group service EXTRA_SERVICES
 tcp eq https
ip access-list extended EDGE_IN
 10 permit object-group WEB_SERVICES object-group INTERNAL_SUBNETS any
 20 deny ip any any log
ip access-list extended NAT_MATCH
 10 permit ip 192.0.2.0 0.0.0.255 any
ip access-list extended PBR_MATCH
 10 permit tcp 192.0.2.0 0.0.0.255 any eq 80
ip nat pool PUB_POOL 203.0.113.10 203.0.113.20 netmask 255.255.255.0
ip nat pool ALT_POOL 198.51.100.10 198.51.100.20 prefix-length 24
ip nat inside source static 192.0.2.10 203.0.113.10
ip nat inside source list NAT_MATCH pool PUB_POOL vrf CORP overload
ip nat inside source list NAT_MATCH interface Gi0/1 overload
ip nat outside source static 203.0.113.50 198.51.100.50
route-map PBR_STEER permit 10
 match ip address PBR_MATCH
 set ip next-hop 198.51.100.2
route-map PBR_STEER permit 20
 match ip address NAT_MATCH
 set vrf ALT_VRF
route-map PBR_STEER permit 30
 set interface Null0
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group EDGE_IN in
 ip policy route-map PBR_STEER
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
";

    let lowered = lower_raw(Platform::CiscoIos, cfg);
    assert_zero_residual(&lowered, "cisco_ios policy_fwd");
    assert_ios_policy_fwd_fields(&lowered.neutral);

    let (_, rt) = render_and_relower(&lowered, Platform::CiscoIos);
    assert_zero_residual(&rt, "cisco_ios policy_fwd roundtrip");
    let (a, b) = (&lowered.neutral, &rt.neutral);
    let (sa, sb) = (
        a.security.as_deref().unwrap(),
        b.security.as_deref().unwrap(),
    );
    assert_eqs!(
        sa.network_object_groups => sb.network_object_groups; sa.service_object_groups => sb.service_object_groups;
        a.ipv4_acls() => b.ipv4_acls(); a.nat_pools() => b.nat_pools();
        a.nat_rules() => b.nat_rules(); a.pbr_policies() => b.pbr_policies();
        a.interfaces["GigabitEthernet0/0"].pbr_policy() => b.interfaces["GigabitEthernet0/0"].pbr_policy();
    );
}

#[test]
fn eos_nxos_and_xr_object_groups_and_pbr_roundtrip() {
    let cases = [
        (
            Platform::AristaEos,
            "\
hostname eos-leaf
object-group network LEAF_NETS
 192.0.2.0/24
object-group service LEAF_SVC
 tcp eq 443
ip access-list LEAF_ACL
 10 permit object-group LEAF_SVC object-group LEAF_NETS any
route-map LEAF_PBR permit 10
 match ip address LEAF_ACL
 set ip next-hop 198.51.100.2
interface Ethernet1
 ip address 192.0.2.1/24
 ip policy route-map LEAF_PBR
",
        ),
        (
            Platform::CiscoNxos,
            "\
hostname nxos-leaf
object-group ip address NX_NETS
 10 192.0.2.0/24
ip access-list NX_ACL
 10 permit tcp addrgroup NX_NETS any eq 443
route-map NX_PBR permit 10
 match ip address NX_ACL
 set vrf TENANT_A
interface Ethernet1/1
 ip address 192.0.2.1/24
 ip policy route-map NX_PBR
",
        ),
        (
            Platform::CiscoXr,
            "\
hostname xr-edge
object-group network ipv4 XR_NETS
 192.0.2.0/24
ipv4 access-list XR_ACL
 10 permit tcp net-group XR_NETS any eq 443
interface GigabitEthernet0/0/0/0
 ipv4 address 192.0.2.1/24
 service-policy type pbr input XR_PBR
",
        ),
    ];
    for (platform, cfg) in cases {
        assert_zero_residual_roundtrip(platform, cfg);
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn multivendor_rich_pbr_ios_eos_nxos_xr_junos_panos_and_linux_roundtrip() {
    use hier_config_codecs::{
        emit_linux_network_config, emit_palo_alto_set, parse_linux_network_config,
        parse_palo_alto_config,
    };

    // 1. Cisco IOS: deny bypass, multi-ACL, prefix-list, length, dscp, verify-availability track,
    //    multi-next-hop, default next-hop, set interface Tunnel0, and dual-stack ipv6 policy route-map!
    let ios_cfg = "\
hostname ios-pbr-edge
ip access-list extended ACL_BYPASS
 10 permit ip 10.10.0.0 0.0.255.255 10.20.0.0 0.0.255.255
ip access-list extended ACL_APP1
 10 permit tcp 10.10.1.0 0.0.0.255 any eq 443
ip access-list extended ACL_APP2
 10 permit tcp 10.10.2.0 0.0.0.255 any eq 8443
ip prefix-list PL_PARTNER seq 10 permit 198.18.0.0/16 le 24
ipv6 access-list ACL6_STEER
 permit tcp 2001:db8:10::/48 any eq 443
track 10 ip sla 10 reachability
track 20 ip sla 20 reachability
route-map PBR_V4 deny 10
 match ip address ACL_BYPASS
route-map PBR_V4 permit 20
 match ip address ACL_APP1 ACL_APP2
 match ip dscp ef
 match length 64 1400
 set ip next-hop verify-availability 198.51.100.2 10 track 10
 set ip next-hop verify-availability 198.51.100.6 20 track 20
route-map PBR_V4 permit 30
 match ip address prefix-list PL_PARTNER
 set interface Tunnel0
route-map PBR_V4 permit 40
 set ip default next-hop 198.51.100.2 198.51.100.6
route-map PBR_V6 permit 10
 match ipv6 address ACL6_STEER
 set ipv6 default next-hop 2001:db8:100::2
interface Tunnel0
 ip address 10.255.0.1 255.255.255.252
 tunnel source 198.51.100.1
 tunnel destination 198.51.100.2
interface GigabitEthernet0/0
 ip address 10.10.1.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
 ip policy route-map PBR_V4
 ipv6 policy route-map PBR_V6
";
    let ios_dev = lower_raw(Platform::CiscoIos, ios_cfg);
    assert_zero_residual(&ios_dev, "ios rich pbr");
    let pbr_v4 = &ios_dev.neutral.pbr_policies().unwrap()["PBR_V4"];
    assert_eq!(pbr_v4.entries.len(), 4);
    assert!(pbr_v4.entries[0].bypass);
    assert_eq!(
        pbr_v4.entries[1].match_acls,
        strs(&["ACL_APP1", "ACL_APP2"])
    );
    assert_eq!(pbr_v4.entries[1].dscps, vec![46]);
    assert_eq!(
        (
            pbr_v4.entries[1].packet_length_min,
            pbr_v4.entries[1].packet_length_max
        ),
        (Some(64), Some(1400))
    );
    assert_eq!(pbr_v4.entries[1].next_hops.len(), 2);
    assert_eq!(pbr_v4.entries[1].next_hops[0].track_id, Some(10));
    assert_eq!(pbr_v4.entries[1].next_hops[1].track_id, Some(20));
    assert_eq!(pbr_v4.entries[2].match_prefix_lists, strs(&["PL_PARTNER"]));
    assert_eq!(pbr_v4.entries[2].set_interface.as_deref(), Some("Tunnel0"));
    assert!(pbr_v4.entries[3].default_next_hop);
    assert_eq!(pbr_v4.entries[3].next_hops.len(), 2);
    assert_eq!(
        ios_dev.neutral.interfaces["GigabitEthernet0/0"].ipv6_pbr_policy(),
        Some("PBR_V6")
    );
    let (_, ios_rt) = render_and_relower(&ios_dev, Platform::CiscoIos);
    assert_zero_residual(&ios_rt, "ios rich pbr roundtrip");
    assert_eq!(
        ios_dev.neutral.pbr_policies(),
        ios_rt.neutral.pbr_policies()
    );
    assert_eq!(
        ios_dev.neutral.interfaces["GigabitEthernet0/0"].ipv6_pbr_policy(),
        ios_rt.neutral.interfaces["GigabitEthernet0/0"].ipv6_pbr_policy()
    );

    // 2. Arista EOS & Cisco NX-OS: deny bypass, tracked next-hop, ipv6 policy route-map.
    let eos_cfg = "\
hostname eos-pbr
ip access-list ACL_EOS
 10 permit tcp 10.1.0.0/24 any eq 443
ipv6 access-list ACL6_EOS
 10 permit tcp 2001:db8:1::/64 any eq 443
track 5 interface Ethernet2 line-protocol
route-map EOS_PBR_V4 deny 10
 match ip address ACL_EOS
route-map EOS_PBR_V4 permit 20
 set ip next-hop 198.51.100.2 track 5
route-map EOS_PBR_V6 permit 10
 match ipv6 address ACL6_EOS
 set ipv6 next-hop 2001:db8:9::2
interface Ethernet1
 no switchport
 ip address 10.1.0.1/24
 ipv6 address 2001:db8:1::1/64
 ip policy route-map EOS_PBR_V4
 ipv6 policy route-map EOS_PBR_V6
interface Ethernet2
 no switchport
 ip address 198.51.100.1/30
";
    assert_zero_residual_roundtrip(Platform::AristaEos, eos_cfg);

    let nxos_cfg = "\
hostname nxos-pbr
ip access-list NX_ACL1
 10 permit tcp 10.2.0.0/24 any eq 80
ipv6 access-list NX_ACL6
 10 permit tcp 2001:db8:2::/64 any eq 80
route-map NX_PBR4 deny 10
 match ip address NX_ACL1
route-map NX_PBR4 permit 20
 set ip default next-hop 198.51.100.2
route-map NX_PBR6 permit 10
 match ipv6 address NX_ACL6
 set ipv6 next-hop 2001:db8:8::2
interface Ethernet1/1
 ip address 10.2.0.1/24
 ipv6 address 2001:db8:2::1/64
 ip policy route-map NX_PBR4
 ipv6 policy route-map NX_PBR6
";
    assert_zero_residual_roundtrip(Platform::CiscoNxos, nxos_cfg);

    // 3. Cisco IOS-XR: class-map type traffic + policy-map type pbr + service-policy type pbr input!
    let xr_cfg = "\
hostname xr-pbr-core
vrf TENANT_B
 address-family ipv4 unicast
ipv4 access-list XR_BYPASS_ACL
 10 permit ipv4 10.0.0.0/8 10.0.0.0/8
ipv4 access-list XR_WEB_ACL
 10 permit tcp 10.10.0.0/16 any eq 443
ipv6 access-list XR_V6_ACL
 10 permit tcp 2001:db8:10::/48 any eq 443
class-map type traffic match-all CM_BYPASS
 match access-group ipv4 XR_BYPASS_ACL
 end-class-map
class-map type traffic match-any CM_WEB
 match access-group ipv4 XR_WEB_ACL
 match dscp ef
 end-class-map
class-map type traffic match-all CM_V6
 match access-group ipv6 XR_V6_ACL
 end-class-map
class-map type traffic match-all CM_VRF
 match protocol udp
 end-class-map
class-map type traffic match-all CM_DROP
 match protocol icmp
 end-class-map
policy-map type pbr XR_PBR_IN
 class type traffic CM_BYPASS
  transmit
 class type traffic CM_WEB
  redirect ipv4 nexthop 198.51.100.2 198.51.100.6
 class type traffic CM_V6
  redirect ipv6 nexthop 2001:db8:200::2
 class type traffic CM_VRF
  redirect vrf TENANT_B
 class type traffic CM_DROP
  drop
 end-policy-map
interface GigabitEthernet0/0/0/0
 ipv4 address 10.10.1.1/24
 ipv6 address 2001:db8:10::1/64
 service-policy type pbr input XR_PBR_IN
";
    let xr_dev = lower_raw(Platform::CiscoXr, xr_cfg);
    assert_zero_residual(&xr_dev, "xr pbr");
    let xr_pbr = &xr_dev.neutral.pbr_policies().unwrap()["XR_PBR_IN"];
    assert_eq!(xr_pbr.entries.len(), 5);
    assert!(xr_pbr.entries[0].bypass);
    assert_eq!(xr_pbr.entries[1].next_hops.len(), 2);
    assert_eq!(
        xr_pbr.entries[2].set_next_hop,
        Some("2001:db8:200::2".parse().unwrap())
    );
    assert_eq!(xr_pbr.entries[3].set_next_vrf.as_deref(), Some("TENANT_B"));
    assert!(xr_pbr.entries[4].drop);
    let (_, xr_rt) = render_and_relower(&xr_dev, Platform::CiscoXr);
    assert_zero_residual(&xr_rt, "xr pbr roundtrip");
    assert_eq!(xr_dev.neutral.pbr_policies(), xr_rt.neutral.pbr_policies());

    // 4. Juniper Junos Filter-Based Forwarding (FBF): family inet + family inet6 + instance-type forwarding!
    let junos_cfg = "\
set system host-name junos-fbf-gw
set routing-instances FBF_ISP2 instance-type forwarding
set routing-instances FBF_ISP2 routing-options static route 0.0.0.0/0 next-hop 198.51.100.2
set routing-instances FBF_ISP2 routing-options rib FBF_ISP2.inet6.0 static route ::/0 next-hop 2001:db8:200::2
set routing-options rib-groups FBF_RG import-rib inet.0
set routing-options rib-groups FBF_RG import-rib FBF_ISP2.inet.0
set firewall family inet filter FBF_IN_V4 term BYPASS_CORP from destination-address 10.0.0.0/8
set firewall family inet filter FBF_IN_V4 term BYPASS_CORP then accept
set firewall family inet filter FBF_IN_V4 term STEER_HTTPS from protocol tcp
set firewall family inet filter FBF_IN_V4 term STEER_HTTPS from source-address 10.10.1.0/24
set firewall family inet filter FBF_IN_V4 term STEER_HTTPS from destination-port 443
set firewall family inet filter FBF_IN_V4 term STEER_HTTPS then routing-instance FBF_ISP2
set firewall family inet filter FBF_IN_V4 term DROP_QUAR from source-address 10.10.99.0/24
set firewall family inet filter FBF_IN_V4 term DROP_QUAR then discard
set firewall family inet filter FBF_IN_V4 term DEFAULT then accept
set firewall family inet6 filter FBF_IN_V6 term STEER6 from next-header tcp
set firewall family inet6 filter FBF_IN_V6 term STEER6 from source-address 2001:db8:10::/64
set firewall family inet6 filter FBF_IN_V6 term STEER6 then routing-instance FBF_ISP2
set firewall family inet6 filter FBF_IN_V6 term DEFAULT6 then accept
set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24
set interfaces ge-0/0/0 unit 0 family inet filter input FBF_IN_V4
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:10::1/64
set interfaces ge-0/0/0 unit 0 family inet6 filter input FBF_IN_V6
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30
set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:200::1/64
";
    let junos_dev = lower_raw(Platform::JuniperJunos, junos_cfg);
    assert_zero_residual(&junos_dev, "junos fbf");
    let jf4 = &junos_dev.neutral.pbr_policies().unwrap()["FBF_IN_V4"];
    assert_eq!(jf4.entries.len(), 4);
    assert!(jf4.entries[0].bypass);
    assert_eq!(jf4.entries[1].set_next_vrf.as_deref(), Some("FBF_ISP2"));
    assert!(jf4.entries[2].drop);
    assert_eq!(
        junos_dev.neutral.interfaces["ge-0/0/0.0"].pbr_policy(),
        Some("FBF_IN_V4")
    );
    assert_eq!(
        junos_dev.neutral.interfaces["ge-0/0/0.0"].ipv6_pbr_policy(),
        Some("FBF_IN_V6")
    );
    let (_, junos_rt) = render_and_relower(&junos_dev, Platform::JuniperJunos);
    assert_zero_residual(&junos_rt, "junos fbf roundtrip");
    assert_eq!(
        junos_dev.neutral.pbr_policies(),
        junos_rt.neutral.pbr_policies()
    );

    // 5. Palo Alto PAN-OS PBF (`rulebase pbf rules`):
    let panos_cfg = "\
set deviceconfig system hostname panos-pbf-fw
set network interface ethernet ethernet1/1 layer3 ip 10.10.1.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/30
set vsys vsys1 zone TRUST network layer3 [ ethernet1/1 ]
set vsys vsys1 zone WAN2 network layer3 [ ethernet1/2 ]
set vsys vsys1 rulebase pbf rules bypass-rfc1918 from zone [ TRUST ]
set vsys vsys1 rulebase pbf rules bypass-rfc1918 source [ 10.10.1.0/24 ]
set vsys vsys1 rulebase pbf rules bypass-rfc1918 destination [ 10.0.0.0/8 ]
set vsys vsys1 rulebase pbf rules bypass-rfc1918 action no-pbf
set vsys vsys1 rulebase pbf rules steer-https from zone [ TRUST ]
set vsys vsys1 rulebase pbf rules steer-https source [ 10.10.1.0/24 ]
set vsys vsys1 rulebase pbf rules steer-https service [ service-https ]
set vsys vsys1 rulebase pbf rules steer-https action forward egress-interface ethernet1/2 nexthop ip-address 198.51.100.2
";
    let panos_model = parse_palo_alto_config(panos_cfg);
    assert_eq!(
        panos_model.interfaces["ethernet1/1"].pbr_policy(),
        Some("panos_pbf_TRUST")
    );
    let panos_pbr = &panos_model.pbr_policies().unwrap()["panos_pbf_TRUST"];
    assert_eq!(panos_pbr.entries.len(), 2);
    assert!(panos_pbr.entries[0].bypass);
    assert_eq!(
        panos_pbr.entries[1].set_next_hop,
        Some(ip4(198, 51, 100, 2))
    );
    let panos_emitted = emit_palo_alto_set(&panos_model);
    let panos_re = parse_palo_alto_config(&panos_emitted);
    assert_eq!(panos_model.pbr_policies(), panos_re.pbr_policies());

    // 6. Linux policy routing (`ip rule add` without explicit pref + `ip -6 rule add`):
    let linux_cfg = "\
ip addr add 10.10.1.1/24 dev eth0
ip addr add 198.51.100.1/30 dev eth1
ip addr add 2001:db8:200::1/64 dev eth1
ip route add default via 198.51.100.2 dev eth1 table wan2
ip -6 route add default via 2001:db8:200::2 dev eth1 table wan2
ip rule add from 10.10.1.0/24 lookup wan2
ip -6 rule add pref 200 from 2001:db8:10::/48 lookup wan2
";
    let linux_dev = parse_linux_network_config(linux_cfg).expect("linux ip rule");
    let rules = &linux_dev
        .vendor_ext
        .as_deref()
        .unwrap()
        .data()
        .linux_policy_rules;
    assert_eq!(rules.len(), 2);
    let linux_re =
        parse_linux_network_config(&emit_linux_network_config(&linux_dev)).expect("reparse linux");
    assert_eq!(
        linux_dev
            .vendor_ext
            .as_deref()
            .unwrap()
            .data()
            .linux_policy_rules,
        linux_re
            .vendor_ext
            .as_deref()
            .unwrap()
            .data()
            .linux_policy_rules
    );
}
