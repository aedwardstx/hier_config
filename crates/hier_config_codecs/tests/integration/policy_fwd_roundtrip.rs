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
        sec.network_object_groups.len() => 2; internal.prefixes.len() => 2;
        internal.nested_groups => strs(&["EXTRA_NETS"]);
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
