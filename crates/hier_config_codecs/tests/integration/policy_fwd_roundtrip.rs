//! Lossless round-trip tests for ACL object-groups, NAT rules/pools, and PBR
//! bindings across Cisco IOS, Arista EOS, Cisco NX-OS, and Cisco IOS-XR codecs.

use crate::common::{
    assert_zero_residual, assert_zero_residual_roundtrip, ip4, ipv4_acl, lower_raw, net_group,
    render_and_relower, svc_group,
};
use hier_config_core::Platform;
use hier_config_ir::{NatDirection, NatKind};
use std::net::Ipv4Addr;

fn assert_ios_object_groups(m: &hier_config_ir::NeutralConfig) {
    let sec = m.security.as_deref().expect("security");
    assert_eq!(sec.network_object_groups.len(), 2);
    let internal = net_group(m, "INTERNAL_SUBNETS");
    assert_eq!(internal.prefixes.len(), 2);
    assert_eq!(internal.nested_groups, vec!["EXTRA_NETS".to_string()]);
    assert_eq!(sec.service_object_groups.len(), 2);
    assert_eq!(svc_group(m, "WEB_SERVICES").entries.len(), 8);

    let acl_line = &ipv4_acl(m, "EDGE_IN").lines[0];
    assert_eq!(
        acl_line.service_object_group.as_deref(),
        Some("WEB_SERVICES")
    );
    assert_eq!(
        acl_line.src_object_group.as_deref(),
        Some("INTERNAL_SUBNETS")
    );
    assert_eq!(acl_line.dst_object_group, None);
}

fn assert_ios_nat(m: &hier_config_ir::NeutralConfig) {
    assert_eq!(m.nat_pools().map_or(0, std::collections::BTreeMap::len), 2);
    assert_eq!(
        m.nat_pools().unwrap()["PUB_POOL"].start_ip,
        Ipv4Addr::new(203, 0, 113, 10)
    );
    assert_eq!(m.nat_pools().unwrap()["ALT_POOL"].prefix_len, 24);
    assert_eq!(m.nat_rules().len(), 4);
    assert_eq!(m.nat_rules()[0].direction, NatDirection::Source);
    assert_eq!(m.nat_rules()[0].kind, NatKind::Static);
    assert_eq!(m.nat_rules()[1].direction, NatDirection::Source);
    assert_eq!(m.nat_rules()[1].kind, NatKind::DynamicPool);
    assert_eq!(m.nat_rules()[1].vrf.as_deref(), Some("CORP"));
    assert!(m.nat_rules()[1].overload);
    assert_eq!(
        m.nat_rules()[2].interface.as_deref(),
        Some("GigabitEthernet0/1")
    );
    assert_eq!(m.nat_rules()[3].direction, NatDirection::Destination);
}

fn assert_ios_pbr(m: &hier_config_ir::NeutralConfig) {
    assert_eq!(
        m.interfaces["GigabitEthernet0/0"].pbr_policy(),
        Some("PBR_STEER")
    );
    let pbr = &m.pbr_policies().unwrap()["PBR_STEER"];
    assert_eq!(pbr.entries.len(), 3);
    assert_eq!(pbr.entries[0].set_next_hop, Some(ip4(198, 51, 100, 2)));
    assert_eq!(pbr.entries[1].set_next_vrf.as_deref(), Some("ALT_VRF"));
    assert!(pbr.entries[2].drop);
}

fn assert_ios_policy_fwd_fields(m: &hier_config_ir::NeutralConfig) {
    assert_ios_object_groups(m);
    assert_ios_nat(m);
    assert_ios_pbr(m);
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
    assert_eq!(sa.network_object_groups, sb.network_object_groups);
    assert_eq!(sa.service_object_groups, sb.service_object_groups);
    assert_eq!(a.ipv4_acls(), b.ipv4_acls());
    assert_eq!(a.nat_pools(), b.nat_pools());
    assert_eq!(a.nat_rules(), b.nat_rules());
    assert_eq!(a.pbr_policies(), b.pbr_policies());
    assert_eq!(
        a.interfaces["GigabitEthernet0/0"].pbr_policy(),
        b.interfaces["GigabitEthernet0/0"].pbr_policy()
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
