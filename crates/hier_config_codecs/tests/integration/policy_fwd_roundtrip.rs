//! Lossless round-trip tests for ACL object-groups, NAT rules/pools, and PBR
//! bindings across Cisco IOS, Arista EOS, Cisco NX-OS, and Cisco IOS-XR codecs.

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{NatDirection, NatKind, RenderMode};
use std::net::{IpAddr, Ipv4Addr};

fn parse_and_lower(platform: Platform, text: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse tree");
    lower_tree(&tree).expect("lower tree")
}

fn assert_ios_object_groups(m: &hier_config_ir::NeutralConfig) {
    assert_eq!(
        m.security
            .as_deref()
            .map_or(0, |s| s.network_object_groups.len()),
        2
    );
    assert_eq!(
        m.security.as_deref().unwrap().network_object_groups["INTERNAL_SUBNETS"]
            .prefixes
            .len(),
        2
    );
    assert_eq!(
        m.security.as_deref().unwrap().network_object_groups["INTERNAL_SUBNETS"].nested_groups,
        vec!["EXTRA_NETS".to_string()]
    );
    assert_eq!(
        m.security
            .as_deref()
            .map_or(0, |s| s.service_object_groups.len()),
        2
    );
    assert_eq!(
        m.security.as_deref().unwrap().service_object_groups["WEB_SERVICES"]
            .entries
            .len(),
        8
    );

    let acl_line = &m.ipv4_acls().unwrap()["EDGE_IN"].lines[0];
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
    assert_eq!(
        pbr.entries[0].set_next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
    );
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

    let lowered = parse_and_lower(Platform::CiscoIos, cfg);
    assert!(
        lowered.residual.is_empty(),
        "expected empty residual, got:\n{:?}",
        lowered.residual.tree.dump_simple(false)
    );

    assert_ios_policy_fwd_fields(&lowered.neutral);

    // Lossless round-trip: emit -> lower -> compare model.
    let rendered = render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let roundtripped = lower_tree(&rendered.tree).expect("re-lower");
    assert!(
        roundtripped.residual.is_empty(),
        "unexpected residual after roundtrip:\n{:?}",
        roundtripped.residual.tree.dump_simple(false)
    );
    assert_eq!(
        lowered
            .neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups),
        roundtripped
            .neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups)
    );
    assert_eq!(
        lowered
            .neutral
            .security
            .as_deref()
            .map(|s| &s.service_object_groups),
        roundtripped
            .neutral
            .security
            .as_deref()
            .map(|s| &s.service_object_groups)
    );
    assert_eq!(
        lowered.neutral.ipv4_acls(),
        roundtripped.neutral.ipv4_acls()
    );
    assert_eq!(
        lowered.neutral.nat_pools(),
        roundtripped.neutral.nat_pools()
    );
    assert_eq!(
        lowered.neutral.nat_rules(),
        roundtripped.neutral.nat_rules()
    );
    assert_eq!(
        lowered.neutral.pbr_policies(),
        roundtripped.neutral.pbr_policies()
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet0/0"].pbr_policy(),
        roundtripped.neutral.interfaces["GigabitEthernet0/0"].pbr_policy()
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn eos_nxos_and_xr_object_groups_and_pbr_roundtrip() {
    let eos_cfg = "\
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
";
    let eos = parse_and_lower(Platform::AristaEos, eos_cfg);
    assert!(eos.residual.is_empty());
    let eos_rt = lower_tree(
        &render_tree(&eos, Platform::AristaEos, RenderMode::Strict)
            .expect("render eos")
            .tree,
    )
    .expect("relower eos");
    assert_eq!(
        eos.neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups),
        eos_rt
            .neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups)
    );
    assert_eq!(
        eos.neutral
            .security
            .as_deref()
            .map(|s| &s.service_object_groups),
        eos_rt
            .neutral
            .security
            .as_deref()
            .map(|s| &s.service_object_groups)
    );
    assert_eq!(eos.neutral.ipv4_acls(), eos_rt.neutral.ipv4_acls());
    assert_eq!(eos.neutral.pbr_policies(), eos_rt.neutral.pbr_policies());

    let nxos_cfg = "\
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
";
    let nxos = parse_and_lower(Platform::CiscoNxos, nxos_cfg);
    assert!(nxos.residual.is_empty());
    let nxos_rt = lower_tree(
        &render_tree(&nxos, Platform::CiscoNxos, RenderMode::Strict)
            .expect("render nxos")
            .tree,
    )
    .expect("relower nxos");
    assert_eq!(
        nxos.neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups),
        nxos_rt
            .neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups)
    );
    assert_eq!(nxos.neutral.ipv4_acls(), nxos_rt.neutral.ipv4_acls());
    assert_eq!(nxos.neutral.pbr_policies(), nxos_rt.neutral.pbr_policies());

    let xr_cfg = "\
hostname xr-edge
object-group network ipv4 XR_NETS
 192.0.2.0/24
ipv4 access-list XR_ACL
 10 permit tcp net-group XR_NETS any eq 443
interface GigabitEthernet0/0/0/0
 ipv4 address 192.0.2.1/24
 service-policy type pbr input XR_PBR
";
    let xr = parse_and_lower(Platform::CiscoXr, xr_cfg);
    assert!(xr.residual.is_empty());
    let xr_rt = lower_tree(
        &render_tree(&xr, Platform::CiscoXr, RenderMode::Strict)
            .expect("render xr")
            .tree,
    )
    .expect("relower xr");
    assert_eq!(
        xr.neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups),
        xr_rt
            .neutral
            .security
            .as_deref()
            .map(|s| &s.network_object_groups)
    );
    assert_eq!(xr.neutral.ipv4_acls(), xr_rt.neutral.ipv4_acls());
    assert_eq!(
        xr.neutral.interfaces["GigabitEthernet0/0/0/0"].pbr_policy(),
        xr_rt.neutral.interfaces["GigabitEthernet0/0/0/0"].pbr_policy()
    );
}
