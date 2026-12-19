//! Integration and unit tests covering Batfish P0/P1 High-Ease `FortiOS` and Linux
//! firewall/codec issues:
//! - #10569: `FortiOS` `srcaddr-negate`, `dstaddr-negate`, `service-negate`
//! - #6984: `FortiOS` `config ipv6` nested sub-blocks inside `config system interface`
//! - #6977: `FortiOS` VDOM-scoped address & addrgrp object names
//! - #234: Linux iptables `-m state --state` and `-m conntrack --ctstate`
//! - #232: Simultaneous `iptables-save` (IPv4) + `ip6tables-save` (IPv6) loading

use hier_config_codecs::linux_codecs::{
    parse_ip6tables_save_into, parse_linux_dual_stack_iptables,
    parse_linux_dual_stack_iptables_into, parse_linux_network_config,
};
use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{AclAction, IpPrefix, IpProtocol, RenderMode, TcpFlags, ZonePolicyRule};

// ---------------------------------------------------------------------------
// [P0] #10569: FortiOS srcaddr-negate / dstaddr-negate / service-negate
// ---------------------------------------------------------------------------

#[test]
fn fortios_policy_negate_flags_lower_and_render_losslessly() {
    let raw = r#"config system zone
    edit "trust"
        set interface "port1"
    next
    edit "untrust"
        set interface "port2"
    next
end
config firewall address
    edit "CORP_LAN"
        set subnet 10.10.0.0 255.255.0.0
    next
    edit "BLOCKED_DST"
        set subnet 198.51.100.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "deny-non-corp-non-web"
        set srcintf "trust"
        set dstintf "untrust"
        set srcaddr "CORP_LAN"
        set srcaddr-negate enable
        set dstaddr "BLOCKED_DST"
        set dstaddr-negate enable
        set service "HTTP" "HTTPS"
        set service-negate enable
        set action accept
    next
    edit 2
        set name "explicit-disable-negate"
        set srcintf "trust"
        set dstintf "untrust"
        set srcaddr "CORP_LAN"
        set srcaddr-negate disable
        set dstaddr "all"
        set service "SSH"
        set service-negate disable
        set action deny
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");
    assert_eq!(lowered.neutral.zone_policies().len(), 2);

    let r1 = &lowered.neutral.zone_policies()[0];
    assert_eq!(r1.name, "deny-non-corp-non-web");
    assert_eq!(
        (
            r1.negate_src_addresses,
            r1.negate_dst_addresses,
            r1.negate_services
        ),
        (true, true, true)
    );
    assert_eq!(r1.action, AclAction::Permit);

    let r2 = &lowered.neutral.zone_policies()[1];
    assert_eq!(r2.name, "explicit-disable-negate");
    assert_eq!(
        (
            r2.negate_src_addresses,
            r2.negate_dst_addresses,
            r2.negate_services
        ),
        (false, false, false)
    );
    assert_eq!(r2.action, AclAction::Deny);

    // Lossless render + re-lower roundtrip
    let rendered =
        render_tree(&lowered, Platform::FortinetFortios, RenderMode::Strict).expect("render");
    let rendered_text = rendered.tree.dump_simple(false).join("\n");
    assert!(rendered_text.contains("set srcaddr-negate enable"));
    assert!(rendered_text.contains("set dstaddr-negate enable"));
    assert!(rendered_text.contains("set service-negate enable"));

    let re_lowered = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        re_lowered.neutral.zone_policies(),
        lowered.neutral.zone_policies()
    );
}

#[test]
fn zone_policy_rule_serde_default_negate_flags_backwards_compatible() {
    let legacy_json = r#"{"name":"legacy","action":"permit"}"#;
    let legacy_rule: ZonePolicyRule =
        serde_json::from_str(legacy_json).expect("deserialize legacy ZonePolicyRule");
    assert!(!legacy_rule.negate_src_addresses);
    assert!(!legacy_rule.negate_dst_addresses);
    assert!(!legacy_rule.negate_services);
}

// ---------------------------------------------------------------------------
// [P1] #6984: FortiOS `config ipv6` nested sub-blocks inside `config system interface`
// ---------------------------------------------------------------------------

#[test]
fn fortios_interface_nested_config_ipv6_preserves_subsequent_lines_and_interfaces() {
    let raw = r#"config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
        config ipv6
            set ip6-address 2001:db8:1::1/64
            set ip6-allowaccess ping https ssh
            config ip6-extra-addr
                edit 1
                    set prefix 2001:db8:1::2/64
                next
            end
            config ip6-prefix-list
                edit 2001:db8:1::/64
                next
            end
        end
        set description "dual-stack-uplink"
        set mtu 1500
    next
    edit "port2"
        set vdom "root"
        set ip 198.51.100.1 255.255.255.0
        config ipv6
            set ip6-address ::/0
        end
        set description "ipv4-only-lan"
        set status down
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");

    let port1 = lowered.neutral.interfaces.get("port1").expect("port1");
    assert_eq!(port1.vrf(), Some("root"));
    assert_eq!(
        port1.ipv4_addresses(),
        vec!["192.0.2.1/24".parse().expect("v4")]
    );
    assert_eq!(
        port1.ipv6_addresses(),
        vec![
            "2001:db8:1::1/64".parse().expect("v6 primary"),
            "2001:db8:1::2/64".parse().expect("v6 extra"),
        ]
    );
    // Lines AFTER `config ipv6 ... end` must not be dropped
    assert_eq!(port1.description.as_deref(), Some("dual-stack-uplink"));
    assert_eq!(port1.mtu, Some(1500));
    assert!(port1.is_enabled());

    // Subsequent interface after `port1` must also be parsed intact
    let port2 = lowered.neutral.interfaces.get("port2").expect("port2");
    assert_eq!(
        port2.ipv4_addresses(),
        vec!["198.51.100.1/24".parse().expect("v4")]
    );
    // Default unset `::/0` is not added as a configured address
    assert_eq!(port2.ipv6_addresses().len(), 0);
    assert_eq!(port2.description.as_deref(), Some("ipv4-only-lan"));
    assert!(!port2.is_enabled());

    // Roundtrip render preserves IPv6 addresses
    let rendered =
        render_tree(&lowered, Platform::FortinetFortios, RenderMode::Strict).expect("render");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        re_lowered.neutral.interfaces["port1"].ipv6_addresses(),
        port1.ipv6_addresses()
    );
    assert_eq!(
        re_lowered.neutral.interfaces["port1"].description,
        port1.description
    );
}

// ---------------------------------------------------------------------------
// [P1] #6977: FortiOS VDOM-scoped address and address-group objects
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn fortios_vdom_scoped_addresses_and_addrgrps_do_not_collide_indented() {
    let raw = r#"config vdom
    edit "vdom-a"
        config firewall address
            edit "APP_SRV"
                set subnet 10.1.0.10 255.255.255.255
            next
        end
        config firewall addrgrp
            edit "APP_GRP"
                set member "APP_SRV"
            next
        end
        config firewall policy
            edit 1
                set name "vdom-a-allow"
                set srcintf "port1"
                set dstintf "port2"
                set srcaddr "APP_SRV"
                set dstaddr "APP_GRP"
                set service "HTTPS"
                set action accept
            next
        end
    next
    edit "vdom-b"
        config firewall address
            edit "APP_SRV"
                set subnet 10.2.0.10 255.255.255.255
            next
        end
        config firewall addrgrp
            edit "APP_GRP"
                set member "APP_SRV"
            next
        end
        config firewall policy
            edit 1
                set name "vdom-b-allow"
                set srcintf "port3"
                set dstintf "port4"
                set srcaddr "APP_SRV"
                set dstaddr "APP_GRP"
                set service "HTTPS"
                set action accept
            next
        end
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse indented vdom");
    let lowered = lower_tree(&tree).expect("lower indented vdom");

    let addr_a = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("vdom-a::APP_SRV"))
        .expect("vdom-a::APP_SRV");
    let addr_b = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("vdom-b::APP_SRV"))
        .expect("vdom-b::APP_SRV");
    assert_eq!(addr_a.prefixes, vec!["10.1.0.10/32".parse().expect("a")]);
    assert_eq!(addr_b.prefixes, vec!["10.2.0.10/32".parse().expect("b")]);

    let grp_a = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("vdom-a::APP_GRP"))
        .expect("vdom-a::APP_GRP");
    let grp_b = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("vdom-b::APP_GRP"))
        .expect("vdom-b::APP_GRP");
    assert_eq!(grp_a.nested_groups, vec!["vdom-a::APP_SRV".to_string()]);
    assert_eq!(grp_b.nested_groups, vec!["vdom-b::APP_SRV".to_string()]);

    let pol_a = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "vdom-a-allow")
        .expect("pol_a");
    assert_eq!(
        pol_a.src_prefixes,
        vec![IpPrefix::V4("10.1.0.10/32".parse().expect("a"))]
    );
    assert!(pol_a.dst_object_groups.contains("vdom-a::APP_GRP"));

    let pol_b = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "vdom-b-allow")
        .expect("pol_b");
    assert_eq!(
        pol_b.src_prefixes,
        vec![IpPrefix::V4("10.2.0.10/32".parse().expect("b"))]
    );
    assert!(pol_b.dst_object_groups.contains("vdom-b::APP_GRP"));
}

#[test]
fn fortios_vdom_scoped_addresses_do_not_collide_flat_show_full_config() {
    let raw = r#"config vdom
edit root
next
edit tenant1
next
end
config global
config system global
    set hostname "fgt-multi"
end
end
config vdom
edit root
config firewall address
    edit "DNS_SRV"
        set subnet 10.0.0.53 255.255.255.255
    next
end
config firewall policy
    edit 1
        set name "root-dns"
        set srcintf "port1"
        set dstintf "port2"
        set dstaddr "DNS_SRV"
        set service "DNS"
        set action accept
    next
end
end
config vdom
edit tenant1
config firewall address
    edit "DNS_SRV"
        set subnet 172.16.0.53 255.255.255.255
    next
end
config firewall policy
    edit 1
        set name "tenant1-dns"
        set srcintf "port3"
        set dstintf "port4"
        set dstaddr "DNS_SRV"
        set service "DNS"
        set action accept
    next
end
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse flat vdom");
    let lowered = lower_tree(&tree).expect("lower flat vdom");

    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("fgt-multi")
    );
    assert_eq!(
        lowered
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["root::DNS_SRV"]
            .prefixes,
        vec!["10.0.0.53/32".parse().expect("root dns")]
    );
    assert_eq!(
        lowered
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["tenant1::DNS_SRV"]
            .prefixes,
        vec!["172.16.0.53/32".parse().expect("tenant1 dns")]
    );

    let root_pol = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "root-dns")
        .expect("root-dns");
    assert_eq!(
        root_pol.dst_prefixes,
        vec![IpPrefix::V4("10.0.0.53/32".parse().expect("root dns"))]
    );

    let tenant_pol = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "tenant1-dns")
        .expect("tenant1-dns");
    assert_eq!(
        tenant_pol.dst_prefixes,
        vec![IpPrefix::V4("172.16.0.53/32".parse().expect("tenant1 dns"))]
    );
}

// ---------------------------------------------------------------------------
// [P1] #234: Linux iptables `-m state --state` and `-m conntrack --ctstate`
// ---------------------------------------------------------------------------

#[test]
fn linux_iptables_state_and_conntrack_modules_map_to_stateful_acl_semantics() {
    let snippet = r"
*filter
:INPUT DROP [0:0]
-A INPUT -i eth0 -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i eth0 -p tcp -m conntrack --ctstate NEW --dport 22 -j ACCEPT
-A INPUT -i eth0 -m conntrack --ctstate INVALID -j DROP
-A INPUT -i eth0 -j DROP
COMMIT
";

    let model = parse_linux_network_config(snippet)
        .expect("parse stateful iptables")
        .neutral;
    assert!(model.firewall_sessions().enabled);
    assert!(model.firewall_sessions().match_return_flows);

    let acl = model
        .ipv4_acls()
        .and_then(|m| m.get("iptables_input"))
        .expect("iptables_input");
    assert_eq!(acl.lines.len(), 5);

    assert_eq!(
        acl.lines[0].name.as_deref(),
        Some("state:ESTABLISHED,RELATED")
    );
    assert_eq!(
        acl.lines[0].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::ACK))
    );
    assert_eq!(
        acl.lines[1].name.as_deref(),
        Some("conntrack:ESTABLISHED,RELATED")
    );
    assert_eq!(
        acl.lines[1].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::ACK))
    );
    assert_eq!(acl.lines[2].name.as_deref(), Some("conntrack:NEW"));
    assert_eq!(acl.lines[2].protocol, IpProtocol::Tcp);
    assert_eq!(
        acl.lines[2].tcp_flags,
        Some(TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN))
    );
    assert_eq!(acl.lines[3].name.as_deref(), Some("conntrack:INVALID"));
    assert_eq!(
        acl.lines[3].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::SYN | TcpFlags::FIN))
    );
}

#[test]
fn linux_iptables_invalid_conntrack_state_returns_error() {
    let bad = "*filter\n-A INPUT -m conntrack --ctstate BOGUS -j ACCEPT\nCOMMIT\n";
    assert!(parse_linux_network_config(bad).is_err());
}

// ---------------------------------------------------------------------------
// [P1] #232: Simultaneous iptables-save (IPv4) + ip6tables-save (IPv6) loading
// ---------------------------------------------------------------------------

#[test]
fn linux_dual_stack_iptables_and_ip6tables_load_simultaneously() {
    let v4 = r"
# Generated by iptables-save v1.8.7
*filter
:INPUT DROP [0:0]
-A INPUT -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i eth0 -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT
-A INPUT -i eth0 -j DROP
COMMIT
";

    let v6 = r"
# Generated by ip6tables-save v1.8.7
*filter
:INPUT DROP [0:0]
-A INPUT -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i eth0 -s 2001:db8:1::/48 -p tcp --dport 443 -j ACCEPT
-A INPUT -i eth0 -p ipv6-icmp -j ACCEPT
-A INPUT -i eth0 -j DROP
COMMIT
";

    let model = parse_linux_dual_stack_iptables(v4, v6)
        .expect("parse dual-stack iptables")
        .neutral;

    // Both IPv4 and IPv6 ACLs populated on the same NeutralConfig
    let v4_acl = model
        .ipv4_acls()
        .and_then(|m| m.get("iptables_input"))
        .expect("v4 acl");
    assert_eq!(v4_acl.lines.len(), 3);
    assert_eq!(
        v4_acl.lines[1].src_prefix,
        Some("192.0.2.0/24".parse().expect("v4 src"))
    );

    let v6_acl = model
        .ipv6_acls()
        .and_then(|m| m.get("ip6tables_input"))
        .expect("v6 acl");
    assert_eq!(v6_acl.lines.len(), 4);
    assert_eq!(
        v6_acl.lines[0].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::ACK))
    );
    assert_eq!(
        v6_acl.lines[1].src_prefix,
        Some("2001:db8:1::/48".parse().expect("v6 src"))
    );
    assert_eq!(v6_acl.lines[2].protocol, IpProtocol::Icmpv6);

    // Same interface binds both ingress_ipv4_acl and ingress_ipv6_acl simultaneously
    let eth0 = model.interfaces.get("eth0").expect("eth0");
    assert_eq!(eth0.ingress_ipv4_acl(), Some("iptables_input"));
    assert_eq!(eth0.ingress_ipv6_acl(), Some("ip6tables_input"));

    // Also verify combined single-buffer parsing via `# Generated by ip6tables-save` header
    let combined = format!(
        "ip addr add 192.0.2.1/24 dev eth0\nip addr add 2001:db8:1::1/64 dev eth0\n{v4}\n{v6}"
    );
    let combined_model = parse_linux_network_config(&combined)
        .expect("parse combined")
        .neutral;
    assert_eq!(
        combined_model.ipv4_acls().unwrap()["iptables_input"]
            .lines
            .len(),
        3
    );
    assert_eq!(
        combined_model.ipv6_acls().unwrap()["ip6tables_input"]
            .lines
            .len(),
        4
    );

    // Also verify `_into` helpers merge cleanly with existing interface config
    let mut base = parse_linux_network_config("ip addr add 192.0.2.1/24 dev eth0\n").expect("base");
    parse_linux_dual_stack_iptables_into(v4, v6, &mut base).expect("merge dual-stack");
    assert!(
        base.neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("iptables_input"))
    );
    assert!(
        base.neutral
            .ipv6_acls()
            .is_some_and(|m| m.contains_key("ip6tables_input"))
    );

    let mut v6_only =
        parse_linux_network_config("ip addr add 2001:db8:1::1/64 dev eth0\n").expect("v6 base");
    parse_ip6tables_save_into(v6, &mut v6_only).expect("merge ip6tables");
    assert!(
        v6_only
            .neutral
            .ipv6_acls()
            .is_some_and(|m| m.contains_key("ip6tables_input"))
    );
}
