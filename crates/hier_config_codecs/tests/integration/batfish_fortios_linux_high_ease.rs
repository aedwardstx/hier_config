//! Integration and unit tests covering Batfish P0/P1 High-Ease `FortiOS` and Linux
//! firewall/codec issues:
//! - #10569: `FortiOS` `srcaddr-negate`, `dstaddr-negate`, `service-negate`
//! - #6984: `FortiOS` `config ipv6` nested sub-blocks inside `config system interface`
//! - #6977: `FortiOS` VDOM-scoped address & addrgrp object names
//! - #234: Linux iptables `-m state --state` and `-m conntrack --ctstate`
//! - #232: Simultaneous `iptables-save` (IPv4) + `ip6tables-save` (IPv6) loading

use crate::common::{
    assert_contains_all, ip_pfx, ipv4_acl, ipv6_acl, lower_raw, net_group, render_and_relower,
    v4_pfx, v6_pfx,
};
use hier_config_codecs::linux_codecs::{
    parse_ip6tables_save_into, parse_linux_dual_stack_iptables,
    parse_linux_dual_stack_iptables_into, parse_linux_network_config,
};
use hier_config_core::Platform;
use hier_config_ir::{AclAction, IpProtocol, TcpFlags, ZonePolicyRule};

// [P0] #10569: FortiOS srcaddr-negate / dstaddr-negate / service-negate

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

    let lowered = lower_raw(Platform::FortinetFortios, raw);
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
    let (rendered_tree, re_lowered) = render_and_relower(&lowered, Platform::FortinetFortios);
    assert_contains_all(
        &rendered_tree.dump_simple(false).join("\n"),
        &[
            "set srcaddr-negate enable",
            "set dstaddr-negate enable",
            "set service-negate enable",
        ],
    );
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

// [P1] #6984: FortiOS `config ipv6` nested sub-blocks inside `config system interface`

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

    let lowered = lower_raw(Platform::FortinetFortios, raw);

    let port1 = &lowered.neutral.interfaces["port1"];
    assert_eq!(port1.vrf(), Some("root"));
    assert_eq!(port1.ipv4_addresses(), vec![v4_pfx("192.0.2.1/24")]);
    assert_eq!(
        port1.ipv6_addresses(),
        vec![v6_pfx("2001:db8:1::1/64"), v6_pfx("2001:db8:1::2/64")]
    );
    // Lines AFTER `config ipv6 ... end` must not be dropped
    assert_eq!(port1.description.as_deref(), Some("dual-stack-uplink"));
    assert_eq!(port1.mtu, Some(1500));
    assert!(port1.is_enabled());

    // Subsequent interface after `port1` must also be parsed intact
    let port2 = &lowered.neutral.interfaces["port2"];
    assert_eq!(port2.ipv4_addresses(), vec![v4_pfx("198.51.100.1/24")]);
    // Default unset `::/0` is not added as a configured address
    assert_eq!(port2.ipv6_addresses().len(), 0);
    assert_eq!(port2.description.as_deref(), Some("ipv4-only-lan"));
    assert!(!port2.is_enabled());

    // Roundtrip render preserves IPv6 addresses
    let (_, re_lowered) = render_and_relower(&lowered, Platform::FortinetFortios);
    assert_eq!(
        re_lowered.neutral.interfaces["port1"].ipv6_addresses(),
        port1.ipv6_addresses()
    );
    assert_eq!(
        re_lowered.neutral.interfaces["port1"].description,
        port1.description
    );
}

// [P1] #6977: FortiOS VDOM-scoped address and address-group objects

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

    let lowered = lower_raw(Platform::FortinetFortios, raw);
    let m = &lowered.neutral;
    for (vdom, ip) in [("vdom-a", "10.1.0.10/32"), ("vdom-b", "10.2.0.10/32")] {
        let srv = format!("{vdom}::APP_SRV");
        let grp = format!("{vdom}::APP_GRP");
        assert_eq!(net_group(m, &srv).prefixes, vec![v4_pfx(ip)]);
        assert_eq!(net_group(m, &grp).nested_groups, vec![srv]);
        let pol = m
            .zone_policies()
            .iter()
            .find(|p| p.name == format!("{vdom}-allow"))
            .expect("vdom policy");
        assert_eq!(pol.src_prefixes, vec![ip_pfx(ip)]);
        assert!(pol.dst_object_groups.contains(&grp));
    }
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

    let lowered = lower_raw(Platform::FortinetFortios, raw);
    let m = &lowered.neutral;
    assert_eq!(m.system.hostname.as_deref(), Some("fgt-multi"));
    for (vdom, ip) in [("root", "10.0.0.53/32"), ("tenant1", "172.16.0.53/32")] {
        assert_eq!(
            net_group(m, &format!("{vdom}::DNS_SRV")).prefixes,
            vec![v4_pfx(ip)]
        );
        let pol = m
            .zone_policies()
            .iter()
            .find(|p| p.name == format!("{vdom}-dns"))
            .expect("dns policy");
        assert_eq!(pol.dst_prefixes, vec![ip_pfx(ip)]);
    }
}

// [P1] #234: Linux iptables `-m state --state` and `-m conntrack --ctstate`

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

    let acl = ipv4_acl(&model, "iptables_input");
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

// [P1] #232: Simultaneous iptables-save (IPv4) + ip6tables-save (IPv6) loading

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
    let v4_acl = ipv4_acl(&model, "iptables_input");
    assert_eq!(v4_acl.lines.len(), 3);
    assert_eq!(v4_acl.lines[1].src_prefix, Some(v4_pfx("192.0.2.0/24")));

    let v6_acl = ipv6_acl(&model, "ip6tables_input");
    assert_eq!(v6_acl.lines.len(), 4);
    assert_eq!(
        v6_acl.lines[0].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::ACK))
    );
    assert_eq!(v6_acl.lines[1].src_prefix, Some(v6_pfx("2001:db8:1::/48")));
    assert_eq!(v6_acl.lines[2].protocol, IpProtocol::Icmpv6);

    // Same interface binds both ingress_ipv4_acl and ingress_ipv6_acl simultaneously
    let eth0 = &model.interfaces["eth0"];
    assert_eq!(eth0.ingress_ipv4_acl(), Some("iptables_input"));
    assert_eq!(eth0.ingress_ipv6_acl(), Some("ip6tables_input"));

    // Also verify combined single-buffer parsing via `# Generated by ip6tables-save` header
    let combined = format!(
        "ip addr add 192.0.2.1/24 dev eth0\nip addr add 2001:db8:1::1/64 dev eth0\n{v4}\n{v6}"
    );
    let combined_model = parse_linux_network_config(&combined)
        .expect("parse combined")
        .neutral;
    assert_eq!(ipv4_acl(&combined_model, "iptables_input").lines.len(), 3);
    assert_eq!(ipv6_acl(&combined_model, "ip6tables_input").lines.len(), 4);

    // Also verify `_into` helpers merge cleanly with existing interface config
    let mut base = parse_linux_network_config("ip addr add 192.0.2.1/24 dev eth0\n").expect("base");
    parse_linux_dual_stack_iptables_into(v4, v6, &mut base).expect("merge dual-stack");
    let _ = ipv4_acl(&base.neutral, "iptables_input");
    let _ = ipv6_acl(&base.neutral, "ip6tables_input");

    let mut v6_only =
        parse_linux_network_config("ip addr add 2001:db8:1::1/64 dev eth0\n").expect("v6 base");
    parse_ip6tables_save_into(v6, &mut v6_only).expect("merge ip6tables");
    let _ = ipv6_acl(&v6_only.neutral, "ip6tables_input");
}
