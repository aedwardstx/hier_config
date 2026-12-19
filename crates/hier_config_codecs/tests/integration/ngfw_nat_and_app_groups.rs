//! Integration tests for Section 2B parity:
//! - Cisco ASA Twice-NAT 3-section ordering (before-auto -> object auto-NAT -> after-auto)
//! - Juniper Junos SRX multi-pool source & destination NAT
//! - Fortinet `FortiOS` `config firewall vip` (DNAT / port-forward VIP) & `config firewall ippool` (SNAT)
//! - Application-ID groups (PAN-OS `application-group`, `FortiOS` `service group` / `application-list`)

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::cisco_asa_codecs::parse_cisco_asa_config;
use hier_config_codecs::lower_tree_model_only_ref;
use hier_config_codecs::palo_alto_codecs::parse_palo_alto_config;
use hier_config_core::{Platform, Tree};
use hier_config_ir::firewall::resolve_firewall_application;
use hier_config_ir::policy_fwd::{NatDirection, NatKind};
use hier_config_ir::primitives::{IpProtocol, Ipv4Prefix, PortRange};

#[allow(clippy::cognitive_complexity)]
#[test]
fn asa_twice_nat_respects_three_section_ordering() {
    // Deliberately place Section 3 (after-auto) first, Section 2 (object auto-NAT) second,
    // and Section 1 (manual before-auto) last in the config text to verify exact 3-section
    // ordering: Section 1 -> Section 2 -> Section 3.
    let cfg = concat!(
        "ASA Version 9.16\n",
        "hostname asa-twice-nat\n",
        "interface GigabitEthernet0/0\n",
        " nameif outside\n",
        " security-level 0\n",
        " ip address 203.0.113.1 255.255.255.0\n",
        "interface GigabitEthernet0/1\n",
        " nameif inside\n",
        " security-level 100\n",
        " ip address 10.10.0.1 255.255.255.0\n",
        "object network REAL_NET\n",
        " subnet 10.10.0.0 255.255.255.0\n",
        "object network MAPPED_S1\n",
        " host 203.0.113.10\n",
        "object network MAPPED_S3\n",
        " host 203.0.113.30\n",
        "object network REMOTE_MAPPED\n",
        " host 198.51.100.50\n",
        "object network REMOTE_REAL\n",
        " host 172.16.50.50\n",
        // Section 3 (after-auto) appears FIRST in config text:
        "nat (inside,outside) after-auto source dynamic REAL_NET MAPPED_S3\n",
        // Section 2 (object auto-NAT) appears SECOND in config text:
        "object network AUTO_HOST\n",
        " host 10.10.0.20\n",
        " nat (inside,outside) static 203.0.113.20\n",
        // Section 1 (manual before-auto) appears LAST in config text (with Twice-NAT destination):
        "nat (inside,outside) source static REAL_NET MAPPED_S1 destination static REMOTE_MAPPED REMOTE_REAL\n",
    );

    let model = parse_cisco_asa_config(cfg);

    // Expected order:
    // [0] Section 1 source (203.0.113.10/32)
    // [1] Section 1 destination (198.51.100.50/32 -> 172.16.50.50/32)
    // [2] Section 2 object auto-NAT (10.10.0.20/32 -> 203.0.113.20/32)
    // [3] Section 3 after-auto (10.10.0.0/24 -> 203.0.113.30/32)
    assert_eq!(model.nat_rules().len(), 4);

    assert!(model.nat_rules()[0].name.starts_with("asa-nat-s1-"));
    assert_eq!(model.nat_rules()[0].direction, NatDirection::Source);
    assert_eq!(model.nat_rules()[0].kind, NatKind::Static);
    assert_eq!(
        model.nat_rules()[0].match_ipv4_prefix(),
        Some("10.10.0.0/24".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(
        model.nat_rules()[0].translated_ipv4_prefix(),
        Some("203.0.113.10/32".parse::<Ipv4Prefix>().expect("pfx"))
    );

    assert!(model.nat_rules()[1].name.ends_with("-dst"));
    assert_eq!(model.nat_rules()[1].direction, NatDirection::Destination);
    assert_eq!(
        model.nat_rules()[1].match_ipv4_prefix(),
        Some("198.51.100.50/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(
        model.nat_rules()[1].translated_ipv4_prefix(),
        Some("172.16.50.50/32".parse::<Ipv4Prefix>().expect("pfx"))
    );

    assert_eq!(model.nat_rules()[2].name, "asa-nat-s2-AUTO_HOST");
    assert_eq!(model.nat_rules()[2].direction, NatDirection::Source);
    assert_eq!(model.nat_rules()[2].kind, NatKind::Static);
    assert_eq!(
        model.nat_rules()[2].match_ipv4_prefix(),
        Some("10.10.0.20/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(
        model.nat_rules()[2].translated_ipv4_prefix(),
        Some("203.0.113.20/32".parse::<Ipv4Prefix>().expect("pfx"))
    );

    assert!(model.nat_rules()[3].name.starts_with("asa-nat-s3-"));
    assert_eq!(model.nat_rules()[3].direction, NatDirection::Source);
    assert_eq!(model.nat_rules()[3].kind, NatKind::DynamicPool);
    assert_eq!(model.nat_rules()[3].pool_name.as_deref(), Some("MAPPED_S3"));
    assert_eq!(
        model.nat_rules()[3].translated_ipv4_prefix(),
        Some("203.0.113.30/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
}

#[allow(clippy::cognitive_complexity)]
#[test]
fn junos_srx_multi_pool_source_and_destination_nat() {
    let cfg = concat!(
        "set system host-name srx-nat-01\n",
        "set security nat source pool CORP_POOL address 203.0.113.0/28\n",
        "set security nat source pool GUEST_POOL address 198.51.100.0/29\n",
        "set security nat source rule-set TRUST_TO_UNTRUST from zone trust\n",
        "set security nat source rule-set TRUST_TO_UNTRUST to zone untrust\n",
        "set security nat source rule-set TRUST_TO_UNTRUST rule CORP_SNAT match source-address 10.1.0.0/16\n",
        "set security nat source rule-set TRUST_TO_UNTRUST rule CORP_SNAT then source-nat pool CORP_POOL\n",
        "set security nat source rule-set TRUST_TO_UNTRUST rule GUEST_SNAT match source-address 10.2.0.0/16\n",
        "set security nat source rule-set TRUST_TO_UNTRUST rule GUEST_SNAT then source-nat pool GUEST_POOL\n",
        "set security nat destination pool WEB_POOL address 10.10.10.10/32 port 8443\n",
        "set security nat destination rule-set UNTRUST_DNAT from zone untrust\n",
        "set security nat destination rule-set UNTRUST_DNAT rule WEB_VIP match destination-address 203.0.113.50/32\n",
        "set security nat destination rule-set UNTRUST_DNAT rule WEB_VIP then destination-nat pool WEB_POOL\n",
    );

    let tree = Tree::from_str(Platform::JuniperJunos, cfg).expect("parse junos");
    let model = lower_tree_model_only_ref(&tree)
        .expect("lower junos")
        .neutral;

    assert_eq!(
        model.nat_pools().map_or(0, std::collections::BTreeMap::len),
        3
    );
    assert!(
        model
            .nat_pools()
            .is_some_and(|m| m.contains_key("CORP_POOL"))
    );
    assert!(
        model
            .nat_pools()
            .is_some_and(|m| m.contains_key("GUEST_POOL"))
    );
    assert!(
        model
            .nat_pools()
            .is_some_and(|m| m.contains_key("WEB_POOL"))
    );

    assert_eq!(model.nat_rules().len(), 3);

    let r0 = &model.nat_rules()[0];
    assert_eq!(r0.name, "TRUST_TO_UNTRUST/CORP_SNAT");
    assert_eq!(r0.direction, NatDirection::Source);
    assert_eq!(r0.kind, NatKind::DynamicPool);
    assert_eq!(r0.pool_name.as_deref(), Some("CORP_POOL"));
    assert_eq!(
        r0.match_ipv4_prefix(),
        Some("10.1.0.0/16".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(
        r0.translated_ipv4_prefix(),
        Some("203.0.113.0/28".parse::<Ipv4Prefix>().expect("pfx"))
    );

    let r1 = &model.nat_rules()[1];
    assert_eq!(r1.name, "TRUST_TO_UNTRUST/GUEST_SNAT");
    assert_eq!(r1.direction, NatDirection::Source);
    assert_eq!(r1.pool_name.as_deref(), Some("GUEST_POOL"));
    assert_eq!(
        r1.translated_ipv4_prefix(),
        Some("198.51.100.0/29".parse::<Ipv4Prefix>().expect("pfx"))
    );

    let r2 = &model.nat_rules()[2];
    assert_eq!(r2.name, "UNTRUST_DNAT/WEB_VIP");
    assert_eq!(r2.direction, NatDirection::Destination);
    assert_eq!(r2.kind, NatKind::Static);
    assert_eq!(r2.pool_name.as_deref(), Some("WEB_POOL"));
    assert_eq!(
        r2.match_ipv4_prefix(),
        Some("203.0.113.50/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(
        r2.translated_ipv4_prefix(),
        Some("10.10.10.10/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert!(r2.overload);
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn fortios_vip_portforward_dnat_ippool_snat_and_service_groups() {
    let cfg = concat!(
        "config system global\n",
        "    set hostname \"fgt-edge-01\"\n",
        "end\n",
        "config firewall vip\n",
        "    edit \"WEB_VIP\"\n",
        "        set extip 203.0.113.44\n",
        "        set mappedip \"10.20.0.10\"\n",
        "        set extintf \"wan1\"\n",
        "        set portforward enable\n",
        "        set protocol tcp\n",
        "        set extport 443\n",
        "        set mappedport 8443\n",
        "    next\n",
        "end\n",
        "config firewall ippool\n",
        "    edit \"OUTBOUND_SNAT\"\n",
        "        set startip 203.0.113.100\n",
        "        set endip 203.0.113.103\n",
        "    next\n",
        "end\n",
        "config firewall service group\n",
        "    edit \"WEB_SVC_GRP\"\n",
        "        set member \"HTTP\" \"HTTPS\"\n",
        "    next\n",
        "end\n",
        "config application list\n",
        "    edit \"CORP_APP_LIST\"\n",
        "        config entries\n",
        "            edit 1\n",
        "                set application \"ssl\" \"dns\"\n",
        "            next\n",
        "        end\n",
        "    next\n",
        "end\n",
        "config system zone\n",
        "    edit \"trust\"\n",
        "        set interface \"port1\"\n",
        "    next\n",
        "    edit \"untrust\"\n",
        "        set interface \"wan1\"\n",
        "    next\n",
        "end\n",
        "config firewall policy\n",
        "    edit 1\n",
        "        set name \"allow-corp-apps\"\n",
        "        set srcintf \"trust\"\n",
        "        set dstintf \"untrust\"\n",
        "        set srcaddr \"all\"\n",
        "        set dstaddr \"all\"\n",
        "        set action accept\n",
        "        set service \"WEB_SVC_GRP\"\n",
        "        set application-list \"CORP_APP_LIST\"\n",
        "    next\n",
        "end\n",
    );

    let tree = Tree::from_str(Platform::FortinetFortios, cfg).expect("parse fortios");
    let mut model = lower_tree_model_only_ref(&tree)
        .expect("lower fortios")
        .neutral;

    // DNAT NatRule + VirtualServer for port-forwarding VIP
    let vip_rule = model
        .nat_rules()
        .iter()
        .find(|r| r.name == "WEB_VIP")
        .expect("WEB_VIP nat rule");
    assert_eq!(vip_rule.direction, NatDirection::Destination);
    assert_eq!(vip_rule.kind, NatKind::Static);
    assert_eq!(
        vip_rule.match_ipv4_prefix(),
        Some("203.0.113.44/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(
        vip_rule.translated_ipv4_prefix(),
        Some("10.20.0.10/32".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert_eq!(vip_rule.ip_protocol, Some(6));
    assert_eq!(vip_rule.match_port, Some(443));
    assert_eq!(vip_rule.translated_port, Some(8443));
    assert!(vip_rule.overload);

    let vs = model
        .virtual_servers()
        .and_then(|m| m.get("WEB_VIP"))
        .expect("WEB_VIP virtual server");
    assert_eq!(vs.vip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)));
    assert_eq!(vs.vip_port, Some(443));
    assert_eq!(vs.protocol, Some(6));
    let lb_pool = model
        .lb_pools()
        .and_then(|m| m.get(&vs.pool_name))
        .expect("vip lb pool");
    assert_eq!(lb_pool.members.len(), 1);
    assert_eq!(
        lb_pool.members[0].address,
        IpAddr::V4(Ipv4Addr::new(10, 20, 0, 10))
    );
    assert_eq!(lb_pool.members[0].port, 8443);

    // SNAT NatRule + NatPool for ippool
    let snat_rule = model
        .nat_rules()
        .iter()
        .find(|r| r.name == "OUTBOUND_SNAT")
        .expect("OUTBOUND_SNAT nat rule");
    assert_eq!(snat_rule.direction, NatDirection::Source);
    assert_eq!(snat_rule.kind, NatKind::DynamicPool);
    assert_eq!(snat_rule.pool_name.as_deref(), Some("OUTBOUND_SNAT"));
    assert_eq!(
        snat_rule.translated_ipv4_prefix(),
        Some("203.0.113.100/30".parse::<Ipv4Prefix>().expect("pfx"))
    );
    assert!(
        model
            .nat_pools()
            .is_some_and(|m| m.contains_key("OUTBOUND_SNAT"))
    );

    // Application groups lowered & bound on policy
    assert_eq!(
        model.security.as_deref().unwrap().application_groups["WEB_SVC_GRP"].members,
        vec!["HTTP".to_string(), "HTTPS".to_string()]
    );
    assert_eq!(
        model.security.as_deref().unwrap().application_groups["CORP_APP_LIST"].members,
        vec!["ssl".to_string(), "dns".to_string()]
    );
    assert_eq!(model.zone_policies().len(), 1);
    assert!(
        model.zone_policies()[0]
            .applications
            .contains("WEB_SVC_GRP")
    );
    assert!(
        model.zone_policies()[0]
            .applications
            .contains("CORP_APP_LIST")
    );

    model.shrink_to_fit();
    let json = serde_json::to_string(&model).expect("serialize");
    assert!(json.contains("WEB_SVC_GRP"));
}

#[test]
fn panos_application_group_lowering_and_signature_resolution() {
    let cfg = concat!(
        "set deviceconfig system hostname pan-app-01\n",
        "set network interface ethernet ethernet1/1 layer3 ip 10.0.1.1/24\n",
        "set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24\n",
        "set vsys vsys1 zone TRUST network layer3 [ ethernet1/1 ]\n",
        "set vsys vsys1 zone UNTRUST network layer3 [ ethernet1/2 ]\n",
        "set vsys vsys1 application-group WEB_LEAF members [ web-browsing ssl ]\n",
        "set vsys vsys1 application-group CORP_APPS members [ WEB_LEAF dns tcp/8443 ]\n",
        "set vsys vsys1 rulebase security rules allow-corp from [ TRUST ]\n",
        "set vsys vsys1 rulebase security rules allow-corp to [ UNTRUST ]\n",
        "set vsys vsys1 rulebase security rules allow-corp source [ any ]\n",
        "set vsys vsys1 rulebase security rules allow-corp destination [ any ]\n",
        "set vsys vsys1 rulebase security rules allow-corp application [ CORP_APPS ]\n",
        "set vsys vsys1 rulebase security rules allow-corp action allow\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(
        model
            .security
            .as_deref()
            .map_or(0, |s| s.application_groups.len()),
        2
    );
    assert_eq!(
        model.security.as_deref().unwrap().application_groups["WEB_LEAF"].members,
        vec!["web-browsing".to_string(), "ssl".to_string()]
    );
    assert_eq!(
        model.security.as_deref().unwrap().application_groups["CORP_APPS"].members,
        vec![
            "WEB_LEAF".to_string(),
            "dns".to_string(),
            "tcp/8443".to_string()
        ]
    );
    assert_eq!(model.zone_policies().len(), 1);
    assert!(model.zone_policies()[0].applications.contains("CORP_APPS"));

    assert_eq!(
        resolve_firewall_application("web-browsing"),
        Some((IpProtocol::Tcp, Some(PortRange::single(80))))
    );
    assert_eq!(
        resolve_firewall_application("ssl"),
        Some((IpProtocol::Tcp, Some(PortRange::single(443))))
    );
    assert_eq!(
        resolve_firewall_application("tcp/8443"),
        Some((IpProtocol::Tcp, Some(PortRange::single(8443))))
    );
    assert_eq!(
        resolve_firewall_application("udp/500"),
        Some((IpProtocol::Udp, Some(PortRange::single(500))))
    );
}
