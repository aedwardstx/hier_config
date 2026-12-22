//! Integration tests for Section 2B parity:
//! - Cisco ASA Twice-NAT 3-section ordering (before-auto -> object auto-NAT -> after-auto)
//! - Juniper Junos SRX multi-pool source & destination NAT
//! - Fortinet `FortiOS` `config firewall vip` (DNAT / port-forward VIP) & `config firewall ippool` (SNAT)
//! - Application-ID groups (PAN-OS `application-group`, `FortiOS` `service group` / `application-list`)

use crate::common::{app_group, assert_all, assert_eqs, ip4, lower_raw, v4_pfx};
use hier_config_codecs::cisco_asa_codecs::parse_cisco_asa_config;
use hier_config_codecs::palo_alto_codecs::parse_palo_alto_config;
use hier_config_core::Platform;
use hier_config_ir::firewall::resolve_firewall_application;
use hier_config_ir::policy_fwd::{NatDirection, NatKind};
use hier_config_ir::primitives::{IpProtocol, PortRange};

#[allow(clippy::cognitive_complexity)]
#[test]
fn asa_twice_nat_respects_three_section_ordering() {
    // Deliberately place Section 3 (after-auto) first, Section 2 (object auto-NAT) second,
    // and Section 1 (manual before-auto) last in the config text to verify exact 3-section
    // ordering: Section 1 -> Section 2 -> Section 3.
    let cfg = "\
ASA Version 9.16
hostname asa-twice-nat
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
object network REAL_NET
 subnet 10.10.0.0 255.255.255.0
object network MAPPED_S1
 host 203.0.113.10
object network MAPPED_S3
 host 203.0.113.30
object network REMOTE_MAPPED
 host 198.51.100.50
object network REMOTE_REAL
 host 172.16.50.50
nat (inside,outside) after-auto source dynamic REAL_NET MAPPED_S3
object network AUTO_HOST
 host 10.10.0.20
 nat (inside,outside) static 203.0.113.20
nat (inside,outside) source static REAL_NET MAPPED_S1 destination static REMOTE_MAPPED REMOTE_REAL
";
    let model = parse_cisco_asa_config(cfg);
    let r = model.nat_rules();
    assert_all!(r[0].name.starts_with("asa-nat-s1-"); r[1].name.ends_with("-dst"); r[3].name.starts_with("asa-nat-s3-"));
    assert_eqs!(
        r.len() => 4;
        (r[0].direction, r[0].kind) => (NatDirection::Source, NatKind::Static);
        r[0].match_ipv4_prefix() => Some(v4_pfx("10.10.0.0/24"));
        r[0].translated_ipv4_prefix() => Some(v4_pfx("203.0.113.10/32"));
        r[1].direction => NatDirection::Destination;
        r[1].match_ipv4_prefix() => Some(v4_pfx("198.51.100.50/32"));
        r[1].translated_ipv4_prefix() => Some(v4_pfx("172.16.50.50/32"));
        r[2].name => "asa-nat-s2-AUTO_HOST";
        (r[2].direction, r[2].kind) => (NatDirection::Source, NatKind::Static);
        r[2].match_ipv4_prefix() => Some(v4_pfx("10.10.0.20/32"));
        r[2].translated_ipv4_prefix() => Some(v4_pfx("203.0.113.20/32"));
        (r[3].direction, r[3].kind) => (NatDirection::Source, NatKind::DynamicPool);
        r[3].pool_name.as_deref() => Some("MAPPED_S3");
        r[3].translated_ipv4_prefix() => Some(v4_pfx("203.0.113.30/32"));
    );
}

#[allow(clippy::cognitive_complexity)]
#[test]
fn junos_srx_multi_pool_source_and_destination_nat() {
    let cfg = "\
set system host-name srx-nat-01
set security nat source pool CORP_POOL address 203.0.113.0/28
set security nat source pool GUEST_POOL address 198.51.100.0/29
set security nat source rule-set TRUST_TO_UNTRUST from zone trust
set security nat source rule-set TRUST_TO_UNTRUST to zone untrust
set security nat source rule-set TRUST_TO_UNTRUST rule CORP_SNAT match source-address 10.1.0.0/16
set security nat source rule-set TRUST_TO_UNTRUST rule CORP_SNAT then source-nat pool CORP_POOL
set security nat source rule-set TRUST_TO_UNTRUST rule GUEST_SNAT match source-address 10.2.0.0/16
set security nat source rule-set TRUST_TO_UNTRUST rule GUEST_SNAT then source-nat pool GUEST_POOL
set security nat destination pool WEB_POOL address 10.10.10.10/32 port 8443
set security nat destination rule-set UNTRUST_DNAT from zone untrust
set security nat destination rule-set UNTRUST_DNAT rule WEB_VIP match destination-address 203.0.113.50/32
set security nat destination rule-set UNTRUST_DNAT rule WEB_VIP then destination-nat pool WEB_POOL
";
    let model = lower_raw(Platform::JuniperJunos, cfg).neutral;
    let pools = model.nat_pools().expect("nat pools");
    let r = model.nat_rules();
    assert_all!(pools.contains_key("CORP_POOL"); pools.contains_key("GUEST_POOL"); pools.contains_key("WEB_POOL"); r[2].overload);
    assert_eqs!(
        pools.len() => 3; r.len() => 3;
        r[0].name => "TRUST_TO_UNTRUST/CORP_SNAT"; r[0].direction => NatDirection::Source;
        r[0].kind => NatKind::DynamicPool; r[0].pool_name.as_deref() => Some("CORP_POOL");
        r[0].match_ipv4_prefix() => Some(v4_pfx("10.1.0.0/16"));
        r[0].translated_ipv4_prefix() => Some(v4_pfx("203.0.113.0/28"));
        r[1].name => "TRUST_TO_UNTRUST/GUEST_SNAT"; r[1].direction => NatDirection::Source;
        r[1].pool_name.as_deref() => Some("GUEST_POOL");
        r[1].translated_ipv4_prefix() => Some(v4_pfx("198.51.100.0/29"));
        r[2].name => "UNTRUST_DNAT/WEB_VIP"; r[2].direction => NatDirection::Destination;
        r[2].kind => NatKind::Static; r[2].pool_name.as_deref() => Some("WEB_POOL");
        r[2].match_ipv4_prefix() => Some(v4_pfx("203.0.113.50/32"));
        r[2].translated_ipv4_prefix() => Some(v4_pfx("10.10.10.10/32"));
    );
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

    let mut model = lower_raw(Platform::FortinetFortios, cfg).neutral;
    let vip = model
        .nat_rules()
        .iter()
        .find(|r| r.name == "WEB_VIP")
        .expect("WEB_VIP");
    let vs = &model.virtual_servers().unwrap()["WEB_VIP"];
    let lb = &model.lb_pools().unwrap()[&vs.pool_name];
    let snat = model
        .nat_rules()
        .iter()
        .find(|r| r.name == "OUTBOUND_SNAT")
        .expect("OUTBOUND_SNAT");
    assert_all!(
        vip.overload; model.nat_pools().is_some_and(|m| m.contains_key("OUTBOUND_SNAT"));
        model.zone_policies()[0].applications.contains("WEB_SVC_GRP");
        model.zone_policies()[0].applications.contains("CORP_APP_LIST");
    );
    assert_eqs!(
        vip.direction => NatDirection::Destination; vip.kind => NatKind::Static;
        vip.match_ipv4_prefix() => Some(v4_pfx("203.0.113.44/32"));
        vip.translated_ipv4_prefix() => Some(v4_pfx("10.20.0.10/32"));
        vip.ip_protocol => Some(6); vip.match_port => Some(443); vip.translated_port => Some(8443);
        vs.vip => ip4(203, 0, 113, 44); vs.vip_port => Some(443); vs.protocol => Some(6);
        lb.members.len() => 1; lb.members[0].address => ip4(10, 20, 0, 10); lb.members[0].port => 8443;
        snat.direction => NatDirection::Source; snat.kind => NatKind::DynamicPool;
        snat.pool_name.as_deref() => Some("OUTBOUND_SNAT");
        snat.translated_ipv4_prefix() => Some(v4_pfx("203.0.113.100/30"));
        app_group(&model, "WEB_SVC_GRP").members => vec!["HTTP", "HTTPS"];
        app_group(&model, "CORP_APP_LIST").members => vec!["ssl", "dns"];
        model.zone_policies().len() => 1;
    );
    model.shrink_to_fit();
    assert!(
        serde_json::to_string(&model)
            .expect("serialize")
            .contains("WEB_SVC_GRP")
    );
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
        app_group(&model, "WEB_LEAF").members,
        vec!["web-browsing", "ssl"]
    );
    assert_eq!(
        app_group(&model, "CORP_APPS").members,
        vec!["WEB_LEAF", "dns", "tcp/8443"]
    );
    assert_eq!(model.zone_policies().len(), 1);
    assert!(model.zone_policies()[0].applications.contains("CORP_APPS"));

    for (app, proto, port) in [
        ("web-browsing", IpProtocol::Tcp, 80),
        ("ssl", IpProtocol::Tcp, 443),
        ("tcp/8443", IpProtocol::Tcp, 8443),
        ("udp/500", IpProtocol::Udp, 500),
    ] {
        assert_eq!(
            resolve_firewall_application(app),
            Some((proto, Some(PortRange::single(port)))),
            "{app}"
        );
    }
}
