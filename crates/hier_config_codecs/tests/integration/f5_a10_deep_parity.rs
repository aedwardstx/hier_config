//! Deep parity tests for F5 BIG-IP TMSH/iRule and A10 ACOS SLB/NAT lowering.

use crate::common::{assert_all, assert_eqs, ip_pfx, ip4, nh_ip, v4_pfx};
use std::net::Ipv4Addr;

use hier_config_codecs::{LbVendor, parse_f5_tmsh_config, parse_lb_config};
use hier_config_ir::{LbAlgorithm, NatDirection, NatKind, NeutralConfig, SnatMode, SwitchportMode};

#[test]
fn f5_tmsh_net_self_vlan_and_net_route_lowering() {
    let cfg = "\
#TMSH-VERSION: 15.1.5
sys global-settings {
    hostname f5-dc1-01
}
net self /Common/self_ext {
    address 192.0.2.1/24
    vlan /Common/VLAN_EXT
}
net vlan /Common/VLAN_EXT {
    tag 100
}
net route /Common/default_gw {
    network default
    gw 192.0.2.254
}
net route /Common/corp_net {
    gw 192.0.2.253
    network 10.20.0.0/16
}
";
    let model = parse_f5_tmsh_config(cfg);
    let self_ext = &model.interfaces["self_ext"];
    let sr = &model.routing.static_routes;
    assert_all!(
        sr.iter().any(|r| r.prefix == ip_pfx("0.0.0.0/0") && r.next_hop == nh_ip(ip4(192, 0, 2, 254)));
        sr.iter().any(|r| r.prefix == ip_pfx("10.20.0.0/16") && r.next_hop == nh_ip(ip4(192, 0, 2, 253)));
    );
    assert_eqs!(
        model.system.hostname.as_deref() => Some("f5-dc1-01");
        model.vlans().and_then(|m| m.get(&100)).and_then(|v| v.name.as_deref()) => Some("VLAN_EXT");
        self_ext.ipv4_addresses() => vec![v4_pfx("192.0.2.1/24")];
        self_ext.access_vlan() => Some(100); self_ext.switchport_mode() => Some(SwitchportMode::Access);
        sr.len() => 2;
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn f5_tmsh_snatpool_monitors_and_irule_pool_selection() {
    let cfg = "\
ltm snatpool /Common/snat_edge {
    members {
        /Common/198.51.100.50
        /Common/198.51.100.51
    }
}
ltm monitor http /Common/mon_http_health {
    defaults-from /Common/http
    interval 5
}
ltm monitor https /Common/mon_https_health {
    defaults-from /Common/https
}
ltm monitor tcp /Common/mon_tcp_health {
    defaults-from /Common/tcp
}
ltm pool /Common/web_pool {
    load-balancing-mode least-connections-member
    monitor /Common/mon_http_health
    members {
        /Common/10.10.1.11:8080 {
            address 10.10.1.11
            ratio 3
        }
    }
}
ltm pool /Common/api_pool {
    monitor min 1 of { /Common/mon_https_health /Common/mon_tcp_health }
    members {
        /Common/10.10.2.21:8443 {
            address 10.10.2.21
        }
    }
}
ltm rule /Common/irule_web_select {
    when HTTP_REQUEST {
        if { [HTTP::uri] starts_with \"/api\" } {
            pool /Common/api_pool
        } else {
            pool /Common/web_pool
        }
    }
}
ltm rule /Common/irule_direct_api {
    when CLIENT_ACCEPTED {
        pool /Common/api_pool
    }
}
ltm virtual /Common/vs_web_irule {
    destination /Common/203.0.113.10:80
    ip-protocol tcp
    rules {
        /Common/irule_web_select
    }
    source-address-translation {
        type snat
        pool /Common/snat_edge
    }
}
ltm virtual /Common/vs_api_direct {
    destination /Common/203.0.113.11:443
    ip-protocol tcp
    rules { /Common/irule_direct_api }
}
ltm virtual /Common/vs_explicit_pool {
    destination /Common/203.0.113.12:8080
    ip-protocol tcp
    pool /Common/web_pool
    rules {
        /Common/irule_direct_api
    }
}
";
    let model = parse_f5_tmsh_config(cfg);
    let nat_pool = &model.nat_pools().unwrap()["snat_edge"];
    let (web_pool, api_pool) = (
        &model.lb_pools().unwrap()["web_pool"],
        &model.lb_pools().unwrap()["api_pool"],
    );
    let vs = model.virtual_servers().unwrap();
    let snat_rule = model
        .nat_rules()
        .iter()
        .find(|r| r.pool_name.as_deref() == Some("snat_edge"))
        .expect("snat");
    assert!(snat_rule.overload);
    assert_eqs!(
        nat_pool.start_ip => Ipv4Addr::new(198, 51, 100, 50); nat_pool.end_ip => Ipv4Addr::new(198, 51, 100, 51);
        nat_pool.prefix_len => 32;
        web_pool.algorithm => LbAlgorithm::LeastConnections;
        web_pool.health_monitor.as_deref() => Some("mon_http_health"); web_pool.members[0].weight => 3;
        api_pool.health_monitor.as_deref() => Some("mon_https_health");
        vs["vs_web_irule"].pool_name => "web_pool";
        vs["vs_web_irule"].snat => SnatMode::Pool(ip4(198, 51, 100, 50));
        snat_rule.direction => NatDirection::Source; snat_rule.kind => NatKind::DynamicPool;
        vs["vs_api_direct"].pool_name => "api_pool"; vs["vs_explicit_pool"].pool_name => "web_pool";
    );
}

#[test]
fn a10_acos_slb_server_and_service_group_weights_and_health_check() {
    let cfg = "\
hostname a10-lb-01
slb server srv-web1 10.1.1.11
slb server srv-web2 10.1.1.12
slb service-group sg-web tcp
    method weighted-rr
    health-check hc-http
    member srv-web1:8080 priority 5
    member srv-web2:8080 weight 3
slb service-group sg-dns udp
    health-check hc-udp
    member srv-web1 53
        priority 2
        disable
";
    let mut model = NeutralConfig::new();
    parse_lb_config(LbVendor::A10Acos, cfg, &mut model);
    let (sg_web, sg_dns) = (
        &model.lb_pools().unwrap()["sg-web"],
        &model.lb_pools().unwrap()["sg-dns"],
    );
    assert!(!sg_dns.members[0].enabled);
    assert_eqs!(
        model.system.hostname.as_deref() => Some("a10-lb-01");
        sg_web.algorithm => LbAlgorithm::WeightedRoundRobin;
        sg_web.health_monitor.as_deref() => Some("hc-http"); sg_web.members.len() => 2;
        sg_web.members[0].address => ip4(10, 1, 1, 11); sg_web.members[0].port => 8080; sg_web.members[0].weight => 5;
        sg_web.members[1].address => ip4(10, 1, 1, 12); sg_web.members[1].weight => 3;
        sg_dns.health_monitor.as_deref() => Some("hc-udp");
        sg_dns.members[0].port => 53; sg_dns.members[0].weight => 2;
    );
}

#[test]
fn a10_acos_ip_nat_pool_and_virtual_server_snat_and_disable() {
    let cfg = "\
ip nat pool snat-web 198.51.100.10 198.51.100.20 netmask /24
ip nat pool snat-api 203.0.113.10 203.0.113.15 netmask 255.255.255.0
slb virtual-server vs-app 203.0.113.100
    port 80 http
        service-group sg-web
        source-nat pool snat-web
    port 443 https
        service-group sg-web
        source-nat pool snat-api
        disable
";
    let mut model = NeutralConfig::new();
    parse_lb_config(LbVendor::A10Acos, cfg, &mut model);
    let p_web = &model.nat_pools().unwrap()["snat-web"];
    let (vs80, vs443) = (
        &model.virtual_servers().unwrap()["vs-app:80"],
        &model.virtual_servers().unwrap()["vs-app:443"],
    );
    assert_all!(
        vs80.enabled; !vs443.enabled;
        model.nat_rules().iter().all(|r| r.direction == NatDirection::Source && r.kind == NatKind::DynamicPool && r.overload);
    );
    assert_eqs!(
        p_web.start_ip => Ipv4Addr::new(198, 51, 100, 10); p_web.end_ip => Ipv4Addr::new(198, 51, 100, 20);
        p_web.prefix_len => 24; model.nat_pools().unwrap()["snat-api"].prefix_len => 24;
        vs80.vip_port => Some(80); vs80.protocol => Some(6); vs80.snat => SnatMode::Pool(ip4(198, 51, 100, 10));
        vs443.vip_port => Some(443); vs443.protocol => Some(6); vs443.snat => SnatMode::Pool(ip4(203, 0, 113, 10));
        model.nat_rules().len() => 2;
    );
}
