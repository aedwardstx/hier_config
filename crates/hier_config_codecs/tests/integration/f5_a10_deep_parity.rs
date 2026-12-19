//! Deep parity tests for F5 BIG-IP TMSH/iRule and A10 ACOS SLB/NAT lowering.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{LbVendor, parse_f5_tmsh_config, parse_lb_config};
use hier_config_ir::{
    IpPrefix, Ipv4Prefix, LbAlgorithm, NatDirection, NatKind, NeutralConfig, SnatMode,
    StaticRouteNextHop, SwitchportMode,
};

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

    assert_eq!(model.system.hostname.as_deref(), Some("f5-dc1-01"));
    assert_eq!(
        model
            .vlans()
            .and_then(|m| m.get(&100))
            .and_then(|v| v.name.as_deref()),
        Some("VLAN_EXT")
    );

    let self_ext = model.interfaces.get("self_ext").expect("self_ext iface");
    assert_eq!(
        self_ext.ipv4_addresses(),
        vec!["192.0.2.1/24".parse::<Ipv4Prefix>().expect("self pfx")]
    );
    assert_eq!(self_ext.access_vlan(), Some(100));
    assert_eq!(self_ext.switchport_mode(), Some(SwitchportMode::Access));

    assert_eq!(model.routing.static_routes.len(), 2);
    assert!(model.routing.static_routes.iter().any(|r| {
        r.prefix == "0.0.0.0/0".parse::<IpPrefix>().expect("default")
            && r.next_hop
                == StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
                }
    }));
    assert!(model.routing.static_routes.iter().any(|r| {
        r.prefix == "10.20.0.0/16".parse::<IpPrefix>().expect("corp")
            && r.next_hop
                == StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 253)),
                }
    }));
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

    let nat_pool = model
        .nat_pools()
        .and_then(|m| m.get("snat_edge"))
        .expect("snat_edge pool");
    assert_eq!(nat_pool.start_ip, Ipv4Addr::new(198, 51, 100, 50));
    assert_eq!(nat_pool.end_ip, Ipv4Addr::new(198, 51, 100, 51));
    assert_eq!(nat_pool.prefix_len, 32);

    let web_pool = model
        .lb_pools()
        .and_then(|m| m.get("web_pool"))
        .expect("web_pool");
    assert_eq!(web_pool.algorithm, LbAlgorithm::LeastConnections);
    assert_eq!(web_pool.health_monitor.as_deref(), Some("mon_http_health"));
    assert_eq!(web_pool.members[0].weight, 3);

    let api_pool = model
        .lb_pools()
        .and_then(|m| m.get("api_pool"))
        .expect("api_pool");
    assert_eq!(api_pool.health_monitor.as_deref(), Some("mon_https_health"));

    let vs_web = model
        .virtual_servers()
        .and_then(|m| m.get("vs_web_irule"))
        .expect("vs_web_irule");
    assert_eq!(vs_web.pool_name, "web_pool");
    assert_eq!(
        vs_web.snat,
        SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)))
    );

    let snat_rule = model
        .nat_rules()
        .iter()
        .find(|r| r.pool_name.as_deref() == Some("snat_edge"))
        .expect("SNAT NatRule for snat_edge");
    assert_eq!(snat_rule.direction, NatDirection::Source);
    assert_eq!(snat_rule.kind, NatKind::DynamicPool);
    assert!(snat_rule.overload);

    assert_eq!(
        model.virtual_servers().unwrap()["vs_api_direct"].pool_name,
        "api_pool"
    );
    assert_eq!(
        model.virtual_servers().unwrap()["vs_explicit_pool"].pool_name,
        "web_pool"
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

    assert_eq!(model.system.hostname.as_deref(), Some("a10-lb-01"));

    let sg_web = model
        .lb_pools()
        .and_then(|m| m.get("sg-web"))
        .expect("sg-web");
    assert_eq!(sg_web.algorithm, LbAlgorithm::WeightedRoundRobin);
    assert_eq!(sg_web.health_monitor.as_deref(), Some("hc-http"));
    assert_eq!(sg_web.members.len(), 2);
    assert_eq!(
        sg_web.members[0].address,
        IpAddr::V4(Ipv4Addr::new(10, 1, 1, 11))
    );
    assert_eq!(sg_web.members[0].port, 8080);
    assert_eq!(sg_web.members[0].weight, 5);
    assert_eq!(
        sg_web.members[1].address,
        IpAddr::V4(Ipv4Addr::new(10, 1, 1, 12))
    );
    assert_eq!(sg_web.members[1].weight, 3);

    let sg_dns = model
        .lb_pools()
        .and_then(|m| m.get("sg-dns"))
        .expect("sg-dns");
    assert_eq!(sg_dns.health_monitor.as_deref(), Some("hc-udp"));
    assert_eq!(sg_dns.members[0].port, 53);
    assert_eq!(sg_dns.members[0].weight, 2);
    assert!(!sg_dns.members[0].enabled);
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

    let p_web = model
        .nat_pools()
        .and_then(|m| m.get("snat-web"))
        .expect("snat-web");
    assert_eq!(p_web.start_ip, Ipv4Addr::new(198, 51, 100, 10));
    assert_eq!(p_web.end_ip, Ipv4Addr::new(198, 51, 100, 20));
    assert_eq!(p_web.prefix_len, 24);
    assert_eq!(model.nat_pools().unwrap()["snat-api"].prefix_len, 24);

    let vs80 = model
        .virtual_servers()
        .and_then(|m| m.get("vs-app:80"))
        .expect("vs-app:80");
    assert_eq!(vs80.vip_port, Some(80));
    assert_eq!(vs80.protocol, Some(6));
    assert!(vs80.enabled);
    assert_eq!(
        vs80.snat,
        SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
    );

    let vs443 = model
        .virtual_servers()
        .and_then(|m| m.get("vs-app:443"))
        .expect("vs-app:443");
    assert_eq!(vs443.vip_port, Some(443));
    assert_eq!(vs443.protocol, Some(6));
    assert!(!vs443.enabled);
    assert_eq!(
        vs443.snat,
        SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
    );

    assert_eq!(model.nat_rules().len(), 2);
    assert!(model.nat_rules().iter().all(|r| {
        r.direction == NatDirection::Source && r.kind == NatKind::DynamicPool && r.overload
    }));
}
