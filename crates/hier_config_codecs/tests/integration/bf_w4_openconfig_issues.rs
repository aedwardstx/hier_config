//! Regression and end-to-end tests for Wave 4 (`#8027` `OpenConfig` JSON/YANG codec).

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use crate::common::{
    assert_all, assert_contains_all, assert_eqs, bgp0, ip_pfx, ip4, ip6, mgmt, nh_iface_ip, ospf0,
    render_text, v4_pfx, v6_addr, v6_pfx,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{OpenConfigError, emit_openconfig_json, parse_openconfig_json};
use hier_config_core::Platform;
use hier_config_ir::{
    AclAction, BgpOrigin, DEFAULT_VRF, IpPrefix, IpProtocol, NeutralConfig, NeutralDeviceConfig,
    PortRange, RoutePolicyAction, RoutePolicyContext, SoaIpv4AclMatcher, StaticRouteNextHop,
    SwitchportMode, TcpFlags, evaluate_route_policy_full,
};

#[test]
fn openconfig_system_interfaces_vlans_and_switchport() {
    let payload = r#"{"openconfig-system:system":{"config":{"hostname":"edge-oc-1"},"dns":{"servers":{"server":[{
        "address":"1.1.1.1","config":{"address":"1.1.1.1"}},{"address":"8.8.8.8","config":{"address":"8.8.8.8"}}]}},
        "ntp":{"servers":{"server":[{"address":"192.0.2.123","config":{"address":"192.0.2.123"}}]}}},
        "openconfig-vlan:vlans":{"vlan":[{"vlan-id":10,"config":{"vlan-id":10,"name":"USERS","status":"ACTIVE"}},
        {"vlan-id":20,"config":{"vlan-id":20,"name":"SERVERS","status":"ACTIVE"}},{"vlan-id":99,"config":{
        "vlan-id":99,"name":"DEPRECATED","status":"SUSPENDED"}}]},"openconfig-interfaces:interfaces":{
        "interface":[{"name":"Ethernet1","config":{"name":"Ethernet1","type":"iana-if-type:ethernetCsmacd",
        "description":"Uplink to spine","mtu":9216,"enabled":true},"subinterfaces":{"subinterface":[
        {"index":0,"openconfig-if-ip:ipv4":{"addresses":{"address":[{"ip":"10.0.0.1","config":{"ip":"10.0.0.1",
        "prefix-length":30}}]}},"openconfig-if-ip:ipv6":{"addresses":{"address":[{"ip":"2001:db8:1::1",
        "config":{"ip":"2001:db8:1::1","prefix-length":64}}]}}},{"index":100,"config":{"index":100,"description":"Tenant-A subif",
        "enabled":true},"openconfig-vlan:vlan":{"match":{"single-tagged":{"config":{"vlan-id":100}}}},
        "openconfig-if-ip:ipv4":{"addresses":{"address":[{"ip":"10.100.0.1","config":{"ip":"10.100.0.1",
        "prefix-length":24}}]}}}]}},{"name":"Ethernet2","config":{"name":"Ethernet2","type":"iana-if-type:ethernetCsmacd",
        "description":"Access port","enabled":true},"openconfig-if-ethernet:ethernet":{"config":{"openconfig-if-aggregate:aggregate-id":"Port-Channel1"},
        "openconfig-vlan:switched-vlan":{"config":{"interface-mode":"ACCESS","access-vlan":10}}}},{"name":"Port-Channel1",
        "config":{"name":"Port-Channel1","type":"iana-if-type:ieee8023adLag","enabled":true},"openconfig-if-aggregate:aggregation":{
        "openconfig-vlan:switched-vlan":{"config":{"interface-mode":"TRUNK","native-vlan":10,"trunk-vlans":[
        10,"20..22"]}}}},{"name":"Vlan10","config":{"name":"Vlan10","type":"iana-if-type:l3ipvlan","enabled":true},
        "openconfig-vlan:routed-vlan":{"openconfig-if-ip:ipv4":{"addresses":{"address":[{"ip":"10.10.0.1",
        "config":{"ip":"10.10.0.1","prefix-length":24}}]}}}},{"name":"Ethernet9","config":{"name":"Ethernet9"},
        "state":{"admin-status":"DOWN"}}]}}"#;

    let model = parse_openconfig_json("fallback-host", payload).expect("parse openconfig");
    let tn = &mgmt(&model).time_and_naming;
    let dns: Vec<&str> = tn.dns_servers.iter().map(|s| s.address.as_str()).collect();
    let ntp: Vec<&str> = tn.ntp_servers.iter().map(|s| s.address.as_str()).collect();
    let (eth1, eth1_100, eth2, po1) = (
        &model.interfaces["Ethernet1"],
        &model.interfaces["Ethernet1.100"],
        &model.interfaces["Ethernet2"],
        &model.interfaces["Port-Channel1"],
    );
    assert_all!(
        model.vlans().unwrap()[&10].is_active(); !model.vlans().unwrap()[&99].is_active();
        eth1.is_enabled(); !model.interfaces["Ethernet9"].is_enabled();
    );
    assert_eqs!(
        model.system.hostname.as_deref() => Some("edge-oc-1");
        dns => vec!["1.1.1.1", "8.8.8.8"]; ntp => vec!["192.0.2.123"];
        model.vlans().map_or(0, BTreeMap::len) => 3;
        model.vlans().unwrap()[&10].name.as_deref() => Some("USERS");
        eth1.description.as_deref() => Some("Uplink to spine"); eth1.mtu => Some(9216);
        eth1.ipv4_addresses() => vec![v4_pfx("10.0.0.1/30")];
        eth1.ipv6_addresses() => vec![v6_pfx("2001:db8:1::1/64")];
        eth1_100.description.as_deref() => Some("Tenant-A subif");
        eth1_100.access_vlan() => Some(100);
        eth1_100.ipv4_addresses() => vec![v4_pfx("10.100.0.1/24")];
        eth2.bundle_id() => Some("Port-Channel1");
        eth2.switchport_mode() => Some(SwitchportMode::Access); eth2.access_vlan() => Some(10);
        po1.switchport_mode() => Some(SwitchportMode::Trunk); po1.native_vlan() => Some(10);
        po1.allowed_vlans().map(|v| v.iter().collect::<BTreeSet<_>>()) => Some(BTreeSet::from([10, 20, 21, 22]));
        model.interfaces["Vlan10"].ipv4_addresses() => vec![v4_pfx("10.10.0.1/24")];
    );
}

#[test]
fn openconfig_network_instances_static_bgp_ospf_and_vrf() {
    let payload = r#"{"openconfig-network-instance:network-instances":{"network-instance":[{"name":"default","config":{
        "name":"default","type":"openconfig-network-instance-types:DEFAULT_INSTANCE"},"protocols":{"protocol":[
        {"identifier":"openconfig-policy-types:STATIC","name":"DEFAULT","static-routes":{"static":[{
        "prefix":"0.0.0.0/0","config":{"prefix":"0.0.0.0/0"},"next-hops":{"next-hop":[{"index":"0","config":{
        "index":"0","next-hop":"10.0.0.2","metric":10,"tag":42}}]}},{"prefix":"198.51.100.0/24","config":{
        "prefix":"198.51.100.0/24"},"next-hops":{"next-hop":[{"index":"0","config":{"index":"0","next-hop":"openconfig-local-routing:DROP"}}]}},
        {"prefix":"2001:db8:2::/48","config":{"prefix":"2001:db8:2::/48"},"next-hops":{"next-hop":[{
        "index":"0","config":{"index":"0","next-hop":"2001:db8:1::2"},"interface-ref":{"config":{"interface":"Ethernet1"}}}]}}]}},
        {"identifier":"openconfig-policy-types:BGP","name":"BGP","bgp":{"global":{"config":{"as":65001,
        "router-id":"10.255.0.1"},"use-multiple-paths":{"ebgp":{"config":{"maximum-paths":4,"allow-multiple-as":true}},
        "ibgp":{"config":{"maximum-paths":2}}}},"peer-groups":{"peer-group":[{"peer-group-name":"SPINES",
        "config":{"peer-group-name":"SPINES","peer-as":65000,"send-community":"STANDARD","remove-private-as":"openconfig-bgp-types:PRIVATE_AS_REMOVE_ALL"},
        "transport":{"config":{"local-address":"Loopback0"}},"ebgp-multihop":{"config":{"enabled":true,
        "multihop-ttl":2}},"apply-policy":{"config":{"import-policy":["SPINE_IN"],"export-policy":["SPINE_OUT"]}}}]},
        "neighbors":{"neighbor":[{"neighbor-address":"10.0.0.2","config":{"neighbor-address":"10.0.0.2",
        "peer-group":"SPINES","description":"spine-1"},"afi-safis":{"afi-safi":[{"afi-safi-name":"openconfig-bgp-types:IPV4_UNICAST",
        "config":{"afi-safi-name":"openconfig-bgp-types:IPV4_UNICAST","enabled":true},"ipv4-unicast":{
        "config":{"send-default-route":true}}}]}},{"neighbor-address":"2001:db8:1::2","config":{"neighbor-address":"2001:db8:1::2",
        "peer-as":65000},"afi-safis":{"afi-safi":[{"afi-safi-name":"openconfig-bgp-types:IPV6_UNICAST",
        "config":{"afi-safi-name":"openconfig-bgp-types:IPV6_UNICAST","enabled":true},"apply-policy":{
        "config":{"import-policy":["V6_IN"]}}}]}}]}}},{"identifier":"openconfig-policy-types:OSPF","name":"1",
        "ospfv2":{"global":{"config":{"router-id":"10.255.0.1"}},"areas":{"area":[{"identifier":"0.0.0.0",
        "config":{"identifier":"0.0.0.0"},"interfaces":{"interface":[{"id":"Ethernet1","config":{"id":"Ethernet1",
        "metric":100}},{"id":"Loopback0","config":{"id":"Loopback0","passive":true}}]}},{"identifier":10,
        "config":{"identifier":10,"stub":true}}]}}}]}},{"name":"TENANT_A","config":{"name":"TENANT_A",
        "type":"openconfig-network-instance-types:L3VRF","description":"Tenant A routing table","route-distinguisher":"65001:100",
        "import-route-target":["65001:100"],"export-route-target":["65001:100"]},"interfaces":{"interface":[
        {"id":"Ethernet1.100","config":{"id":"Ethernet1.100","interface":"Ethernet1","subinterface":100}}]},
        "protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[
        {"prefix":"10.200.0.0/16","config":{"prefix":"10.200.0.0/16"},"next-hops":{"next-hop":[{"index":"0",
        "config":{"index":"0","next-hop":"10.100.0.254"}}]}}]}}]}}]}}"#;

    let model = parse_openconfig_json("r1", payload).expect("parse network-instances");
    let vrf = &model.vrfs["TENANT_A"];
    let sr = &model.routing.static_routes;
    let bgp = bgp0(&model);
    let nbr4 = &bgp.neighbors[&ip4(10, 0, 0, 2)];
    let v6_nbr = bgp
        .ipv6_unicast
        .as_ref()
        .expect("v6")
        .neighbor(v6_addr("2001:db8:1::2"))
        .expect("v6 nbr");
    let ospf = ospf0(&model);
    assert_all!(
        vrf.import_route_targets.contains("65001:100"); bgp.multipath_relax;
        nbr4.send_community; nbr4.remove_private_as_all; nbr4.default_originate;
        ospf.is_interface_passive("Loopback0"); ospf.areas[&10].stub;
    );
    assert_eqs!(
        model.system.hostname.as_deref() => Some("r1");
        vrf.description.as_deref() => Some("Tenant A routing table");
        vrf.route_distinguisher.as_deref() => Some("65001:100");
        model.interfaces["Ethernet1.100"].vrf() => Some("TENANT_A");
        sr.len() => 4; sr[0].vrf => DEFAULT_VRF; sr[0].admin_distance => Some(10); sr[0].tag => Some(42);
        sr[1].next_hop => StaticRouteNextHop::Discard;
        sr[2].next_hop => nh_iface_ip("Ethernet1", ip6("2001:db8:1::2"));
        sr[3].vrf => "TENANT_A";
        model.routing.bgp_processes.len() => 1; bgp.local_as => 65001;
        bgp.router_id => Some(Ipv4Addr::new(10, 255, 0, 1));
        bgp.maximum_paths_ebgp => Some(4); bgp.maximum_paths_ibgp => Some(2);
        nbr4.peer_group.as_deref() => Some("SPINES"); nbr4.remote_as => Some(65000);
        nbr4.update_source.as_deref() => Some("Loopback0"); nbr4.ebgp_multihop => Some(2);
        nbr4.activated => Some(true);
        nbr4.import_policy.as_deref() => Some("SPINE_IN"); nbr4.export_policy.as_deref() => Some("SPINE_OUT");
        v6_nbr.import_policy.as_deref() => Some("V6_IN");
        model.routing.ospf_processes.len() => 1; ospf.router_id => Some(Ipv4Addr::new(10, 255, 0, 1));
        ospf.interface_areas.get("Ethernet1") => Some(&0); ospf.interface_costs.get("Ethernet1") => Some(&100);
    );
}

#[test]
fn openconfig_acl_and_routing_policy_evaluation() {
    let payload = r#"{"openconfig-acl:acl":{"acl-sets":{"acl-set":[{"name":"EDGE_IN_V4","type":"openconfig-acl:ACL_IPV4",
        "acl-entries":{"acl-entry":[{"sequence-id":10,"config":{"sequence-id":10,"description":"allow-https"},
        "ipv4":{"config":{"source-address":"10.0.0.0/8","destination-address":"192.0.2.0/24","protocol":"openconfig-packet-match-types:IP_TCP"}},
        "transport":{"config":{"source-port":"1024..65535","destination-port":443,"tcp-flags":["openconfig-packet-match-types:TCP_SYN"]}},
        "actions":{"config":{"forwarding-action":"openconfig-acl:ACCEPT","log-action":"openconfig-acl:LOG_SYSLOG"}}},
        {"sequence-id":20,"config":{"sequence-id":20,"description":"drop-all"},"actions":{"config":{
        "forwarding-action":"openconfig-acl:DROP"}}}]}},{"name":"EDGE_IN_V6","type":"openconfig-acl:ACL_IPV6",
        "acl-entries":{"acl-entry":[{"sequence-id":10,"ipv6":{"config":{"source-address":"2001:db8::/32",
        "protocol":"openconfig-packet-match-types:IP_ICMPV6"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}}]}}]},
        "interfaces":{"interface":[{"id":"Ethernet1","interface-ref":{"config":{"interface":"Ethernet1",
        "subinterface":0}},"ingress-acl-sets":{"ingress-acl-set":[{"set-name":"EDGE_IN_V4","type":"openconfig-acl:ACL_IPV4"},
        {"set-name":"EDGE_IN_V6","type":"openconfig-acl:ACL_IPV6"}]},"egress-acl-sets":{"egress-acl-set":[
        {"set-name":"EDGE_IN_V4","type":"openconfig-acl:ACL_IPV4"}]}}]}},"openconfig-routing-policy:routing-policy":{
        "defined-sets":{"prefix-sets":{"prefix-set":[{"name":"CORP_PREFIXES","config":{"name":"CORP_PREFIXES"},
        "prefixes":{"prefix":[{"ip-prefix":"10.0.0.0/16","masklength-range":"24..32"},{"ip-prefix":"192.0.2.0/24",
        "masklength-range":"exact"}]}}]},"openconfig-bgp-policy:bgp-defined-sets":{"community-sets":{
        "community-set":[{"community-set-name":"GOLD_COMM","config":{"community-set-name":"GOLD_COMM",
        "community-member":["65001:100"]}}]}}},"policy-definitions":{"policy-definition":[{"name":"SPINE_IN",
        "statements":{"statement":[{"name":"accept-corp","conditions":{"match-prefix-set":{"config":{
        "prefix-set":"CORP_PREFIXES"}}},"actions":{"config":{"policy-result":"ACCEPT_ROUTE"},"openconfig-bgp-policy:bgp-actions":{
        "config":{"set-local-pref":250,"set-med":50,"set-route-origin":"IGP"},"set-as-path-prepend":{
        "config":{"asn":65001,"repeat-n":2}},"set-community":{"config":{"options":"ADD"},"inline":{"config":{
        "communities":["65001:200"]}}}}}},{"name":"reject-rest","actions":{"config":{"policy-result":"REJECT_ROUTE"}}}]}}]}}}"#;

    let model = parse_openconfig_json("r-acl", payload).expect("parse acl + routing-policy");
    let (acl4, acl6, eth1, policy) = (
        &model.ipv4_acls().unwrap()["EDGE_IN_V4"],
        &model.ipv6_acls().unwrap()["EDGE_IN_V6"],
        &model.interfaces["Ethernet1"],
        &model.policy.route_policies["SPINE_IN"],
    );
    assert!(acl4.lines[0].log);
    assert_eqs!(
        acl4.lines.len() => 2; acl4.lines[0].protocol => IpProtocol::Tcp;
        acl4.lines[0].src_ports => vec![PortRange::new(1024, 65535).expect("range")];
        acl4.lines[0].dst_ports => vec![PortRange::single(443)];
        acl4.lines[0].tcp_flags => Some(TcpFlags::require_all(TcpFlags::SYN));
        acl6.lines.len() => 1; acl6.lines[0].protocol => IpProtocol::Icmpv6;
        eth1.ingress_ipv4_acl() => Some("EDGE_IN_V4");
        eth1.ingress_ipv6_acl() => Some("EDGE_IN_V6");
        eth1.egress_ipv4_acl() => Some("EDGE_IN_V4");
        policy.statements.len() => 2;
        policy.statements[0].action => RoutePolicyAction::Permit;
        policy.statements[1].action => RoutePolicyAction::Deny;
    );
    let eval = |pfx: &str| {
        let mut ctx = RoutePolicyContext {
            as_path: vec![65000],
            ..RoutePolicyContext::new(ip_pfx(pfx))
        };
        let ok = evaluate_route_policy_full(
            policy,
            &mut ctx,
            &model.policy.prefix_lists,
            &model.policy.community_lists,
            &model.policy.as_path_lists,
            model.ipv4_acls_or_empty(),
            &model.policy.route_policies,
        );
        (ok, ctx)
    };
    let (ok, ctx_ok) = eval("10.0.5.0/24");
    assert_all!(ok; ctx_ok.communities.contains("65001:200"); !eval("203.0.113.0/24").0);
    assert_eqs!(
        ctx_ok.local_preference => 250; ctx_ok.metric => 50;
        ctx_ok.origin => Some(BgpOrigin::Igp); ctx_ok.as_path => vec![65001, 65001, 65000];
    );
}

#[test]
fn openconfig_prefixed_and_unprefixed_keys_equivalent_and_roundtrip() {
    let unprefixed = r#"{"system":{"config":{"hostname":"dual-key-1"},"dns":{"servers":{"server":[{"address":"9.9.9.9"}]}},
        "ntp":{"servers":{"server":[{"address":"192.0.2.10"}]}}},"vlans":{"vlan":[{"vlan-id":50,"config":{
        "vlan-id":50,"name":"VOICE","status":"ACTIVE"}}]},"interfaces":{"interface":[{"name":"Ethernet1",
        "config":{"name":"Ethernet1","description":"WAN","mtu":1500,"enabled":true},"subinterfaces":{
        "subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"172.16.0.1","config":{"ip":"172.16.0.1",
        "prefix-length":30}}]}}}]}}]},"network-instances":{"network-instance":[{"name":"default","config":{
        "name":"default","type":"DEFAULT_INSTANCE"},"protocols":{"protocol":[{"identifier":"STATIC",
        "name":"DEFAULT","static-routes":{"static":[{"prefix":"10.0.0.0/8","next-hops":{"next-hop":[
        {"index":"0","config":{"next-hop":"172.16.0.2","metric":5}}]}}]}}]}}]},"acl":{"acl-sets":{"acl-set":[
        {"name":"WAN_IN","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"ipv4":{"config":{
        "destination-address":"172.16.0.0/30","protocol":"IP_ICMP"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}}]}}]},
        "interfaces":{"interface":[{"id":"Ethernet1","ingress-acl-sets":{"ingress-acl-set":[{"set-name":"WAN_IN",
        "type":"ACL_IPV4"}]}}]}},"routing-policy":{"defined-sets":{"prefix-sets":{"prefix-set":[{"name":"DEFAULT_ONLY",
        "prefixes":{"prefix":[{"ip-prefix":"0.0.0.0/0","masklength-range":"exact"}]}}]}},"policy-definitions":{
        "policy-definition":[{"name":"ALLOW_DEFAULT","statements":{"statement":[{"name":"t1","conditions":{
        "match-prefix-set":{"config":{"prefix-set":"DEFAULT_ONLY"}}},"actions":{"config":{"policy-result":"ACCEPT_ROUTE"}}}]}}]}}}"#;

    let parsed = parse_openconfig_json("ignored", unprefixed).expect("parse unprefixed");
    let emitted = emit_openconfig_json(&parsed).expect("emit prefixed openconfig json");

    // Emitted JSON uses canonical RFC 7951 module-prefixed top-level keys.
    assert_contains_all(
        &emitted,
        &[
            "\"openconfig-system:system\"",
            "\"openconfig-interfaces:interfaces\"",
            "\"openconfig-vlan:vlans\"",
            "\"openconfig-network-instance:network-instances\"",
            "\"openconfig-acl:acl\"",
            "\"openconfig-routing-policy:routing-policy\"",
        ],
    );

    let reparsed = parse_openconfig_json("ignored", &emitted).expect("reparse emitted");
    assert_eqs!(
        reparsed.system.hostname => parsed.system.hostname;
        (&mgmt(&reparsed).time_and_naming.dns_servers, &mgmt(&reparsed).time_and_naming.ntp_servers)
            => (&mgmt(&parsed).time_and_naming.dns_servers, &mgmt(&parsed).time_and_naming.ntp_servers);
        reparsed.vlans() => parsed.vlans(); reparsed.interfaces => parsed.interfaces;
        reparsed.routing.static_routes => parsed.routing.static_routes;
        reparsed.ipv4_acls() => parsed.ipv4_acls();
        reparsed.policy.prefix_lists => parsed.policy.prefix_lists;
        reparsed.policy.route_policies => parsed.policy.route_policies;
    );
}

#[derive(Debug, PartialEq, Eq)]
enum TraceOutcome {
    Delivered { node: String, interface: String },
    DeniedByAcl { node: String, acl: String },
    NoRoute { node: String },
}

fn simulate_ipv4_traceroute(
    devices: &BTreeMap<String, NeutralConfig>,
    start_node: &str,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> (Vec<String>, TraceOutcome) {
    let mut path = Vec::new();
    let mut current = start_node.to_string();

    for _ in 0..8 {
        path.push(current.clone());
        let cfg = &devices[&current];

        // Check if destination belongs to a directly connected subnet on this device.
        for iface in cfg.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            if iface.ipv4_addresses().iter().any(|p| p.contains(dst_ip)) {
                return (
                    path,
                    TraceOutcome::Delivered {
                        node: current,
                        interface: iface.name.to_string(),
                    },
                );
            }
        }

        // Longest-prefix match over static routes in default VRF.
        let best = cfg
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == DEFAULT_VRF)
            .filter_map(|r| match r.prefix {
                IpPrefix::V4(p) if p.contains(dst_ip) => Some((p.prefix_len(), r)),
                _ => None,
            })
            .max_by_key(|(len, _)| *len);

        let Some((_, route)) = best else {
            return (path, TraceOutcome::NoRoute { node: current });
        };

        let next_ip = match &route.next_hop {
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(ip),
            }
            | StaticRouteNextHop::InterfaceAndIp {
                address: IpAddr::V4(ip),
                ..
            } => *ip,
            _ => return (path, TraceOutcome::NoRoute { node: current }),
        };

        // Locate peer device owning `next_ip` and evaluate its ingress IPv4 ACL.
        let peer = devices.iter().find_map(|(name, dev)| {
            dev.interfaces.values().find_map(|iface| {
                let owns = iface.is_enabled()
                    && iface.ipv4_addresses().iter().any(|p| p.addr() == next_ip);
                owns.then(|| (name.clone(), iface))
            })
        });

        let Some((next_node, ingress_iface)) = peer else {
            return (path, TraceOutcome::NoRoute { node: current });
        };

        if let Some(acl_name) = ingress_iface.ingress_ipv4_acl()
            && let Some(acl) = devices[&next_node]
                .ipv4_acls()
                .and_then(|m| m.get(acl_name))
        {
            let matcher = SoaIpv4AclMatcher::from_ip_access_list(acl);
            let decision = matcher
                .first_match(
                    src_ip.to_bits(),
                    dst_ip.to_bits(),
                    proto,
                    src_port,
                    dst_port,
                )
                .map_or(AclAction::Deny, |(_, act)| act);
            if decision == AclAction::Deny {
                path.push(next_node.clone());
                return (
                    path,
                    TraceOutcome::DeniedByAcl {
                        node: next_node,
                        acl: acl_name.to_string(),
                    },
                );
            }
        }

        current = next_node;
    }

    (path, TraceOutcome::NoRoute { node: current })
}

#[test]
fn openconfig_multi_device_topology_convergence_traceroute_and_cross_vendor_render() {
    let leaf1_json = r#"{"openconfig-system:system":{"config":{"hostname":"leaf-1"}},"openconfig-interfaces:interfaces":{
        "interface":[{"name":"Loopback0","config":{"name":"Loopback0","enabled":true},"subinterfaces":{
        "subinterface":[{"index":0,"openconfig-if-ip:ipv4":{"addresses":{"address":[{"ip":"10.255.0.1",
        "config":{"ip":"10.255.0.1","prefix-length":32}}]}}}]}},{"name":"Ethernet1","config":{"name":"Ethernet1",
        "enabled":true},"subinterfaces":{"subinterface":[{"index":0,"openconfig-if-ip:ipv4":{"addresses":{
        "address":[{"ip":"10.1.0.1","config":{"ip":"10.1.0.1","prefix-length":30}}]}}}]}},{"name":"Vlan10",
        "config":{"name":"Vlan10","enabled":true},"openconfig-vlan:routed-vlan":{"openconfig-if-ip:ipv4":{
        "addresses":{"address":[{"ip":"10.10.1.1","config":{"ip":"10.10.1.1","prefix-length":24}}]}}}}]},
        "openconfig-network-instance:network-instances":{"network-instance":[{"name":"default","config":{
        "name":"default","type":"DEFAULT_INSTANCE"},"protocols":{"protocol":[{"identifier":"STATIC",
        "name":"DEFAULT","static-routes":{"static":[{"prefix":"10.10.2.0/24","next-hops":{"next-hop":[
        {"index":"0","config":{"next-hop":"10.1.0.2"}}]}}]}},{"identifier":"BGP","name":"BGP","bgp":{
        "global":{"config":{"as":65101,"router-id":"10.255.0.1"}},"neighbors":{"neighbor":[{"neighbor-address":"10.1.0.2",
        "config":{"neighbor-address":"10.1.0.2","peer-as":65000}}]}}},{"identifier":"OSPF","name":"1",
        "ospfv2":{"global":{"config":{"router-id":"10.255.0.1"}},"areas":{"area":[{"identifier":"0.0.0.0",
        "interfaces":{"interface":[{"id":"Ethernet1"},{"id":"Loopback0","config":{"passive":true}}]}}]}}}]}}]}}"#;

    let spine1_json = r#"{"openconfig-system:system":{"config":{"hostname":"spine-1"}},"openconfig-interfaces:interfaces":{
        "interface":[{"name":"Ethernet1","config":{"name":"Ethernet1","enabled":true},"subinterfaces":{
        "subinterface":[{"index":0,"openconfig-if-ip:ipv4":{"addresses":{"address":[{"ip":"10.1.0.2",
        "config":{"ip":"10.1.0.2","prefix-length":30}}]}}}]}},{"name":"Ethernet2","config":{"name":"Ethernet2",
        "enabled":true},"subinterfaces":{"subinterface":[{"index":0,"openconfig-if-ip:ipv4":{"addresses":{
        "address":[{"ip":"10.2.0.1","config":{"ip":"10.2.0.1","prefix-length":30}}]}}}]}}]},"openconfig-network-instance:network-instances":{
        "network-instance":[{"name":"default","config":{"name":"default","type":"DEFAULT_INSTANCE"},
        "protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[
        {"prefix":"10.10.1.0/24","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.1.0.1"}}]}},
        {"prefix":"10.10.2.0/24","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.2.0.2"}}]}}]}},
        {"identifier":"BGP","name":"BGP","bgp":{"global":{"config":{"as":65000,"router-id":"10.255.0.254"}},
        "neighbors":{"neighbor":[{"neighbor-address":"10.1.0.1","config":{"neighbor-address":"10.1.0.1",
        "peer-as":65101}},{"neighbor-address":"10.2.0.2","config":{"neighbor-address":"10.2.0.2","peer-as":65102}}]}}},
        {"identifier":"OSPF","name":"1","ospfv2":{"global":{"config":{"router-id":"10.255.0.254"}},"areas":{
        "area":[{"identifier":"0.0.0.0","interfaces":{"interface":[{"id":"Ethernet1"},{"id":"Ethernet2"}]}}]}}}]}}]}}"#;

    let leaf2_json = r#"{"openconfig-system:system":{"config":{"hostname":"leaf-2"}},"openconfig-interfaces:interfaces":{
        "interface":[{"name":"Ethernet1","config":{"name":"Ethernet1","enabled":true},"subinterfaces":{
        "subinterface":[{"index":0,"openconfig-if-ip:ipv4":{"addresses":{"address":[{"ip":"10.2.0.2",
        "config":{"ip":"10.2.0.2","prefix-length":30}}]}}}]}},{"name":"Vlan20","config":{"name":"Vlan20",
        "enabled":true},"openconfig-vlan:routed-vlan":{"openconfig-if-ip:ipv4":{"addresses":{"address":[
        {"ip":"10.10.2.1","config":{"ip":"10.10.2.1","prefix-length":24}}]}}}}]},"openconfig-network-instance:network-instances":{
        "network-instance":[{"name":"default","config":{"name":"default","type":"DEFAULT_INSTANCE"},
        "protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[
        {"prefix":"10.10.1.0/24","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.2.0.1"}}]}}]}},
        {"identifier":"BGP","name":"BGP","bgp":{"global":{"config":{"as":65102,"router-id":"10.255.0.2"}},
        "neighbors":{"neighbor":[{"neighbor-address":"10.2.0.1","config":{"neighbor-address":"10.2.0.1",
        "peer-as":65000}}]}}},{"identifier":"OSPF","name":"1","ospfv2":{"global":{"config":{"router-id":"10.255.0.2"}},
        "areas":{"area":[{"identifier":"0.0.0.0","interfaces":{"interface":[{"id":"Ethernet1"}]}}]}}}]}}]},
        "openconfig-acl:acl":{"acl-sets":{"acl-set":[{"name":"LEAF2_INGRESS","type":"openconfig-acl:ACL_IPV4",
        "acl-entries":{"acl-entry":[{"sequence-id":10,"ipv4":{"config":{"source-address":"10.10.1.0/24",
        "destination-address":"10.10.2.0/24","protocol":"IP_TCP"}},"transport":{"config":{"destination-port":443}},
        "actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":20,"actions":{"config":{
        "forwarding-action":"DROP"}}}]}}]},"interfaces":{"interface":[{"id":"Ethernet1","ingress-acl-sets":{
        "ingress-acl-set":[{"set-name":"LEAF2_INGRESS","type":"ACL_IPV4"}]}}]}}}"#;

    let mut devices = BTreeMap::new();
    for (name, raw) in [
        ("leaf-1", leaf1_json),
        ("spine-1", spine1_json),
        ("leaf-2", leaf2_json),
    ] {
        let parsed = parse_openconfig_json(name, raw).expect("parse device");
        let reparsed = parse_openconfig_json(name, &emit_openconfig_json(&parsed).expect("emit"))
            .expect("reparse");
        assert_eqs!(
            reparsed.system.hostname => parsed.system.hostname; reparsed.interfaces => parsed.interfaces;
            reparsed.routing.static_routes => parsed.routing.static_routes;
            reparsed.routing.bgp_processes => parsed.routing.bgp_processes;
            reparsed.routing.ospf_processes => parsed.routing.ospf_processes;
            reparsed.ipv4_acls() => parsed.ipv4_acls();
        );
        devices.insert(name.to_string(), parsed);
    }
    assert_eqs!(
        ospf0(&devices["leaf-1"]).area_for_interface("Ethernet1", &[]) => ospf0(&devices["spine-1"]).area_for_interface("Ethernet1", &[]);
        bgp0(&devices["spine-1"]).neighbors[&ip4(10, 1, 0, 1)].remote_as => Some(bgp0(&devices["leaf-1"]).local_as);
        bgp0(&devices["spine-1"]).neighbors[&ip4(10, 2, 0, 2)].remote_as => Some(bgp0(&devices["leaf-2"]).local_as);
    );
    let trace = |port| {
        simulate_ipv4_traceroute(
            &devices,
            "leaf-1",
            Ipv4Addr::new(10, 10, 1, 10),
            Ipv4Addr::new(10, 10, 2, 20),
            6,
            54321,
            port,
        )
    };
    assert_eqs!(
        trace(443) => (vec!["leaf-1".into(), "spine-1".into(), "leaf-2".into()], TraceOutcome::Delivered { node: "leaf-2".into(), interface: "Vlan20".into() });
        trace(22) => (vec!["leaf-1".into(), "spine-1".into(), "leaf-2".into()], TraceOutcome::DeniedByAcl { node: "leaf-2".into(), acl: "LEAF2_INGRESS".into() });
    );
    assert_contains_all(
        &render_text(
            &NeutralDeviceConfig::from_model(devices["leaf-1"].clone()),
            Platform::CiscoIos,
        ),
        &["hostname leaf-1", "router bgp 65101", "router ospf 1"],
    );
}

#[test]
fn openconfig_error_handling_for_malformed_inputs() {
    assert!(parse_openconfig_json("r1", "{ not json").is_err());
    assert!(parse_openconfig_json("r1", "[1, 2, 3]").is_err());

    let bad_ip = r#"{"interfaces":{"interface":[{"name":"Ethernet1","subinterfaces":{"subinterface":[{"index":0,
        "ipv4":{"addresses":{"address":[{"ip":"999.999.0.1","prefix-length":24}]}}}]}}]}}"#;
    let err: OpenConfigError = parse_openconfig_json("r1", bad_ip).expect_err("bad ip");
    assert!(err.to_string().contains("invalid IPv4"));

    let bad_vlan_range = r#"{"interfaces":{"interface":[{"name":"Ethernet1","ethernet":{"switched-vlan":{"config":{"interface-mode":"TRUNK",
        "trunk-vlans":["200..100"]}}}}]}}"#;
    assert!(parse_openconfig_json("r1", bad_vlan_range).is_err());

    // Empty NeutralConfig emits valid empty JSON object `{}`.
    let empty_json = emit_openconfig_json(&NeutralConfig::new()).expect("emit empty");
    assert_eq!(empty_json.trim(), "{}");
}
