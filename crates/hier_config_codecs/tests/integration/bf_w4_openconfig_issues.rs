//! Regression and end-to-end tests for Wave 4 (`#8027` `OpenConfig` JSON/YANG codec).

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_codecs::{
    OpenConfigError, emit_openconfig_json, parse_openconfig_json, render_tree,
};
use hier_config_core::Platform;
use hier_config_ir::{
    AclAction, BgpOrigin, DEFAULT_VRF, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, NeutralConfig,
    NeutralDeviceConfig, PortRange, RenderMode, ResidualConfig, RoutePolicyAction,
    RoutePolicyContext, SoaIpv4AclMatcher, StaticRouteNextHop, SwitchportMode, TcpFlags,
    evaluate_route_policy_full,
};

#[test]
fn openconfig_system_interfaces_vlans_and_switchport() {
    let payload = r#"{
        "openconfig-system:system": {
            "config": { "hostname": "edge-oc-1" },
            "dns": {
                "servers": {
                    "server": [
                        { "address": "1.1.1.1", "config": { "address": "1.1.1.1" } },
                        { "address": "8.8.8.8", "config": { "address": "8.8.8.8" } }
                    ]
                }
            },
            "ntp": {
                "servers": {
                    "server": [
                        { "address": "192.0.2.123", "config": { "address": "192.0.2.123" } }
                    ]
                }
            }
        },
        "openconfig-vlan:vlans": {
            "vlan": [
                { "vlan-id": 10, "config": { "vlan-id": 10, "name": "USERS", "status": "ACTIVE" } },
                { "vlan-id": 20, "config": { "vlan-id": 20, "name": "SERVERS", "status": "ACTIVE" } },
                { "vlan-id": 99, "config": { "vlan-id": 99, "name": "DEPRECATED", "status": "SUSPENDED" } }
            ]
        },
        "openconfig-interfaces:interfaces": {
            "interface": [
                {
                    "name": "Ethernet1",
                    "config": {
                        "name": "Ethernet1",
                        "type": "iana-if-type:ethernetCsmacd",
                        "description": "Uplink to spine",
                        "mtu": 9216,
                        "enabled": true
                    },
                    "subinterfaces": {
                        "subinterface": [
                            {
                                "index": 0,
                                "openconfig-if-ip:ipv4": {
                                    "addresses": {
                                        "address": [
                                            { "ip": "10.0.0.1", "config": { "ip": "10.0.0.1", "prefix-length": 30 } }
                                        ]
                                    }
                                },
                                "openconfig-if-ip:ipv6": {
                                    "addresses": {
                                        "address": [
                                            { "ip": "2001:db8:1::1", "config": { "ip": "2001:db8:1::1", "prefix-length": 64 } }
                                        ]
                                    }
                                }
                            },
                            {
                                "index": 100,
                                "config": { "index": 100, "description": "Tenant-A subif", "enabled": true },
                                "openconfig-vlan:vlan": {
                                    "match": { "single-tagged": { "config": { "vlan-id": 100 } } }
                                },
                                "openconfig-if-ip:ipv4": {
                                    "addresses": {
                                        "address": [
                                            { "ip": "10.100.0.1", "config": { "ip": "10.100.0.1", "prefix-length": 24 } }
                                        ]
                                    }
                                }
                            }
                        ]
                    }
                },
                {
                    "name": "Ethernet2",
                    "config": {
                        "name": "Ethernet2",
                        "type": "iana-if-type:ethernetCsmacd",
                        "description": "Access port",
                        "enabled": true
                    },
                    "openconfig-if-ethernet:ethernet": {
                        "config": { "openconfig-if-aggregate:aggregate-id": "Port-Channel1" },
                        "openconfig-vlan:switched-vlan": {
                            "config": {
                                "interface-mode": "ACCESS",
                                "access-vlan": 10
                            }
                        }
                    }
                },
                {
                    "name": "Port-Channel1",
                    "config": {
                        "name": "Port-Channel1",
                        "type": "iana-if-type:ieee8023adLag",
                        "enabled": true
                    },
                    "openconfig-if-aggregate:aggregation": {
                        "openconfig-vlan:switched-vlan": {
                            "config": {
                                "interface-mode": "TRUNK",
                                "native-vlan": 10,
                                "trunk-vlans": [10, "20..22"]
                            }
                        }
                    }
                },
                {
                    "name": "Vlan10",
                    "config": {
                        "name": "Vlan10",
                        "type": "iana-if-type:l3ipvlan",
                        "enabled": true
                    },
                    "openconfig-vlan:routed-vlan": {
                        "openconfig-if-ip:ipv4": {
                            "addresses": {
                                "address": [
                                    { "ip": "10.10.0.1", "config": { "ip": "10.10.0.1", "prefix-length": 24 } }
                                ]
                            }
                        }
                    }
                },
                {
                    "name": "Ethernet9",
                    "config": { "name": "Ethernet9" },
                    "state": { "admin-status": "DOWN" }
                }
            ]
        }
    }"#;

    let model = parse_openconfig_json("fallback-host", payload).expect("parse openconfig");
    assert_eq!(model.system.hostname.as_deref(), Some("edge-oc-1"));
    let dns: Vec<&str> = model.management.as_deref().map_or_else(Vec::new, |m| {
        m.time_and_naming
            .dns_servers
            .iter()
            .map(|s| s.address.as_str())
            .collect()
    });
    let ntp: Vec<&str> = model.management.as_deref().map_or_else(Vec::new, |m| {
        m.time_and_naming
            .ntp_servers
            .iter()
            .map(|s| s.address.as_str())
            .collect()
    });
    assert_eq!(dns, vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(ntp, vec!["192.0.2.123"]);

    assert_eq!(model.vlans().map_or(0, BTreeMap::len), 3);
    assert_eq!(model.vlans().unwrap()[&10].name.as_deref(), Some("USERS"));
    assert!(model.vlans().unwrap()[&10].is_active());
    assert!(!model.vlans().unwrap()[&99].is_active());

    let eth1 = &model.interfaces["Ethernet1"];
    assert_eq!(eth1.description.as_deref(), Some("Uplink to spine"));
    assert_eq!(eth1.mtu, Some(9216));
    assert!(eth1.is_enabled());
    assert_eq!(
        eth1.ipv4_addresses(),
        vec!["10.0.0.1/30".parse::<Ipv4Prefix>().expect("v4")]
    );
    assert_eq!(
        eth1.ipv6_addresses(),
        vec!["2001:db8:1::1/64".parse::<Ipv6Prefix>().expect("v6")]
    );

    let eth1_100 = &model.interfaces["Ethernet1.100"];
    assert_eq!(eth1_100.description.as_deref(), Some("Tenant-A subif"));
    assert_eq!(eth1_100.access_vlan(), Some(100));
    assert_eq!(
        eth1_100.ipv4_addresses(),
        vec!["10.100.0.1/24".parse::<Ipv4Prefix>().expect("v4")]
    );

    let eth2 = &model.interfaces["Ethernet2"];
    assert_eq!(eth2.bundle_id(), Some("Port-Channel1"));
    assert_eq!(eth2.switchport_mode(), Some(SwitchportMode::Access));
    assert_eq!(eth2.access_vlan(), Some(10));

    let po1 = &model.interfaces["Port-Channel1"];
    assert_eq!(po1.switchport_mode(), Some(SwitchportMode::Trunk));
    assert_eq!(po1.native_vlan(), Some(10));
    assert_eq!(
        po1.allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20, 21, 22]))
    );

    let svi = &model.interfaces["Vlan10"];
    assert_eq!(
        svi.ipv4_addresses(),
        vec!["10.10.0.1/24".parse::<Ipv4Prefix>().expect("svi")]
    );

    assert!(!model.interfaces["Ethernet9"].is_enabled());
}

#[test]
fn openconfig_network_instances_static_bgp_ospf_and_vrf() {
    let payload = r#"{
        "openconfig-network-instance:network-instances": {
            "network-instance": [
                {
                    "name": "default",
                    "config": {
                        "name": "default",
                        "type": "openconfig-network-instance-types:DEFAULT_INSTANCE"
                    },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "openconfig-policy-types:STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        {
                                            "prefix": "0.0.0.0/0",
                                            "config": { "prefix": "0.0.0.0/0" },
                                            "next-hops": {
                                                "next-hop": [
                                                    {
                                                        "index": "0",
                                                        "config": { "index": "0", "next-hop": "10.0.0.2", "metric": 10, "tag": 42 }
                                                    }
                                                ]
                                            }
                                        },
                                        {
                                            "prefix": "198.51.100.0/24",
                                            "config": { "prefix": "198.51.100.0/24" },
                                            "next-hops": {
                                                "next-hop": [
                                                    {
                                                        "index": "0",
                                                        "config": { "index": "0", "next-hop": "openconfig-local-routing:DROP" }
                                                    }
                                                ]
                                            }
                                        },
                                        {
                                            "prefix": "2001:db8:2::/48",
                                            "config": { "prefix": "2001:db8:2::/48" },
                                            "next-hops": {
                                                "next-hop": [
                                                    {
                                                        "index": "0",
                                                        "config": { "index": "0", "next-hop": "2001:db8:1::2" },
                                                        "interface-ref": { "config": { "interface": "Ethernet1" } }
                                                    }
                                                ]
                                            }
                                        }
                                    ]
                                }
                            },
                            {
                                "identifier": "openconfig-policy-types:BGP",
                                "name": "BGP",
                                "bgp": {
                                    "global": {
                                        "config": { "as": 65001, "router-id": "10.255.0.1" },
                                        "use-multiple-paths": {
                                            "ebgp": { "config": { "maximum-paths": 4, "allow-multiple-as": true } },
                                            "ibgp": { "config": { "maximum-paths": 2 } }
                                        }
                                    },
                                    "peer-groups": {
                                        "peer-group": [
                                            {
                                                "peer-group-name": "SPINES",
                                                "config": {
                                                    "peer-group-name": "SPINES",
                                                    "peer-as": 65000,
                                                    "send-community": "STANDARD",
                                                    "remove-private-as": "openconfig-bgp-types:PRIVATE_AS_REMOVE_ALL"
                                                },
                                                "transport": { "config": { "local-address": "Loopback0" } },
                                                "ebgp-multihop": { "config": { "enabled": true, "multihop-ttl": 2 } },
                                                "apply-policy": {
                                                    "config": {
                                                        "import-policy": ["SPINE_IN"],
                                                        "export-policy": ["SPINE_OUT"]
                                                    }
                                                }
                                            }
                                        ]
                                    },
                                    "neighbors": {
                                        "neighbor": [
                                            {
                                                "neighbor-address": "10.0.0.2",
                                                "config": {
                                                    "neighbor-address": "10.0.0.2",
                                                    "peer-group": "SPINES",
                                                    "description": "spine-1"
                                                },
                                                "afi-safis": {
                                                    "afi-safi": [
                                                        {
                                                            "afi-safi-name": "openconfig-bgp-types:IPV4_UNICAST",
                                                            "config": { "afi-safi-name": "openconfig-bgp-types:IPV4_UNICAST", "enabled": true },
                                                            "ipv4-unicast": { "config": { "send-default-route": true } }
                                                        }
                                                    ]
                                                }
                                            },
                                            {
                                                "neighbor-address": "2001:db8:1::2",
                                                "config": {
                                                    "neighbor-address": "2001:db8:1::2",
                                                    "peer-as": 65000
                                                },
                                                "afi-safis": {
                                                    "afi-safi": [
                                                        {
                                                            "afi-safi-name": "openconfig-bgp-types:IPV6_UNICAST",
                                                            "config": { "afi-safi-name": "openconfig-bgp-types:IPV6_UNICAST", "enabled": true },
                                                            "apply-policy": { "config": { "import-policy": ["V6_IN"] } }
                                                        }
                                                    ]
                                                }
                                            }
                                        ]
                                    }
                                }
                            },
                            {
                                "identifier": "openconfig-policy-types:OSPF",
                                "name": "1",
                                "ospfv2": {
                                    "global": { "config": { "router-id": "10.255.0.1" } },
                                    "areas": {
                                        "area": [
                                            {
                                                "identifier": "0.0.0.0",
                                                "config": { "identifier": "0.0.0.0" },
                                                "interfaces": {
                                                    "interface": [
                                                        { "id": "Ethernet1", "config": { "id": "Ethernet1", "metric": 100 } },
                                                        { "id": "Loopback0", "config": { "id": "Loopback0", "passive": true } }
                                                    ]
                                                }
                                            },
                                            {
                                                "identifier": 10,
                                                "config": { "identifier": 10, "stub": true }
                                            }
                                        ]
                                    }
                                }
                            }
                        ]
                    }
                },
                {
                    "name": "TENANT_A",
                    "config": {
                        "name": "TENANT_A",
                        "type": "openconfig-network-instance-types:L3VRF",
                        "description": "Tenant A routing table",
                        "route-distinguisher": "65001:100",
                        "import-route-target": ["65001:100"],
                        "export-route-target": ["65001:100"]
                    },
                    "interfaces": {
                        "interface": [
                            { "id": "Ethernet1.100", "config": { "id": "Ethernet1.100", "interface": "Ethernet1", "subinterface": 100 } }
                        ]
                    },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        {
                                            "prefix": "10.200.0.0/16",
                                            "config": { "prefix": "10.200.0.0/16" },
                                            "next-hops": {
                                                "next-hop": [
                                                    { "index": "0", "config": { "index": "0", "next-hop": "10.100.0.254" } }
                                                ]
                                            }
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                }
            ]
        }
    }"#;

    let model = parse_openconfig_json("r1", payload).expect("parse network-instances");
    assert_eq!(model.system.hostname.as_deref(), Some("r1"));

    // VRF + interface binding
    let vrf = &model.vrfs["TENANT_A"];
    assert_eq!(vrf.description.as_deref(), Some("Tenant A routing table"));
    assert_eq!(vrf.route_distinguisher.as_deref(), Some("65001:100"));
    assert!(vrf.import_route_targets.contains("65001:100"));
    assert_eq!(model.interfaces["Ethernet1.100"].vrf(), Some("TENANT_A"));

    // Static routes
    assert_eq!(model.routing.static_routes.len(), 4);
    assert_eq!(model.routing.static_routes[0].vrf, DEFAULT_VRF);
    assert_eq!(model.routing.static_routes[0].admin_distance, Some(10));
    assert_eq!(model.routing.static_routes[0].tag, Some(42));
    assert_eq!(
        model.routing.static_routes[1].next_hop,
        StaticRouteNextHop::Discard
    );
    assert_eq!(
        model.routing.static_routes[2].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V6("2001:db8:1::2".parse::<Ipv6Addr>().expect("v6")),
        }
    );
    assert_eq!(model.routing.static_routes[3].vrf, "TENANT_A");

    // BGP global, peer-group inheritance, IPv4 & IPv6 AFIs
    assert_eq!(model.routing.bgp_processes.len(), 1);
    let bgp = &model.routing.bgp_processes[0];
    assert_eq!(bgp.local_as, 65001);
    assert_eq!(bgp.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    assert_eq!(bgp.maximum_paths_ebgp, Some(4));
    assert_eq!(bgp.maximum_paths_ibgp, Some(2));
    assert!(bgp.multipath_relax);

    let nbr4 = &bgp.neighbors[&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
    assert_eq!(nbr4.peer_group.as_deref(), Some("SPINES"));
    assert_eq!(nbr4.remote_as, Some(65000));
    assert_eq!(nbr4.update_source.as_deref(), Some("Loopback0"));
    assert_eq!(nbr4.ebgp_multihop, Some(2));
    assert!(nbr4.send_community);
    assert!(nbr4.remove_private_as_all);
    assert!(nbr4.default_originate);
    assert_eq!(nbr4.activated, Some(true));
    assert_eq!(nbr4.import_policy.as_deref(), Some("SPINE_IN"));
    assert_eq!(nbr4.export_policy.as_deref(), Some("SPINE_OUT"));

    let v6_afi = bgp.ipv6_unicast.as_ref().expect("ipv6 unicast");
    let v6_nbr = v6_afi
        .neighbor("2001:db8:1::2".parse::<Ipv6Addr>().expect("v6"))
        .expect("v6 neighbor");
    assert_eq!(v6_nbr.route_policy_in.as_deref(), Some("V6_IN"));

    // OSPF
    assert_eq!(model.routing.ospf_processes.len(), 1);
    let ospf = &model.routing.ospf_processes[0];
    assert_eq!(ospf.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    assert_eq!(ospf.interface_areas.get("Ethernet1"), Some(&0));
    assert_eq!(ospf.interface_costs.get("Ethernet1"), Some(&100));
    assert!(ospf.is_interface_passive("Loopback0"));
    assert!(ospf.areas[&10].stub);
}

#[test]
fn openconfig_acl_and_routing_policy_evaluation() {
    let payload = r#"{
        "openconfig-acl:acl": {
            "acl-sets": {
                "acl-set": [
                    {
                        "name": "EDGE_IN_V4",
                        "type": "openconfig-acl:ACL_IPV4",
                        "acl-entries": {
                            "acl-entry": [
                                {
                                    "sequence-id": 10,
                                    "config": { "sequence-id": 10, "description": "allow-https" },
                                    "ipv4": {
                                        "config": {
                                            "source-address": "10.0.0.0/8",
                                            "destination-address": "192.0.2.0/24",
                                            "protocol": "openconfig-packet-match-types:IP_TCP"
                                        }
                                    },
                                    "transport": {
                                        "config": {
                                            "source-port": "1024..65535",
                                            "destination-port": 443,
                                            "tcp-flags": ["openconfig-packet-match-types:TCP_SYN"]
                                        }
                                    },
                                    "actions": {
                                        "config": {
                                            "forwarding-action": "openconfig-acl:ACCEPT",
                                            "log-action": "openconfig-acl:LOG_SYSLOG"
                                        }
                                    }
                                },
                                {
                                    "sequence-id": 20,
                                    "config": { "sequence-id": 20, "description": "drop-all" },
                                    "actions": { "config": { "forwarding-action": "openconfig-acl:DROP" } }
                                }
                            ]
                        }
                    },
                    {
                        "name": "EDGE_IN_V6",
                        "type": "openconfig-acl:ACL_IPV6",
                        "acl-entries": {
                            "acl-entry": [
                                {
                                    "sequence-id": 10,
                                    "ipv6": {
                                        "config": {
                                            "source-address": "2001:db8::/32",
                                            "protocol": "openconfig-packet-match-types:IP_ICMPV6"
                                        }
                                    },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                }
                            ]
                        }
                    }
                ]
            },
            "interfaces": {
                "interface": [
                    {
                        "id": "Ethernet1",
                        "interface-ref": { "config": { "interface": "Ethernet1", "subinterface": 0 } },
                        "ingress-acl-sets": {
                            "ingress-acl-set": [
                                { "set-name": "EDGE_IN_V4", "type": "openconfig-acl:ACL_IPV4" },
                                { "set-name": "EDGE_IN_V6", "type": "openconfig-acl:ACL_IPV6" }
                            ]
                        },
                        "egress-acl-sets": {
                            "egress-acl-set": [
                                { "set-name": "EDGE_IN_V4", "type": "openconfig-acl:ACL_IPV4" }
                            ]
                        }
                    }
                ]
            }
        },
        "openconfig-routing-policy:routing-policy": {
            "defined-sets": {
                "prefix-sets": {
                    "prefix-set": [
                        {
                            "name": "CORP_PREFIXES",
                            "config": { "name": "CORP_PREFIXES" },
                            "prefixes": {
                                "prefix": [
                                    { "ip-prefix": "10.0.0.0/16", "masklength-range": "24..32" },
                                    { "ip-prefix": "192.0.2.0/24", "masklength-range": "exact" }
                                ]
                            }
                        }
                    ]
                },
                "openconfig-bgp-policy:bgp-defined-sets": {
                    "community-sets": {
                        "community-set": [
                            { "community-set-name": "GOLD_COMM", "config": { "community-set-name": "GOLD_COMM", "community-member": ["65001:100"] } }
                        ]
                    }
                }
            },
            "policy-definitions": {
                "policy-definition": [
                    {
                        "name": "SPINE_IN",
                        "statements": {
                            "statement": [
                                {
                                    "name": "accept-corp",
                                    "conditions": {
                                        "match-prefix-set": { "config": { "prefix-set": "CORP_PREFIXES" } }
                                    },
                                    "actions": {
                                        "config": { "policy-result": "ACCEPT_ROUTE" },
                                        "openconfig-bgp-policy:bgp-actions": {
                                            "config": {
                                                "set-local-pref": 250,
                                                "set-med": 50,
                                                "set-route-origin": "IGP"
                                            },
                                            "set-as-path-prepend": { "config": { "asn": 65001, "repeat-n": 2 } },
                                            "set-community": {
                                                "config": { "options": "ADD" },
                                                "inline": { "config": { "communities": ["65001:200"] } }
                                            }
                                        }
                                    }
                                },
                                {
                                    "name": "reject-rest",
                                    "actions": { "config": { "policy-result": "REJECT_ROUTE" } }
                                }
                            ]
                        }
                    }
                ]
            }
        }
    }"#;

    let model = parse_openconfig_json("r-acl", payload).expect("parse acl + routing-policy");

    let acl4 = &model.ipv4_acls().unwrap()["EDGE_IN_V4"];
    assert_eq!(acl4.lines.len(), 2);
    assert_eq!(acl4.lines[0].protocol, IpProtocol::Tcp);
    assert_eq!(
        acl4.lines[0].src_ports,
        vec![PortRange::new(1024, 65535).expect("range")]
    );
    assert_eq!(acl4.lines[0].dst_ports, vec![PortRange::single(443)]);
    assert_eq!(
        acl4.lines[0].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::SYN))
    );
    assert!(acl4.lines[0].log);

    let acl6 = &model.ipv6_acls().unwrap()["EDGE_IN_V6"];
    assert_eq!(acl6.lines.len(), 1);
    assert_eq!(acl6.lines[0].protocol, IpProtocol::Icmpv6);

    let eth1 = &model.interfaces["Ethernet1"];
    assert_eq!(eth1.ingress_ipv4_acl(), Some("EDGE_IN_V4"));
    assert_eq!(eth1.ingress_ipv6_acl(), Some("EDGE_IN_V6"));
    assert_eq!(eth1.egress_ipv4_acl(), Some("EDGE_IN_V4"));

    // Evaluate parsed route policy against matching and non-matching routes.
    let policy = &model.policy.route_policies["SPINE_IN"];
    assert_eq!(policy.statements.len(), 2);
    assert_eq!(policy.statements[0].action, RoutePolicyAction::Permit);
    assert_eq!(policy.statements[1].action, RoutePolicyAction::Deny);

    let mut ctx_ok = RoutePolicyContext {
        prefix: "10.0.5.0/24".parse::<IpPrefix>().expect("pfx"),
        local_preference: 100,
        metric: 0,
        as_path: vec![65000],
        communities: BTreeSet::new(),
        next_hop: None,
        origin: None,
        tag: None,
        color: None,
        color2: None,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: None,
        weight: None,
        source_protocol: None,
        is_external_route: false,
    };
    assert!(evaluate_route_policy_full(
        policy,
        &mut ctx_ok,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        &model.policy.route_policies,
    ));
    assert_eq!(ctx_ok.local_preference, 250);
    assert_eq!(ctx_ok.metric, 50);
    assert_eq!(ctx_ok.origin, Some(BgpOrigin::Igp));
    assert_eq!(ctx_ok.as_path, vec![65001, 65001, 65000]);
    assert!(ctx_ok.communities.contains("65001:200"));

    let mut ctx_deny = RoutePolicyContext {
        prefix: "203.0.113.0/24".parse::<IpPrefix>().expect("pfx"),
        local_preference: 100,
        metric: 0,
        as_path: vec![65000],
        communities: BTreeSet::new(),
        next_hop: None,
        origin: None,
        tag: None,
        color: None,
        color2: None,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: None,
        weight: None,
        source_protocol: None,
        is_external_route: false,
    };
    assert!(!evaluate_route_policy_full(
        policy,
        &mut ctx_deny,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        &model.policy.route_policies,
    ));
}

#[test]
fn openconfig_prefixed_and_unprefixed_keys_equivalent_and_roundtrip() {
    let unprefixed = r#"{
        "system": {
            "config": { "hostname": "dual-key-1" },
            "dns": { "servers": { "server": [{ "address": "9.9.9.9" }] } },
            "ntp": { "servers": { "server": [{ "address": "192.0.2.10" }] } }
        },
        "vlans": {
            "vlan": [{ "vlan-id": 50, "config": { "vlan-id": 50, "name": "VOICE", "status": "ACTIVE" } }]
        },
        "interfaces": {
            "interface": [
                {
                    "name": "Ethernet1",
                    "config": { "name": "Ethernet1", "description": "WAN", "mtu": 1500, "enabled": true },
                    "subinterfaces": {
                        "subinterface": [
                            {
                                "index": 0,
                                "ipv4": {
                                    "addresses": {
                                        "address": [{ "ip": "172.16.0.1", "config": { "ip": "172.16.0.1", "prefix-length": 30 } }]
                                    }
                                }
                            }
                        ]
                    }
                }
            ]
        },
        "network-instances": {
            "network-instance": [
                {
                    "name": "default",
                    "config": { "name": "default", "type": "DEFAULT_INSTANCE" },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        {
                                            "prefix": "10.0.0.0/8",
                                            "next-hops": {
                                                "next-hop": [{ "index": "0", "config": { "next-hop": "172.16.0.2", "metric": 5 } }]
                                            }
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                }
            ]
        },
        "acl": {
            "acl-sets": {
                "acl-set": [
                    {
                        "name": "WAN_IN",
                        "type": "ACL_IPV4",
                        "acl-entries": {
                            "acl-entry": [
                                {
                                    "sequence-id": 10,
                                    "ipv4": { "config": { "destination-address": "172.16.0.0/30", "protocol": "IP_ICMP" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                }
                            ]
                        }
                    }
                ]
            },
            "interfaces": {
                "interface": [
                    {
                        "id": "Ethernet1",
                        "ingress-acl-sets": {
                            "ingress-acl-set": [{ "set-name": "WAN_IN", "type": "ACL_IPV4" }]
                        }
                    }
                ]
            }
        },
        "routing-policy": {
            "defined-sets": {
                "prefix-sets": {
                    "prefix-set": [
                        { "name": "DEFAULT_ONLY", "prefixes": { "prefix": [{ "ip-prefix": "0.0.0.0/0", "masklength-range": "exact" }] } }
                    ]
                }
            },
            "policy-definitions": {
                "policy-definition": [
                    {
                        "name": "ALLOW_DEFAULT",
                        "statements": {
                            "statement": [
                                {
                                    "name": "t1",
                                    "conditions": { "match-prefix-set": { "config": { "prefix-set": "DEFAULT_ONLY" } } },
                                    "actions": { "config": { "policy-result": "ACCEPT_ROUTE" } }
                                }
                            ]
                        }
                    }
                ]
            }
        }
    }"#;

    let parsed = parse_openconfig_json("ignored", unprefixed).expect("parse unprefixed");
    let emitted = emit_openconfig_json(&parsed).expect("emit prefixed openconfig json");

    // Emitted JSON uses canonical RFC 7951 module-prefixed top-level keys.
    assert!(emitted.contains("\"openconfig-system:system\""));
    assert!(emitted.contains("\"openconfig-interfaces:interfaces\""));
    assert!(emitted.contains("\"openconfig-vlan:vlans\""));
    assert!(emitted.contains("\"openconfig-network-instance:network-instances\""));
    assert!(emitted.contains("\"openconfig-acl:acl\""));
    assert!(emitted.contains("\"openconfig-routing-policy:routing-policy\""));

    let reparsed = parse_openconfig_json("ignored", &emitted).expect("reparse emitted");
    assert_eq!(reparsed.system.hostname, parsed.system.hostname);
    assert_eq!(
        reparsed
            .management
            .as_deref()
            .map(|m| &m.time_and_naming.dns_servers),
        parsed
            .management
            .as_deref()
            .map(|m| &m.time_and_naming.dns_servers)
    );
    assert_eq!(
        reparsed
            .management
            .as_deref()
            .map(|m| &m.time_and_naming.ntp_servers),
        parsed
            .management
            .as_deref()
            .map(|m| &m.time_and_naming.ntp_servers)
    );
    assert_eq!(reparsed.vlans(), parsed.vlans());
    assert_eq!(reparsed.interfaces, parsed.interfaces);
    assert_eq!(reparsed.routing.static_routes, parsed.routing.static_routes);
    assert_eq!(reparsed.ipv4_acls(), parsed.ipv4_acls());
    assert_eq!(reparsed.policy.prefix_lists, parsed.policy.prefix_lists);
    assert_eq!(reparsed.policy.route_policies, parsed.policy.route_policies);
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
                        interface: iface.name.clone(),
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
    let leaf1_json = r#"{
        "openconfig-system:system": { "config": { "hostname": "leaf-1" } },
        "openconfig-interfaces:interfaces": {
            "interface": [
                {
                    "name": "Loopback0",
                    "config": { "name": "Loopback0", "enabled": true },
                    "subinterfaces": { "subinterface": [{ "index": 0, "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.255.0.1", "config": { "ip": "10.255.0.1", "prefix-length": 32 } }] } } }] }
                },
                {
                    "name": "Ethernet1",
                    "config": { "name": "Ethernet1", "enabled": true },
                    "subinterfaces": { "subinterface": [{ "index": 0, "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.1.0.1", "config": { "ip": "10.1.0.1", "prefix-length": 30 } }] } } }] }
                },
                {
                    "name": "Vlan10",
                    "config": { "name": "Vlan10", "enabled": true },
                    "openconfig-vlan:routed-vlan": { "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.10.1.1", "config": { "ip": "10.10.1.1", "prefix-length": 24 } }] } } }
                }
            ]
        },
        "openconfig-network-instance:network-instances": {
            "network-instance": [
                {
                    "name": "default",
                    "config": { "name": "default", "type": "DEFAULT_INSTANCE" },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        { "prefix": "10.10.2.0/24", "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "10.1.0.2" } }] } }
                                    ]
                                }
                            },
                            {
                                "identifier": "BGP",
                                "name": "BGP",
                                "bgp": {
                                    "global": { "config": { "as": 65101, "router-id": "10.255.0.1" } },
                                    "neighbors": { "neighbor": [{ "neighbor-address": "10.1.0.2", "config": { "neighbor-address": "10.1.0.2", "peer-as": 65000 } }] }
                                }
                            },
                            {
                                "identifier": "OSPF",
                                "name": "1",
                                "ospfv2": {
                                    "global": { "config": { "router-id": "10.255.0.1" } },
                                    "areas": { "area": [{ "identifier": "0.0.0.0", "interfaces": { "interface": [{ "id": "Ethernet1" }, { "id": "Loopback0", "config": { "passive": true } }] } }] }
                                }
                            }
                        ]
                    }
                }
            ]
        }
    }"#;

    let spine1_json = r#"{
        "openconfig-system:system": { "config": { "hostname": "spine-1" } },
        "openconfig-interfaces:interfaces": {
            "interface": [
                {
                    "name": "Ethernet1",
                    "config": { "name": "Ethernet1", "enabled": true },
                    "subinterfaces": { "subinterface": [{ "index": 0, "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.1.0.2", "config": { "ip": "10.1.0.2", "prefix-length": 30 } }] } } }] }
                },
                {
                    "name": "Ethernet2",
                    "config": { "name": "Ethernet2", "enabled": true },
                    "subinterfaces": { "subinterface": [{ "index": 0, "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.2.0.1", "config": { "ip": "10.2.0.1", "prefix-length": 30 } }] } } }] }
                }
            ]
        },
        "openconfig-network-instance:network-instances": {
            "network-instance": [
                {
                    "name": "default",
                    "config": { "name": "default", "type": "DEFAULT_INSTANCE" },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        { "prefix": "10.10.1.0/24", "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "10.1.0.1" } }] } },
                                        { "prefix": "10.10.2.0/24", "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "10.2.0.2" } }] } }
                                    ]
                                }
                            },
                            {
                                "identifier": "BGP",
                                "name": "BGP",
                                "bgp": {
                                    "global": { "config": { "as": 65000, "router-id": "10.255.0.254" } },
                                    "neighbors": {
                                        "neighbor": [
                                            { "neighbor-address": "10.1.0.1", "config": { "neighbor-address": "10.1.0.1", "peer-as": 65101 } },
                                            { "neighbor-address": "10.2.0.2", "config": { "neighbor-address": "10.2.0.2", "peer-as": 65102 } }
                                        ]
                                    }
                                }
                            },
                            {
                                "identifier": "OSPF",
                                "name": "1",
                                "ospfv2": {
                                    "global": { "config": { "router-id": "10.255.0.254" } },
                                    "areas": { "area": [{ "identifier": "0.0.0.0", "interfaces": { "interface": [{ "id": "Ethernet1" }, { "id": "Ethernet2" }] } }] }
                                }
                            }
                        ]
                    }
                }
            ]
        }
    }"#;

    let leaf2_json = r#"{
        "openconfig-system:system": { "config": { "hostname": "leaf-2" } },
        "openconfig-interfaces:interfaces": {
            "interface": [
                {
                    "name": "Ethernet1",
                    "config": { "name": "Ethernet1", "enabled": true },
                    "subinterfaces": { "subinterface": [{ "index": 0, "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.2.0.2", "config": { "ip": "10.2.0.2", "prefix-length": 30 } }] } } }] }
                },
                {
                    "name": "Vlan20",
                    "config": { "name": "Vlan20", "enabled": true },
                    "openconfig-vlan:routed-vlan": { "openconfig-if-ip:ipv4": { "addresses": { "address": [{ "ip": "10.10.2.1", "config": { "ip": "10.10.2.1", "prefix-length": 24 } }] } } }
                }
            ]
        },
        "openconfig-network-instance:network-instances": {
            "network-instance": [
                {
                    "name": "default",
                    "config": { "name": "default", "type": "DEFAULT_INSTANCE" },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        { "prefix": "10.10.1.0/24", "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "10.2.0.1" } }] } }
                                    ]
                                }
                            },
                            {
                                "identifier": "BGP",
                                "name": "BGP",
                                "bgp": {
                                    "global": { "config": { "as": 65102, "router-id": "10.255.0.2" } },
                                    "neighbors": { "neighbor": [{ "neighbor-address": "10.2.0.1", "config": { "neighbor-address": "10.2.0.1", "peer-as": 65000 } }] }
                                }
                            },
                            {
                                "identifier": "OSPF",
                                "name": "1",
                                "ospfv2": {
                                    "global": { "config": { "router-id": "10.255.0.2" } },
                                    "areas": { "area": [{ "identifier": "0.0.0.0", "interfaces": { "interface": [{ "id": "Ethernet1" }] } }] }
                                }
                            }
                        ]
                    }
                }
            ]
        },
        "openconfig-acl:acl": {
            "acl-sets": {
                "acl-set": [
                    {
                        "name": "LEAF2_INGRESS",
                        "type": "openconfig-acl:ACL_IPV4",
                        "acl-entries": {
                            "acl-entry": [
                                {
                                    "sequence-id": 10,
                                    "ipv4": { "config": { "source-address": "10.10.1.0/24", "destination-address": "10.10.2.0/24", "protocol": "IP_TCP" } },
                                    "transport": { "config": { "destination-port": 443 } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 20,
                                    "actions": { "config": { "forwarding-action": "DROP" } }
                                }
                            ]
                        }
                    }
                ]
            },
            "interfaces": {
                "interface": [
                    {
                        "id": "Ethernet1",
                        "ingress-acl-sets": { "ingress-acl-set": [{ "set-name": "LEAF2_INGRESS", "type": "ACL_IPV4" }] }
                    }
                ]
            }
        }
    }"#;

    let mut devices = BTreeMap::new();
    for (name, raw) in [
        ("leaf-1", leaf1_json),
        ("spine-1", spine1_json),
        ("leaf-2", leaf2_json),
    ] {
        let parsed = parse_openconfig_json(name, raw).expect("parse device");
        // Verify every device round-trips losslessly through OpenConfig JSON.
        let emitted = emit_openconfig_json(&parsed).expect("emit device");
        let reparsed = parse_openconfig_json(name, &emitted).expect("reparse device");
        assert_eq!(reparsed.system.hostname, parsed.system.hostname);
        assert_eq!(reparsed.interfaces, parsed.interfaces);
        assert_eq!(reparsed.routing.static_routes, parsed.routing.static_routes);
        assert_eq!(reparsed.routing.bgp_processes, parsed.routing.bgp_processes);
        assert_eq!(
            reparsed.routing.ospf_processes,
            parsed.routing.ospf_processes
        );
        assert_eq!(reparsed.ipv4_acls(), parsed.ipv4_acls());
        devices.insert(name.to_string(), parsed);
    }

    // Verify OSPF area 0 adjacency consistency and BGP peer reciprocity.
    assert_eq!(
        devices["leaf-1"].routing.ospf_processes[0].area_for_interface("Ethernet1", &[]),
        devices["spine-1"].routing.ospf_processes[0].area_for_interface("Ethernet1", &[])
    );
    assert_eq!(
        devices["spine-1"].routing.bgp_processes[0].neighbors
            [&IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))]
            .remote_as,
        Some(devices["leaf-1"].routing.bgp_processes[0].local_as)
    );
    assert_eq!(
        devices["spine-1"].routing.bgp_processes[0].neighbors
            [&IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))]
            .remote_as,
        Some(devices["leaf-2"].routing.bgp_processes[0].local_as)
    );

    // Traceroute 1: HTTPS (TCP/443) from leaf-1 (10.10.1.10) to leaf-2 (10.10.2.20) succeeds.
    let (path_ok, outcome_ok) = simulate_ipv4_traceroute(
        &devices,
        "leaf-1",
        Ipv4Addr::new(10, 10, 1, 10),
        Ipv4Addr::new(10, 10, 2, 20),
        6,
        54321,
        443,
    );
    assert_eq!(path_ok, vec!["leaf-1", "spine-1", "leaf-2"]);
    assert_eq!(
        outcome_ok,
        TraceOutcome::Delivered {
            node: "leaf-2".to_string(),
            interface: "Vlan20".to_string(),
        }
    );

    // Traceroute 2: SSH (TCP/22) from leaf-1 to leaf-2 is dropped by LEAF2_INGRESS ACL.
    let (path_drop, outcome_drop) = simulate_ipv4_traceroute(
        &devices,
        "leaf-1",
        Ipv4Addr::new(10, 10, 1, 10),
        Ipv4Addr::new(10, 10, 2, 20),
        6,
        54321,
        22,
    );
    assert_eq!(path_drop, vec!["leaf-1", "spine-1", "leaf-2"]);
    assert_eq!(
        outcome_drop,
        TraceOutcome::DeniedByAcl {
            node: "leaf-2".to_string(),
            acl: "LEAF2_INGRESS".to_string(),
        }
    );

    // Cross-vendor rendering: OpenConfig -> NeutralDeviceConfig -> Cisco IOS text.
    let device_cfg = NeutralDeviceConfig {
        neutral: devices["leaf-1"].clone(),
        vendor_ext: None,
        residual: ResidualConfig::empty(),
        provenance: None,
    };
    let rendered =
        render_tree(&device_cfg, Platform::CiscoIos, RenderMode::Strict).expect("render ios");
    let ios_text = rendered.tree.lines(rendered.tree.root, false).join("\n");
    assert!(ios_text.contains("hostname leaf-1"));
    assert!(ios_text.contains("router bgp 65101"));
    assert!(ios_text.contains("router ospf 1"));
}

#[test]
fn openconfig_error_handling_for_malformed_inputs() {
    assert!(parse_openconfig_json("r1", "{ not json").is_err());
    assert!(parse_openconfig_json("r1", "[1, 2, 3]").is_err());

    let bad_ip = r#"{
        "interfaces": {
            "interface": [{
                "name": "Ethernet1",
                "subinterfaces": { "subinterface": [{ "index": 0, "ipv4": { "addresses": { "address": [{ "ip": "999.999.0.1", "prefix-length": 24 }] } } }] }
            }]
        }
    }"#;
    let err: OpenConfigError = parse_openconfig_json("r1", bad_ip).expect_err("bad ip");
    assert!(err.to_string().contains("invalid IPv4"));

    let bad_vlan_range = r#"{
        "interfaces": {
            "interface": [{
                "name": "Ethernet1",
                "ethernet": { "switched-vlan": { "config": { "interface-mode": "TRUNK", "trunk-vlans": ["200..100"] } } }
            }]
        }
    }"#;
    assert!(parse_openconfig_json("r1", bad_vlan_range).is_err());

    // Empty NeutralConfig emits valid empty JSON object `{}`.
    let empty_json = emit_openconfig_json(&NeutralConfig::new()).expect("emit empty");
    assert_eq!(empty_json.trim(), "{}");
}
