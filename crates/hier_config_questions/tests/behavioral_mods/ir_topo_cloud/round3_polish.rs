//! Round 3 polish tests pushing `hier_config_ir >= 90%`, `hier_config_topology >= 92%`,
//! and `hier_config_cloud >= 95%`.

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_core::Platform;
use hier_config_ir::routing::evaluate_policy_chain;
use hier_config_ir::{
    AclAction, AclLine, AclStore, CanonicalIpv4Acl, DEFAULT_VRF, DeviceConfig, IpAccessList,
    IpProtocol, NetworkObjectGroup, NeutralConfig, NeutralInterface, PolicyCatalog, PortRange,
    PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    RoutePolicyStatement, TcpFlags, TtlMatch, prefix_list_matches,
};
use hier_config_topology::{
    FleetPolicyStore, Layer1Topology, NetworkSnapshot, NodeInterface, canonicalize_interface_name,
    parse_scoped_endpoint,
};

#[test]
fn round3_ir_simd_prefix_list_policy_chain_exprs_and_canonical_acl() {
    // 1. routing.rs L1722-1766: SIMD 8-entry chunk fast path + mixed v4/v6 chunk + remainder
    let mut entries = Vec::new();
    for i in 1u8..=8 {
        entries.push(PrefixListEntry {
            sequence: Some(u32::from(i) * 10),
            action: if i == 8 {
                AclAction::Permit
            } else {
                AclAction::Deny
            },
            prefix: format!("10.{i}.0.0/16").parse().expect("pfx"),
            min_prefix_len: if i % 2 == 0 { Some(24) } else { None },
            max_prefix_len: if i % 3 == 0 { Some(28) } else { None },
        });
    }
    entries.push(PrefixListEntry {
        sequence: Some(90),
        action: AclAction::Permit,
        prefix: "192.168.0.0/16".parse().expect("pfx"),
        min_prefix_len: Some(24),
        max_prefix_len: Some(24),
    });
    let pl_simd = PrefixList {
        name: "PL_SIMD".to_string(),
        entries,
    };
    assert!(prefix_list_matches(
        &pl_simd,
        "10.8.1.0/24".parse().expect("pfx")
    ));
    assert!(!prefix_list_matches(
        &pl_simd,
        "10.1.0.0/16".parse().expect("pfx")
    ));
    assert!(prefix_list_matches(
        &pl_simd,
        "192.168.5.0/24".parse().expect("pfx")
    ));
    assert!(!prefix_list_matches(
        &pl_simd,
        "172.16.0.0/16".parse().expect("pfx")
    ));

    // Mixed v4 + v6 8-entry chunk (exercises non-SIMD fallback inside chunks loop)
    let mut mixed_entries = pl_simd.entries;
    mixed_entries[0].prefix = "2001:db8::/32".parse().expect("v6");
    let pl_mixed = PrefixList {
        name: "PL_MIXED8".to_string(),
        entries: mixed_entries,
    };
    assert!(prefix_list_matches(
        &pl_mixed,
        "10.8.1.0/24".parse().expect("pfx")
    ));

    // 2. routing.rs L2696-2846: boolean policy expressions ("expr:...") in stmt.match_policies
    let mut catalog = PolicyCatalog::default();
    let mut p_true = RoutePolicy {
        name: "P_TRUE".to_string(),
        statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    };
    p_true.statements[0].set_local_preference = Some(200);
    let p_false = RoutePolicy {
        name: "P_FALSE".to_string(),
        statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Deny)],
    };
    catalog.route_policies.insert("P_TRUE".to_string(), p_true);
    catalog
        .route_policies
        .insert("P_FALSE".to_string(), p_false);

    let v4_acls = hier_config_ir::CatalogMap::new();
    for (expr, expected) in [
        ("expr:(P_TRUE || P_FALSE) && !P_FALSE", true),
        ("expr:P_FALSE || (P_TRUE && !P_FALSE)", true),
        ("expr:!(P_FALSE && P_TRUE)", true),
        ("expr:P_FALSE && (P_TRUE || !P_FALSE)", false),
        ("expr:P_TRUE || (P_FALSE && P_TRUE)", true),
        ("expr:((P_FALSE || P_FALSE) && P_TRUE) || P_TRUE", true),
        ("expr:!P_TRUE", false),
    ] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.match_policies.push(expr.to_string());
        catalog.route_policies.insert(
            "WRAP".to_string(),
            RoutePolicy {
                name: "WRAP".to_string(),
                statements: vec![s],
            },
        );
        let mut ctx = RoutePolicyContext::new("10.8.1.0/24".parse().expect("pfx"));
        let res = evaluate_policy_chain(
            &["WRAP".to_string()],
            &mut ctx,
            &catalog.prefix_lists,
            &catalog.community_lists,
            &catalog.as_path_lists,
            &v4_acls,
            &catalog.route_policies,
        );
        assert_eq!(res, expected, "expr={expr}");
    }

    // 3. canonical_acl.rs: rich packed ACL lines + AclStore dedup
    let mut rich_acl = IpAccessList {
        name: "RICH_ACL".to_string(),
        lines: Vec::new(),
    };
    let mut l1 = AclLine::new(AclAction::Permit);
    l1.sequence = Some(10);
    l1.protocol = IpProtocol::Tcp;
    l1.src_prefix = Some("10.0.0.0/8".parse().expect("v4"));
    l1.dst_prefix = Some("192.168.1.0/24".parse().expect("v4"));
    l1.src_ports.push(PortRange::new(1024, 65535).expect("pr"));
    l1.dst_ports.push(PortRange::single(443));
    l1.tcp_flags = Some(TcpFlags::require_all(TcpFlags::SYN));
    l1.dscps.push(46);
    l1.ttl = Some(TtlMatch::neq(1));
    l1.tracked = true;
    l1.log = true;
    let mut l2 = AclLine::new(AclAction::Deny);
    l2.sequence = Some(20);
    l2.protocol = IpProtocol::Icmp;
    l2.icmp_type = Some(8);
    l2.icmp_code = Some(0);
    rich_acl.lines.push(l1);
    rich_acl.lines.push(l2);

    let canon = CanonicalIpv4Acl::from_ip_access_list(&rich_acl);
    let roundtrip = canon.to_ip_access_list();
    assert_eq!(roundtrip.lines.len(), 2);
    let mut store = AclStore::new();
    let a1 = store.intern_ipv4(&rich_acl);
    let a2 = store.intern_ipv4(&rich_acl);
    assert!(Arc::ptr_eq(&a1, &a2));
}

#[test]
fn round3_topology_canonicalize_veth_peers_and_cohort_interning() {
    // 1. layer1.rs L32-51: all canonicalize_interface_name prefix aliases
    for (raw, expected) in [
        ("", ""),
        ("Hu0/0", "hundredgigabitethernet0/0"),
        ("Fo0/0", "fortygigabitethernet0/0"),
        ("Twe0/0", "twentyfivegigabitethernet0/0"),
        ("Te0/0", "tengigabitethernet0/0"),
        ("Fi0/0", "fivegigabitethernet0/0"),
        ("Tw0/0", "twogigabitethernet0/0"),
        ("Fa0/0", "fastethernet0/0"),
        ("Eth1", "ethernet1"),
        ("Po1", "port-channel1"),
        ("Be1", "bundle-ether1"),
        ("Lo0", "loopback0"),
        ("Vl10", "vlan10"),
        ("Mgmt0", "management0"),
        ("Tu0", "tunnel0"),
        ("Se0/0", "serial0/0"),
        ("Ap0/0", "appgigabitethernet0/0"),
        ("ge-0/0/0", "ge-0/0/0"),
        ("1/1", "1/1"),
        ("custom", "custom"),
    ] {
        assert_eq!(canonicalize_interface_name(raw), expected);
    }

    // 2. layer3.rs L496-535: intra-device interface_peers (veth / logical-tunnel)
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some("host1".to_string());
    cfg.interfaces.insert(
        "veth0".to_string(),
        NeutralInterface::new("veth0")
            .with_vrf(DEFAULT_VRF)
            .with_ipv4_address("10.77.0.1/30".parse().expect("v4")),
    );
    cfg.interfaces.insert(
        "veth1".to_string(),
        NeutralInterface::new("veth1")
            .with_vrf("NS1")
            .with_ipv4_address("10.77.0.2/30".parse().expect("v4")),
    );
    let mut dev = DeviceConfig::from_neutral(cfg);
    let ext = dev.vendor_ext_mut(Platform::Generic);
    ext.data_mut()
        .interface_peers
        .insert("veth0".to_string(), "veth1".to_string());
    ext.data_mut()
        .interface_peers
        .insert("veth1".to_string(), "veth0".to_string());

    let l1 = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("host1", "1/1"),
        NodeInterface::new("host1", "Ethernet1/1"),
    );
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("host1", dev);
    let l3 = snap.synthesize_layer3();
    assert!(l3.contains_endpoints(
        &NodeInterface::new("host1", "veth0"),
        &NodeInterface::new("host1", "veth1")
    ));

    // 3. acl_intern.rs L411-435: FleetPolicyStore cohort base+overlay compression across 5 devices
    let mut devices = BTreeMap::new();
    for i in 0..5 {
        let mut c = NeutralConfig::new();
        for g in 0..10 {
            let mut og = NetworkObjectGroup::new(format!("OG_{g}"));
            og.prefixes
                .push(format!("10.{g}.0.0/16").parse().expect("v4"));
            c.security_mut()
                .network_object_groups
                .insert(format!("OG_{g}"), Arc::new(og));
        }
        // Per-device 1-entry delta so overlay compression triggers (>= 70% overlap)
        let mut unique = NetworkObjectGroup::new(format!("DEV_ONLY_{i}"));
        unique
            .prefixes
            .push(format!("172.16.{i}.0/24").parse().expect("v4"));
        c.security_mut()
            .network_object_groups
            .insert(format!("DEV_ONLY_{i}"), Arc::new(unique));
        devices.insert(format!("leaf-{i}"), DeviceConfig::from_neutral(c));
    }
    let mut fps = FleetPolicyStore::new();
    fps.intern_devices_in_place(&mut devices);
    let stats = fps.memory_stats();
    assert!(stats.unique_object_groups >= 10);

    // 4. advanced.rs parse_scoped_endpoint IPv6 + VRF + interface
    assert!(parse_scoped_endpoint("2001:db8::1@BLUE").is_some());
    assert!(parse_scoped_endpoint("2001:db8::1").is_some());
}

#[test]
fn round3_cloud_aws_azure_gcp_remaining_constructs() {
    let mut snap = NetworkSnapshot::new();

    // AWS: LoadBalancers, VpnGateways, ClientVpnEndpoints, NetworkAcls, NetworkFirewalls, DirectConnect
    let aws_json = r#"{
        "Vpcs": [{ "VpcId": "vpc-full", "CidrBlock": "10.30.0.0/16" }],
        "Subnets": [
            { "SubnetId": "sub-app", "VpcId": "vpc-full", "CidrBlock": "10.30.1.0/24" },
            { "SubnetId": "sub-fw", "VpcId": "vpc-full", "CidrBlock": "10.30.2.0/24" }
        ],
        "NetworkAcls": [
            {
                "NetworkAclId": "acl-full",
                "VpcId": "vpc-full",
                "Associations": [{ "SubnetId": "sub-app" }],
                "Entries": [
                    { "RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": false, "CidrBlock": "0.0.0.0/0", "PortRange": { "From": 443, "To": 443 } },
                    { "RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": true, "CidrBlock": "0.0.0.0/0" }
                ]
            }
        ],
        "VpnGateways": [
            {
                "VpnGatewayId": "vgw-full",
                "AmazonSideAsn": 64512,
                "VpcAttachments": [{ "VpcId": "vpc-full" }],
                "BgpPeers": [{ "PeerIp": "169.254.10.2", "LocalIp": "169.254.10.1", "PeerAsn": 65010, "PeerNode": "onprem-r1" }]
            }
        ],
        "ClientVpnEndpoints": [
            {
                "ClientVpnEndpointId": "cvpn-1",
                "VpcId": "vpc-full",
                "ClientCidrBlock": "172.20.0.0/22",
                "AssociatedSubnetIds": ["sub-app"],
                "AuthorizationRules": [{ "TargetNetworkCidr": "10.30.0.0/16", "AuthorizeAllGroups": true }],
                "Routes": [{ "DestinationCidrBlock": "10.30.0.0/16", "TargetSubnet": "sub-app" }]
            }
        ],
        "LoadBalancers": [
            {
                "Name": "alb-app",
                "VpcId": "vpc-full",
                "SubnetIds": ["sub-app"],
                "Scheme": "internal",
                "Vip": "10.30.1.50",
                "Port": 443,
                "TargetPort": 8443,
                "Protocol": "TCP",
                "TargetIps": ["10.30.1.10"]
            }
        ],
        "Instances": [
            { "InstanceId": "i-app1", "VpcId": "vpc-full", "SubnetId": "sub-app", "PrivateIpAddress": "10.30.1.10" }
        ]
    }"#;
    load_aws_json_into_snapshot(&mut snap, aws_json).expect("load aws full");
    assert!(snap.devices().contains_key("vpc-full"));

    // Azure: ApplicationGateway + ExpressRoute + top-level VnetPeerings + NSG inbound/outbound
    let azure_json = r#"{
        "vnets": [
            {
                "name": "vnet-a",
                "addressPrefixes": ["10.60.0.0/16"],
                "subnets": [{ "name": "sub-a", "addressPrefix": "10.60.1.0/24", "nsgName": "nsg-a" }]
            },
            {
                "name": "vnet-b",
                "addressPrefixes": ["10.61.0.0/16"],
                "subnets": [{ "name": "sub-b", "addressPrefix": "10.61.1.0/24" }]
            }
        ],
        "vnetPeerings": [
            { "name": "peer-ab", "localVnetName": "vnet-a", "remoteVnetName": "vnet-b" }
        ],
        "nsgs": [
            {
                "name": "nsg-a",
                "rules": [
                    { "name": "in-443", "priority": 100, "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*", "destinationPortRange": "443" },
                    { "name": "out-any", "priority": 100, "direction": "Outbound", "access": "Allow", "protocol": "*", "sourceAddressPrefix": "*", "destinationAddressPrefix": "*", "destinationPortRange": "*" }
                ]
            }
        ],
        "applicationGateways": [
            {
                "name": "appgw-a",
                "vnetName": "vnet-a",
                "subnetName": "sub-a",
                "frontendIp": "10.60.1.50",
                "frontendPort": 443,
                "backendPort": 8443,
                "backendIps": ["10.60.1.10"]
            }
        ],
        "expressRouteCircuits": [
            {
                "name": "er-a",
                "vnetName": "vnet-a",
                "gatewayAsn": 65515,
                "peerAsn": 65200,
                "localIp": "169.254.20.1",
                "peerIp": "169.254.20.2"
            }
        ],
        "vms": [
            { "name": "vm-a", "vnetName": "vnet-a", "subnetName": "sub-a", "privateIp": "10.60.1.10" }
        ]
    }"#;
    load_azure_json_into_snapshot(&mut snap, azure_json).expect("load azure full");
    assert!(snap.devices().contains_key("vnet-a"));

    // GCP: CloudRouter + BGP peer + CloudNat + ForwardingRule + Firewall INGRESS/EGRESS
    let gcp_json = r#"{
        "networks": [{ "name": "gcp-net1" }],
        "subnetworks": [{ "name": "gcp-sub1", "network": "gcp-net1", "ipCidrRange": "10.130.1.0/24" }],
        "firewalls": [
            {
                "name": "fw-allow-web",
                "network": "gcp-net1",
                "direction": "INGRESS",
                "priority": 1000,
                "sourceRanges": ["0.0.0.0/0"],
                "targetTags": ["web"],
                "allowed": [{ "IPProtocol": "tcp", "ports": ["80", "443"] }]
            },
            {
                "name": "fw-deny-egress",
                "network": "gcp-net1",
                "direction": "EGRESS",
                "priority": 1000,
                "destinationRanges": ["192.0.2.0/24"],
                "denied": [{ "IPProtocol": "all" }]
            }
        ],
        "routers": [
            {
                "name": "cr-1",
                "network": "gcp-net1",
                "asn": 64514,
                "bgpPeers": [{ "name": "peer1", "ipAddress": "169.254.30.1", "peerIpAddress": "169.254.30.2", "peerAsn": 65300 }],
                "nats": [{ "name": "nat-1", "natIps": ["34.100.0.1"], "sourceSubnetworkIpRangesToNat": "ALL_SUBNETWORKS_ALL_IP_RANGES" }]
            }
        ],
        "forwardingRules": [
            {
                "name": "fr-web",
                "network": "gcp-net1",
                "subnetwork": "gcp-sub1",
                "IPAddress": "10.130.1.50",
                "IPProtocol": "TCP",
                "ports": ["443"],
                "backendIps": ["10.130.1.10"]
            }
        ],
        "instances": [
            {
                "name": "gce-web",
                "tags": { "items": ["web"] },
                "networkInterfaces": [{ "network": "gcp-net1", "subnetwork": "gcp-sub1", "networkIP": "10.130.1.10" }]
            }
        ]
    }"#;
    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp full");
    assert!(snap.devices().contains_key("gcp-net1"));
}
