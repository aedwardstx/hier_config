//! End-to-end integration tests for GCP VPC lowering in `hier_config_cloud`.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{load_gcp_json_into_snapshot, parse_gcp_snapshot_json};
use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, HeaderSpace, StartLocation,
    SymbolicReachabilityEngine, TcpFlags, TracerouteEngine,
};
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{NeutralConfig, NeutralDeviceConfig, NeutralInterface};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

fn tcp(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

#[test]
fn gcp_firewalls_priority_tags_egress_and_implied_deny() {
    let gcp_json = r#"{
        "networks": [{ "name": "vpc-prod", "routingMode": "GLOBAL" }],
        "subnetworks": [
            { "name": "sub-app", "network": "vpc-prod", "region": "us-central1", "ipCidrRange": "10.10.0.0/24" },
            { "name": "sub-db", "network": "vpc-prod", "region": "us-central1", "ipCidrRange": "10.20.0.0/24" }
        ],
        "firewalls": [
            {
                "name": "allow-web-to-db-postgres",
                "network": "vpc-prod",
                "priority": 1000,
                "direction": "INGRESS",
                "sourceTags": ["web"],
                "targetTags": ["db"],
                "allowed": [{ "ipProtocol": "tcp", "ports": ["5432"] }]
            },
            {
                "name": "deny-db-ssh-high-prio",
                "network": "vpc-prod",
                "priority": 100,
                "direction": "INGRESS",
                "sourceRanges": ["0.0.0.0/0"],
                "targetTags": ["db"],
                "denied": [{ "ipProtocol": "tcp", "ports": ["22"] }]
            },
            {
                "name": "disabled-allow-all",
                "network": "vpc-prod",
                "priority": 50,
                "direction": "INGRESS",
                "disabled": true,
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{ "ipProtocol": "all" }]
            },
            {
                "name": "deny-egress-telnet",
                "network": "vpc-prod",
                "priority": 500,
                "direction": "EGRESS",
                "targetTags": ["web"],
                "destinationRanges": ["0.0.0.0/0"],
                "denied": [{ "ipProtocol": "tcp", "ports": ["23"] }]
            }
        ],
        "instances": [
            { "name": "vm-web", "subnetwork": "sub-app", "networkIp": "10.10.0.10", "tags": ["web"] },
            { "name": "vm-bastion", "subnetwork": "sub-app", "networkIp": "10.10.0.20", "tags": ["bastion"] },
            { "name": "vm-db", "subnetwork": "sub-db", "networkIp": "10.20.0.10", "tags": { "items": ["db"] } }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // web -> db:5432 permitted by sourceTags=["web"] + targetTags=["db"].
    let pg_ok = engine.trace(
        &StartLocation::node_vrf("vm-web", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 10),
            5432,
        ),
    );
    assert_eq!(pg_ok[0].disposition, FlowDisposition::Accepted);

    // bastion -> db:5432 denied by GCP implied priority-65535 deny-ingress (not tagged "web").
    let bastion_pg = engine.trace(
        &StartLocation::node_vrf("vm-bastion", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 0, 20),
            Ipv4Addr::new(10, 20, 0, 10),
            5432,
        ),
    );
    assert_eq!(bastion_pg[0].disposition, FlowDisposition::DeniedOut);

    // web -> db:22 denied by priority-100 deny-db-ssh-high-prio (disabled allow-all ignored).
    let ssh_denied = engine.trace(
        &StartLocation::node_vrf("vm-web", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 10),
            22,
        ),
    );
    assert_eq!(ssh_denied[0].disposition, FlowDisposition::DeniedOut);

    // web -> db:23 denied at egress by deny-egress-telnet (VPC router ingress ACL on sub-app).
    let telnet_egress_denied = engine.trace(
        &StartLocation::node_vrf("vm-web", "default"),
        tcp(
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 10),
            23,
        ),
    );
    assert_eq!(
        telnet_egress_denied[0].disposition,
        FlowDisposition::DeniedIn
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn gcp_vpc_peering_exchanges_subnets_custom_routes_and_is_non_transitive() {
    let gcp_json = r#"{
        "networks": [
            {
                "name": "projects/demo/global/networks/vpc-a",
                "peerings": [
                    {
                        "name": "a-to-b",
                        "peerNetwork": "projects/demo/global/networks/vpc-b",
                        "exportCustomRoutes": true,
                        "importCustomRoutes": true
                    }
                ]
            },
            {
                "name": "projects/demo/global/networks/vpc-b",
                "peerings": [
                    {
                        "name": "b-to-a",
                        "peerNetwork": "projects/demo/global/networks/vpc-a",
                        "exportCustomRoutes": true,
                        "importCustomRoutes": true
                    },
                    {
                        "name": "b-to-c",
                        "peerNetwork": "projects/demo/global/networks/vpc-c"
                    }
                ]
            },
            {
                "name": "projects/demo/global/networks/vpc-c",
                "peerings": [
                    {
                        "name": "c-to-b",
                        "peerNetwork": "projects/demo/global/networks/vpc-b"
                    }
                ]
            }
        ],
        "subnetworks": [
            { "name": "sub-a", "network": "projects/demo/global/networks/vpc-a", "ipCidrRange": "10.1.0.0/24" },
            { "name": "sub-b", "network": "projects/demo/global/networks/vpc-b", "ipCidrRange": "10.2.0.0/24" },
            { "name": "sub-c", "network": "projects/demo/global/networks/vpc-c", "ipCidrRange": "10.3.0.0/24" }
        ],
        "routes": [
            {
                "name": "a-custom-onprem",
                "network": "vpc-a",
                "destRange": "198.51.100.0/24",
                "priority": 100,
                "nextHopGateway": "default-internet-gateway"
            }
        ],
        "instances": [
            {
                "name": "vm-a",
                "networkInterfaces": [{
                    "subnetwork": "projects/demo/regions/us-central1/subnetworks/sub-a",
                    "networkIP": "10.1.0.10"
                }]
            },
            { "name": "vm-b", "subnetwork": "sub-b", "networkIp": "10.2.0.10" },
            { "name": "vm-c", "subnetwork": "sub-c", "networkIp": "10.3.0.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp");
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // Direct peering A <-> B succeeds automatically via subnet route exchange.
    let a_to_b = engine.trace(
        &StartLocation::node_vrf("vm-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 0, 10),
            Ipv4Addr::new(10, 2, 0, 10),
            443,
        ),
    );
    assert_eq!(a_to_b[0].disposition, FlowDisposition::Accepted);

    // Direct peering B <-> C succeeds.
    let b_to_c = engine.trace(
        &StartLocation::node_vrf("vm-b", "default"),
        tcp(
            Ipv4Addr::new(10, 2, 0, 10),
            Ipv4Addr::new(10, 3, 0, 10),
            443,
        ),
    );
    assert_eq!(b_to_c[0].disposition, FlowDisposition::Accepted);

    // Non-transitivity: A -> C must NOT succeed (no route for 10.3.0.0/24 on vpc-a).
    let a_to_c = engine.trace(
        &StartLocation::node_vrf("vm-a", "default"),
        tcp(
            Ipv4Addr::new(10, 1, 0, 10),
            Ipv4Addr::new(10, 3, 0, 10),
            443,
        ),
    );
    assert_eq!(a_to_c[0].disposition, FlowDisposition::NoRoute);

    // Custom route exported by vpc-a and imported by vpc-b appears on vpc-b.
    let vpc_b = snap.devices().get("vpc-b").expect("vpc-b device");
    let exported_pfx: Ipv4Prefix = "198.51.100.0/24".parse().expect("prefix");
    assert!(
        vpc_b
            .neutral
            .routing
            .static_routes
            .iter()
            .any(|r| r.prefix == IpPrefix::V4(exported_pfx)),
        "expected vpc-b to import custom route 198.51.100.0/24 from vpc-a"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn gcp_cloud_router_bgp_hybrid_onprem_nat_vpn_and_forwarding_rule() {
    let gcp_json = r#"{
        "networks": [{ "name": "vpc-hybrid" }],
        "subnetworks": [{
            "name": "sub-gke",
            "network": "vpc-hybrid",
            "region": "us-east1",
            "ipCidrRange": "10.50.0.0/24",
            "secondaryIpRanges": [
                { "rangeName": "pods", "ipCidrRange": "10.51.0.0/20" }
            ]
        }],
        "routers": [{
            "name": "cr-east1",
            "network": "vpc-hybrid",
            "region": "us-east1",
            "asn": 64512,
            "bgpPeers": [{
                "name": "interconnect-onprem",
                "ipAddress": "169.254.10.1",
                "peerIpAddress": "169.254.10.2",
                "peerAsn": 65001,
                "prefixLen": 30,
                "remoteDevice": "onprem-edge",
                "remoteInterface": "GigabitEthernet0/0"
            }],
            "nats": [{
                "name": "nat-east1",
                "natIps": ["203.0.113.55"],
                "subnetworks": ["sub-gke"]
            }]
        }],
        "vpnTunnels": [{
            "name": "vpn-branch",
            "network": "vpc-hybrid",
            "region": "us-east1",
            "peerIp": "198.51.100.2",
            "remoteTrafficSelectors": ["10.99.0.0/24"]
        }],
        "forwardingRules": [{
            "name": "ilb-api",
            "network": "vpc-hybrid",
            "IPAddress": "10.50.0.200",
            "IPProtocol": "TCP",
            "portRange": "8443",
            "backendTargets": ["10.50.0.10"],
            "targetPort": 8080,
            "loadBalancingScheme": "INTERNAL"
        }],
        "instances": [{
            "name": "vm-gke-node",
            "subnetwork": "sub-gke",
            "networkIp": "10.50.0.10"
        }]
    }"#;

    // Build an on-prem border router + host to verify unified hybrid BGP reachability.
    let mut onprem = NeutralConfig::new();
    onprem.system.hostname = Some("onprem-edge".to_string());
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.l3_mut()
        .ipv4_addresses
        .push("169.254.10.2/30".parse().expect("p2p"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), gi0);
    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut()
        .ipv4_addresses
        .push("172.16.10.1/24".parse().expect("lan"));
    onprem
        .interfaces
        .insert("GigabitEthernet0/1".to_string(), gi1);

    let mut onprem_bgp = BgpProcess::new(65_001);
    onprem_bgp.router_id = Some(Ipv4Addr::new(169, 254, 10, 2));
    onprem_bgp
        .networks
        .push(IpPrefix::V4("172.16.10.0/24".parse().expect("net")));
    let mut cr_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)));
    cr_nbr.remote_as = Some(64_512);
    onprem_bgp
        .neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)), cr_nbr);
    onprem.routing.bgp_processes.push(onprem_bgp);

    let mut onprem_host = HostEndpoint::new("onprem-app", "eth0")
        .with_ipv4("172.16.10.50/24".parse().expect("host ip"));
    onprem_host.gateway_ipv4 = Some(Ipv4Addr::new(172, 16, 10, 1));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("onprem-app", "eth0"),
        NodeInterface::new("onprem-edge", "GigabitEthernet0/1"),
    ));

    let mut snap = NetworkSnapshot::new()
        .with_host(onprem_host)
        .with_layer1(l1);
    snap.devices_mut().insert(
        "onprem-edge".to_string(),
        NeutralDeviceConfig::from_model(onprem),
    );

    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp");

    // Verify Cloud NAT SNAT rule & Cloud LB VirtualServer lowered onto vpc-hybrid.
    let vpc = snap.devices().get("vpc-hybrid").expect("vpc-hybrid");
    assert_eq!(vpc.neutral.nat_rules().len(), 1);
    assert_eq!(vpc.neutral.nat_rules()[0].name, "nat-east1");
    assert!(
        vpc.neutral
            .virtual_servers()
            .is_some_and(|m| m.contains_key("ilb-api"))
    );
    assert!(
        vpc.neutral
            .lb_pools()
            .is_some_and(|m| m.contains_key("ilb-api-pool"))
    );
    assert!(snap.devices().contains_key("gcp-vpn-vpn-branch"));

    // Verify live eBGP convergence between onprem-edge <-> cr-east1 <-> vpc-hybrid.
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    let gcp_to_onprem = engine.trace(
        &StartLocation::node_vrf("vm-gke-node", "default"),
        tcp(
            Ipv4Addr::new(10, 50, 0, 10),
            Ipv4Addr::new(172, 16, 10, 50),
            443,
        ),
    );
    assert_eq!(gcp_to_onprem[0].disposition, FlowDisposition::Accepted);

    let onprem_to_gcp = engine.trace(
        &StartLocation::node_vrf("onprem-app", "default"),
        tcp(
            Ipv4Addr::new(172, 16, 10, 50),
            Ipv4Addr::new(10, 50, 0, 10),
            8080,
        ),
    );
    assert_eq!(onprem_to_gcp[0].disposition, FlowDisposition::Accepted);
}

#[test]
fn gcp_symbolic_robdd_reachability_and_invalid_json() {
    assert!(parse_gcp_snapshot_json("{not-valid-json").is_err());

    let gcp_json = r#"{
        "networks": [{ "name": "vpc-sym" }],
        "subnetworks": [
            { "name": "sub-1", "network": "vpc-sym", "ipCidrRange": "10.70.1.0/24" },
            { "name": "sub-2", "network": "vpc-sym", "ipCidrRange": "10.70.2.0/24" }
        ],
        "firewalls": [{
            "name": "allow-https",
            "network": "vpc-sym",
            "priority": 1000,
            "direction": "INGRESS",
            "sourceRanges": ["10.70.1.0/24"],
            "allowed": [{ "ipProtocol": "tcp", "ports": ["443"] }]
        }],
        "instances": [
            { "name": "vm-1", "subnetwork": "sub-1", "networkIp": "10.70.1.10" },
            { "name": "vm-2", "subnetwork": "sub-2", "networkIp": "10.70.2.10" }
        ]
    }"#;

    let mut snap = NetworkSnapshot::new();
    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp");
    let dp = Dataplane::from_snapshot(&snap);

    let mut bdd = BddArena::new();
    let b_src = HeaderSpace::encode_src_prefix(
        &mut bdd,
        hier_config_dataplane::IpPrefix::V4(
            hier_config_dataplane::Ipv4Prefix::new(Ipv4Addr::new(10, 70, 1, 10), 32)
                .expect("src prefix"),
        ),
    )
    .expect("enc src");
    let b_dst = HeaderSpace::encode_dst_prefix(
        &mut bdd,
        hier_config_dataplane::IpPrefix::V4(
            hier_config_dataplane::Ipv4Prefix::new(Ipv4Addr::new(10, 70, 2, 10), 32)
                .expect("dst prefix"),
        ),
    )
    .expect("enc dst");
    let b_proto = HeaderSpace::encode_ip_protocol(&mut bdd, 6).expect("enc proto");
    let h1 = bdd.and(b_src, b_dst).expect("and");
    let header = bdd.and(h1, b_proto).expect("and");

    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(
            &mut bdd,
            &StartLocation::node_vrf("vm-1", "default"),
            header,
        )
        .expect("symbolic reachability");
    let accepted = sym
        .dispositions()
        .get(&FlowDisposition::Accepted)
        .copied()
        .expect("expected Accepted disposition for vm-1 -> vm-2:443");
    let witness = HeaderSpace::sat_flow(&bdd, accepted).expect("witness flow");
    assert_eq!(witness.dst_port, 443);
}
