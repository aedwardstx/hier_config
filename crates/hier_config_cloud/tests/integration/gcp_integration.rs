//! End-to-end integration tests for GCP VPC lowering in `hier_config_cloud`.

use crate::common::{assert_tcp_cases, gcp_dataplane, ip4, onprem_bgp_host_snapshot};
use hier_config_cloud::{load_gcp_json_into_snapshot, parse_gcp_snapshot_json};
use hier_config_dataplane::{
    BddArena, Dataplane, FlowDisposition, HeaderSpace, StartLocation, SymbolicReachabilityEngine,
    TracerouteEngine,
};
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};

#[test]
fn gcp_firewalls_priority_tags_egress_and_implied_deny() {
    let gcp_json = r#"{
        "networks": [{ "name": "vpc-prod", "routingMode": "GLOBAL" }],
        "subnetworks": [
            { "name": "sub-app", "network": "vpc-prod", "region": "us-central1", "ipCidrRange": "10.10.0.0/24" },
            { "name": "sub-db", "network": "vpc-prod", "region": "us-central1", "ipCidrRange": "10.20.0.0/24" }
        ],
        "firewalls": [
            { "name": "allow-web-to-db-postgres", "network": "vpc-prod", "priority": 1000, "direction": "INGRESS", "sourceTags": ["web"], "targetTags": ["db"], "allowed": [{ "ipProtocol": "tcp", "ports": ["5432"] }] },
            { "name": "deny-db-ssh-high-prio", "network": "vpc-prod", "priority": 100, "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "targetTags": ["db"], "denied": [{ "ipProtocol": "tcp", "ports": ["22"] }] },
            { "name": "disabled-allow-all", "network": "vpc-prod", "priority": 50, "direction": "INGRESS", "disabled": true, "sourceRanges": ["0.0.0.0/0"], "allowed": [{ "ipProtocol": "all" }] },
            { "name": "deny-egress-telnet", "network": "vpc-prod", "priority": 500, "direction": "EGRESS", "targetTags": ["web"], "destinationRanges": ["0.0.0.0/0"], "denied": [{ "ipProtocol": "tcp", "ports": ["23"] }] }
        ],
        "instances": [
            { "name": "vm-web", "subnetwork": "sub-app", "networkIp": "10.10.0.10", "tags": ["web"] },
            { "name": "vm-bastion", "subnetwork": "sub-app", "networkIp": "10.10.0.20", "tags": ["bastion"] },
            { "name": "vm-db", "subnetwork": "sub-db", "networkIp": "10.20.0.10", "tags": { "items": ["db"] } }
        ]
    }"#;

    let (_snap, dp) = gcp_dataplane(gcp_json);
    let engine = TracerouteEngine::new(&dp);
    assert_tcp_cases(
        &engine,
        &[
            (
                "vm-web",
                ip4(10, 10, 0, 10),
                ip4(10, 20, 0, 10),
                5432,
                FlowDisposition::Accepted,
                "web -> db:5432",
            ),
            (
                "vm-bastion",
                ip4(10, 10, 0, 20),
                ip4(10, 20, 0, 10),
                5432,
                FlowDisposition::DeniedOut,
                "bastion -> db:5432 implied deny",
            ),
            (
                "vm-web",
                ip4(10, 10, 0, 10),
                ip4(10, 20, 0, 10),
                22,
                FlowDisposition::DeniedOut,
                "web -> db:22 priority-100 deny",
            ),
            (
                "vm-web",
                ip4(10, 10, 0, 10),
                ip4(10, 20, 0, 10),
                23,
                FlowDisposition::DeniedIn,
                "web -> db:23 egress deny",
            ),
        ],
    );
}

#[test]
fn gcp_vpc_peering_exchanges_subnets_custom_routes_and_is_non_transitive() {
    let gcp_json = r#"{
        "networks": [
            { "name": "projects/demo/global/networks/vpc-a", "peerings": [{ "name": "a-to-b", "peerNetwork": "projects/demo/global/networks/vpc-b", "exportCustomRoutes": true, "importCustomRoutes": true }] },
            { "name": "projects/demo/global/networks/vpc-b", "peerings": [{ "name": "b-to-a", "peerNetwork": "projects/demo/global/networks/vpc-a", "exportCustomRoutes": true, "importCustomRoutes": true }, { "name": "b-to-c", "peerNetwork": "projects/demo/global/networks/vpc-c" }] },
            { "name": "projects/demo/global/networks/vpc-c", "peerings": [{ "name": "c-to-b", "peerNetwork": "projects/demo/global/networks/vpc-b" }] }
        ],
        "subnetworks": [
            { "name": "sub-a", "network": "projects/demo/global/networks/vpc-a", "ipCidrRange": "10.1.0.0/24" },
            { "name": "sub-b", "network": "projects/demo/global/networks/vpc-b", "ipCidrRange": "10.2.0.0/24" },
            { "name": "sub-c", "network": "projects/demo/global/networks/vpc-c", "ipCidrRange": "10.3.0.0/24" }
        ],
        "routes": [{ "name": "a-custom-onprem", "network": "vpc-a", "destRange": "198.51.100.0/24", "priority": 100, "nextHopGateway": "default-internet-gateway" }],
        "instances": [
            { "name": "vm-a", "networkInterfaces": [{ "subnetwork": "projects/demo/regions/us-central1/subnetworks/sub-a", "networkIP": "10.1.0.10" }] },
            { "name": "vm-b", "subnetwork": "sub-b", "networkIp": "10.2.0.10" },
            { "name": "vm-c", "subnetwork": "sub-c", "networkIp": "10.3.0.10" }
        ]
    }"#;

    let (snap, dp) = gcp_dataplane(gcp_json);
    let engine = TracerouteEngine::new(&dp);
    assert_tcp_cases(
        &engine,
        &[
            (
                "vm-a",
                ip4(10, 1, 0, 10),
                ip4(10, 2, 0, 10),
                443,
                FlowDisposition::Accepted,
                "A <-> B",
            ),
            (
                "vm-b",
                ip4(10, 2, 0, 10),
                ip4(10, 3, 0, 10),
                443,
                FlowDisposition::Accepted,
                "B <-> C",
            ),
            (
                "vm-a",
                ip4(10, 1, 0, 10),
                ip4(10, 3, 0, 10),
                443,
                FlowDisposition::NoRoute,
                "A -> C non-transitive",
            ),
        ],
    );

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
fn gcp_cloud_router_bgp_hybrid_onprem_nat_vpn_and_forwarding_rule() {
    let gcp_json = r#"{
        "networks": [{ "name": "vpc-hybrid" }],
        "subnetworks": [{ "name": "sub-gke", "network": "vpc-hybrid", "region": "us-east1", "ipCidrRange": "10.50.0.0/24", "secondaryIpRanges": [{ "rangeName": "pods", "ipCidrRange": "10.51.0.0/20" }] }],
        "routers": [{
            "name": "cr-east1", "network": "vpc-hybrid", "region": "us-east1", "asn": 64512,
            "bgpPeers": [{ "name": "interconnect-onprem", "ipAddress": "169.254.10.1", "peerIpAddress": "169.254.10.2", "peerAsn": 65001, "prefixLen": 30, "remoteDevice": "onprem-edge", "remoteInterface": "GigabitEthernet0/0" }],
            "nats": [{ "name": "nat-east1", "natIps": ["203.0.113.55"], "subnetworks": ["sub-gke"] }]
        }],
        "vpnTunnels": [{ "name": "vpn-branch", "network": "vpc-hybrid", "region": "us-east1", "peerIp": "198.51.100.2", "remoteTrafficSelectors": ["10.99.0.0/24"] }],
        "forwardingRules": [{ "name": "ilb-api", "network": "vpc-hybrid", "IPAddress": "10.50.0.200", "IPProtocol": "TCP", "portRange": "8443", "backendTargets": ["10.50.0.10"], "targetPort": 8080, "loadBalancingScheme": "INTERNAL" }],
        "instances": [{ "name": "vm-gke-node", "subnetwork": "sub-gke", "networkIp": "10.50.0.10" }]
    }"#;

    let mut snap = onprem_bgp_host_snapshot(
        "onprem-edge",
        65_001,
        "169.254.10.2/30",
        ip4(169, 254, 10, 2),
        ip4(169, 254, 10, 1),
        64_512,
        "172.16.10.1/24",
        "172.16.10.0/24",
        "onprem-app",
        "172.16.10.50/24",
        ip4(172, 16, 10, 1),
    );
    load_gcp_json_into_snapshot(&mut snap, gcp_json).expect("load gcp");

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

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);
    assert_tcp_cases(
        &engine,
        &[
            (
                "vm-gke-node",
                ip4(10, 50, 0, 10),
                ip4(172, 16, 10, 50),
                443,
                FlowDisposition::Accepted,
                "gcp -> onprem",
            ),
            (
                "onprem-app",
                ip4(172, 16, 10, 50),
                ip4(10, 50, 0, 10),
                8080,
                FlowDisposition::Accepted,
                "onprem -> gcp",
            ),
        ],
    );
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
        "firewalls": [{ "name": "allow-https", "network": "vpc-sym", "priority": 1000, "direction": "INGRESS", "sourceRanges": ["10.70.1.0/24"], "allowed": [{ "ipProtocol": "tcp", "ports": ["443"] }] }],
        "instances": [
            { "name": "vm-1", "subnetwork": "sub-1", "networkIp": "10.70.1.10" },
            { "name": "vm-2", "subnetwork": "sub-2", "networkIp": "10.70.2.10" }
        ]
    }"#;

    let (_snap, dp) = gcp_dataplane(gcp_json);
    let mut bdd = BddArena::new();
    let b_src = HeaderSpace::encode_src_prefix(
        &mut bdd,
        hier_config_dataplane::IpPrefix::V4(
            hier_config_dataplane::Ipv4Prefix::new(ip4(10, 70, 1, 10), 32).expect("src prefix"),
        ),
    )
    .expect("enc src");
    let b_dst = HeaderSpace::encode_dst_prefix(
        &mut bdd,
        hier_config_dataplane::IpPrefix::V4(
            hier_config_dataplane::Ipv4Prefix::new(ip4(10, 70, 2, 10), 32).expect("dst prefix"),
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
