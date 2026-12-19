//! Comprehensive RIB, FIB, control-plane, and end-to-end connectivity fidelity tests.
//!
//! Exercises a deterministic multi-pod leaf-spine + WAN fabric (2 spines, 6 symmetric leaves
//! across 2 pods, 2 WAN peers, dual-stack IPv4 + IPv6, multi-VRF `default` + `TENANT`,
//! attached end-hosts) covering:
//! 1. Multi-protocol RIB admin-distance precedence (`Connected < Static < eBGP < OSPF < iBGP`)
//!    and 2-way ECMP multipath.
//! 2. Full BGP attribute fidelity (`weight`, `local_preference`, `as_path` with prepending,
//!    `origin`, `med`, standard/extended/large communities, `tag`, `origin_router_id`,
//!    `peer_ip`, `locally_originated`, eBGP multipath ECMP, `backup_bgp_routes`).
//! 3. Static `Null0` discard (`DropNullRoute`), recursive next-hop resolution, and
//!    cross-VRF leaking (`NextVrf`).
//! 4. Exact packed vs. unpacked equivalence for every `(node, vrf)` RIB and BGP Loc-RIB.
//! 5. Exact FIB vs. RIB equivalence for every installed IPv4 and IPv6 prefix.
//! 6. End-to-end connectivity via concrete `TracerouteEngine` (`trace` & `trace_bidirectional`),
//!    `SymbolicReachabilityEngine`, `FactoredReachabilityEngine` (`* -> *`), and forked-snapshot
//!    failover + `differential_reachability`.
//!
//! All IP addresses strictly use RFC 1918, RFC 5737, and RFC 3849 documentation ranges.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::{
    BddArena, CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, Dataplane,
    EBGP_ADMIN_DISTANCE, FactoredReachabilityEngine, FddArena, FddId, FibAction, Flow,
    FlowDisposition, HeaderSpace, IBGP_ADMIN_DISTANCE, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, LOCAL_BGP_WEIGHT, OSPF_ADMIN_DISTANCE, ResolvedNextHop, RibNextHop,
    RouteProtocol, StartLocation, SymbolicReachabilityEngine, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, OspfNetwork, OspfProcess,
    Ospfv3InterfaceConfig, Ospfv3Process, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

const TENANT_VRF: &str = "TENANT";

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

fn ip_pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IP prefix")
}

fn hs_v4(s: &str) -> HsIpv4Prefix {
    let p = v4(s);
    HsIpv4Prefix::new(p.addr(), p.prefix_len()).expect("valid hs v4 prefix")
}

fn hs_v6(s: &str) -> HsIpv6Prefix {
    let p = v6(s);
    HsIpv6Prefix::new(p.addr(), p.prefix_len()).expect("valid hs v6 prefix")
}

fn v4_addr(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4 address")
}

fn v6_addr(s: &str) -> Ipv6Addr {
    s.parse().expect("valid IPv6 address")
}

const fn icmp_v4_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

const fn tcp_v6_flow(src: Ipv6Addr, dst: Ipv6Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        ip_protocol: 6,
        src_port: 49_152,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn make_iface(name: &str, v4_addrs: &[&str], v6_addrs: &[&str]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    for a in v4_addrs {
        iface.l3_mut().ipv4_addresses.push(v4(a));
    }
    for a in v6_addrs {
        iface.l3_mut().ipv6_addresses.push(v6(a));
    }
    iface
}

fn attach_ospfv3(iface: &mut NeutralInterface, area: u32, cost: u32, passive: bool) {
    let mut cfg = Ospfv3InterfaceConfig::new("1", area);
    cfg.cost = Some(cost);
    cfg.passive = passive;
    iface.protocols_mut().ospfv3 = Some(cfg);
}

fn make_static(
    vrf: &str,
    prefix: &str,
    next_hop: StaticRouteNextHop,
    admin_distance: Option<u8>,
    tag: Option<u32>,
) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: ip_pfx(prefix),
        next_hop,
        admin_distance,
        tag,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

fn permit_prefix_list(name: &str, prefixes: &[&str]) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: prefixes
            .iter()
            .enumerate()
            .map(|(i, p)| PrefixListEntry {
                sequence: Some(u32::try_from((i + 1) * 10).expect("seq")),
                action: AclAction::Permit,
                prefix: ip_pfx(p),
                min_prefix_len: None,
                max_prefix_len: None,
            })
            .collect(),
    }
}

#[allow(clippy::too_many_lines)]
fn build_spine(spine_idx: u8) -> NeutralDeviceConfig {
    let name = format!("spine{spine_idx}");
    let peer_idx = if spine_idx == 1 { 2u8 } else { 1u8 };
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name);

    // Loopback0 (dual-stack)
    let lo_v4 = format!("10.0.0.{spine_idx}/32");
    let lo_v6 = format!("2001:db8:0::{spine_idx}/128");
    let mut lo0 = make_iface("Loopback0", &[&lo_v4], &[&lo_v6]);
    attach_ospfv3(&mut lo0, 0, 1, true);
    cfg.interfaces.insert("Loopback0".to_string(), lo0);

    // Inter-spine link Ethernet10 (dual-stack, OSPF Area 0 + iBGP)
    let isp_v4 = format!("10.0.100.{spine_idx}/30");
    let isp_v6 = format!("2001:db8:100::{spine_idx}/64");
    let mut eth10 = make_iface("Ethernet10", &[&isp_v4], &[&isp_v6]);
    attach_ospfv3(&mut eth10, 0, 10, false);
    cfg.interfaces.insert("Ethernet10".to_string(), eth10);

    // Downlinks Ethernet1..Ethernet6 to leaf1..leaf6
    for leaf in 1u8..=6 {
        let if_name = format!("Ethernet{leaf}");
        let link_v4 = format!("10.{spine_idx}.{leaf}.2/30");
        let link_v6 = format!("2001:db8:{spine_idx}0:{leaf}::2/64");
        let mut eth = make_iface(&if_name, &[&link_v4], &[&link_v6]);
        attach_ospfv3(&mut eth, 0, 10, false);
        cfg.interfaces.insert(if_name, eth);
    }

    // WAN uplink Ethernet20 to wan1 (from spine1) or wan2 (from spine2)
    let wan_v4 = format!("10.3.{spine_idx}.1/30");
    let wan_v6 = format!("2001:db8:30:{spine_idx}::1/64");
    cfg.interfaces.insert(
        "Ethernet20".to_string(),
        make_iface("Ethernet20", &[&wan_v4], &[&wan_v6]),
    );

    // Extra loopbacks on spine1 for AD precedence testing:
    // - 192.0.2.1/32 advertised via BOTH OSPF and eBGP to leaf1 -> eBGP (AD 20) beats OSPF (AD 110)
    // - 192.0.2.128/25 advertised via eBGP to leaf1, overridden by Static (AD 1) on leaf1
    // - 198.51.100.129/32 advertised via BOTH OSPF and iBGP from spine1 to spine2 -> OSPF (AD 110) beats iBGP (AD 200)
    if spine_idx == 1 {
        cfg.interfaces.insert(
            "Loopback1".to_string(),
            make_iface("Loopback1", &["192.0.2.1/32"], &[]),
        );
        cfg.interfaces.insert(
            "Loopback2".to_string(),
            make_iface("Loopback2", &["192.0.2.129/25"], &[]),
        );
        cfg.interfaces.insert(
            "Loopback3".to_string(),
            make_iface("Loopback3", &["198.51.100.129/32"], &[]),
        );
    }

    // OSPF IPv4 process:
    // Runs on inter-spine link (Ethernet10) and spine1<->leaf1 link (Ethernet1) for AD precedence tests.
    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(Ipv4Addr::new(10, 0, 0, spine_idx));
    ospf.networks.push(OspfNetwork {
        prefix: v4("10.0.100.0/30"),
        area: 0,
    });
    if spine_idx == 1 {
        ospf.networks.push(OspfNetwork {
            prefix: v4("10.1.1.0/30"),
            area: 0,
        });
        ospf.networks.push(OspfNetwork {
            prefix: v4("192.0.2.1/32"),
            area: 0,
        });
        ospf.networks.push(OspfNetwork {
            prefix: v4("198.51.100.129/32"),
            area: 0,
        });
    }
    cfg.routing.ospf_processes.push(ospf);

    // OSPFv3 IPv6 process across the whole fabric
    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3.router_id = Some(Ipv4Addr::new(10, 0, 0, spine_idx));
    cfg.routing.ospfv3_processes.push(ospfv3);

    // Route policies on spine1 for WAN1 import (sets LP 250 and tag 77 on 198.51.100.0/24)
    if spine_idx == 1 {
        cfg.policy_mut().prefix_lists.insert(
            "PL_WAN_PREF".to_string(),
            permit_prefix_list("PL_WAN_PREF", &["198.51.100.0/24"]),
        );
        cfg.policy_mut().route_policies.insert(
            "FROM_WAN1".to_string(),
            RoutePolicy {
                name: "FROM_WAN1".to_string(),
                statements: vec![
                    RoutePolicyStatement {
                        sequence: Some(10),
                        match_prefix_lists: vec!["PL_WAN_PREF".to_string()],
                        set_local_preference: Some(250),
                        set_tag: Some(77),
                        ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                    },
                    RoutePolicyStatement {
                        sequence: Some(20),
                        ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                    },
                ],
            },
        );
    }

    // BGP AS 65000
    let mut bgp = BgpProcess::new(65_000);
    bgp.router_id = Some(Ipv4Addr::new(10, 0, 0, spine_idx));
    bgp.maximum_paths = Some(2);
    bgp.networks.push(ip_pfx(&lo_v4));
    if spine_idx == 1 {
        bgp.networks.push(ip_pfx("192.0.2.1/32"));
        bgp.networks.push(ip_pfx("192.0.2.128/25"));
        bgp.networks.push(ip_pfx("198.51.100.129/32"));
    }

    // iBGP peer to the other spine
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 100, peer_idx));
    let mut ibgp_nbr = BgpNeighbor::new(peer_ip);
    ibgp_nbr.remote_as = Some(65_000);
    ibgp_nbr.next_hop_self = true;
    ibgp_nbr.send_community = true;
    bgp.neighbors.insert(peer_ip, ibgp_nbr);

    // eBGP peers to leaf1..leaf6
    for leaf in 1u8..=6 {
        let leaf_ip = IpAddr::V4(Ipv4Addr::new(10, spine_idx, leaf, 1));
        let mut nbr = BgpNeighbor::new(leaf_ip);
        nbr.remote_as = Some(65_100 + u32::from(leaf));
        nbr.send_community = true;
        bgp.neighbors.insert(leaf_ip, nbr);
    }

    // eBGP peer to WAN router
    let wan_ip = IpAddr::V4(Ipv4Addr::new(10, 3, spine_idx, 2));
    let mut wan_nbr = BgpNeighbor::new(wan_ip);
    wan_nbr.remote_as = Some(65_200 + u32::from(spine_idx));
    wan_nbr.send_community = true;
    if spine_idx == 1 {
        wan_nbr.weight = Some(300);
        wan_nbr.import_policy = Some("FROM_WAN1".to_string());
    }
    bgp.neighbors.insert(wan_ip, wan_nbr);

    cfg.routing.bgp_processes.push(bgp);
    NeutralDeviceConfig::from_model(cfg)
}

#[allow(clippy::too_many_lines)]
fn build_leaf(leaf_idx: u8) -> NeutralDeviceConfig {
    let name = format!("leaf{leaf_idx}");
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name);

    // Multi-VRF: TENANT VRF alongside default
    cfg.vrfs.insert(
        TENANT_VRF.to_string(),
        NeutralVrf {
            name: TENANT_VRF.to_string(),
            ..NeutralVrf::default()
        },
    );

    // Loopback0 (dual-stack)
    let lo_v4 = format!("10.0.1.{leaf_idx}/32");
    let lo_v6 = format!("2001:db8:1::{leaf_idx}/128");
    let mut lo0 = make_iface("Loopback0", &[&lo_v4], &[&lo_v6]);
    attach_ospfv3(&mut lo0, 0, 1, true);
    cfg.interfaces.insert("Loopback0".to_string(), lo0);

    // Ethernet1 -> spine1, Ethernet2 -> spine2
    for spine_idx in 1u8..=2 {
        let if_name = format!("Ethernet{spine_idx}");
        let link_v4 = format!("10.{spine_idx}.{leaf_idx}.1/30");
        let link_v6 = format!("2001:db8:{spine_idx}0:{leaf_idx}::1/64");
        let mut eth = make_iface(&if_name, &[&link_v4], &[&link_v6]);
        attach_ospfv3(&mut eth, 0, 10, false);
        cfg.interfaces.insert(if_name, eth);
    }

    // Ethernet3: host-facing LAN in default VRF
    let lan_v4 = format!("10.10.{leaf_idx}.1/24");
    let lan_v6 = format!("2001:db8:100:{leaf_idx}::1/64");
    let mut eth3 = make_iface("Ethernet3", &[&lan_v4], &[&lan_v6]);
    attach_ospfv3(&mut eth3, 0, 5, true);
    cfg.interfaces.insert("Ethernet3".to_string(), eth3);

    // Ethernet4: TENANT VRF LAN
    let tenant_v4 = format!("10.20.{leaf_idx}.1/24");
    let tenant_v6 = format!("2001:db8:200:{leaf_idx}::1/64");
    let mut eth4 = make_iface("Ethernet4", &[&tenant_v4], &[&tenant_v6]);
    eth4.l3_mut().vrf = Some(TENANT_VRF.to_string());
    cfg.interfaces.insert("Ethernet4".to_string(), eth4);

    // OSPFv3 on all leaves for dual-stack IPv6 ECMP
    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3.router_id = Some(Ipv4Addr::new(10, 0, 1, leaf_idx));
    cfg.routing.ospfv3_processes.push(ospfv3);

    // Special routes on leaf1 for AD precedence, Null0 discard, recursive static, and VRF leak:
    if leaf_idx == 1 {
        // OSPF with spine1 on Ethernet1 so leaf1 learns 192.0.2.0/25 via BOTH OSPF (AD 110) and eBGP (AD 20).
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 0, 1, 1));
        ospf.networks.push(OspfNetwork {
            prefix: v4("10.1.1.0/30"),
            area: 0,
        });
        cfg.routing.ospf_processes.push(ospf);

        // Connected (AD 0) vs Static (AD 1): static for leaf1's connected LAN loses to Connected.
        cfg.routing.static_routes.push(make_static(
            DEFAULT_VRF,
            "10.10.1.0/24",
            StaticRouteNextHop::Discard,
            None,
            Some(999),
        ));

        // Static (AD 1) vs eBGP (AD 20): static for 192.0.2.128/25 beats eBGP from spine1.
        cfg.routing.static_routes.push(make_static(
            DEFAULT_VRF,
            "192.0.2.128/25",
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)),
            },
            None,
            Some(101),
        ));

        // Null0 discard routes (IPv4 + IPv6)
        cfg.routing.static_routes.push(make_static(
            DEFAULT_VRF,
            "192.0.2.240/28",
            StaticRouteNextHop::Discard,
            None,
            Some(666),
        ));
        cfg.routing.static_routes.push(make_static(
            DEFAULT_VRF,
            "2001:db8:dead::/48",
            StaticRouteNextHop::Discard,
            None,
            Some(667),
        ));

        // Recursive static route resolving through leaf4's Loopback0 (10.0.1.4/32, ECMP via spine1 & spine2)
        cfg.routing.static_routes.push(make_static(
            DEFAULT_VRF,
            "192.0.2.192/28",
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 4)),
            },
            None,
            Some(202),
        ));

        // Cross-VRF leak: TENANT VRF -> default VRF for Pod 2 host4 subnet (10.10.4.0/24)
        cfg.routing.static_routes.push(make_static(
            TENANT_VRF,
            "10.10.4.0/24",
            StaticRouteNextHop::NextVrf {
                vrf: DEFAULT_VRF.to_string(),
            },
            None,
            Some(303),
        ));
    }

    // eBGP AS 65100 + leaf_idx, peering with both spines, ECMP maximum-paths 2
    let mut bgp = BgpProcess::new(65_100 + u32::from(leaf_idx));
    bgp.router_id = Some(Ipv4Addr::new(10, 0, 1, leaf_idx));
    bgp.maximum_paths = Some(2);
    bgp.networks.push(ip_pfx(&lo_v4));
    bgp.networks.push(ip_pfx(&format!("10.10.{leaf_idx}.0/24")));

    for spine_idx in 1u8..=2 {
        let spine_ip = IpAddr::V4(Ipv4Addr::new(10, spine_idx, leaf_idx, 2));
        let mut nbr = BgpNeighbor::new(spine_ip);
        nbr.remote_as = Some(65_000);
        nbr.send_community = true;
        bgp.neighbors.insert(spine_ip, nbr);
    }

    cfg.routing.bgp_processes.push(bgp);
    NeutralDeviceConfig::from_model(cfg)
}

fn build_wan(wan_idx: u8) -> NeutralDeviceConfig {
    let name = format!("wan{wan_idx}");
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name);

    let lo_v4 = format!("10.0.2.{wan_idx}/32");
    cfg.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", &[&lo_v4], &[]),
    );
    let link_v4 = format!("10.3.{wan_idx}.2/30");
    let link_v6 = format!("2001:db8:30:{wan_idx}::2/64");
    cfg.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", &[&link_v4], &[&link_v6]),
    );

    // Originated WAN prefixes:
    // - 198.51.100.0/24 originated by BOTH wan1 (preferred: shorter AS path, MED 10, IGP, std/ext/large communities)
    //   and wan2 (backup: AS-path prepended, MED 50, Incomplete, community 65202:999).
    // - 203.0.113.0/24 originated ONLY by wan1 (propagates spine1 -> spine2 via iBGP).
    cfg.interfaces.insert(
        "Loopback1".to_string(),
        make_iface("Loopback1", &["198.51.100.1/24"], &[]),
    );
    if wan_idx == 1 {
        cfg.interfaces.insert(
            "Loopback2".to_string(),
            make_iface("Loopback2", &["203.0.113.1/24"], &[]),
        );
    }

    let policy_name = format!("TO_SPINE{wan_idx}");
    let stmt = if wan_idx == 1 {
        RoutePolicyStatement {
            sequence: Some(10),
            set_metric: Some(10),
            set_origin: Some(BgpOrigin::Igp),
            set_communities: vec![
                "65001:100".to_string(),
                "rt:65001:200".to_string(),
                "65001:10:20".to_string(),
            ],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }
    } else {
        RoutePolicyStatement {
            sequence: Some(10),
            set_metric: Some(50),
            set_origin: Some(BgpOrigin::Incomplete),
            set_as_path_prepend: vec![65_202, 65_202],
            set_communities: vec!["65202:999".to_string()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }
    };
    cfg.policy_mut().route_policies.insert(
        policy_name.clone(),
        RoutePolicy {
            name: policy_name.clone(),
            statements: vec![stmt],
        },
    );

    let mut bgp = BgpProcess::new(65_200 + u32::from(wan_idx));
    bgp.router_id = Some(Ipv4Addr::new(10, 0, 2, wan_idx));
    bgp.networks.push(ip_pfx("198.51.100.0/24"));
    if wan_idx == 1 {
        bgp.networks.push(ip_pfx("203.0.113.0/24"));
    }

    let spine_ip = IpAddr::V4(Ipv4Addr::new(10, 3, wan_idx, 1));
    let mut nbr = BgpNeighbor::new(spine_ip);
    nbr.remote_as = Some(65_000);
    nbr.send_community = true;
    nbr.export_policy = Some(policy_name);
    bgp.neighbors.insert(spine_ip, nbr);

    cfg.routing.bgp_processes.push(bgp);
    NeutralDeviceConfig::from_model(cfg)
}

fn build_multi_pod_fabric_snapshot() -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new()
        .with_device("spine1", build_spine(1))
        .with_device("spine2", build_spine(2))
        .with_device("wan1", build_wan(1))
        .with_device("wan2", build_wan(2));

    for leaf_idx in 1u8..=6 {
        snap = snap.with_device(format!("leaf{leaf_idx}"), build_leaf(leaf_idx));

        // Attach a dual-stack end-host to each leaf in the default VRF.
        let host = HostEndpoint::new(format!("host{leaf_idx}"), "eth0")
            .with_ipv4(v4(&format!("10.10.{leaf_idx}.10/24")))
            .with_gateway_ipv4(Ipv4Addr::new(10, 10, leaf_idx, 1))
            .with_ipv6(v6(&format!("2001:db8:100:{leaf_idx}::10/64")))
            .with_gateway_ipv6(v6_addr(&format!("2001:db8:100:{leaf_idx}::1")));
        snap = snap.with_host(host);
    }

    snap
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn fabric_rib_precedence_bgp_attributes_static_and_vrf_leak() {
    let snap = build_multi_pod_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        dp.report().converged,
        "fabric should converge: {:?}",
        dp.report()
    );

    // 1. Multi-protocol RIB admin-distance precedence: Connected < Static < eBGP < OSPF < iBGP.
    let leaf1_rib = dp.vrf_rib("leaf1", DEFAULT_VRF).expect("leaf1 default RIB");

    // Connected (AD 0) beats Static (AD 1) on leaf1's LAN 10.10.1.0/24.
    let lan1 = leaf1_rib
        .routes_for_prefix(ip_pfx("10.10.1.0/24"))
        .expect("connected LAN");
    assert_eq!(lan1.len(), 1);
    assert_eq!(lan1[0].protocol, RouteProtocol::Connected);
    assert_eq!(lan1[0].admin_distance, CONNECTED_ADMIN_DISTANCE);

    // Static (AD 1) beats eBGP (AD 20) on 192.0.2.128/25.
    let static_wins = leaf1_rib
        .routes_for_prefix(ip_pfx("192.0.2.128/25"))
        .expect("static route beats eBGP");
    assert_eq!(static_wins.len(), 1);
    assert_eq!(static_wins[0].protocol, RouteProtocol::Static);
    assert_eq!(static_wins[0].admin_distance, DEFAULT_STATIC_ADMIN_DISTANCE);
    assert_eq!(static_wins[0].tag, Some(101));

    // eBGP (AD 20) beats OSPF (AD 110) on 192.0.2.1/32.
    let ebgp_wins = leaf1_rib
        .routes_for_prefix(ip_pfx("192.0.2.1/32"))
        .expect("eBGP route beats OSPF");
    assert_eq!(ebgp_wins[0].protocol, RouteProtocol::Ebgp);
    assert_eq!(ebgp_wins[0].admin_distance, EBGP_ADMIN_DISTANCE);

    // OSPF (AD 110) beats iBGP (AD 200) on spine2 for 198.51.100.129/32.
    let spine2_rib = dp
        .vrf_rib("spine2", DEFAULT_VRF)
        .expect("spine2 default RIB");
    let ospf_wins = spine2_rib
        .routes_for_prefix(ip_pfx("198.51.100.129/32"))
        .expect("OSPF beats iBGP on spine2");
    assert_eq!(ospf_wins[0].protocol, RouteProtocol::Ospf);
    assert_eq!(ospf_wins[0].admin_distance, OSPF_ADMIN_DISTANCE);

    // iBGP (AD 200) installed on spine2 for 203.0.113.0/24 (learned from spine1 via iBGP).
    let ibgp_only = spine2_rib
        .routes_for_prefix(ip_pfx("203.0.113.0/24"))
        .expect("iBGP route on spine2");
    assert_eq!(ibgp_only[0].protocol, RouteProtocol::Ibgp);
    assert_eq!(ibgp_only[0].admin_distance, IBGP_ADMIN_DISTANCE);

    // ECMP multipath: every leaf has 2 equal-cost eBGP paths (IPv4) and 2 OSPFv3 paths (IPv6)
    // to every other leaf's host subnet across both pods.
    for src in 1u8..=6 {
        let leaf_name = format!("leaf{src}");
        let rib = dp.vrf_rib(&leaf_name, DEFAULT_VRF).expect("leaf RIB");
        let bgp_mp = dp
            .bgp_multipath_routes(&leaf_name, DEFAULT_VRF)
            .expect("leaf BGP multipath");
        for dst in 1u8..=6 {
            if src == dst {
                continue;
            }
            let pfx_v4 = ip_pfx(&format!("10.10.{dst}.0/24"));
            let routes_v4 = rib.routes_for_prefix(pfx_v4).expect("remote v4 subnet");
            assert_eq!(
                routes_v4.len(),
                2,
                "{leaf_name} should have 2-way IPv4 ECMP to {pfx_v4}"
            );
            assert!(routes_v4.iter().all(|r| r.protocol == RouteProtocol::Ebgp));
            let mp_entries = bgp_mp.get(&pfx_v4).expect("BGP multipath entry");
            assert_eq!(mp_entries.len(), 2);

            let pfx_v6 = ip_pfx(&format!("2001:db8:100:{dst}::/64"));
            let routes_v6 = rib.routes_for_prefix(pfx_v6).expect("remote v6 subnet");
            assert_eq!(
                routes_v6.len(),
                2,
                "{leaf_name} should have 2-way IPv6 ECMP to {pfx_v6}"
            );
            assert!(routes_v6.iter().all(|r| r.protocol == RouteProtocol::Ospf));
        }
    }

    // 2. Full BGP attribute fidelity.
    let wan_pfx = ip_pfx("198.51.100.0/24");

    // On wan1: locally originated route.
    let wan1_bgp = dp.bgp_routes("wan1", DEFAULT_VRF).expect("wan1 BGP");
    let wan1_entry = wan1_bgp.get(&wan_pfx).expect("wan1 originated prefix");
    assert!(wan1_entry.locally_originated);
    assert_eq!(wan1_entry.weight, LOCAL_BGP_WEIGHT);
    assert_eq!(wan1_entry.origin_router_id, Ipv4Addr::new(10, 0, 2, 1));

    // On spine1: learned from wan1 with weight=300, LP=250, tag=77, MED=10, origin=IGP,
    // standard + extended + large communities, peer_ip=10.3.1.2, locally_originated=false.
    let spine1_bgp = dp.bgp_routes("spine1", DEFAULT_VRF).expect("spine1 BGP");
    let s1_wan = spine1_bgp.get(&wan_pfx).expect("spine1 WAN route");
    assert!(!s1_wan.locally_originated);
    assert!(s1_wan.is_ebgp);
    assert_eq!(s1_wan.weight, 300);
    assert_eq!(s1_wan.local_preference, 250);
    assert_eq!(s1_wan.as_path, vec![65_201]);
    assert_eq!(s1_wan.origin, BgpOrigin::Igp);
    assert_eq!(s1_wan.med, 10);
    assert_eq!(s1_wan.tag, Some(77));
    assert_eq!(s1_wan.origin_router_id, Ipv4Addr::new(10, 0, 2, 1));
    assert_eq!(s1_wan.peer_ip, IpAddr::V4(Ipv4Addr::new(10, 3, 1, 2)));
    assert!(s1_wan.communities.contains("65001:100"));
    assert!(s1_wan.communities.contains("rt:65001:200"));
    assert!(s1_wan.communities.contains("65001:10:20"));

    // On spine2: receives wan1's route via iBGP (LP 250, AS path [65201]) which beats wan2's
    // eBGP route (LP 100, prepended AS path [65202, 65202, 65202], MED 50, Incomplete, 65202:999),
    // leaving wan2's route in `backup_bgp_routes`!
    let spine2_backups = dp
        .backup_bgp_routes("spine2", DEFAULT_VRF)
        .expect("spine2 backup BGP routes");
    let s2_cands = spine2_backups
        .get(&wan_pfx)
        .expect("spine2 candidates for 198.51.100.0/24");
    assert!(
        s2_cands.len() >= 2,
        "expected best + backup candidate on spine2, got {s2_cands:?}"
    );
    let wan2_backup = s2_cands
        .iter()
        .find(|r| r.peer_ip == IpAddr::V4(Ipv4Addr::new(10, 3, 2, 2)))
        .expect("wan2 backup candidate");
    assert_eq!(wan2_backup.as_path, vec![65_202, 65_202, 65_202]);
    assert_eq!(wan2_backup.origin, BgpOrigin::Incomplete);
    assert_eq!(wan2_backup.med, 50);
    assert!(wan2_backup.communities.contains("65202:999"));
    assert_eq!(wan2_backup.origin_router_id, Ipv4Addr::new(10, 0, 2, 2));

    // 3. Static Null0 discard, recursive next-hop resolution, and cross-VRF NextVrf leak.
    let null_v4 = leaf1_rib
        .routes_for_prefix(ip_pfx("192.0.2.240/28"))
        .expect("Null0 v4 route");
    assert_eq!(null_v4[0].next_hop, RibNextHop::Discard);

    let null_v6 = leaf1_rib
        .routes_for_prefix(ip_pfx("2001:db8:dead::/48"))
        .expect("Null0 v6 route");
    assert_eq!(null_v6[0].next_hop, RibNextHop::Discard);

    // Recursive static 192.0.2.192/28 resolves via leaf4 Loopback0 (10.0.1.4/32) -> 2-way ECMP FIB actions.
    let leaf1_default_fib = dp.vrf_fib("leaf1", DEFAULT_VRF).expect("leaf1 default FIB");
    let rec_actions = leaf1_default_fib
        .lookup(IpAddr::V4(v4_addr("192.0.2.195")))
        .expect("recursive static FIB lookup");
    assert_eq!(
        rec_actions,
        &[
            FibAction::Forward {
                egress_iface: "Ethernet1".to_string(),
                arp_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2))),
            },
            FibAction::Forward {
                egress_iface: "Ethernet2".to_string(),
                arp_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 1, 2))),
            },
        ]
    );

    // Cross-VRF NextVrf leak on leaf1 TENANT -> default.
    let leaf1_tenant_rib = dp.vrf_rib("leaf1", TENANT_VRF).expect("leaf1 TENANT RIB");
    let leaked = leaf1_tenant_rib
        .routes_for_prefix(ip_pfx("10.10.4.0/24"))
        .expect("leaked NextVrf route");
    assert_eq!(
        leaked[0].next_hop,
        RibNextHop::NextVrf {
            vrf: DEFAULT_VRF.to_string(),
        }
    );
    let tenant_fib = dp.vrf_fib("leaf1", TENANT_VRF).expect("leaf1 TENANT FIB");
    assert_eq!(
        tenant_fib.lookup(IpAddr::V4(v4_addr("10.10.4.10"))),
        Some(&[FibAction::NextVrf(DEFAULT_VRF.to_string())][..])
    );
}

fn collect_local_ips(snap: &NetworkSnapshot, node: &str, vrf: &str) -> BTreeSet<IpAddr> {
    let mut locals = BTreeSet::new();
    if let Some(dev) = snap.device(node) {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            if iface_vrf != vrf {
                continue;
            }
            for p in iface.ipv4_addresses() {
                locals.insert(IpAddr::V4(p.addr()));
            }
            for p in iface.ipv6_addresses() {
                locals.insert(IpAddr::V6(p.addr()));
            }
        }
    } else if let Some(host) = snap.host(node)
        && host.effective_vrf() == vrf
    {
        for p in &host.ipv4_addresses {
            locals.insert(IpAddr::V4(p.addr()));
        }
        for p in &host.ipv6_addresses {
            locals.insert(IpAddr::V6(p.addr()));
        }
    }
    locals
}

fn pick_non_local_probe(prefix: IpPrefix, local_ips: &BTreeSet<IpAddr>) -> Option<IpAddr> {
    match prefix {
        IpPrefix::V4(p) => {
            if p.prefix_len() == 32 {
                let ip = IpAddr::V4(p.addr());
                return (!local_ips.contains(&ip)).then_some(ip);
            }
            let base = u32::from(p.network());
            let host_bits = 32 - p.prefix_len();
            let count = 1u64 << host_bits;
            for offset in 1..count.min(32) {
                let candidate = IpAddr::V4(Ipv4Addr::from(
                    base.wrapping_add(u32::try_from(offset).expect("offset fits u32")),
                ));
                if !local_ips.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
        IpPrefix::V6(p) => {
            if p.prefix_len() == 128 {
                let ip = IpAddr::V6(p.addr());
                return (!local_ips.contains(&ip)).then_some(ip);
            }
            let base = u128::from(p.network());
            for offset in 1u128..32 {
                let candidate = IpAddr::V6(Ipv6Addr::from(base.wrapping_add(offset)));
                if !local_ips.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn fabric_packed_vs_unpacked_and_fib_vs_rib_exact_equivalence() {
    let snap = build_multi_pod_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let mut checked_vrf_ribs = 0usize;
    let mut checked_bgp_ribs = 0usize;
    let mut checked_v4_prefixes = 0usize;
    let mut checked_v6_prefixes = 0usize;

    // 4. Exact Packed vs. Unpacked Equivalence for EVERY (node, vrf).
    for (node, vrf_map) in dp.ribs() {
        for (vrf, unpacked_rib) in vrf_map {
            let packed_rib = dp
                .packed_vrf_rib(node, vrf)
                .unwrap_or_else(|| panic!("missing packed_vrf_rib for ({node}, {vrf})"));
            assert_eq!(
                packed_rib.to_vrf_rib(dp.route_arena()),
                *dp.vrf_rib(node, vrf).expect("unpacked vrf_rib"),
                "packed vs unpacked VrfRib mismatch on ({node}, {vrf})"
            );
            assert_eq!(packed_rib.to_vrf_rib(dp.route_arena()), *unpacked_rib);
            checked_vrf_ribs += 1;

            if let Some(unpacked_bgp) = dp.bgp_routes(node, vrf) {
                let packed_bgp = dp
                    .packed_bgp_routes(node, vrf)
                    .unwrap_or_else(|| panic!("missing packed_bgp_routes for ({node}, {vrf})"));
                assert_eq!(
                    packed_bgp.to_bgp_loc_rib(dp.route_arena()),
                    *unpacked_bgp,
                    "packed vs unpacked BgpLocRib mismatch on ({node}, {vrf})"
                );
                checked_bgp_ribs += 1;
            }

            // 5. Exact FIB vs. RIB Equivalence for EVERY installed IPv4 and IPv6 prefix.
            let fib = dp
                .vrf_fib(node, vrf)
                .unwrap_or_else(|| panic!("missing FIB for ({node}, {vrf})"));
            let local_ips = collect_local_ips(&snap, node, vrf);

            // Every local interface IP must resolve to FibAction::Accept.
            for &local_ip in &local_ips {
                assert_eq!(
                    fib.lookup(local_ip),
                    Some(&[FibAction::Accept][..]),
                    "local IP {local_ip} on ({node}, {vrf}) must map to Accept"
                );
            }

            // Every installed prefix in the RIB must match the FIB's LPM action set.
            for (&prefix, routes) in unpacked_rib.routes() {
                match prefix {
                    IpPrefix::V4(_) => checked_v4_prefixes += 1,
                    IpPrefix::V6(_) => checked_v6_prefixes += 1,
                }
                let Some(probe) = pick_non_local_probe(prefix, &local_ips) else {
                    continue;
                };
                // Skip if a more-specific route in the same RIB shadows `probe`.
                let Some((lpm_pfx, _)) = unpacked_rib.longest_prefix_match(probe) else {
                    panic!("RIB LPM failed for probe {probe} in {prefix} on ({node}, {vrf})");
                };
                if lpm_pfx != prefix {
                    continue;
                }

                let mut expected_actions: BTreeSet<FibAction> = BTreeSet::new();
                for route in routes {
                    for resolved in unpacked_rib.resolve_route(route) {
                        let action = match resolved {
                            ResolvedNextHop::Forward {
                                egress_iface,
                                arp_ip,
                            } => FibAction::Forward {
                                egress_iface,
                                arp_ip,
                            },
                            ResolvedNextHop::DeliverToSubnet { iface } => {
                                FibAction::DeliverToSubnet { iface }
                            }
                            ResolvedNextHop::DropNullRoute => FibAction::DropNullRoute,
                            ResolvedNextHop::NextVrf { vrf: target_vrf } => {
                                FibAction::NextVrf(target_vrf)
                            }
                        };
                        expected_actions.insert(action);
                    }
                }

                let expected_vec: Vec<FibAction> = expected_actions.into_iter().collect();
                let actual = fib.lookup(probe).unwrap_or(&[]);
                assert_eq!(
                    actual,
                    expected_vec.as_slice(),
                    "FIB vs RIB mismatch on ({node}, {vrf}) for prefix {prefix} (probe {probe})"
                );
            }
        }
    }

    assert!(checked_vrf_ribs >= 16, "expected >= 16 VRF RIBs checked");
    assert!(
        checked_bgp_ribs >= 10,
        "expected >= 10 BGP Loc-RIBs checked"
    );
    assert!(
        checked_v4_prefixes >= 100,
        "expected >= 100 IPv4 prefixes checked"
    );
    assert!(
        checked_v6_prefixes >= 50,
        "expected >= 50 IPv6 prefixes checked"
    );
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn fabric_e2e_traceroute_symbolic_factored_and_failover_differential() {
    let snap = build_multi_pod_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let tracer = TracerouteEngine::new(&dp);

    // 6a. Concrete IPv4 ECMP traceroute & bidirectional traceroute: host1 (Pod 1) -> host4 (Pod 2).
    let flow_v4 = icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.10"));
    let traces_v4 = tracer.trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow_v4);
    assert_eq!(
        traces_v4.len(),
        2,
        "expected 2 ECMP IPv4 paths via spine1 and spine2"
    );
    let mut spines_seen = BTreeSet::new();
    for t in &traces_v4 {
        assert_eq!(t.disposition, FlowDisposition::Accepted);
        let hops: Vec<&str> = t.hops.iter().map(|h| h.node.as_str()).collect();
        assert_eq!(hops[0], "host1");
        assert_eq!(hops[1], "leaf1");
        assert_eq!(hops[3], "leaf4");
        assert_eq!(hops[4], "host4");
        spines_seen.insert(hops[2].to_string());
    }
    assert_eq!(
        spines_seen,
        BTreeSet::from(["spine1".to_string(), "spine2".to_string()])
    );

    let bidir = tracer.trace_bidirectional(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow_v4);
    assert_eq!(bidir.len(), 2);
    for b in &bidir {
        assert_eq!(b.forward_trace.disposition, FlowDisposition::Accepted);
        assert_eq!(b.reverse_traces.len(), 2);
        assert!(
            b.reverse_traces
                .iter()
                .all(|rt| rt.disposition == FlowDisposition::Accepted)
        );
    }

    // DeliveredToSubnet for an unassigned IP on leaf4's LAN (10.10.4.99).
    let subnet_traces = tracer.trace(
        &StartLocation::node_vrf("host1", DEFAULT_VRF),
        icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.99")),
    );
    assert_eq!(subnet_traces.len(), 2);
    assert!(
        subnet_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeliveredToSubnet)
    );

    // Concrete IPv6 ECMP traceroute: host1 -> host4.
    let flow_v6 = tcp_v6_flow(v6_addr("2001:db8:100:1::10"), v6_addr("2001:db8:100:4::10"));
    let traces_v6 = tracer.trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow_v6);
    assert_eq!(
        traces_v6.len(),
        2,
        "expected 2 ECMP IPv6 paths via spine1 and spine2"
    );
    assert!(
        traces_v6
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );

    // NullRouted for Null0 IPv4 and IPv6 prefixes on leaf1.
    let null_v4_traces = tracer.trace(
        &StartLocation::node_vrf("leaf1", DEFAULT_VRF),
        icmp_v4_flow(v4_addr("10.0.1.1"), v4_addr("192.0.2.245")),
    );
    assert_eq!(null_v4_traces.len(), 1);
    assert_eq!(null_v4_traces[0].disposition, FlowDisposition::NullRouted);

    let null_v6_traces = tracer.trace(
        &StartLocation::node_vrf("leaf1", DEFAULT_VRF),
        tcp_v6_flow(v6_addr("2001:db8:1::1"), v6_addr("2001:db8:dead::1")),
    );
    assert_eq!(null_v6_traces.len(), 1);
    assert_eq!(null_v6_traces[0].disposition, FlowDisposition::NullRouted);

    // Cross-VRF leaked trace from leaf1 TENANT -> host4 succeeds across VRF boundary!
    let leak_traces = tracer.trace(
        &StartLocation::node_vrf("leaf1", TENANT_VRF),
        icmp_v4_flow(v4_addr("10.20.1.1"), v4_addr("10.10.4.10")),
    );
    assert_eq!(leak_traces.len(), 2);
    assert!(
        leak_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert_eq!(leak_traces[0].hops[0].vrf, TENANT_VRF);
    assert_eq!(leak_traces[0].hops[1].vrf, DEFAULT_VRF);

    // 6b. SymbolicReachabilityEngine: targeted host-to-host reachability + VRF isolation.
    let mut arena = BddArena::new();
    let dst_h4_v4 = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, hs_v4("10.10.4.10/32"))
        .expect("dst h4 bdd");
    let sym = SymbolicReachabilityEngine::new(&dp);

    let h1_to_h4 = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("host1", DEFAULT_VRF),
            dst_h4_v4,
        )
        .expect("symbolic host1 -> host4");
    assert!(
        h1_to_h4
            .dispositions()
            .contains_key(&FlowDisposition::Accepted)
    );
    assert_eq!(h1_to_h4.dispositions().len(), 1);

    // VRF isolation: leaf2 TENANT VRF has no leak to default VRF -> NoRoute for 10.10.4.10/32.
    let tenant_isolated = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("leaf2", TENANT_VRF),
            dst_h4_v4,
        )
        .expect("symbolic VRF isolation");
    assert!(
        tenant_isolated
            .dispositions()
            .contains_key(&FlowDisposition::NoRoute)
    );
    assert!(
        !tenant_isolated
            .dispositions()
            .contains_key(&FlowDisposition::Accepted)
    );

    // Targeted IPv6 symbolic reachability: host1 -> host4.
    let dst_h4_v6 =
        HeaderSpace::encode_dst_ipv6_prefix(&mut arena, hs_v6("2001:db8:100:4::10/128"))
            .expect("dst h4 v6 bdd");
    let h1_to_h4_v6 = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("host1", DEFAULT_VRF),
            dst_h4_v6,
        )
        .expect("symbolic IPv6 host1 -> host4");
    assert!(
        h1_to_h4_v6
            .dispositions()
            .contains_key(&FlowDisposition::Accepted)
    );

    // Unconstrained `* -> *` via FactoredReachabilityEngine (both IPv4 and IPv6).
    assert!(
        FactoredReachabilityEngine::is_eligible(&dp),
        "fabric without L1/NAT/stateful zones must be eligible for FactoredReachabilityEngine"
    );
    let factored = FactoredReachabilityEngine::new(&dp);
    let all_v4 = factored.reachability(
        &StartLocation::node_vrf("leaf1", DEFAULT_VRF),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(all_v4.witnesses.contains_key(&FlowDisposition::Accepted));
    assert!(
        all_v4
            .witnesses
            .contains_key(&FlowDisposition::DeliveredToSubnet)
    );
    assert!(all_v4.witnesses.contains_key(&FlowDisposition::NullRouted));
    assert!(all_v4.witnesses.contains_key(&FlowDisposition::NoRoute));

    let all_v6 = factored.reachability_v6(
        &StartLocation::node_vrf("leaf1", DEFAULT_VRF),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(all_v6.witnesses.contains_key(&FlowDisposition::Accepted));
    assert!(all_v6.witnesses.contains_key(&FlowDisposition::NullRouted));

    // 6c. Forked snapshot failover + differential_reachability.
    // Fail 1 uplink: shut down leaf1 Ethernet1 (to spine1) on a forked snapshot.
    let mut fail_one = snap.clone();
    assert!(
        snap.device("leaf1")
            .expect("orig leaf1")
            .neutral
            .interfaces
            .get("Ethernet1")
            .expect("orig Ethernet1")
            .is_enabled()
    );
    fail_one
        .devices_mut()
        .get_mut("leaf1")
        .expect("leaf1")
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .expect("Ethernet1")
        .enabled = Some(false);
    let dp_fail_one = Dataplane::from_snapshot(&fail_one);
    assert!(dp_fail_one.report().converged);

    // Failover preserves end-to-end connectivity while shifting active next-hop to spine2 only.
    let failover_traces = TracerouteEngine::new(&dp_fail_one)
        .trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow_v4);
    assert_eq!(failover_traces.len(), 1);
    assert_eq!(failover_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(failover_traces[0].hops[2].node, "spine2");

    let mut diff_arena = BddArena::new();
    let h4_constraint =
        HeaderSpace::encode_dst_ipv4_prefix(&mut diff_arena, hs_v4("10.10.4.10/32"))
            .expect("h4 constraint");
    let diff_one = SymbolicReachabilityEngine::differential_reachability(
        &mut diff_arena,
        &dp,
        &dp_fail_one,
        &StartLocation::node_vrf("host1", DEFAULT_VRF),
        h4_constraint,
        &[FlowDisposition::Accepted],
    )
    .expect("differential single-link failover");
    assert!(
        !diff_one.has_differences(),
        "single-uplink failover must preserve host1 -> host4 reachability"
    );

    // Fail BOTH uplinks on leaf1: also shut down leaf1 Ethernet2 (to spine2).
    let mut fail_both = fail_one;
    fail_both
        .devices_mut()
        .get_mut("leaf1")
        .expect("leaf1")
        .neutral
        .interfaces
        .get_mut("Ethernet2")
        .expect("Ethernet2")
        .enabled = Some(false);
    let dp_fail_both = Dataplane::from_snapshot(&fail_both);
    assert!(dp_fail_both.report().converged);

    let diff_both = SymbolicReachabilityEngine::differential_reachability(
        &mut diff_arena,
        &dp,
        &dp_fail_both,
        &StartLocation::node_vrf("host1", DEFAULT_VRF),
        h4_constraint,
        &[FlowDisposition::Accepted],
    )
    .expect("differential dual-uplink failure");
    assert!(diff_both.has_differences());
    assert!(diff_both.increased_witness(&diff_arena).is_none());
    let lost_witness = diff_both
        .decreased_witness(&diff_arena)
        .expect("expected decreased reachability witness when both uplinks are down");
    assert_eq!(lost_witness.dst_ip, IpAddr::V4(v4_addr("10.10.4.10")));

    // Confirm the witness reproduces NoRoute in concrete traceroute on dp_fail_both.
    let broken_traces = TracerouteEngine::new(&dp_fail_both)
        .trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), lost_witness);
    assert_eq!(broken_traces.len(), 1);
    assert_eq!(broken_traces[0].disposition, FlowDisposition::NoRoute);

    // Verify deterministic BTreeMap/memory_stats sanity.
    let stats: BTreeMap<&str, usize> = BTreeMap::from([
        ("unique_prefixes", dp.memory_stats().unique_prefixes),
        ("total_rib_routes", dp.memory_stats().total_rib_routes),
    ]);
    assert!(stats["unique_prefixes"] > 0);
    assert!(stats["total_rib_routes"] > 0);
}

#[test]
fn fork_with_snapshot_reuses_routing_state_on_acl_only_delta() {
    let snap = build_multi_pod_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    assert!(!dp.has_unpacked_ribs());

    // Mutate only an interface packet-filter ACL on leaf1 Ethernet3 (host1-facing LAN).
    let mut delta = snap;
    let leaf1 = &mut delta.devices_mut().get_mut("leaf1").expect("leaf1").neutral;
    let deny_h4 = hier_config_ir::AclLine {
        name: None,
        sequence: Some(10),
        action: AclAction::Deny,
        protocol: hier_config_ir::IpProtocol::Any,
        src_prefix: None,
        dst_prefix: Some(Ipv4Prefix::new(v4_addr("10.10.4.10"), 32).expect("v4 prefix")),
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    };
    let permit_any = hier_config_ir::AclLine {
        name: None,
        sequence: Some(20),
        action: AclAction::Permit,
        protocol: hier_config_ir::IpProtocol::Any,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    };
    leaf1.security_mut().ipv4_acls.insert(
        "BLOCK_HOST4".to_string(),
        hier_config_ir::IpAccessList {
            name: "BLOCK_HOST4".to_string(),
            lines: vec![deny_h4, permit_any],
        },
    );
    leaf1
        .interfaces
        .get_mut("Ethernet3")
        .expect("leaf1 Ethernet3")
        .security_mut()
        .ingress_ipv4_acl = Some("BLOCK_HOST4".to_string());

    let forked = dp.fork_with_snapshot(&delta);

    // O(1) zero-reconvergence reuse: identical RouteArena Arc and no unpacked RIBs materialized.
    assert!(
        std::sync::Arc::ptr_eq(dp.route_arena(), forked.route_arena()),
        "ACL-only delta must share RouteArena via Arc::ptr_eq"
    );
    assert!(
        !forked.has_unpacked_ribs(),
        "fork_with_snapshot must not materialize unpacked RIBs"
    );

    // Concrete traceroute sees the new ACL deny on the forked dataplane while base still accepts.
    let flow = icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.10"));
    let base_traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow);
    assert!(
        base_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    let forked_traces =
        TracerouteEngine::new(&forked).trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow);
    assert_eq!(forked_traces.len(), 1);
    assert_eq!(forked_traces[0].disposition, FlowDisposition::DeniedIn);

    // Symbolic differentialReachability detects the newly blocked traffic.
    let mut arena = BddArena::new();
    let dst_h4 = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, hs_v4("10.10.4.10/32"))
        .expect("dst h4 bdd");
    let diff = SymbolicReachabilityEngine::differential_reachability(
        &mut arena,
        &dp,
        &forked,
        &StartLocation::node_vrf("host1", DEFAULT_VRF),
        dst_h4,
        &[FlowDisposition::Accepted],
    )
    .expect("differential reachability on ACL-only fork");
    assert!(diff.has_differences());
    let witness = diff
        .decreased_witness(&arena)
        .expect("expected decreased reachability witness for blocked host4");
    assert_eq!(witness.dst_ip, IpAddr::V4(v4_addr("10.10.4.10")));
}

#[test]
fn fork_with_snapshot_reconverges_on_routing_delta() {
    let snap = build_multi_pod_fabric_snapshot();
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    // Mutate routing state on leaf1: shut down Ethernet1 (to spine1) and add a Null0 static route.
    let mut delta = snap;
    let leaf1 = &mut delta.devices_mut().get_mut("leaf1").expect("leaf1").neutral;
    leaf1
        .interfaces
        .get_mut("Ethernet1")
        .expect("leaf1 Ethernet1")
        .enabled = Some(false);
    leaf1.routing.static_routes.push(make_static(
        DEFAULT_VRF,
        "198.18.0.0/24",
        StaticRouteNextHop::Discard,
        None,
        None,
    ));

    let forked = dp.fork_with_snapshot(&delta);
    assert!(forked.report().converged);

    // Must reconverge with a fresh RouteArena rather than reusing the stale routing state.
    assert!(
        !std::sync::Arc::ptr_eq(dp.route_arena(), forked.route_arena()),
        "routing delta must trigger full reconvergence"
    );

    // New Null0 static route is present in forked FIB/RIB and absent in base.
    let base_fib = dp.vrf_fib("leaf1", DEFAULT_VRF).expect("base leaf1 FIB");
    assert_ne!(
        base_fib.lookup(IpAddr::V4(v4_addr("198.18.0.1"))),
        Some(&[FibAction::DropNullRoute][..])
    );
    let forked_fib = forked
        .vrf_fib("leaf1", DEFAULT_VRF)
        .expect("forked leaf1 FIB");
    assert_eq!(
        forked_fib.lookup(IpAddr::V4(v4_addr("198.18.0.1"))),
        Some(&[FibAction::DropNullRoute][..])
    );

    // Shutting Ethernet1 shifts host1 -> host4 forwarding to single-path via spine2.
    let flow = icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.10"));
    let traces =
        TracerouteEngine::new(&forked).trace(&StartLocation::node_vrf("host1", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces[0].hops[2].node, "spine2");
}
