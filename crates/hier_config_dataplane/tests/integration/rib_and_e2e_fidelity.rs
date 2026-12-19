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
    EBGP_ADMIN_DISTANCE, FactoredReachabilityEngine, FddArena, FddId, FibAction, FlowDisposition,
    HeaderSpace, IBGP_ADMIN_DISTANCE, LOCAL_BGP_WEIGHT, OSPF_ADMIN_DISTANCE, ResolvedNextHop,
    RibNextHop, RouteProtocol, StartLocation, SymbolicReachabilityEngine, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, BgpOrigin, BgpProcess, DEFAULT_VRF, IpPrefix, NeutralConfig, NeutralDeviceConfig,
    OspfNetwork, OspfProcess, Ospfv3InterfaceConfig, Ospfv3Process, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

use crate::common::{
    assert_trace_disp, bdd_dst_v4, bgp_route, empty_acl_line, hs_v6, icmp_flow_v4 as icmp_v4_flow,
    insert_acl, insert_policy, insert_prefix_list, insert_vrf, ip_pfx, ip4, make_bgp_neighbor_comm,
    make_iface_dual as make_iface, pl_entry, rib_routes, rib_routes_vrf, static_route, tcp_flow_ip,
    trace_default, trace_vrf, v4_addr, v4_pfx as v4, v4a, v6_addr, v6_pfx as v6,
};

fn add_if(
    cfg: &mut NeutralConfig,
    name: &str,
    v4_cidr: &str,
    v6_cidr: Option<&str>,
    ospfv3: Option<(u32, bool)>,
    vrf: Option<&str>,
) {
    let mut iface = make_iface(name, &[v4_cidr], v6_cidr.as_slice());
    if let Some((cost, passive)) = ospfv3 {
        let mut o = Ospfv3InterfaceConfig::new("1", 0);
        o.cost = Some(cost);
        o.passive = passive;
        iface.protocols_mut().ospfv3 = Some(o);
    }
    if let Some(v) = vrf {
        iface.l3_mut().vrf = Some(v.to_string());
    }
    cfg.interfaces.insert(name.to_string(), iface);
}

fn set_iface_enabled(snap: &mut NetworkSnapshot, node: &str, iface: &str, enabled: bool) {
    snap.devices_mut()
        .get_mut(node)
        .expect(node)
        .neutral
        .interfaces
        .get_mut(iface)
        .expect(iface)
        .enabled = Some(enabled);
}

fn diff_host1_accepted(
    arena: &mut BddArena,
    base: &Dataplane,
    delta: &Dataplane,
    constraint: hier_config_dataplane::BddId,
) -> hier_config_dataplane::DifferentialReachabilityResult {
    SymbolicReachabilityEngine::differential_reachability(
        arena,
        base,
        delta,
        &StartLocation::node_vrf("host1", DEFAULT_VRF),
        constraint,
        &[FlowDisposition::Accepted],
    )
    .expect("differential reachability")
}

const TENANT_VRF: &str = "TENANT";

const fn tcp_v6_flow(src: Ipv6Addr, dst: Ipv6Addr) -> hier_config_dataplane::Flow {
    tcp_flow_ip(IpAddr::V6(src), IpAddr::V6(dst), 49_152, 443)
}

fn make_static(
    vrf: &str,
    prefix: &str,
    next_hop: StaticRouteNextHop,
    tag: Option<u32>,
) -> StaticRoute {
    let mut r = static_route(vrf, prefix, next_hop);
    r.tag = tag;
    r
}

fn build_spine(spine_idx: u8) -> NeutralDeviceConfig {
    let peer_idx = if spine_idx == 1 { 2u8 } else { 1u8 };
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(format!("spine{spine_idx}"));

    let lo_v4 = format!("10.0.0.{spine_idx}/32");
    let v6_lo = format!("2001:db8:0::{spine_idx}/128");
    let e10_v4 = format!("10.0.100.{spine_idx}/30");
    let e10_v6 = format!("2001:db8:100::{spine_idx}/64");
    add_if(
        &mut cfg,
        "Loopback0",
        &lo_v4,
        Some(&v6_lo),
        Some((1, true)),
        None,
    );
    add_if(
        &mut cfg,
        "Ethernet10",
        &e10_v4,
        Some(&e10_v6),
        Some((10, false)),
        None,
    );
    for leaf in 1u8..=6 {
        let (n, c4, c6) = (
            format!("Ethernet{leaf}"),
            format!("10.{spine_idx}.{leaf}.2/30"),
            format!("2001:db8:{spine_idx}0:{leaf}::2/64"),
        );
        add_if(&mut cfg, &n, &c4, Some(&c6), Some((10, false)), None);
    }
    let (e20_4, e20_6) = (
        format!("10.3.{spine_idx}.1/30"),
        format!("2001:db8:30:{spine_idx}::1/64"),
    );
    add_if(&mut cfg, "Ethernet20", &e20_4, Some(&e20_6), None, None);

    if spine_idx == 1 {
        for (ifn, cidr) in [
            ("Loopback1", "192.0.2.1/32"),
            ("Loopback2", "192.0.2.129/25"),
            ("Loopback3", "198.51.100.129/32"),
        ] {
            add_if(&mut cfg, ifn, cidr, None, None, None);
        }
    }

    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(v4a(10, 0, 0, spine_idx));
    ospf.networks.push(OspfNetwork {
        prefix: v4("10.0.100.0/30"),
        area: 0,
    });
    if spine_idx == 1 {
        for pfx in ["10.1.1.0/30", "192.0.2.1/32", "198.51.100.129/32"] {
            ospf.networks.push(OspfNetwork {
                prefix: v4(pfx),
                area: 0,
            });
        }
    }
    cfg.routing.ospf_processes.push(ospf);

    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3.router_id = Some(v4a(10, 0, 0, spine_idx));
    cfg.routing.ospfv3_processes.push(ospfv3);

    if spine_idx == 1 {
        insert_prefix_list(
            &mut cfg,
            "PL_WAN_PREF",
            vec![pl_entry(10, "198.51.100.0/24", None)],
        );
        insert_policy(
            &mut cfg,
            "FROM_WAN1",
            vec![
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
        );
    }

    let mut bgp = BgpProcess::new(65_000);
    bgp.router_id = Some(v4a(10, 0, 0, spine_idx));
    bgp.maximum_paths = Some(2);
    bgp.networks.push(ip_pfx(&lo_v4));
    if spine_idx == 1 {
        bgp.networks
            .extend(["192.0.2.1/32", "192.0.2.128/25", "198.51.100.129/32"].map(ip_pfx));
    }

    let peer_ip = ip4(10, 0, 100, peer_idx);
    let mut ibgp_nbr = make_bgp_neighbor_comm(peer_ip, 65_000);
    ibgp_nbr.next_hop_self = true;
    bgp.neighbors.insert(peer_ip, ibgp_nbr);
    for leaf in 1u8..=6 {
        let leaf_ip = ip4(10, spine_idx, leaf, 1);
        bgp.neighbors.insert(
            leaf_ip,
            make_bgp_neighbor_comm(leaf_ip, 65_100 + u32::from(leaf)),
        );
    }
    let wan_ip = ip4(10, 3, spine_idx, 2);
    let mut wan_nbr = make_bgp_neighbor_comm(wan_ip, 65_200 + u32::from(spine_idx));
    if spine_idx == 1 {
        wan_nbr.weight = Some(300);
        wan_nbr.import_policy = Some("FROM_WAN1".to_string());
    }
    bgp.neighbors.insert(wan_ip, wan_nbr);
    cfg.routing.bgp_processes.push(bgp);
    NeutralDeviceConfig::from_model(cfg)
}

fn build_leaf(leaf_idx: u8) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(format!("leaf{leaf_idx}"));
    insert_vrf(&mut cfg, TENANT_VRF);

    let lo_v4 = format!("10.0.1.{leaf_idx}/32");
    let v6_lo = format!("2001:db8:1::{leaf_idx}/128");
    add_if(
        &mut cfg,
        "Loopback0",
        &lo_v4,
        Some(&v6_lo),
        Some((1, true)),
        None,
    );
    for s in 1u8..=2 {
        let (n, c4, c6) = (
            format!("Ethernet{s}"),
            format!("10.{s}.{leaf_idx}.1/30"),
            format!("2001:db8:{s}0:{leaf_idx}::1/64"),
        );
        add_if(&mut cfg, &n, &c4, Some(&c6), Some((10, false)), None);
    }
    let (e3_4, e3_6) = (
        format!("10.10.{leaf_idx}.1/24"),
        format!("2001:db8:100:{leaf_idx}::1/64"),
    );
    let (e4_4, e4_6) = (
        format!("10.20.{leaf_idx}.1/24"),
        format!("2001:db8:200:{leaf_idx}::1/64"),
    );
    add_if(
        &mut cfg,
        "Ethernet3",
        &e3_4,
        Some(&e3_6),
        Some((5, true)),
        None,
    );
    add_if(
        &mut cfg,
        "Ethernet4",
        &e4_4,
        Some(&e4_6),
        None,
        Some(TENANT_VRF),
    );

    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3.router_id = Some(v4a(10, 0, 1, leaf_idx));
    cfg.routing.ospfv3_processes.push(ospfv3);

    if leaf_idx == 1 {
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(v4a(10, 0, 1, 1));
        ospf.networks.push(OspfNetwork {
            prefix: v4("10.1.1.0/30"),
            area: 0,
        });
        cfg.routing.ospf_processes.push(ospf);

        let disc = StaticRouteNextHop::Discard;
        let nh = |a, b, c, d| StaticRouteNextHop::Ip {
            address: ip4(a, b, c, d),
        };
        let nv = StaticRouteNextHop::NextVrf {
            vrf: DEFAULT_VRF.into(),
        };
        cfg.routing.static_routes.extend([
            make_static(DEFAULT_VRF, "10.10.1.0/24", disc.clone(), Some(999)),
            make_static(DEFAULT_VRF, "192.0.2.128/25", nh(10, 1, 1, 2), Some(101)),
            make_static(DEFAULT_VRF, "192.0.2.240/28", disc.clone(), Some(666)),
            make_static(DEFAULT_VRF, "2001:db8:dead::/48", disc, Some(667)),
            make_static(DEFAULT_VRF, "192.0.2.192/28", nh(10, 0, 1, 4), Some(202)),
            make_static(TENANT_VRF, "10.10.4.0/24", nv, Some(303)),
        ]);
    }

    let mut bgp = BgpProcess::new(65_100 + u32::from(leaf_idx));
    bgp.router_id = Some(v4a(10, 0, 1, leaf_idx));
    bgp.maximum_paths = Some(2);
    bgp.networks.push(ip_pfx(&lo_v4));
    bgp.networks.push(ip_pfx(&format!("10.10.{leaf_idx}.0/24")));
    for spine_idx in 1u8..=2 {
        let spine_ip = ip4(10, spine_idx, leaf_idx, 2);
        bgp.neighbors
            .insert(spine_ip, make_bgp_neighbor_comm(spine_ip, 65_000));
    }
    cfg.routing.bgp_processes.push(bgp);
    NeutralDeviceConfig::from_model(cfg)
}

fn build_wan(wan_idx: u8) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(format!("wan{wan_idx}"));
    let lo0 = format!("10.0.2.{wan_idx}/32");
    let (e1_4, e1_6) = (
        format!("10.3.{wan_idx}.2/30"),
        format!("2001:db8:30:{wan_idx}::2/64"),
    );
    add_if(&mut cfg, "Loopback0", &lo0, None, None, None);
    add_if(&mut cfg, "Ethernet1", &e1_4, Some(&e1_6), None, None);
    add_if(&mut cfg, "Loopback1", "198.51.100.1/24", None, None, None);
    if wan_idx == 1 {
        add_if(&mut cfg, "Loopback2", "203.0.113.1/24", None, None, None);
    }

    let policy_name = format!("TO_SPINE{wan_idx}");
    let stmt = if wan_idx == 1 {
        RoutePolicyStatement {
            sequence: Some(10),
            set_metric: Some(10),
            set_origin: Some(BgpOrigin::Igp),
            set_communities: vec![
                "65001:100".into(),
                "rt:65001:200".into(),
                "65001:10:20".into(),
            ],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }
    } else {
        RoutePolicyStatement {
            sequence: Some(10),
            set_metric: Some(50),
            set_origin: Some(BgpOrigin::Incomplete),
            set_as_path_prepend: vec![65_202, 65_202],
            set_communities: vec!["65202:999".into()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }
    };
    insert_policy(&mut cfg, &policy_name, vec![stmt]);

    let mut bgp = BgpProcess::new(65_200 + u32::from(wan_idx));
    bgp.router_id = Some(v4a(10, 0, 2, wan_idx));
    bgp.networks.push(ip_pfx("198.51.100.0/24"));
    if wan_idx == 1 {
        bgp.networks.push(ip_pfx("203.0.113.0/24"));
    }
    let spine_ip = ip4(10, 3, wan_idx, 1);
    let mut nbr = make_bgp_neighbor_comm(spine_ip, 65_000);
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

    let chk = |n, p, pr, ad, one: bool, tag: Option<u32>| {
        let r = rib_routes(&dp, n, p);
        if one {
            assert_eq!(r.len(), 1);
        }
        assert_eq!((r[0].protocol, r[0].admin_distance), (pr, ad));
        if tag.is_some() {
            assert_eq!(r[0].tag, tag);
        }
    };
    chk(
        "leaf1",
        "10.10.1.0/24",
        RouteProtocol::Connected,
        CONNECTED_ADMIN_DISTANCE,
        true,
        None,
    );
    chk(
        "leaf1",
        "192.0.2.128/25",
        RouteProtocol::Static,
        DEFAULT_STATIC_ADMIN_DISTANCE,
        true,
        Some(101),
    );
    chk(
        "leaf1",
        "192.0.2.1/32",
        RouteProtocol::Ebgp,
        EBGP_ADMIN_DISTANCE,
        false,
        None,
    );
    chk(
        "spine2",
        "198.51.100.129/32",
        RouteProtocol::Ospf,
        OSPF_ADMIN_DISTANCE,
        false,
        None,
    );
    chk(
        "spine2",
        "203.0.113.0/24",
        RouteProtocol::Ibgp,
        IBGP_ADMIN_DISTANCE,
        false,
        None,
    );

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
    let wan1_entry = bgp_route(&dp, "wan1", "198.51.100.0/24");
    assert!(wan1_entry.locally_originated);
    assert_eq!(wan1_entry.weight, LOCAL_BGP_WEIGHT);
    assert_eq!(wan1_entry.origin_router_id, Ipv4Addr::new(10, 0, 2, 1));

    // On spine1: learned from wan1 with full attributes
    let s1_wan = bgp_route(&dp, "spine1", "198.51.100.0/24");
    assert!(!s1_wan.locally_originated && s1_wan.is_ebgp);
    assert_eq!(
        (
            s1_wan.weight,
            s1_wan.local_preference,
            s1_wan.origin,
            s1_wan.med,
            s1_wan.tag,
            s1_wan.origin_router_id,
            s1_wan.peer_ip
        ),
        (
            300,
            250,
            BgpOrigin::Igp,
            10,
            Some(77),
            v4a(10, 0, 2, 1),
            ip4(10, 3, 1, 2)
        ),
    );
    assert_eq!(s1_wan.as_path, vec![65_201]);
    for c in ["65001:100", "rt:65001:200", "65001:10:20"] {
        assert!(s1_wan.communities.contains(c));
    }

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
    assert_eq!(
        rib_routes(&dp, "leaf1", "192.0.2.240/28")[0].next_hop,
        RibNextHop::Discard
    );
    assert_eq!(
        rib_routes(&dp, "leaf1", "2001:db8:dead::/48")[0].next_hop,
        RibNextHop::Discard
    );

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
    assert_eq!(
        rib_routes_vrf(&dp, "leaf1", TENANT_VRF, "10.10.4.0/24")[0].next_hop,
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

    let h1 = StartLocation::node_vrf("host1", DEFAULT_VRF);
    let l1 = StartLocation::node_vrf("leaf1", DEFAULT_VRF);
    let flow_v4 = icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.10"));
    let traces_v4 = tracer.trace(&h1, flow_v4);
    assert_eq!(traces_v4.len(), 2);
    let mut spines_seen = BTreeSet::new();
    for t in &traces_v4 {
        assert_eq!(t.disposition, FlowDisposition::Accepted);
        let hops: Vec<&str> = t.hops.iter().map(|h| h.node.as_str()).collect();
        assert_eq!(
            (hops[0], hops[1], hops[3], hops[4]),
            ("host1", "leaf1", "leaf4", "host4")
        );
        spines_seen.insert(hops[2]);
    }
    assert_eq!(spines_seen, BTreeSet::from(["spine1", "spine2"]));

    let bidir = tracer.trace_bidirectional(&h1, flow_v4);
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

    let subnet_traces = tracer.trace(
        &h1,
        icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.99")),
    );
    assert_eq!(subnet_traces.len(), 2);
    assert!(
        subnet_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeliveredToSubnet)
    );

    let flow_v6 = tcp_v6_flow(v6_addr("2001:db8:100:1::10"), v6_addr("2001:db8:100:4::10"));
    let traces_v6 = tracer.trace(&h1, flow_v6);
    assert_eq!(traces_v6.len(), 2);
    assert!(
        traces_v6
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );

    assert_trace_disp(
        &dp,
        "leaf1",
        icmp_v4_flow(v4_addr("10.0.1.1"), v4_addr("192.0.2.245")),
        FlowDisposition::NullRouted,
    );
    assert_trace_disp(
        &dp,
        "leaf1",
        tcp_v6_flow(v6_addr("2001:db8:1::1"), v6_addr("2001:db8:dead::1")),
        FlowDisposition::NullRouted,
    );

    let leak_traces = trace_vrf(
        &dp,
        "leaf1",
        TENANT_VRF,
        icmp_v4_flow(v4_addr("10.20.1.1"), v4_addr("10.10.4.10")),
    );
    assert_eq!(leak_traces.len(), 2);
    assert!(
        leak_traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert_eq!(
        (
            leak_traces[0].hops[0].vrf.as_str(),
            leak_traces[0].hops[1].vrf.as_str()
        ),
        (TENANT_VRF, DEFAULT_VRF)
    );

    let mut arena = BddArena::new();
    let dst_h4_v4 = bdd_dst_v4(&mut arena, "10.10.4.10/32");
    let sym = SymbolicReachabilityEngine::new(&dp);

    let h1_to_h4 = sym
        .reachability(&mut arena, &h1, dst_h4_v4)
        .expect("sym h1->h4");
    assert!(
        h1_to_h4
            .dispositions()
            .contains_key(&FlowDisposition::Accepted)
    );
    assert_eq!(h1_to_h4.dispositions().len(), 1);

    let tenant_iso = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("leaf2", TENANT_VRF),
            dst_h4_v4,
        )
        .expect("sym iso");
    assert!(
        tenant_iso
            .dispositions()
            .contains_key(&FlowDisposition::NoRoute)
    );
    assert!(
        !tenant_iso
            .dispositions()
            .contains_key(&FlowDisposition::Accepted)
    );

    let dst_h4_v6 =
        HeaderSpace::encode_dst_ipv6_prefix(&mut arena, hs_v6("2001:db8:100:4::10/128"))
            .expect("v6");
    assert!(
        sym.reachability(&mut arena, &h1, dst_h4_v6)
            .expect("sym v6")
            .dispositions()
            .contains_key(&FlowDisposition::Accepted)
    );

    assert!(FactoredReachabilityEngine::is_eligible(&dp));
    let factored = FactoredReachabilityEngine::new(&dp);
    let all_v4 = factored.reachability(&l1, FddArena::new(), FddId::TRUE);
    for d in [
        FlowDisposition::Accepted,
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::NullRouted,
        FlowDisposition::NoRoute,
    ] {
        assert!(all_v4.witnesses.contains_key(&d));
    }
    let all_v6 = factored.reachability_v6(&l1, FddArena::new(), FddId::TRUE);
    assert!(
        all_v6.witnesses.contains_key(&FlowDisposition::Accepted)
            && all_v6.witnesses.contains_key(&FlowDisposition::NullRouted)
    );

    // 6c. Forked snapshot failover + differential_reachability.
    // Fail 1 uplink: shut down leaf1 Ethernet1 (to spine1) on a forked snapshot.
    let mut fail_one = snap.clone();
    assert!(snap.device("leaf1").expect("orig leaf1").neutral.interfaces["Ethernet1"].is_enabled());
    set_iface_enabled(&mut fail_one, "leaf1", "Ethernet1", false);
    let dp_fail_one = Dataplane::from_snapshot(&fail_one);
    assert!(dp_fail_one.report().converged);

    // Failover preserves end-to-end connectivity while shifting active next-hop to spine2 only.
    let failover = assert_trace_disp(&dp_fail_one, "host1", flow_v4, FlowDisposition::Accepted);
    assert_eq!(failover.hops[2].node, "spine2");

    let mut diff_arena = BddArena::new();
    let h4_constraint = bdd_dst_v4(&mut diff_arena, "10.10.4.10/32");
    let diff_one = diff_host1_accepted(&mut diff_arena, &dp, &dp_fail_one, h4_constraint);
    assert!(
        !diff_one.has_differences(),
        "single-uplink failover must preserve host1 -> host4 reachability"
    );

    // Fail BOTH uplinks on leaf1: also shut down leaf1 Ethernet2 (to spine2).
    let mut fail_both = fail_one;
    set_iface_enabled(&mut fail_both, "leaf1", "Ethernet2", false);
    let dp_fail_both = Dataplane::from_snapshot(&fail_both);
    assert!(dp_fail_both.report().converged);

    let diff_both = diff_host1_accepted(&mut diff_arena, &dp, &dp_fail_both, h4_constraint);
    assert!(diff_both.has_differences());
    assert!(diff_both.increased_witness(&diff_arena).is_none());
    let lost_witness = diff_both
        .decreased_witness(&diff_arena)
        .expect("expected decreased reachability witness when both uplinks are down");
    assert_eq!(lost_witness.dst_ip, IpAddr::V4(v4_addr("10.10.4.10")));

    // Confirm the witness reproduces NoRoute in concrete traceroute on dp_fail_both.
    assert_trace_disp(
        &dp_fail_both,
        "host1",
        lost_witness,
        FlowDisposition::NoRoute,
    );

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
    let mut deny_h4 = empty_acl_line(AclAction::Deny);
    deny_h4.sequence = Some(10);
    deny_h4.dst_prefix = Some(v4("10.10.4.10/32"));
    let mut permit_any = empty_acl_line(AclAction::Permit);
    permit_any.sequence = Some(20);
    insert_acl(leaf1, "BLOCK_HOST4", vec![deny_h4, permit_any]);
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
    assert!(
        trace_default(&dp, "host1", flow)
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert_trace_disp(&forked, "host1", flow, FlowDisposition::DeniedIn);

    // Symbolic differentialReachability detects the newly blocked traffic.
    let mut arena = BddArena::new();
    let dst_h4 = bdd_dst_v4(&mut arena, "10.10.4.10/32");
    let diff = diff_host1_accepted(&mut arena, &dp, &forked, dst_h4);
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
    set_iface_enabled(&mut delta, "leaf1", "Ethernet1", false);
    delta
        .devices_mut()
        .get_mut("leaf1")
        .expect("leaf1")
        .neutral
        .routing
        .static_routes
        .push(make_static(
            DEFAULT_VRF,
            "198.18.0.0/24",
            StaticRouteNextHop::Discard,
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
    assert_ne!(
        dp.vrf_fib("leaf1", DEFAULT_VRF)
            .expect("base leaf1 FIB")
            .lookup(IpAddr::V4(v4_addr("198.18.0.1"))),
        Some(&[FibAction::DropNullRoute][..])
    );
    assert_eq!(
        forked
            .vrf_fib("leaf1", DEFAULT_VRF)
            .expect("forked leaf1 FIB")
            .lookup(IpAddr::V4(v4_addr("198.18.0.1"))),
        Some(&[FibAction::DropNullRoute][..])
    );

    // Shutting Ethernet1 shifts host1 -> host4 forwarding to single-path via spine2.
    let flow = icmp_v4_flow(v4_addr("10.10.1.10"), v4_addr("10.10.4.10"));
    let trace = assert_trace_disp(&forked, "host1", flow, FlowDisposition::Accepted);
    assert_eq!(trace.hops[2].node, "spine2");
}
