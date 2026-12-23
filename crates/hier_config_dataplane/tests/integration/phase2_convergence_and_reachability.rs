//! Comprehensive Phase 2 integration tests covering:
//! 1. Multi-epoch 4-stage convergence (`ISP eBGP -> fvrf IPsec/GRE tunnel -> overlay OSPF/EIGRP/iBGP`)
//!    and `%TUN-5-RECURDOWN` recursive-tunnel lockdown without oscillation.
//! 2. Strict control-plane packet verifier across BGP, OSPF, IS-IS, LDP, VXLAN, BFD, and FHRP
//!    (`BlockedByAcl`, `BlockedByCoppOrLo0`, `TtlExceededMultihop`, `GtsmTtlTooLow`,
//!    `NatCorrupted5Tuple`, `BothPeersPassive` vs single-passive rescue, `BfdSessionDown`,
//!    `VxlanUnderlayBlocked`, `LdpSessionBlocked`, `FhrpSplitBrain`, and local egress ACL bypass).
//! 3. MPLS L3VPN broken-LSP detection (`MplsLspBroken` in concrete + symbolic), transit P-router
//!    L3-ACL bypass (`MplsBypassedL3Acl`), encap-aware `+4B * labels` `MtuExceeded`, and ingress
//!    label-stack tracing.
//! 4. IPv6 `fe80::%iface` scoped link-local endpoints, stateful `NAT64` forward + reverse tracing,
//!    `ICMPv6 Type 2` PMTUD return verification, and `ICMPv6 Type 135/136` ND link verification.
//! 5. Stateful HA firewall session sync (`StatefulSessionPermitted`) vs unsynced secondary
//!    firewall (`AsymmetricFirewallDrop`), `L7AssumptionMode`, failure overlays, and BDD cubes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_dataplane::{
    AdjacencyProtocol, Dataplane, FlowDisposition, L7AssumptionMode, ObstructionCause,
    ReturnSessionStatus, StartLocation, SymbolicReachabilityEngine, TraceHopStep, TracerouteEngine,
};
use hier_config_ir::vendor_ext::{PlatformExtensionData, VendorExtension};
use hier_config_ir::{
    AclAction, AclLine, BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor, BgpProcess,
    DEFAULT_VRF, EigrpNetwork, EigrpProcess, FhrpProtocol, FirstHopRedundancyGroup, IpAccessList,
    IpPrefix, IpProtocol, Ipv6AccessList, Ipv6AclLine, IsisInterfaceConfig, IsisLevel,
    IsisNetAddress, IsisProcess, LdpConfig, MplsInterfaceConfig, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan, NeutralVrf, OspfArea,
    OspfProcess, PortRange as IrPortRange, ResidualConfig, SecurityZone, StaticRouteNextHop,
    SwitchportMode, TunnelConfig, TunnelMode, VxlanVniConfig, ZonePolicyRule,
};
use hier_config_symbolic::{BddArena, HeaderSpace, PortRange, summarize_header_space};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    hs_v4, ip_pfx, make_iface, make_iface_dual, static_ip_addr, tcp_flow_ip, v4_addr, v4_pfx,
    v6_addr, v6_pfx,
};

fn dev_with_ext(
    cfg: NeutralConfig,
    extra_attrs: &[(&str, &str)],
    iface_kv: &[(&str, &str, &str)],
) -> NeutralDeviceConfig {
    let mut dev = NeutralDeviceConfig::new(cfg, ResidualConfig::default());
    if !extra_attrs.is_empty() || !iface_kv.is_empty() {
        let mut ext = PlatformExtensionData::default();
        for &(k, v) in extra_attrs {
            ext.extra_attributes.insert(k.to_string(), v.to_string());
        }
        for &(ifn, k, v) in iface_kv {
            ext.interface_extra_kv
                .entry(ifn.to_string())
                .or_default()
                .insert(k.to_string(), v.to_string());
        }
        dev.vendor_ext = Some(Arc::new(VendorExtension::CiscoIos(ext)));
    }
    dev
}

fn add_bgp_peer<'a>(proc: &'a mut BgpProcess, peer: &str, remote_as: u32) -> &'a mut BgpNeighbor {
    let ip: IpAddr = peer.parse().expect("valid peer ip");
    let mut n = BgpNeighbor::new(ip);
    n.remote_as = Some(remote_as);
    proc.neighbors.insert(ip, n);
    proc.neighbors.get_mut(&ip).expect("inserted")
}

const fn permit_all_acl_line(seq: u32) -> AclLine {
    let mut line = AclLine::new(AclAction::Permit);
    line.sequence = Some(seq);
    line
}

const fn permit_all_ipv6_acl_line(seq: u32) -> Ipv6AclLine {
    let mut line = Ipv6AclLine::new(AclAction::Permit);
    line.sequence = Some(seq);
    line
}

#[test]
fn multi_epoch_fvrf_ipsec_tunnel_over_underlay_ebgp_converges_overlay_ospf_eigrp_ibgp() {
    // Topology:
    //   branch1 (WAN VRF: 203.0.113.2/30, CORP VRF: Lo10=10.10.1.1/32, Lo20=10.20.1.1/32, Tunnel0=172.16.0.1/30)
    //     --eBGP (VRF WAN)--> isp (DEFAULT_VRF: 203.0.113.1/30, 198.51.100.1/30)
    //     <--eBGP (VRF WAN)-- hub1 (WAN VRF: 198.51.100.2/30, CORP VRF: Lo10=10.10.2.2/32, Lo20=10.20.2.2/32, Tunnel0=172.16.0.2/30)
    //
    // Neither branch1 nor hub1 has a static/IGP route to the peer's WAN IP in Epoch 1 Stage 1!
    // Epoch 1 Stage 3 converges ISP eBGP in VRF WAN -> Stage 2 activates `fvrf WAN` IPsec Tunnel0 ->
    // Epoch 2 Stage 1 & Stage 3 converge overlay OSPF, EIGRP, and iBGP over Tunnel0 in VRF CORP!
    let mk_site = |name: &str,
                   wan_cidr: &str,
                   wan_ip: &str,
                   isp_ip: &str,
                   peer_wan_ip: &str,
                   site_as: u32,
                   tun_cidr: &str,
                   peer_tun_ip: &str,
                   lo10: &str,
                   lo20: &str,
                   rid: Ipv4Addr| {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.to_string());
        cfg.vrfs.insert("WAN".into(), NeutralVrf::new("WAN"));
        cfg.vrfs.insert("CORP".into(), NeutralVrf::new("CORP"));

        let mut wan_if = make_iface("GigabitEthernet0/0", &[wan_cidr]);
        wan_if.l3_mut().vrf = Some("WAN".into());
        cfg.interfaces.insert("GigabitEthernet0/0".into(), wan_if);

        for (ifn, cidr) in [("Loopback10", lo10), ("Loopback20", lo20)] {
            let mut lo = make_iface(ifn, &[cidr]);
            lo.l3_mut().vrf = Some("CORP".into());
            cfg.interfaces.insert(ifn.into(), lo);
        }

        let mut tun = make_iface("Tunnel0", &[tun_cidr]);
        tun.l3_mut().vrf = Some("CORP".into());
        tun.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some(wan_ip.parse().expect("ip")),
            destination_ip: Some(peer_wan_ip.parse().expect("ip")),
            mode: Some(TunnelMode::IpsecIpv4),
            tunnel_key: None,
            ipsec_profile: Some("WAN_IPSEC".into()),
            pre_shared_key: None,
        }));
        cfg.interfaces.insert("Tunnel0".into(), tun);

        // Underlay eBGP in VRF WAN
        let mut bgp_wan = BgpProcess::new(site_as);
        bgp_wan.vrf = "WAN".into();
        bgp_wan.router_id = Some(rid);
        bgp_wan.redistribute_connected = true;
        add_bgp_peer(&mut bgp_wan, isp_ip, 65000);
        cfg.routing_mut().bgp_processes.push(bgp_wan);

        // Overlay OSPF in VRF CORP over Tunnel0 + Loopback10
        let mut ospf = OspfProcess::new("10");
        ospf.vrf = "CORP".into();
        ospf.router_id = Some(rid);
        ospf.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        ospf.interface_areas.insert("Tunnel0".into(), 0);
        ospf.interface_areas.insert("Loopback10".into(), 0);
        cfg.routing_mut().ospf_processes.push(ospf);

        // Overlay EIGRP in VRF CORP over Tunnel0 + Loopback20
        let mut eigrp = EigrpProcess::new(100);
        eigrp.vrf = "CORP".into();
        eigrp
            .networks
            .push(EigrpNetwork::new(v4_pfx("172.16.0.0/30")));
        eigrp.networks.push(EigrpNetwork::new(v4_pfx(lo20)));
        cfg.routing_mut().eigrp_processes.push(eigrp);

        // Overlay iBGP in VRF CORP riding Tunnel0
        let mut bgp_corp = BgpProcess::new(65500);
        bgp_corp.vrf = "CORP".into();
        bgp_corp.router_id = Some(rid);
        bgp_corp.networks.push(ip_pfx(lo10));
        add_bgp_peer(&mut bgp_corp, peer_tun_ip, 65500);
        cfg.routing_mut().bgp_processes.push(bgp_corp);

        dev_with_ext(cfg, &[], &[("Tunnel0", "fvrf", "WAN")])
    };

    let mut isp = NeutralConfig::new();
    isp.system.hostname = Some("isp".into());
    isp.interfaces.insert(
        "Ethernet1".into(),
        make_iface("Ethernet1", &["203.0.113.1/30"]),
    );
    isp.interfaces.insert(
        "Ethernet2".into(),
        make_iface("Ethernet2", &["198.51.100.1/30"]),
    );
    let mut isp_bgp = BgpProcess::new(65000);
    isp_bgp.router_id = Some(Ipv4Addr::new(192, 0, 2, 254));
    isp_bgp.redistribute_connected = true;
    add_bgp_peer(&mut isp_bgp, "203.0.113.2", 65101);
    add_bgp_peer(&mut isp_bgp, "198.51.100.2", 65102);
    isp.routing_mut().bgp_processes.push(isp_bgp);

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("branch1", "GigabitEthernet0/0"),
            NodeInterface::new("isp", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("hub1", "GigabitEthernet0/0"),
            NodeInterface::new("isp", "Ethernet2"),
        );

    let snap = NetworkSnapshot::new()
        .with_device(
            "branch1",
            mk_site(
                "branch1",
                "203.0.113.2/30",
                "203.0.113.2",
                "203.0.113.1",
                "198.51.100.2",
                65101,
                "172.16.0.1/30",
                "172.16.0.2",
                "10.10.1.1/32",
                "10.20.1.1/32",
                Ipv4Addr::new(10, 10, 1, 1),
            ),
        )
        .with_device("isp", dev_with_ext(isp, &[], &[]))
        .with_device(
            "hub1",
            mk_site(
                "hub1",
                "198.51.100.2/30",
                "198.51.100.2",
                "198.51.100.1",
                "203.0.113.2",
                65102,
                "172.16.0.2/30",
                "172.16.0.1",
                "10.10.2.2/32",
                "10.20.2.2/32",
                Ipv4Addr::new(10, 10, 2, 2),
            ),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    assert!(
        dp.convergence_epochs() >= 2,
        "expected >= 2 epochs for eBGP -> fvrf tunnel -> overlay convergence, got {}",
        dp.convergence_epochs()
    );
    assert_eq!(dp.topology().tunnel_edges.len(), 2);
    assert!(
        dp.adjacency_obstructions().is_empty(),
        "expected zero obstructions on healthy multi-epoch network, got: {:?}",
        dp.adjacency_obstructions()
    );

    // Overlay OSPF + EIGRP + iBGP routes all converged in VRF CORP!
    let branch_corp = dp.vrf_rib("branch1", "CORP").expect("branch1 CORP RIB");
    assert!(
        branch_corp
            .routes_for_prefix(ip_pfx("10.10.2.2/32"))
            .is_some()
    );
    assert!(
        branch_corp
            .routes_for_prefix(ip_pfx("10.20.2.2/32"))
            .is_some()
    );

    let traces = dp.traceroute(
        &StartLocation::node_vrf("branch1", "CORP"),
        tcp_flow_ip(
            "10.10.1.1".parse().unwrap(),
            "10.10.2.2".parse().unwrap(),
            40000,
            443,
        ),
    );
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
}

#[test]
fn tunnel_recursive_routing_loop_locks_down_without_oscillation() {
    // r1 and r2 reach each other's Loopback0 (198.51.100.1 / 198.51.100.2) via floating static AD 250.
    // Once Tunnel0 comes UP in Epoch 1 Stage 2, overlay OSPF (AD 110) advertises 198.51.100.0/24
    // THROUGH Tunnel0 itself -> Epoch 2 detects `%TUN-5-RECURDOWN` and locks Tunnel0 down!
    let mk_node = |name: &str,
                   eth_ip: &str,
                   peer_eth: &str,
                   lo_ip: &str,
                   peer_lo: &str,
                   tun_ip: &str,
                   rid: u8| {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.to_string());
        cfg.interfaces
            .insert("Ethernet1".into(), make_iface("Ethernet1", &[eth_ip]));
        cfg.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", &[&format!("{lo_ip}/24")]),
        );
        let mut tun = make_iface("Tunnel0", &[tun_ip]);
        tun.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some(lo_ip.parse().unwrap()),
            destination_ip: Some(peer_lo.parse().unwrap()),
            mode: Some(TunnelMode::GreIp),
            ..TunnelConfig::default()
        }));
        cfg.interfaces.insert("Tunnel0".into(), tun);

        // Underlay floating static AD 250 (worse than OSPF AD 110!)
        let mut sr = static_ip_addr(
            DEFAULT_VRF,
            &format!("{peer_lo}/32"),
            peer_eth.parse().unwrap(),
        );
        sr.admin_distance = Some(250);
        cfg.routing_mut().static_routes.push(sr);

        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 0, 0, rid));
        ospf.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        ospf.interface_areas.insert("Tunnel0".into(), 0);
        ospf.interface_areas.insert("Loopback0".into(), 0);
        cfg.routing_mut().ospf_processes.push(ospf);

        dev_with_ext(cfg, &[], &[])
    };

    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            mk_node(
                "r1",
                "10.0.12.1/30",
                "10.0.12.2",
                "198.51.100.1",
                "198.51.100.2",
                "172.16.0.1/30",
                1,
            ),
        )
        .with_device(
            "r2",
            mk_node(
                "r2",
                "10.0.12.2/30",
                "10.0.12.1",
                "198.51.100.2",
                "198.51.100.1",
                "172.16.0.2/30",
                2,
            ),
        );

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    assert!(
        dp.topology().tunnel_edges.is_empty(),
        "recursive tunnel must be locked down"
    );
    assert!(
        dp.adjacency_obstructions().iter().any(|o| matches!(
            o.cause,
            ObstructionCause::TunnelRecursiveRoutingLoop { .. }
        ) && o.cause_code
            == "TUNNEL_RECURSIVE_ROUTING_LOOP"),
        "expected TUNNEL_RECURSIVE_ROUTING_LOOP, got: {:?}",
        dp.adjacency_obstructions()
    );
    assert!(
        dp.adjacency_obstructions()
            .iter()
            .any(|o| o.protocol == AdjacencyProtocol::Ospfv2
                && matches!(o.cause, ObstructionCause::BlockedByParentTunnelDown { .. })),
        "expected overlay OSPF BlockedByParentTunnelDown, got: {:?}",
        dp.adjacency_obstructions()
    );
}

#[test]
fn strict_bgp_obstructions_acl_copp_ttl_gtsm_nat_passive_bfd_and_local_egress_bypass() {
    // Helper building r1 (10.0.12.1/30, Lo0 1.1.1.1/32) -- mid -- r2 (10.0.23.2/30, Lo0 2.2.2.2/32)
    let build_multihop = |r1_mh: u8,
                          r2_mh: u8,
                          r1_ext: &[(&str, &str)],
                          r2_ext: &[(&str, &str)],
                          r2_in_acl: Option<IpAccessList>,
                          r2_copp_acl: Option<IpAccessList>,
                          mid_snat: bool| {
        let mut r1 = NeutralConfig::new();
        let mut r1_eth = make_iface("Ethernet1", &["10.0.12.1/30"]);
        // Outbound user ACL denying ALL on r1[Ethernet1] — must be BYPASSED for router-originated BGP!
        r1_eth.security_mut().egress_ipv4_acl = Some("DENY_ALL_OUT".into());
        r1.security_mut().ipv4_acls.insert_val(
            "DENY_ALL_OUT",
            IpAccessList {
                name: "DENY_ALL_OUT".into(),
                lines: Vec::new(),
            },
        );
        r1.interfaces.insert("Ethernet1".into(), r1_eth);
        r1.interfaces
            .insert("Loopback0".into(), make_iface("Loopback0", &["1.1.1.1/32"]));
        r1.routing_mut().static_routes.push(static_ip_addr(
            DEFAULT_VRF,
            "2.2.2.2/32",
            "10.0.12.2".parse().unwrap(),
        ));
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(ip_pfx("1.1.1.1/32"));
        let n1 = add_bgp_peer(&mut b1, "2.2.2.2", 65002);
        n1.update_source = Some("Loopback0".into());
        n1.ebgp_multihop = Some(r1_mh);
        r1.routing_mut().bgp_processes.push(b1);

        let mut mid = NeutralConfig::new();
        mid.interfaces.insert(
            "Ethernet1".into(),
            make_iface("Ethernet1", &["10.0.12.2/30"]),
        );
        mid.interfaces.insert(
            "Ethernet2".into(),
            make_iface("Ethernet2", &["10.0.23.1/30"]),
        );
        for (pfx, nh) in [("1.1.1.1/32", "10.0.12.1"), ("2.2.2.2/32", "10.0.23.2")] {
            mid.routing_mut().static_routes.push(static_ip_addr(
                DEFAULT_VRF,
                pfx,
                nh.parse().unwrap(),
            ));
        }
        if mid_snat {
            mid.security_mut().nat_rules.push(NatRule {
                name: "SNAT_CORRUPT".into(),
                kind: NatKind::Static,
                direction: NatDirection::Source,
                vrf: None,
                interface: Some("Ethernet2".into()),
                ip_protocol: None,
                match_prefix: Some(ip_pfx("1.1.1.1/32")),
                match_acl: None,
                match_port: None,
                translated_prefix: Some(ip_pfx("10.0.23.1/32")),
                translated_port: None,
                pool_name: None,
                overload: false,
                match_route_map: None,
                reversible: false,
            });
        }

        let mut r2 = NeutralConfig::new();
        let mut r2_eth = make_iface("Ethernet1", &["10.0.23.2/30"]);
        if let Some(acl) = r2_in_acl {
            r2_eth.security_mut().ingress_ipv4_acl = Some(acl.name.clone());
            r2.security_mut().ipv4_acls.insert(acl.name.clone(), acl);
        }
        if let Some(copp) = r2_copp_acl {
            r2.management_mut().copp.host_protect_acl_v4 = Some(copp.name.clone());
            r2.security_mut().ipv4_acls.insert(copp.name.clone(), copp);
        }
        r2.interfaces.insert("Ethernet1".into(), r2_eth);
        r2.interfaces
            .insert("Loopback0".into(), make_iface("Loopback0", &["2.2.2.2/32"]));
        r2.interfaces.insert(
            "Loopback1".into(),
            make_iface("Loopback1", &["10.200.2.1/24"]),
        );
        r2.routing_mut().static_routes.push(static_ip_addr(
            DEFAULT_VRF,
            "1.1.1.1/32",
            "10.0.23.1".parse().unwrap(),
        ));
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b2.networks.push(ip_pfx("10.200.2.0/24"));
        let n2 = add_bgp_peer(&mut b2, "1.1.1.1", 65001);
        n2.update_source = Some("Loopback0".into());
        n2.ebgp_multihop = Some(r2_mh);
        r2.routing_mut().bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r1", dev_with_ext(r1, r1_ext, &[]))
            .with_device("mid", dev_with_ext(mid, &[], &[]))
            .with_device("r2", dev_with_ext(r2, r2_ext, &[]));
        Dataplane::from_snapshot(&snap)
    };

    // 1. Clean multihop=2 + local egress user ACL on r1 -> bypassed, session ESTABLISHED!
    let dp_ok = build_multihop(2, 2, &[], &[], None, None, false);
    let chk_ok = dp_ok.verify_bgp_session("r1", DEFAULT_VRF, "2.2.2.2".parse().unwrap());
    assert!(
        chk_ok.established,
        "local egress user ACL must be bypassed: {chk_ok:?}"
    );
    assert!(
        dp_ok
            .bgp_routes("r1", DEFAULT_VRF)
            .unwrap()
            .contains_key(&ip_pfx("10.200.2.0/24"))
    );

    // 2. TTL=1 across 2 hops -> TtlExceededMultihop!
    let dp_ttl = build_multihop(1, 2, &[], &[], None, None, false);
    assert!(
        dp_ttl
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "TTL_EXCEEDED_MULTIHOP"),
        "expected TTL_EXCEEDED_MULTIHOP: {:?}",
        dp_ttl.adjacency_obstructions()
    );

    // 3. GTSM `bgp_ttl_security = 1` across 2 hops -> GtsmTtlTooLow!
    let dp_gtsm = build_multihop(
        2,
        2,
        &[("bgp_ttl_security:2.2.2.2", "1")],
        &[("bgp_ttl_security:1.1.1.1", "1")],
        None,
        None,
        false,
    );
    assert!(
        dp_gtsm
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "GTSM_TTL_TOO_LOW"),
        "expected GTSM_TTL_TOO_LOW: {:?}",
        dp_gtsm.adjacency_obstructions()
    );

    // 4. Transit SNAT -> NatCorrupted5Tuple!
    let dp_nat = build_multihop(2, 2, &[], &[], None, None, true);
    assert!(
        dp_nat
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "NAT_CORRUPTED_5TUPLE"),
        "expected NAT_CORRUPTED_5TUPLE: {:?}",
        dp_nat.adjacency_obstructions()
    );

    // 5. Both passive -> BothPeersPassive; single passive -> rescued by active peer!
    let dp_both_passive = build_multihop(
        2,
        2,
        &[("bgp_passive:2.2.2.2", "true")],
        &[("bgp_passive:1.1.1.1", "true")],
        None,
        None,
        false,
    );
    assert!(
        dp_both_passive
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "BOTH_PEERS_PASSIVE")
    );
    let dp_one_passive = build_multihop(
        2,
        2,
        &[("bgp_passive:2.2.2.2", "true")],
        &[],
        None,
        None,
        false,
    );
    assert!(
        dp_one_passive
            .verify_bgp_session("r1", DEFAULT_VRF, "2.2.2.2".parse().unwrap())
            .established
    );

    // 6. Receiver inbound ACL vs CoPP `host_protect_acl_v4`!
    let mut deny_179_dst = AclLine::new(AclAction::Deny);
    deny_179_dst.sequence = Some(10);
    deny_179_dst.protocol = IpProtocol::Tcp;
    deny_179_dst.dst_ports = vec![IrPortRange::single(179)];
    let mut deny_179_src = AclLine::new(AclAction::Deny);
    deny_179_src.sequence = Some(11);
    deny_179_src.protocol = IpProtocol::Tcp;
    deny_179_src.src_ports = vec![IrPortRange::single(179)];
    let deny_179 = IpAccessList {
        name: "BLOCK_BGP".into(),
        lines: vec![deny_179_dst, deny_179_src, permit_all_acl_line(20)],
    };
    let dp_acl = build_multihop(2, 2, &[], &[], Some(deny_179.clone()), None, false);
    assert!(
        dp_acl
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "BLOCKED_BY_ACL")
    );
    let dp_copp = build_multihop(2, 2, &[], &[], None, Some(deny_179), false);
    assert!(
        dp_copp
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "BLOCKED_BY_COPP_OR_LO0")
    );

    // 7. Bound multihop BFD (`UDP/4784`) blocked while TCP/179 permitted -> BFD_SESSION_DOWN!
    let mut deny_bfd_line = AclLine::new(AclAction::Deny);
    deny_bfd_line.sequence = Some(10);
    deny_bfd_line.protocol = IpProtocol::Udp;
    deny_bfd_line.dst_ports = vec![IrPortRange::single(4784)];
    let deny_bfd = IpAccessList {
        name: "BLOCK_MH_BFD".into(),
        lines: vec![deny_bfd_line, permit_all_acl_line(20)],
    };
    let dp_bfd = build_multihop(
        2,
        2,
        &[("bgp_bfd:2.2.2.2", "true")],
        &[("bgp_bfd:1.1.1.1", "true")],
        Some(deny_bfd),
        None,
        false,
    );
    assert!(
        dp_bfd
            .adjacency_obstructions()
            .iter()
            .any(|o| o.cause_code == "BFD_SESSION_DOWN"),
        "expected BFD_SESSION_DOWN: {:?}",
        dp_bfd.adjacency_obstructions()
    );
}

#[test]
fn igp_vxlan_and_fhrp_obstructions_isis_mtu_vxlan_blocked_and_fhrp_split_brain() {
    // 1. IS-IS padded IIH over 1400B MTU link -> MtuMismatch (< 1497B), fixed by `isis_hello_padding = false`!
    let mk_isis = |net: &str, ip: &str, lo: &str, pad_off: bool| {
        let mut cfg = NeutralConfig::new();
        let mut eth = make_iface("Ethernet1", &[ip]);
        eth.mtu = Some(1400);
        eth.protocols_mut().isis = Some(IsisInterfaceConfig {
            level: Some(IsisLevel::Level2),
            ..IsisInterfaceConfig::default()
        });
        cfg.interfaces.insert("Ethernet1".into(), eth);
        let mut lo0 = make_iface("Loopback0", &[lo]);
        lo0.protocols_mut().isis = Some(IsisInterfaceConfig {
            passive: true,
            level: Some(IsisLevel::Level2),
            ..IsisInterfaceConfig::default()
        });
        cfg.interfaces.insert("Loopback0".into(), lo0);
        let mut proc = IsisProcess::new("CORE");
        proc.net_address = Some(IsisNetAddress::parse(net).expect("valid ISO NET"));
        proc.level = IsisLevel::Level2;
        cfg.routing_mut().isis_processes.push(proc);
        let kv: &[(&str, &str, &str)] = if pad_off {
            &[("Ethernet1", "isis_hello_padding", "false")]
        } else {
            &[]
        };
        dev_with_ext(cfg, &[], kv)
    };
    let snap_isis_drop = NetworkSnapshot::new()
        .with_device(
            "is1",
            mk_isis(
                "49.0001.0000.0000.0001.00",
                "10.0.0.1/30",
                "10.255.0.1/32",
                false,
            ),
        )
        .with_device(
            "is2",
            mk_isis(
                "49.0001.0000.0000.0002.00",
                "10.0.0.2/30",
                "10.255.0.2/32",
                false,
            ),
        );
    let dp_isis_drop = Dataplane::from_snapshot(&snap_isis_drop);
    assert_eq!(dp_isis_drop.isis_adjacencies().len(), 0);
    assert!(
        dp_isis_drop
            .adjacency_obstructions()
            .iter()
            .any(|o| o.protocol == AdjacencyProtocol::Isis && o.cause_code == "MTU_EXCEEDED")
    );
    let snap_isis_ok = NetworkSnapshot::new()
        .with_device(
            "is1",
            mk_isis(
                "49.0001.0000.0000.0001.00",
                "10.0.0.1/30",
                "10.255.0.1/32",
                true,
            ),
        )
        .with_device(
            "is2",
            mk_isis(
                "49.0001.0000.0000.0002.00",
                "10.0.0.2/30",
                "10.255.0.2/32",
                true,
            ),
        );
    assert_ne!(
        Dataplane::from_snapshot(&snap_isis_ok)
            .isis_adjacencies()
            .len(),
        0
    );

    // 2. VXLAN outer UDP/4789 blocked -> VxlanUnderlayBlocked + suppresses broken EVPN Type-5 FIB route!
    let mk_vtep = |lo: &str,
                   eth: &str,
                   peer_lo: &str,
                   peer_eth: &str,
                   tenant_sub: &str,
                   block_vxlan: bool| {
        let mut cfg = NeutralConfig::new();
        cfg.vrfs.insert("TENANT".into(), NeutralVrf::new("TENANT"));
        cfg.interfaces
            .insert("Loopback0".into(), make_iface("Loopback0", &[lo]));
        let mut e1 = make_iface("Ethernet1", &[eth]);
        if block_vxlan {
            e1.security_mut().ingress_ipv4_acl = Some("NO_VXLAN".into());
            let mut deny_vxlan = AclLine::new(AclAction::Deny);
            deny_vxlan.sequence = Some(10);
            deny_vxlan.protocol = IpProtocol::Udp;
            deny_vxlan.dst_ports = vec![IrPortRange::single(4789)];
            cfg.security_mut().ipv4_acls.insert_val(
                "NO_VXLAN",
                IpAccessList {
                    name: "NO_VXLAN".into(),
                    lines: vec![deny_vxlan, permit_all_acl_line(20)],
                },
            );
        }
        cfg.interfaces.insert("Ethernet1".into(), e1);
        let mut t_if = make_iface("Vlan100", &[tenant_sub]);
        t_if.l3_mut().vrf = Some("TENANT".into());
        cfg.interfaces.insert("Vlan100".into(), t_if);
        cfg.routing_mut().static_routes.push(static_ip_addr(
            DEFAULT_VRF,
            peer_lo,
            peer_eth.parse().unwrap(),
        ));
        let mut vni = VxlanVniConfig::l3(50001, "TENANT");
        vni.source_interface = Some("Loopback0".into());
        vni.import_rts.insert("65000:50001".into());
        vni.export_rts.insert("65000:50001".into());
        cfg.overlays_mut().vxlan_vnis.insert(50001, vni);
        dev_with_ext(cfg, &[], &[])
    };
    let snap_vxlan = NetworkSnapshot::new()
        .with_device(
            "leaf1",
            mk_vtep(
                "10.255.0.1/32",
                "10.0.12.1/30",
                "10.255.0.2/32",
                "10.0.12.2",
                "10.100.1.1/24",
                false,
            ),
        )
        .with_device(
            "leaf2",
            mk_vtep(
                "10.255.0.2/32",
                "10.0.12.2/30",
                "10.255.0.1/32",
                "10.0.12.1",
                "10.100.2.1/24",
                true,
            ),
        );
    let dp_vxlan = Dataplane::from_snapshot(&snap_vxlan);
    assert!(dp_vxlan.adjacency_obstructions().iter().any(|o| o.protocol
        == AdjacencyProtocol::Vxlan
        && o.cause_code == "VXLAN_UNDERLAY_BLOCKED"));
    assert!(
        dp_vxlan
            .vrf_rib("leaf1", "TENANT")
            .unwrap()
            .routes_for_prefix(ip_pfx("10.100.2.0/24"))
            .is_none(),
        "blocked VXLAN UDP/4789 must prevent installing broken EVPN Type-5 route on leaf1"
    );

    // 3. FHRP VRRP proto 112 blocked -> FhrpSplitBrain!
    let mk_gw = |ip: &str, prio: u16, block_vrrp: bool| {
        let mut cfg = NeutralConfig::new();
        cfg.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        let mut swp = NeutralInterface::new("Ethernet1");
        swp.l2_mut().mode = Some(SwitchportMode::Trunk);
        cfg.interfaces.insert("Ethernet1".into(), swp);
        let mut svi = make_iface("Vlan10", &[ip]);
        svi.protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 10,
                virtual_ip: "10.10.10.1".parse().unwrap(),
                virtual_mac: None,
                priority: prio,
                preempt: true,
                auth: None,
            });
        if block_vrrp {
            svi.security_mut().ingress_ipv4_acl = Some("NO_VRRP".into());
            let mut deny_vrrp = AclLine::new(AclAction::Deny);
            deny_vrrp.sequence = Some(10);
            deny_vrrp.protocol = IpProtocol::Number(112);
            cfg.security_mut().ipv4_acls.insert_val(
                "NO_VRRP",
                IpAccessList {
                    name: "NO_VRRP".into(),
                    lines: vec![deny_vrrp, permit_all_acl_line(20)],
                },
            );
        }
        cfg.interfaces.insert("Vlan10".into(), svi);
        dev_with_ext(cfg, &[], &[])
    };
    let l1_gw = Layer1Topology::new().with_bidirectional_edge(
        NodeInterface::new("gw1", "Ethernet1"),
        NodeInterface::new("gw2", "Ethernet1"),
    );
    let snap_fhrp = NetworkSnapshot::new()
        .with_device("gw1", mk_gw("10.10.10.2/24", 120, false))
        .with_device("gw2", mk_gw("10.10.10.3/24", 100, true))
        .with_layer1(l1_gw);
    let dp_fhrp = Dataplane::from_snapshot(&snap_fhrp);
    assert!(
        dp_fhrp
            .adjacency_obstructions()
            .iter()
            .any(|o| o.protocol == AdjacencyProtocol::Vrrp && o.cause_code == "FHRP_SPLIT_BRAIN"),
        "expected FHRP_SPLIT_BRAIN, got: {:?}",
        dp_fhrp.adjacency_obstructions()
    );
}

#[test]
fn mpls_l3vpn_broken_lsp_transit_l3_acl_bypass_and_label_stack_mtu() {
    // 4-router MPLS L3VPN core: pe1 -- p1 -- p2 -- pe2 (OSPF + LDP, VRF CORP RT 65000:100).
    let build_mpls_core = |block_ldp_tcp_on_p2: bool, core_mtu: u32| {
        let mk_rtr = |name: &str, lo: &str, rid: Ipv4Addr, links: &[(&str, &str)]| {
            let mut cfg = NeutralConfig::new();
            cfg.system.hostname = Some(name.into());
            cfg.interfaces
                .insert("Loopback0".into(), make_iface("Loopback0", &[lo]));
            let mut ospf = OspfProcess::new("1");
            ospf.router_id = Some(rid);
            ospf.areas.insert(
                0,
                OspfArea {
                    id: 0,
                    stub: false,
                    nssa: false,
                },
            );
            ospf.interface_areas.insert("Loopback0".into(), 0);
            for &(ifn, cidr) in links {
                let mut iface = make_iface(ifn, &[cidr]);
                iface.mtu = Some(core_mtu);
                iface.protocols_mut().mpls = Some(Box::new(MplsInterfaceConfig {
                    mpls_enabled: true,
                    ldp_enabled: Some(true),
                    ..MplsInterfaceConfig::default()
                }));
                ospf.interface_areas.insert(ifn.into(), 0);
                cfg.interfaces.insert(ifn.into(), iface);
            }
            cfg.routing_mut().ospf_processes.push(ospf);
            cfg.mpls_mut().ldp = Some(LdpConfig {
                router_id: Some(rid),
                explicit_null: true,
                ..LdpConfig::default()
            });
            cfg
        };

        let mut pe1 = mk_rtr(
            "pe1",
            "10.255.0.1/32",
            Ipv4Addr::new(10, 255, 0, 1),
            &[("Ethernet1", "10.0.12.1/30")],
        );
        let mut pe2 = mk_rtr(
            "pe2",
            "10.255.0.4/32",
            Ipv4Addr::new(10, 255, 0, 4),
            &[("Ethernet1", "10.0.34.2/30")],
        );
        for (pe, lo_oct, peer_lo, cust_sub) in [
            (&mut pe1, 1u8, "10.255.0.4", "10.10.1.1/24"),
            (&mut pe2, 4u8, "10.255.0.1", "10.10.2.1/24"),
        ] {
            let vrf = NeutralVrf::new("CORP")
                .with_route_distinguisher(format!("65000:{lo_oct}"))
                .with_import_route_target("65000:100")
                .with_export_route_target("65000:100");
            pe.vrfs.insert("CORP".into(), vrf);
            let mut ce_if = make_iface("Ethernet2", &[cust_sub]);
            ce_if.l3_mut().vrf = Some("CORP".into());
            pe.interfaces.insert("Ethernet2".into(), ce_if);

            let mut bgp_def = BgpProcess::new(65000);
            bgp_def.router_id = Some(Ipv4Addr::new(10, 255, 0, lo_oct));
            let n = add_bgp_peer(&mut bgp_def, peer_lo, 65000);
            n.update_source = Some("Loopback0".into());
            pe.routing_mut().bgp_processes.push(bgp_def);

            let mut bgp_vrf = BgpProcess::new(65000);
            bgp_vrf.vrf = "CORP".into();
            bgp_vrf.redistribute_connected = true;
            pe.routing_mut().bgp_processes.push(bgp_vrf);
        }

        let mut p1 = mk_rtr(
            "p1",
            "10.255.0.2/32",
            Ipv4Addr::new(10, 255, 0, 2),
            &[("Ethernet1", "10.0.12.2/30"), ("Ethernet2", "10.0.23.1/30")],
        );
        // P1 has an ingress IPv4 ACL denying customer 10.10.0.0/16 — pure MPLS label swap MUST bypass it!
        p1.interfaces
            .get_mut("Ethernet1")
            .unwrap()
            .security_mut()
            .ingress_ipv4_acl = Some("BLOCK_CUST_IP".into());
        let mut deny_cust = AclLine::new(AclAction::Deny);
        deny_cust.sequence = Some(10);
        deny_cust.src_prefix = Some(v4_pfx("10.10.0.0/16"));
        p1.security_mut().ipv4_acls.insert_val(
            "BLOCK_CUST_IP",
            IpAccessList {
                name: "BLOCK_CUST_IP".into(),
                lines: vec![deny_cust, permit_all_acl_line(20)],
            },
        );

        let mut p2 = mk_rtr(
            "p2",
            "10.255.0.3/32",
            Ipv4Addr::new(10, 255, 0, 3),
            &[("Ethernet1", "10.0.23.2/30"), ("Ethernet2", "10.0.34.1/30")],
        );
        if block_ldp_tcp_on_p2 {
            p2.interfaces
                .get_mut("Ethernet1")
                .unwrap()
                .security_mut()
                .ingress_ipv4_acl = Some("BLOCK_LDP_TCP".into());
            let mut d1 = AclLine::new(AclAction::Deny);
            d1.sequence = Some(10);
            d1.protocol = IpProtocol::Tcp;
            d1.dst_ports = vec![IrPortRange::single(646)];
            let mut d2 = AclLine::new(AclAction::Deny);
            d2.sequence = Some(11);
            d2.protocol = IpProtocol::Tcp;
            d2.src_ports = vec![IrPortRange::single(646)];
            p2.security_mut().ipv4_acls.insert_val(
                "BLOCK_LDP_TCP",
                IpAccessList {
                    name: "BLOCK_LDP_TCP".into(),
                    lines: vec![d1, d2, permit_all_acl_line(20)],
                },
            );
        }

        let snap = NetworkSnapshot::new()
            .with_device("pe1", dev_with_ext(pe1, &[], &[]))
            .with_device("p1", dev_with_ext(p1, &[], &[]))
            .with_device("p2", dev_with_ext(p2, &[], &[]))
            .with_device("pe2", dev_with_ext(pe2, &[], &[]));
        Dataplane::from_snapshot(&snap)
    };

    // 1. Healthy MPLS core (9000 MTU): L3VPN flow Accepted AND P1 emits `MplsBypassedL3Acl`!
    let dp_healthy = build_mpls_core(false, 9000);
    let cust_flow = tcp_flow_ip(
        "10.10.1.1".parse().unwrap(),
        "10.10.2.1".parse().unwrap(),
        50000,
        443,
    );
    let start_pe1 = StartLocation::node_vrf("pe1", "CORP");
    let tr_ok = dp_healthy.traceroute(&start_pe1, cust_flow);
    assert_eq!(
        tr_ok[0].disposition,
        FlowDisposition::Accepted,
        "trace: {tr_ok:#?}"
    );
    assert!(
        tr_ok[0].hops.iter().any(|h| h.node == "p1"
            && h.steps.iter().any(|s| matches!(
                s,
                TraceHopStep::MplsBypassedL3Acl { acl_name, .. } if acl_name == "BLOCK_CUST_IP"
            ))),
        "expected MplsBypassedL3Acl on transit P1, got: {tr_ok:#?}"
    );

    // 2. Direct ingress MPLS label stack query at P1!
    let p1_in_lbl = dp_healthy
        .mpls()
        .lfibs
        .get("p1")
        .and_then(|l| l.entries.keys().next().copied())
        .expect("p1 LFIB label");
    let tr_lbl = TracerouteEngine::new(&dp_healthy)
        .with_mpls_label_stack(&[p1_in_lbl])
        .trace(&StartLocation::interface("p1", "Ethernet1"), cust_flow);
    assert_ne!(tr_lbl.len(), 0);

    // 3. 1500B DF=1 inner packet + 2 MPLS labels (+8B = 1508B) over 1500B core MTU -> MtuExceeded!
    let dp_1500 = build_mpls_core(false, 1500);
    let tr_mtu = TracerouteEngine::new(&dp_1500)
        .with_packet_size(1500, true)
        .trace(&start_pe1, cust_flow);
    assert_eq!(
        tr_mtu[0].disposition,
        FlowDisposition::MtuExceeded,
        "expected MtuExceeded: {tr_mtu:#?}"
    );

    // 4. LDP TCP/646 blocked on P2 -> broken LSP mid-core -> BOTH concrete & symbolic report MplsLspBroken!
    let dp_broken = build_mpls_core(true, 9000);
    assert!(
        dp_broken
            .adjacency_obstructions()
            .iter()
            .any(|o| o.protocol == AdjacencyProtocol::Ldp && o.cause_code == "LDP_SESSION_BLOCKED")
    );
    let tr_broken = dp_broken.traceroute(&start_pe1, cust_flow);
    assert_eq!(
        tr_broken[0].disposition,
        FlowDisposition::MplsLspBroken,
        "got: {tr_broken:#?}"
    );

    let mut arena = BddArena::new();
    let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, hs_v4("10.10.2.0/24")).unwrap();
    let src_bdd = HeaderSpace::encode_src_ipv4_prefix(&mut arena, hs_v4("10.10.1.0/24")).unwrap();
    let q_bdd = arena.and(src_bdd, dst_bdd).unwrap();
    let sym_res = SymbolicReachabilityEngine::new(&dp_broken)
        .reachability(&mut arena, &start_pe1, q_bdd)
        .expect("symbolic reachability");
    assert!(
        !sym_res.bdd_for(FlowDisposition::MplsLspBroken).is_false(),
        "symbolic engine must surface FlowDisposition::MplsLspBroken"
    );
}

#[test]
fn ipv6_link_local_nat64_stateful_return_pmtud_and_nd_verification() {
    // 1. Scoped `fe80::2%Ethernet2` link-local steering + ND (`ICMPv6 135/136`) + PMTUD (`ICMPv6 2`)
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "Ethernet1".into(),
        make_iface_dual("Ethernet1", &[], &["fe80::1/64", "2001:db8:1::1/64"]),
    );
    let mut r1_e2 = make_iface_dual("Ethernet2", &[], &["fe80::1/64", "2001:db8:2::1/64"]);
    // Block ICMPv6 Type 2 (Packet Too Big) inbound on r1[Ethernet2] to test PMTUD check!
    r1_e2.security_mut().ingress_ipv6_acl = Some("DROP_PTB".into());
    let mut deny_ptb = Ipv6AclLine::new(AclAction::Deny);
    deny_ptb.sequence = Some(10);
    deny_ptb.protocol = IpProtocol::Icmpv6;
    deny_ptb.icmp_type = Some(2);
    r1.security_mut().ipv6_acls.insert_val(
        "DROP_PTB",
        Ipv6AccessList {
            name: "DROP_PTB".into(),
            lines: vec![deny_ptb, permit_all_ipv6_acl_line(20)],
        },
    );
    r1.interfaces.insert("Ethernet2".into(), r1_e2);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "Ethernet1".into(),
        make_iface_dual("Ethernet1", &[], &["fe80::2/64", "2001:db8:1::2/64"]),
    );

    let mut r3 = NeutralConfig::new();
    let mut r3_e1 = make_iface_dual("Ethernet1", &[], &["fe80::2/64", "2001:db8:2::2/64"]);
    // Block ICMPv6 ND (135) on r3[Ethernet1]!
    r3_e1.security_mut().ingress_ipv6_acl = Some("DROP_ND".into());
    let mut deny_nd = Ipv6AclLine::new(AclAction::Deny);
    deny_nd.sequence = Some(10);
    deny_nd.protocol = IpProtocol::Icmpv6;
    deny_nd.icmp_type = Some(135);
    r3.security_mut().ipv6_acls.insert_val(
        "DROP_ND",
        Ipv6AccessList {
            name: "DROP_ND".into(),
            lines: vec![deny_nd, permit_all_ipv6_acl_line(20)],
        },
    );
    r3.interfaces.insert("Ethernet1".into(), r3_e1);

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet1"),
            NodeInterface::new("r2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet2"),
            NodeInterface::new("r3", "Ethernet1"),
        );

    let snap = NetworkSnapshot::new()
        .with_device("r1", dev_with_ext(r1, &[], &[]))
        .with_device("r2", dev_with_ext(r2, &[], &[]))
        .with_device("r3", dev_with_ext(r3, &[], &[]))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    // Scoped link-local `fe80::2%Ethernet1` vs `fe80::2%Ethernet2` steers to r2 vs r3!
    let ll_flow = tcp_flow_ip(
        IpAddr::V6(v6_addr("fe80::1")),
        IpAddr::V6(v6_addr("fe80::2")),
        50000,
        22,
    );
    let tr_to_r2 = TracerouteEngine::new(&dp)
        .with_scoped_egress_interface("Ethernet1")
        .trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), ll_flow);
    assert_eq!(tr_to_r2[0].hops.last().unwrap().node, "r2");

    let tr_to_r3 = TracerouteEngine::new(&dp)
        .with_scoped_egress_interface("Ethernet2")
        .trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), ll_flow);
    assert_eq!(tr_to_r3[0].hops.last().unwrap().node, "r3");

    // ND check on r1 -> r3 catches DROP_ND!
    let g_flow = tcp_flow_ip(
        IpAddr::V6(v6_addr("2001:db8:2::1")),
        IpAddr::V6(v6_addr("2001:db8:2::2")),
        50000,
        443,
    );
    let tr_nd = TracerouteEngine::new(&dp)
        .with_check_ipv6_nd(true)
        .trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), g_flow);
    assert_eq!(tr_nd[0].disposition, FlowDisposition::NeighborUnreachable);
    assert!(tr_nd[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Ipv6NeighborDiscoveryChecked {
            permitted: false,
            blocking_acl: Some(a),
            ..
        } if a.contains("DROP_ND")
    )));

    // PMTUD check on r1 -> r3 catches DROP_PTB (`ipv6_pmtud_ok == Some(false)`)!
    let bidir_pmtud = TracerouteEngine::new(&dp)
        .with_check_ipv6_pmtud(true)
        .trace_bidirectional(&StartLocation::node_vrf("r1", DEFAULT_VRF), g_flow);
    assert_eq!(bidir_pmtud[0].ipv6_pmtud_ok, Some(false));

    // 2. Stateful NAT64 (`2001:db8:c::10 -> 64:ff9b::cb00:710a` => `198.51.100.1 -> 203.0.113.10`)!
    let mut cl = NeutralConfig::new();
    cl.interfaces.insert(
        "eth0".into(),
        make_iface_dual("eth0", &[], &["2001:db8:c::10/64"]),
    );
    cl.routing_mut().static_routes.push(static_ip_addr(
        DEFAULT_VRF,
        "64:ff9b::/96",
        "2001:db8:c::1".parse().unwrap(),
    ));

    let mut nat64_gw = NeutralConfig::new();
    nat64_gw.interfaces.insert(
        "eth_v6".into(),
        make_iface_dual("eth_v6", &[], &["2001:db8:c::1/64"]),
    );
    nat64_gw
        .interfaces
        .insert("eth_v4".into(), make_iface("eth_v4", &["198.51.100.1/24"]));
    nat64_gw.routing_mut().static_routes.push(static_ip_addr(
        DEFAULT_VRF,
        "203.0.113.0/24",
        "198.51.100.2".parse().unwrap(),
    ));
    nat64_gw.security_mut().nat_rules.push(NatRule {
        name: "NAT64_WKP".into(),
        kind: NatKind::DynamicPool,
        direction: NatDirection::Destination,
        vrf: None,
        interface: None,
        ip_protocol: None,
        match_prefix: Some(IpPrefix::V6(v6_pfx("64:ff9b::/96"))),
        match_acl: None,
        match_port: None,
        translated_prefix: Some(IpPrefix::V4(v4_pfx("198.51.100.1/32"))),
        translated_port: None,
        pool_name: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });

    let mut srv4 = NeutralConfig::new();
    srv4.interfaces
        .insert("eth0".into(), make_iface("eth0", &["198.51.100.2/24"]));
    srv4.interfaces
        .insert("lo0".into(), make_iface("lo0", &["203.0.113.10/32"]));
    srv4.routing_mut().static_routes.push(static_ip_addr(
        DEFAULT_VRF,
        "0.0.0.0/0",
        "198.51.100.1".parse().unwrap(),
    ));

    let snap_nat64 = NetworkSnapshot::new()
        .with_device("client6", dev_with_ext(cl, &[], &[]))
        .with_device("nat64_gw", dev_with_ext(nat64_gw, &[], &[]))
        .with_device("srv4", dev_with_ext(srv4, &[], &[]));
    let dp_nat64 = Dataplane::from_snapshot(&snap_nat64);
    let nat64_flow = tcp_flow_ip(
        IpAddr::V6(v6_addr("2001:db8:c::10")),
        IpAddr::V6(v6_addr("64:ff9b::cb00:710a")),
        51000,
        443,
    );
    let bidir_n64 = TracerouteEngine::new(&dp_nat64)
        .trace_bidirectional(&StartLocation::node_vrf("client6", DEFAULT_VRF), nat64_flow);
    assert_eq!(
        bidir_n64[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(
        bidir_n64[0]
            .forward_trace
            .hops
            .iter()
            .any(|h| h.steps.iter().any(|s| matches!(
                s,
                TraceHopStep::Nat64Translated { translated_dst, .. }
                    if *translated_dst == IpAddr::V4(v4_addr("203.0.113.10"))
            )))
    );
    assert_eq!(
        bidir_n64[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir_n64[0].reverse_traces[0].hops.last().unwrap().node,
        "client6"
    );
}

#[test]
fn stateful_ha_sync_vs_asymmetric_firewall_drop_l7_conditional_failure_overlay_and_cubes() {
    // Forward path: client -> fw1 -> server. Return path: server -> fw2 -> client!
    let build_asym_fw = |sync_ha_cluster: bool| {
        let mut client = NeutralConfig::new();
        client
            .interfaces
            .insert("eth1".into(), make_iface("eth1", &["10.1.1.2/30"]));
        client
            .interfaces
            .insert("eth2".into(), make_iface("eth2", &["10.1.2.2/30"]));
        client.routing_mut().static_routes.push(static_ip_addr(
            DEFAULT_VRF,
            "10.2.0.0/16",
            "10.1.1.1".parse().unwrap(),
        ));

        let mk_fw = |in_ip: &str, in_peer: &str, out_ip: &str, out_peer: &str| {
            let mut fw = NeutralConfig::new();
            fw.interfaces
                .insert("inside".into(), make_iface("inside", &[in_ip]));
            fw.interfaces
                .insert("outside".into(), make_iface("outside", &[out_ip]));
            let mut z_trust = SecurityZone::new("TRUST");
            z_trust.interfaces.insert("inside".into());
            fw.security_mut()
                .security_zones
                .insert("TRUST".into(), z_trust);
            let mut z_untrust = SecurityZone::new("UNTRUST");
            z_untrust.interfaces.insert("outside".into());
            fw.security_mut()
                .security_zones
                .insert("UNTRUST".into(), z_untrust);
            let mut rule = ZonePolicyRule::new("ALLOW_TEAMS", AclAction::Permit);
            rule.src_zones.insert("TRUST");
            rule.dst_zones.insert("UNTRUST");
            rule.stateful = true;
            rule.applications.insert("ms-teams");
            fw.security_mut().zone_policies.push(Arc::new(rule));
            for (pfx, nh) in [("10.1.0.0/16", in_peer), ("10.2.0.0/16", out_peer)] {
                fw.routing_mut().static_routes.push(static_ip_addr(
                    DEFAULT_VRF,
                    pfx,
                    nh.parse().unwrap(),
                ));
            }
            let ha: &[(&str, &str)] = if sync_ha_cluster {
                &[("ha_group", "FW-HA-1")]
            } else {
                &[]
            };
            dev_with_ext(fw, ha, &[])
        };

        let mut server = NeutralConfig::new();
        server
            .interfaces
            .insert("eth1".into(), make_iface("eth1", &["10.2.1.2/30"]));
        server
            .interfaces
            .insert("eth2".into(), make_iface("eth2", &["10.2.2.2/30"]));
        server.routing_mut().static_routes.push(static_ip_addr(
            DEFAULT_VRF,
            "10.1.0.0/16",
            "10.2.2.1".parse().unwrap(),
        ));

        let snap = NetworkSnapshot::new()
            .with_device("client", dev_with_ext(client, &[], &[]))
            .with_device(
                "fw1",
                mk_fw("10.1.1.1/30", "10.1.1.2", "10.2.1.1/30", "10.2.1.2"),
            )
            .with_device(
                "fw2",
                mk_fw("10.1.2.1/30", "10.1.2.2", "10.2.2.1/30", "10.2.2.2"),
            )
            .with_device("server", dev_with_ext(server, &[], &[]));
        Dataplane::from_snapshot(&snap)
    };

    let app_flow = tcp_flow_ip(
        "10.1.1.2".parse().unwrap(),
        "10.2.1.2".parse().unwrap(),
        52000,
        443,
    );

    // 1. Unsynced fw2 -> AsymmetricFirewallDrop + ConditionalL7Match (Optimistic)!
    let dp_unsynced = build_asym_fw(false);
    let res_unsynced = TracerouteEngine::new(&dp_unsynced)
        .with_l7_assumption_mode(L7AssumptionMode::Optimistic)
        .trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), app_flow);
    assert_eq!(
        res_unsynced[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(res_unsynced[0].asymmetric_return);
    assert_eq!(
        res_unsynced[0].return_session_status,
        ReturnSessionStatus::AsymmetricFirewallDrop
    );
    assert_eq!(
        res_unsynced[0].reverse_traces[0].disposition,
        FlowDisposition::AsymmetricFirewallDrop
    );
    assert!(
        res_unsynced[0]
            .conditional_predicates
            .iter()
            .any(|p| p.contains("ms-teams"))
    );

    // Conservative L7 mode denies unverified App-ID rule on forward pass!
    let res_cons = TracerouteEngine::new(&dp_unsynced)
        .with_l7_assumption_mode(L7AssumptionMode::Conservative)
        .trace(&StartLocation::node_vrf("client", DEFAULT_VRF), app_flow);
    assert_eq!(res_cons[0].disposition, FlowDisposition::DeniedOut);

    // 2. HA-synced fw1 + fw2 (`ha_group = FW-HA-1`) -> StatefulSessionPermitted!
    let dp_ha = build_asym_fw(true);
    let res_ha = TracerouteEngine::new(&dp_ha)
        .with_l7_assumption_mode(L7AssumptionMode::Optimistic)
        .trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), app_flow);
    assert_eq!(
        res_ha[0].return_session_status,
        ReturnSessionStatus::StatefulSessionPermitted
    );
    assert_eq!(
        res_ha[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );

    // 3. Failure overlay (`dp.with_failure_overlay`) severing fw1 -> forward trace becomes NeighborUnreachable / NoRoute!
    let fail_nodes = BTreeSet::from(["fw1".to_string()]);
    let empty_edges = BTreeSet::new();
    let dp_failed = dp_ha.with_failure_overlay(&fail_nodes, &empty_edges);
    let tr_failed = dp_failed.traceroute(&StartLocation::node_vrf("client", DEFAULT_VRF), app_flow);
    assert_ne!(tr_failed[0].disposition, FlowDisposition::Accepted);

    // 4. BDD Header-Cube Summarizer (`summarize_header_space`)!
    let mut arena = BddArena::new();
    let pfx_bdd = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, hs_v4("10.2.1.0/24")).unwrap();
    let tcp_bdd = HeaderSpace::encode_ip_protocol(&mut arena, 6).unwrap();
    let port_bdd =
        HeaderSpace::encode_dst_port_range(&mut arena, PortRange::new(443, 444).unwrap()).unwrap();
    let env_bdd = arena
        .and(pfx_bdd, tcp_bdd)
        .and_then(|b| arena.and(b, port_bdd))
        .unwrap();
    let cubes = summarize_header_space(&arena, env_bdd, 8);
    assert_eq!(cubes.len(), 1);
    assert_eq!(cubes[0].protocol, "TCP");
    assert_eq!(cubes[0].dst_ips, "10.2.1.0/24");
    assert_eq!(cubes[0].dst_ports, "443-444");

    let _ = (
        BTreeMap::<String, String>::new(),
        BgpIpv6UnicastConfig::default(),
        BgpIpv6Neighbor::new(v6_addr("2001:db8::1")),
        StaticRouteNextHop::Discard,
    );
}
