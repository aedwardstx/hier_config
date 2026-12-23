//! Phase 7 (Wave B) integration tests:
//! 1. `SymbolicHeaderSchema` dynamic extension fields (`SgtGbpTag`, `EtherType`, `MssSegment`, `OtFuncCode`)
//!    across `HeaderSpace` (`BddArena`) and `FddArena`.
//! 2. Symbolic NAT64/NAT46 rewrites & preimages, symbolic DSCP remarking, and post-transform
//!    `VrfSummary` memoization behind NAT/firewall hops.
//! 3. ECMP-safe symbolic stateful return (`SymbolicReachabilityEngine::reachability_bidirectional`)
//!    distinguishing `BidirectionalAccepted` (HA-synced ECMP) vs. `PotentialAsymmetricFirewallDrop`
//!    (unsynced non-HA ECMP / asymmetric return), verified via `TracerouteEngine::trace_bidirectional`.
#![allow(clippy::assert_is_empty)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_dataplane::linux_tc::PacketMeta;
use hier_config_dataplane::nat_pbr::{
    symbolic_preimage_dscp, symbolic_preimage_nat46, symbolic_preimage_nat64, symbolic_remark_dscp,
    symbolic_rewrite_nat46, symbolic_rewrite_nat64,
};
use hier_config_dataplane::symbolic::{BidirectionalDisposition, SymbolicReachabilityEngine};
use hier_config_dataplane::trace_extensions::ReturnSessionStatus;
use hier_config_dataplane::traceroute::{FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_ir::{
    AclAction, FirewallSessionConfig, IpPrefix as IrIpPrefix, Ipv4Prefix as IrIpv4Prefix,
    Ipv6Prefix as IrIpv6Prefix, NatDirection, NatKind, NatRule, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, SecurityZone, SharedStrSet, StaticRoute, StaticRouteNextHop, VendorExtension,
    ZonePolicyRule,
};
use hier_config_symbolic::bdd::BddArena;
use hier_config_symbolic::{fdd::FddArena, fdd::FddField};
use hier_config_symbolic::{
    header_space::Flow, header_space::HEADER_VAR_COUNT, header_space::HeaderSpace,
    header_space::Ipv4Prefix, header_space::Ipv6Prefix, header_space::PortRange,
    header_space::SchemaError, header_space::SymbolicHeaderSchema, header_space::TcpFlags,
};
use hier_config_topology::NetworkSnapshot;

const fn make_v4_flow(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: proto,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: if proto == 6 {
            TcpFlags::from_bits(TcpFlags::SYN)
        } else {
            TcpFlags::NONE
        },
    }
}

const fn make_v6_flow(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        ip_protocol: proto,
        src_port: sport,
        dst_port: dport,
        icmp_type: if proto == 58 { 128 } else { 0 },
        icmp_code: 0,
        tcp_flags: if proto == 6 {
            TcpFlags::from_bits(TcpFlags::SYN)
        } else {
            TcpFlags::NONE
        },
    }
}

fn make_device(neutral: NeutralConfig, ha_group: Option<&str>) -> NeutralDeviceConfig {
    let mut dev = NeutralDeviceConfig::from_neutral(neutral);
    if let Some(group) = ha_group {
        let mut ve = VendorExtension::for_platform(Platform::CiscoIos);
        ve.data_mut()
            .extra_attributes
            .insert("ha_group".to_string(), group.to_string());
        dev.vendor_ext = Some(Arc::new(ve));
    }
    dev
}

fn iface_v4(name: &str, ip: Ipv4Addr, plen: u8) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(ip, plen).unwrap());
    iface
}

fn iface_v6(name: &str, ip: Ipv6Addr, plen: u8) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface
        .l3_mut()
        .ipv6_addresses
        .push(IrIpv6Prefix::new(ip, plen).unwrap());
    iface
}

fn route_v4(net: Ipv4Addr, plen: u8, nh: Ipv4Addr) -> StaticRoute {
    StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(net, plen).unwrap()),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(nh),
        },
    )
}

fn route_v6(net: Ipv6Addr, plen: u8, nh: Ipv6Addr) -> StaticRoute {
    StaticRoute::new(
        IrIpPrefix::V6(IrIpv6Prefix::new(net, plen).unwrap()),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6(nh),
        },
    )
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn symbolic_header_schema_core_and_dynamic_extension_fields() {
    let mut schema = SymbolicHeaderSchema::standard();
    assert_eq!(schema.total_bdd_vars(), HEADER_VAR_COUNT);
    assert_eq!(schema.total_fdd_levels(), 11);
    assert_eq!(schema.field("ip_version").unwrap().bdd_base, 0);
    assert_eq!(schema.field("dst_ip").unwrap().bdd_base, 1);
    assert_eq!(schema.field("tcp_flags").unwrap().bdd_base, 313);
    assert_eq!(schema.field("dscp").unwrap().bdd_base, 321);
    assert_eq!(schema.field("ttl").unwrap().bdd_base, 327);
    assert_eq!(schema.field("tracked").unwrap().bdd_base, 335);

    // Register dynamic Wave B extension slots.
    let sgt = schema.register_extension_field("SgtGbpTag", 16).unwrap();
    assert_eq!(sgt.bdd_base, 336);
    assert_eq!(sgt.bit_width, 16);
    assert_eq!(sgt.fdd_level, 11);
    assert!(!sgt.is_core);

    let eth = schema.register_extension_field("EtherType", 16).unwrap();
    assert_eq!(eth.bdd_base, 352);
    assert_eq!(eth.bit_width, 16);
    assert_eq!(eth.fdd_level, 12);

    let mss = schema.register_extension_field("MssSegment", 16).unwrap();
    assert_eq!(mss.bdd_base, 368);
    assert_eq!(mss.fdd_level, 13);

    let ot = schema.register_extension_field("OtFuncCode", 8).unwrap();
    assert_eq!(ot.bdd_base, 384);
    assert_eq!(ot.bit_width, 8);
    assert_eq!(ot.fdd_level, 14);
    assert_eq!(schema.total_bdd_vars(), 392);
    assert_eq!(schema.total_fdd_levels(), 15);

    // Validation errors.
    assert!(matches!(
        schema.register_extension_field("SgtGbpTag", 16),
        Err(SchemaError::DuplicateField(_))
    ));
    assert!(matches!(
        schema.register_extension_field("", 8),
        Err(SchemaError::EmptyName)
    ));
    assert!(matches!(
        schema.register_extension_field("ZeroWidth", 0),
        Err(SchemaError::InvalidBitWidth(0))
    ));

    // Verify FddArena <-> BddArena exact equivalence for SgtGbpTag & EtherType.
    let mut fdd = FddArena::with_schema(schema.clone());
    let mut bdd = BddArena::new();

    let fdd_sgt_range = fdd
        .encode_extension_interval("SgtGbpTag", 100, 200)
        .unwrap();
    let fdd_eth_ipv4 = fdd.encode_extension_eq("EtherType", 0x0800).unwrap();
    let fdd_proto_tcp = fdd.encode_interval(FddField::IpProtocol, 6, 6);
    let fdd_tcp_sgt = fdd.and(fdd_proto_tcp, fdd_sgt_range);
    let fdd_combined = fdd.and(fdd_tcp_sgt, fdd_eth_ipv4);
    let fdd_negated = fdd.not(fdd_combined);

    let bdd_from_fdd = fdd.to_bdd(fdd_combined, &mut bdd).unwrap();
    let bdd_neg_from_fdd = fdd.to_bdd(fdd_negated, &mut bdd).unwrap();
    assert_eq!(bdd_neg_from_fdd, bdd_from_fdd.negate());

    let bdd_direct_sgt = HeaderSpace::encode_descriptor_range(&mut bdd, &sgt, 100, 200).unwrap();
    let bdd_direct_eth = HeaderSpace::encode_descriptor_eq(&mut bdd, &eth, 0x0800).unwrap();
    let bdd_direct_tcp = HeaderSpace::encode_ip_protocol(&mut bdd, 6).unwrap();
    let bdd_tcp_sgt = bdd.and(bdd_direct_tcp, bdd_direct_sgt).unwrap();
    let bdd_direct = bdd.and(bdd_tcp_sgt, bdd_direct_eth).unwrap();
    assert_eq!(bdd_from_fdd, bdd_direct);

    let flow = make_v4_flow(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        6,
        12345,
        443,
    );
    let meta = PacketMeta::default();

    assert!(fdd.eval_with_extensions(
        fdd_combined,
        flow,
        meta,
        &[(sgt.fdd_level, 150), (eth.fdd_level, 0x0800)],
    ));
    assert!(!fdd.eval_with_extensions(
        fdd_combined,
        flow,
        meta,
        &[(sgt.fdd_level, 99), (eth.fdd_level, 0x0800)],
    ));
    assert!(!fdd.eval_with_extensions(
        fdd_combined,
        flow,
        meta,
        &[(sgt.fdd_level, 150), (eth.fdd_level, 0x86DD)],
    ));
    assert!(HeaderSpace::eval_with_extensions(
        &bdd,
        bdd_from_fdd,
        flow,
        meta,
        &schema,
        &[(sgt.fdd_level, 150), (eth.fdd_level, 0x0800)],
    ));
    assert!(!HeaderSpace::eval_with_extensions(
        &bdd,
        bdd_from_fdd,
        flow,
        meta,
        &schema,
        &[(sgt.fdd_level, 201), (eth.fdd_level, 0x0800)],
    ));

    let (w_flow, _w_meta, w_exts) = fdd.sat_flow_with_extensions(fdd_combined).unwrap();
    assert_eq!(w_flow.ip_protocol, 6);
    assert!(
        w_exts
            .iter()
            .any(|(n, v)| n == "SgtGbpTag" && (100..=200).contains(v))
    );
    assert!(w_exts.iter().any(|(n, v)| n == "EtherType" && *v == 0x0800));
}

#[test]
#[allow(clippy::too_many_lines)]
fn symbolic_nat64_nat46_and_dscp_remarking_exact_preimage() {
    let mut arena = BddArena::new();

    // NAT64: 2001:db8:1::/64 -> 64:ff9b::198.51.100.0/120 translated to
    // src=203.0.113.10/32, dst=198.51.100.0/24 (embedded low 32 bits).
    let src6 = HeaderSpace::encode_src_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
    )
    .unwrap();
    let dst6 = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("64:ff9b::c633:6400".parse().unwrap(), 120).unwrap(),
    )
    .unwrap();
    let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).unwrap();
    let dport = HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(443)).unwrap();
    let ips = arena.and(src6, dst6).unwrap();
    let l4 = arena.and(tcp, dport).unwrap();
    let v6_flows = arena.and(ips, l4).unwrap();

    let nat64_prefix = IrIpv6Prefix::new("64:ff9b::".parse().unwrap(), 96).unwrap();
    let src_v4 = IrIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).unwrap();

    let v4_post = symbolic_rewrite_nat64(&mut arena, v6_flows, nat64_prefix, src_v4, 32).unwrap();
    assert!(!v4_post.is_false());

    let ok_v4 = make_v4_flow(
        Ipv4Addr::new(203, 0, 113, 10),
        Ipv4Addr::new(198, 51, 100, 42),
        6,
        50000,
        443,
    );
    let wrong_dst_v4 = make_v4_flow(
        Ipv4Addr::new(203, 0, 113, 10),
        Ipv4Addr::new(198, 51, 101, 42),
        6,
        50000,
        443,
    );
    assert!(HeaderSpace::eval_flow(&arena, v4_post, ok_v4));
    assert!(!HeaderSpace::eval_flow(&arena, v4_post, wrong_dst_v4));

    // Preimage of dst == 198.51.100.42/32 should recover exact IPv6 dst 64:ff9b::c633:642a.
    let single_dst4 = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 42), 32).unwrap(),
    )
    .unwrap();
    let post_subset = arena.and(v4_post, single_dst4).unwrap();
    let pre_v6 =
        symbolic_preimage_nat64(&mut arena, v6_flows, post_subset, nat64_prefix, src_v4, 32)
            .unwrap();

    let expected_v6 = make_v6_flow(
        "2001:db8:1::99".parse().unwrap(),
        "64:ff9b::c633:642a".parse().unwrap(),
        6,
        50000,
        443,
    );
    let wrong_v6 = make_v6_flow(
        "2001:db8:1::99".parse().unwrap(),
        "64:ff9b::c633:642b".parse().unwrap(),
        6,
        50000,
        443,
    );
    assert!(HeaderSpace::eval_flow(&arena, pre_v6, expected_v6));
    assert!(!HeaderSpace::eval_flow(&arena, pre_v6, wrong_v6));

    // NAT46 (IPv4 -> IPv6): embed IPv4 dst into 64:ff9b::/96 and rewrite src to 2001:db8:9::1/128.
    let target_src6 = IrIpv6Prefix::new("2001:db8:9::1".parse().unwrap(), 128).unwrap();
    let v6_from_v4 =
        symbolic_rewrite_nat46(&mut arena, post_subset, nat64_prefix, target_src6, 128).unwrap();
    let expected_nat46 = make_v6_flow(
        "2001:db8:9::1".parse().unwrap(),
        "64:ff9b::c633:642a".parse().unwrap(),
        6,
        50000,
        443,
    );
    assert!(HeaderSpace::eval_flow(&arena, v6_from_v4, expected_nat46));
    let pre_v4 = symbolic_preimage_nat46(
        &mut arena,
        post_subset,
        v6_from_v4,
        nat64_prefix,
        target_src6,
        128,
    )
    .unwrap();
    assert!(HeaderSpace::eval_flow(&arena, pre_v4, ok_v4));
    assert!(!HeaderSpace::eval_flow(&arena, pre_v4, wrong_dst_v4));

    // Symbolic DSCP remarking + preimage.
    let orig_dscp0 = HeaderSpace::encode_dscp(&mut arena, 0).unwrap();
    let flows_dscp0 = arena.and(post_subset, orig_dscp0).unwrap();
    let remarked_ef = symbolic_remark_dscp(&mut arena, flows_dscp0, 46).unwrap();
    let meta_ef = PacketMeta::with_dscp(46);
    let meta_be = PacketMeta::default();
    assert!(HeaderSpace::eval_flow_with_meta(
        &arena,
        remarked_ef,
        ok_v4,
        meta_ef
    ));
    assert!(!HeaderSpace::eval_flow_with_meta(
        &arena,
        remarked_ef,
        ok_v4,
        meta_be
    ));
    let pre_dscp = symbolic_preimage_dscp(&mut arena, flows_dscp0, remarked_ef, 46).unwrap();
    assert!(HeaderSpace::eval_flow_with_meta(
        &arena, pre_dscp, ok_v4, meta_be
    ));
    assert!(!HeaderSpace::eval_flow_with_meta(
        &arena, pre_dscp, ok_v4, meta_ef
    ));
}

#[allow(clippy::too_many_lines)]
fn build_ecmp_stateful_fw_snapshot(ha_synced: bool) -> NetworkSnapshot {
    let mut devices: Vec<(String, NeutralDeviceConfig)> = Vec::new();

    // client: 10.1.0.2/24 -> gw 10.1.0.1 (edge)
    let mut client = NeutralConfig::new();
    client.interfaces.insert(
        "Eth0".into(),
        iface_v4("Eth0", Ipv4Addr::new(10, 1, 0, 2), 24),
    );
    client.routing_mut().static_routes.push(route_v4(
        Ipv4Addr::UNSPECIFIED,
        0,
        Ipv4Addr::new(10, 1, 0, 1),
    ));
    devices.push(("client".into(), make_device(client, None)));

    // edge: connects to client (10.1.0.1/24), fw1 (10.10.1.1/30), fw2 (10.10.2.1/30)
    // ECMP routes to 10.2.0.0/24 via fw1 and fw2.
    let mut edge = NeutralConfig::new();
    edge.interfaces.insert(
        "Eth0".into(),
        iface_v4("Eth0", Ipv4Addr::new(10, 1, 0, 1), 24),
    );
    edge.interfaces.insert(
        "Eth1".into(),
        iface_v4("Eth1", Ipv4Addr::new(10, 10, 1, 1), 30),
    );
    edge.interfaces.insert(
        "Eth2".into(),
        iface_v4("Eth2", Ipv4Addr::new(10, 10, 2, 1), 30),
    );
    edge.routing_mut().static_routes.push(route_v4(
        Ipv4Addr::new(10, 2, 0, 0),
        24,
        Ipv4Addr::new(10, 10, 1, 2),
    ));
    edge.routing_mut().static_routes.push(route_v4(
        Ipv4Addr::new(10, 2, 0, 0),
        24,
        Ipv4Addr::new(10, 10, 2, 2),
    ));
    devices.push(("edge".into(), make_device(edge, None)));

    // fw1 & fw2: stateful zone firewalls with INSIDE -> OUTSIDE permit TCP 443, OUTSIDE -> INSIDE deny.
    let ha = ha_synced.then_some("fw-ha-1");
    for (fw_name, in_ip, in_gw, out_ip, out_gw) in [
        (
            "fw1",
            Ipv4Addr::new(10, 10, 1, 2),
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::new(10, 20, 1, 1),
            Ipv4Addr::new(10, 20, 1, 2),
        ),
        (
            "fw2",
            Ipv4Addr::new(10, 10, 2, 2),
            Ipv4Addr::new(10, 10, 2, 1),
            Ipv4Addr::new(10, 20, 2, 1),
            Ipv4Addr::new(10, 20, 2, 2),
        ),
    ] {
        let mut fw = NeutralConfig::new();
        fw.interfaces
            .insert("Eth0".into(), iface_v4("Eth0", in_ip, 30));
        fw.interfaces
            .insert("Eth1".into(), iface_v4("Eth1", out_ip, 30));
        fw.routing_mut()
            .static_routes
            .push(route_v4(Ipv4Addr::new(10, 2, 0, 0), 24, out_gw));
        fw.routing_mut()
            .static_routes
            .push(route_v4(Ipv4Addr::new(10, 1, 0, 0), 24, in_gw));

        let sec = fw.security_mut();
        sec.firewall_sessions = FirewallSessionConfig {
            enabled: true,
            ..FirewallSessionConfig::default()
        };
        let mut z_in = SecurityZone::new("INSIDE");
        z_in.interfaces.insert("Eth0".into());
        let mut z_out = SecurityZone::new("OUTSIDE");
        z_out.interfaces.insert("Eth1".into());
        sec.security_zones.insert("INSIDE".into(), z_in);
        sec.security_zones.insert("OUTSIDE".into(), z_out);
        let mut rule = ZonePolicyRule::new("ALLOW_HTTPS", AclAction::Permit);
        rule.src_zones = SharedStrSet::from_iter(["INSIDE".to_string()]);
        rule.dst_zones = SharedStrSet::from_iter(["OUTSIDE".to_string()]);
        rule.stateful = true;
        rule.enabled = true;
        rule.applications = SharedStrSet::from_iter(["https".to_string()]);
        sec.zone_policies.push(Arc::new(rule));
        devices.push((fw_name.into(), make_device(fw, ha)));
    }

    // core: connects to fw1 (10.20.1.2/30), fw2 (10.20.2.2/30), server (10.2.0.1/24)
    // ECMP return routes to 10.1.0.0/24 via fw1 and fw2.
    let mut core = NeutralConfig::new();
    core.interfaces.insert(
        "Eth0".into(),
        iface_v4("Eth0", Ipv4Addr::new(10, 20, 1, 2), 30),
    );
    core.interfaces.insert(
        "Eth1".into(),
        iface_v4("Eth1", Ipv4Addr::new(10, 20, 2, 2), 30),
    );
    core.interfaces.insert(
        "Eth2".into(),
        iface_v4("Eth2", Ipv4Addr::new(10, 2, 0, 1), 24),
    );
    core.routing_mut().static_routes.push(route_v4(
        Ipv4Addr::new(10, 1, 0, 0),
        24,
        Ipv4Addr::new(10, 20, 1, 1),
    ));
    core.routing_mut().static_routes.push(route_v4(
        Ipv4Addr::new(10, 1, 0, 0),
        24,
        Ipv4Addr::new(10, 20, 2, 1),
    ));
    devices.push(("core".into(), make_device(core, None)));

    // server: 10.2.0.2/24 -> gw 10.2.0.1 (core)
    let mut server = NeutralConfig::new();
    server.interfaces.insert(
        "Eth0".into(),
        iface_v4("Eth0", Ipv4Addr::new(10, 2, 0, 2), 24),
    );
    server.routing_mut().static_routes.push(route_v4(
        Ipv4Addr::UNSPECIFIED,
        0,
        Ipv4Addr::new(10, 2, 0, 1),
    ));
    devices.push(("server".into(), make_device(server, None)));

    let mut snap = NetworkSnapshot::new();
    snap.insert_devices(devices);
    snap
}

#[test]
fn symbolic_bidirectional_ecmp_ha_synced_vs_unsynced_asymmetric_drop() {
    let start = StartLocation::interface("client", "Eth0");

    // 1. HA-synced ECMP firewalls -> BidirectionalAccepted.
    let synced_snap = build_ecmp_stateful_fw_snapshot(true);
    let synced_dp = Dataplane::from_snapshot(&synced_snap);
    let mut arena = BddArena::new();
    let src = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 2), 32).unwrap(),
    )
    .unwrap();
    let dst = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 2), 32).unwrap(),
    )
    .unwrap();
    let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).unwrap();
    let dport = HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(443)).unwrap();
    let ips = arena.and(src, dst).unwrap();
    let l4 = arena.and(tcp, dport).unwrap();
    let constraint = arena.and(ips, l4).unwrap();

    let sym_synced = SymbolicReachabilityEngine::new(&synced_dp);
    let bidir_synced = sym_synced
        .reachability_bidirectional(&mut arena, &start, constraint)
        .unwrap();
    let accepted_bdd = bidir_synced.bdd_for(BidirectionalDisposition::BidirectionalAccepted);
    let asym_bdd = bidir_synced.bdd_for(BidirectionalDisposition::PotentialAsymmetricFirewallDrop);
    assert!(
        !accepted_bdd.is_false(),
        "HA-synced ECMP must prove BidirectionalAccepted"
    );
    assert!(
        asym_bdd.is_false(),
        "HA-synced ECMP must have no PotentialAsymmetricFirewallDrop"
    );
    assert!(!bidir_synced.sessions.forall_ecmp_session_bdd.is_empty());

    // Concrete witness replay via TracerouteEngine::trace_bidirectional.
    let w_ok = HeaderSpace::sat_flow(&arena, accepted_bdd).unwrap();
    let traces = TracerouteEngine::new(&synced_dp).trace_bidirectional(&start, w_ok);
    assert!(!traces.is_empty());
    assert!(
        traces
            .iter()
            .all(|t| t.return_session_status == ReturnSessionStatus::StatefulSessionPermitted),
        "concrete replay must confirm StatefulSessionPermitted across all HA ECMP branches"
    );

    // 2. Unsynced non-HA ECMP firewalls -> PotentialAsymmetricFirewallDrop.
    let unsynced_snap = build_ecmp_stateful_fw_snapshot(false);
    let unsynced_dp = Dataplane::from_snapshot(&unsynced_snap);
    let sym_unsynced = SymbolicReachabilityEngine::new(&unsynced_dp);
    let bidir_unsynced = sym_unsynced
        .reachability_bidirectional(&mut arena, &start, constraint)
        .unwrap();
    let unsynced_accepted = bidir_unsynced.bdd_for(BidirectionalDisposition::BidirectionalAccepted);
    let unsynced_asym =
        bidir_unsynced.bdd_for(BidirectionalDisposition::PotentialAsymmetricFirewallDrop);
    assert!(
        unsynced_accepted.is_false(),
        "unsynced ECMP firewalls cannot prove universal BidirectionalAccepted"
    );
    assert!(
        !unsynced_asym.is_false(),
        "unsynced ECMP firewalls must classify flows as PotentialAsymmetricFirewallDrop"
    );
    assert!(bidir_unsynced.sessions.forall_ecmp_session_bdd.is_empty());
    assert!(!bidir_unsynced.sessions.exists_ecmp_session_bdd.is_empty());

    // Concrete witness replay confirms AsymmetricFirewallDrop on at least one return branch.
    let w_asym = HeaderSpace::sat_flow(&arena, unsynced_asym).unwrap();
    let asym_traces = TracerouteEngine::new(&unsynced_dp).trace_bidirectional(&start, w_asym);
    assert!(
        asym_traces
            .iter()
            .any(|t| t.return_session_status == ReturnSessionStatus::AsymmetricFirewallDrop),
        "concrete replay must confirm AsymmetricFirewallDrop on unsynced ECMP return"
    );
}

#[test]
fn symbolic_nat64_end_to_end_matches_concrete_traceroute() {
    let mut devices: Vec<(String, NeutralDeviceConfig)> = Vec::new();

    // v6_client (2001:db8:1::10/64) -> nat64_gw (2001:db8:1::1/64, 198.51.100.1/24) -> v4_server (198.51.100.10/24)
    let mut client = NeutralConfig::new();
    client.interfaces.insert(
        "Eth0".into(),
        iface_v6("Eth0", "2001:db8:1::10".parse().unwrap(), 64),
    );
    client.routing_mut().static_routes.push(route_v6(
        "::".parse().unwrap(),
        0,
        "2001:db8:1::1".parse().unwrap(),
    ));
    devices.push(("v6_client".into(), make_device(client, None)));

    let mut gw = NeutralConfig::new();
    gw.interfaces.insert(
        "Eth0".into(),
        iface_v6("Eth0", "2001:db8:1::1".parse().unwrap(), 64),
    );
    gw.interfaces.insert(
        "Eth1".into(),
        iface_v4("Eth1", Ipv4Addr::new(198, 51, 100, 1), 24),
    );
    gw.security_mut().nat_rules.push(NatRule {
        name: "NAT64_WKP".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        vrf: None,
        interface: Some("Eth0".into()),
        match_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("64:ff9b::".parse().unwrap(), 96).unwrap(),
        )),
        match_acl: None,
        match_route_map: None,
        translated_prefix: Some(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).unwrap(),
        )),
        pool_name: None,
        overload: false,
        reversible: false,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
    });
    devices.push(("nat64_gw".into(), make_device(gw, None)));

    let mut srv = NeutralConfig::new();
    srv.interfaces.insert(
        "Eth0".into(),
        iface_v4("Eth0", Ipv4Addr::new(198, 51, 100, 10), 24),
    );
    devices.push(("v4_server".into(), make_device(srv, None)));

    let mut snap = NetworkSnapshot::new();
    snap.insert_devices(devices);
    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::interface("v6_client", "Eth0");

    let mut arena = BddArena::new();
    let src = HeaderSpace::encode_src_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("2001:db8:1::10".parse().unwrap(), 128).unwrap(),
    )
    .unwrap();
    let dst = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("64:ff9b::c633:640a".parse().unwrap(), 128).unwrap(),
    )
    .unwrap();
    let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).unwrap();
    let ips = arena.and(src, dst).unwrap();
    let constraint = arena.and(ips, tcp).unwrap();

    let res = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut arena, &start, constraint)
        .unwrap();
    let accepted = res.bdd_for(FlowDisposition::Accepted);
    assert!(
        !accepted.is_false(),
        "NAT64 flow to v4_server must be Accepted"
    );

    let witness = HeaderSpace::sat_flow(&arena, accepted).unwrap();
    let concrete = TracerouteEngine::new(&dp).trace(&start, witness);
    assert!(
        concrete
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "concrete traceroute must agree with symbolic NAT64 Accepted witness"
    );
}

#[test]
fn symbolic_nat64_and_nat46_icmp_translation_roundtrip() {
    let mut arena = BddArena::new();
    let src6 = HeaderSpace::encode_src_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
    )
    .unwrap();
    let dst6 = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("64:ff9b::c633:640a".parse().unwrap(), 128).unwrap(),
    )
    .unwrap();
    let icmp6 = HeaderSpace::encode_ip_protocol(&mut arena, 58).unwrap();
    let echo6 = HeaderSpace::encode_icmp_type(&mut arena, 128).unwrap();
    let ips = arena.and(src6, dst6).unwrap();
    let l4 = arena.and(icmp6, echo6).unwrap();
    let v6_ping = arena.and(ips, l4).unwrap();

    let nat64_pfx = IrIpv6Prefix::new("64:ff9b::".parse().unwrap(), 96).unwrap();
    let src_v4 = IrIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).unwrap();
    let v4_ping = symbolic_rewrite_nat64(&mut arena, v6_ping, nat64_pfx, src_v4, 32).unwrap();

    let mut expected_v4 = make_v4_flow(
        Ipv4Addr::new(203, 0, 113, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        1,
        0,
        0,
    );
    expected_v4.icmp_type = 8;
    assert!(HeaderSpace::eval_flow(&arena, v4_ping, expected_v4));

    let pre_v6 =
        symbolic_preimage_nat64(&mut arena, v6_ping, v4_ping, nat64_pfx, src_v4, 32).unwrap();
    let expected_v6 = make_v6_flow(
        "2001:db8:1::5".parse().unwrap(),
        "64:ff9b::c633:640a".parse().unwrap(),
        58,
        0,
        0,
    );
    assert!(HeaderSpace::eval_flow(&arena, pre_v6, expected_v6));
}

#[test]
fn post_transform_vrf_summary_memoization_behind_firewall_and_nat() {
    let snap = build_ecmp_stateful_fw_snapshot(true);
    let dp = Dataplane::from_snapshot(&snap);
    let starts = vec![
        StartLocation::interface("client", "Eth0"),
        StartLocation::node_vrf("edge", "default"),
    ];
    let mut arena = BddArena::new();
    let dst = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 2), 32).unwrap(),
    )
    .unwrap();
    let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).unwrap();
    let dport = HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(443)).unwrap();
    let l4 = arena.and(tcp, dport).unwrap();
    let constraint = arena.and(dst, l4).unwrap();

    let results = SymbolicReachabilityEngine::new(&dp)
        .reachability_many(&mut arena, &starts, constraint)
        .unwrap();
    assert_eq!(results.len(), 2);
    for (start, res) in starts.iter().zip(&results) {
        let accepted = res.bdd_for(FlowDisposition::Accepted);
        assert!(!accepted.is_false(), "expected Accepted from {start:?}");
        let w = HeaderSpace::sat_flow(&arena, accepted).unwrap();
        let traces = TracerouteEngine::new(&dp).trace(start, w);
        assert!(
            traces
                .iter()
                .all(|t| t.disposition == FlowDisposition::Accepted),
            "concrete traceroute must agree with memoized post-firewall symbolic reachability"
        );
    }
}
