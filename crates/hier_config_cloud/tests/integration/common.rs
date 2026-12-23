#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_dataplane::{
    Dataplane, FlowDisposition, StartLocation, SymbolicReachabilityEngine, TracerouteEngine,
};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface,
};
use hier_config_symbolic::{
    BddArena, BddId, Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, PortRange as HsPortRange,
    TcpFlags, TcpFlagsMatch,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

pub(crate) const fn ip4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

pub(crate) fn p4(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4")
}

const fn make_flow(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    icmp_type: u8,
    flags: u8,
) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(flags),
    }
}

pub(crate) const fn tcp(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    make_flow(src, dst, 6, 50_000, dst_port, 0, 0)
}

pub(crate) const fn tcp_ports(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    make_flow(src, dst, 6, src_port, dst_port, 0, 0)
}

pub(crate) const fn tcp_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    make_flow(src, dst, 6, src_port, dst_port, 0, TcpFlags::SYN)
}

pub(crate) const fn tcp_with_flags(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Flow {
    make_flow(src, dst, 6, src_port, dst_port, 0, flags)
}

pub(crate) const fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    make_flow(src, dst, 17, src_port, dst_port, 0, 0)
}

pub(crate) const fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    make_flow(src, dst, 1, 0, 0, 8, 0)
}

pub(crate) const fn ip_proto_flow(src: Ipv4Addr, dst: Ipv4Addr, proto: u8) -> Flow {
    make_flow(src, dst, proto, 0, 0, 0, 0)
}

pub(crate) fn aws_dataplane(json: &str) -> (NetworkSnapshot, Dataplane) {
    let mut snap = NetworkSnapshot::new();
    load_aws_json_into_snapshot(&mut snap, json).expect("load aws");
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

pub(crate) fn azure_dataplane(json: &str) -> (NetworkSnapshot, Dataplane) {
    let mut snap = NetworkSnapshot::new();
    load_azure_json_into_snapshot(&mut snap, json).expect("load azure");
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

pub(crate) fn gcp_dataplane(json: &str) -> (NetworkSnapshot, Dataplane) {
    let mut snap = NetworkSnapshot::new();
    load_gcp_json_into_snapshot(&mut snap, json).expect("load gcp");
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

pub(crate) fn trace_disp(engine: &TracerouteEngine<'_>, node: &str, flow: Flow) -> FlowDisposition {
    engine.trace(&StartLocation::node_vrf(node, "default"), flow)[0].disposition
}

pub(crate) fn assert_tcp_cases(
    engine: &TracerouteEngine<'_>,
    cases: &[(&str, &str, &str, u16, FlowDisposition)],
) {
    for &(node, src, dst, port, expected) in cases {
        assert_eq!(
            trace_disp(engine, node, tcp(p4(src), p4(dst), port)),
            expected,
            "{node}: {src} -> {dst}:{port}"
        );
    }
}

pub(crate) fn assert_flow_cases(
    engine: &TracerouteEngine<'_>,
    cases: &[(&str, Flow, FlowDisposition)],
) {
    for &(node, flow, expected) in cases {
        assert_eq!(trace_disp(engine, node, flow), expected, "{node}: {flow:?}");
    }
}

pub(crate) fn sym_tcp_reachability(
    dp: &Dataplane,
    arena: &mut BddArena,
    node: &str,
    src: Option<Ipv4Addr>,
    dst: Ipv4Addr,
    dst_port: Option<u16>,
    syn_only: bool,
) -> std::collections::BTreeMap<FlowDisposition, BddId> {
    let mut q =
        HeaderSpace::encode_dst_ipv4_prefix(arena, HsIpv4Prefix::new(dst, 32).expect("dst prefix"))
            .expect("dst bdd");
    let proto = HeaderSpace::encode_ip_protocol(arena, 6).expect("proto bdd");
    q = arena.and(q, proto).expect("and");
    if let Some(s) = src {
        let sb = HeaderSpace::encode_src_ipv4_prefix(
            arena,
            HsIpv4Prefix::new(s, 32).expect("src prefix"),
        )
        .expect("src bdd");
        q = arena.and(q, sb).expect("and");
    }
    if let Some(port) = dst_port {
        let pb = HeaderSpace::encode_dst_port_range(arena, HsPortRange::single(port)).expect("p");
        q = arena.and(q, pb).expect("and");
    }
    if syn_only {
        let fb = HeaderSpace::encode_tcp_flags(
            arena,
            TcpFlagsMatch::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN),
        )
        .expect("flags bdd");
        q = arena.and(q, fb).expect("and");
    }
    SymbolicReachabilityEngine::new(dp)
        .reachability(arena, &StartLocation::node_vrf(node, "default"), q)
        .expect("symbolic reachability")
        .dispositions()
        .clone()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_onprem_bgp_router(
    name: &str,
    asn: u32,
    wan_iface: &str,
    wan_ip: Ipv4Addr,
    wan_plen: u8,
    peer_ip: Ipv4Addr,
    peer_asn: u32,
    lan_ip: Ipv4Addr,
    lan_plen: u8,
) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name.to_string());

    let mut wan = NeutralInterface::new(wan_iface);
    wan.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(wan_ip, wan_plen).expect("valid wan prefix"));
    cfg.interfaces.insert(wan_iface.to_string(), wan);

    let mut lan = NeutralInterface::new("Loopback0");
    let lan_pfx = Ipv4Prefix::new(lan_ip, lan_plen).expect("valid lan prefix");
    lan.l3_mut().ipv4_addresses.push(lan_pfx);
    cfg.interfaces.insert("Loopback0".to_string(), lan);

    let mut bgp = BgpProcess::new(asn);
    bgp.router_id = Some(lan_ip);
    bgp.networks.push(IpPrefix::V4(
        Ipv4Prefix::new(lan_pfx.network(), lan_plen).expect("valid network prefix"),
    ));
    let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
    nbr.remote_as = Some(peer_asn);
    bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
    cfg.routing_mut().bgp_processes.push(bgp);

    NeutralDeviceConfig::from_model(cfg)
}

pub(crate) fn has_rib_route(dp: &Dataplane, node: &str, vrf: &str, prefix: &str) -> bool {
    let pfx: IpPrefix = prefix.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(pfx))
        .is_some_and(|routes| !routes.is_empty())
}

pub(crate) fn assert_tcp_with_hops(
    engine: &TracerouteEngine<'_>,
    node: &str,
    src: &str,
    dst: &str,
    port: u16,
    expected: FlowDisposition,
    required_hops: &[&str],
) {
    let traces = engine.trace(
        &StartLocation::node_vrf(node, "default"),
        tcp(p4(src), p4(dst), port),
    );
    assert_eq!(traces[0].disposition, expected);
    let hops: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    for &hop in required_hops {
        assert!(
            hops.contains(&hop),
            "expected trace from {node} to traverse {hop}, got hops: {hops:?}"
        );
    }
}

pub(crate) type TcpHopCase<'a> = (
    &'a str,
    &'a str,
    &'a str,
    u16,
    FlowDisposition,
    &'a [&'a str],
);

pub(crate) fn assert_tcp_hop_cases(engine: &TracerouteEngine<'_>, cases: &[TcpHopCase<'_>]) {
    for &(node, src, dst, port, expected, required_hops) in cases {
        assert_tcp_with_hops(engine, node, src, dst, port, expected, required_hops);
    }
}

pub(crate) fn onprem_bgp_host_snapshot(
    router: (&str, u32),
    p2p_cidr: &str,
    peer: (&str, u32),
    lan_gw_cidr: &str,
    host: (&str, &str),
) -> NetworkSnapshot {
    let p2p_pfx: Ipv4Prefix = p2p_cidr.parse().expect("p2p");
    let lan_pfx: Ipv4Prefix = lan_gw_cidr.parse().expect("lan");
    let mut onprem = NeutralConfig::new();
    onprem.system.hostname = Some(router.0.to_string());
    for (ifname, pfx) in [
        ("GigabitEthernet0/0", p2p_pfx),
        ("GigabitEthernet0/1", lan_pfx),
    ] {
        let mut iface = NeutralInterface::new(ifname);
        iface.l3_mut().ipv4_addresses.push(pfx);
        onprem.interfaces.insert(iface.name.to_string(), iface);
    }
    let mut bgp = BgpProcess::new(router.1);
    bgp.router_id = Some(p2p_pfx.addr());
    bgp.networks.push(IpPrefix::V4(lan_pfx.canonical()));
    let peer_ip = IpAddr::V4(p4(peer.0));
    let mut nbr = BgpNeighbor::new(peer_ip);
    nbr.remote_as = Some(peer.1);
    bgp.neighbors.insert(peer_ip, nbr);
    onprem.routing_mut().bgp_processes.push(bgp);

    let mut ep = HostEndpoint::new(host.0, "eth0").with_ipv4(host.1.parse().expect("host"));
    ep.gateway_ipv4 = Some(lan_pfx.addr());

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new(host.0, "eth0"),
        NodeInterface::new(router.0, "GigabitEthernet0/1"),
    ));

    NetworkSnapshot::new()
        .with_device(router.0, NeutralDeviceConfig::from_model(onprem))
        .with_host(ep)
        .with_layer1(l1)
}

pub(crate) fn assert_bidir_accepted(
    engine: &TracerouteEngine<'_>,
    node: &str,
    flow: Flow,
    expected_fwd: FlowDisposition,
    msg: &str,
) -> Vec<hier_config_dataplane::BidirectionalTraceResult> {
    let bidir = engine.trace_bidirectional(&StartLocation::node_vrf(node, "default"), flow);
    assert_eq!(
        bidir[0].forward_trace.disposition, expected_fwd,
        "{msg}: {bidir:?}"
    );
    assert!(
        bidir[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "{msg} reverse return must be Accepted: {bidir:?}"
    );
    bidir
}

pub(crate) fn assert_all_disp(
    engine: &TracerouteEngine<'_>,
    loc: &StartLocation,
    flows: &[Flow],
    expected: FlowDisposition,
) {
    for &flow in flows {
        let traces = engine.trace(loc, flow);
        assert!(
            traces.iter().all(|t| t.disposition == expected),
            "expected {expected:?} at {loc:?} for {flow:?}, got {traces:?}"
        );
    }
}

pub(crate) fn onprem_cloud_dataplane(
    router: (&str, u32),
    p2p_cidr: &str,
    peer: (&str, u32),
    lan_gw_cidr: &str,
    host: (&str, &str),
    load: fn(&mut NetworkSnapshot, &str) -> Result<(), serde_json::Error>,
    json: &str,
) -> (NetworkSnapshot, Dataplane) {
    let mut snap = onprem_bgp_host_snapshot(router, p2p_cidr, peer, lan_gw_cidr, host);
    load(&mut snap, json).expect("load cloud json");
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}
