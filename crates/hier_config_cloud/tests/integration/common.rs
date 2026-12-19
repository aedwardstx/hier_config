#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

pub(crate) const fn ip4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

pub(crate) const fn tcp(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    tcp_ports(src, dst, 50_000, dst_port)
}

pub(crate) const fn tcp_ports(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

pub(crate) const fn tcp_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    tcp_with_flags(src, dst, src_port, dst_port, TcpFlags::SYN)
}

pub(crate) const fn tcp_with_flags(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(flags),
    }
}

pub(crate) const fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 17,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

pub(crate) const fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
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

pub(crate) const fn ip_proto_flow(src: Ipv4Addr, dst: Ipv4Addr, proto: u8) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: proto,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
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
    cases: &[(&str, Ipv4Addr, Ipv4Addr, u16, FlowDisposition, &str)],
) {
    for &(node, src, dst, port, expected, msg) in cases {
        assert_eq!(
            trace_disp(engine, node, tcp(src, dst, port)),
            expected,
            "{msg}"
        );
    }
}

pub(crate) fn assert_flow_cases(
    engine: &TracerouteEngine<'_>,
    cases: &[(&str, Flow, FlowDisposition, &str)],
) {
    for &(node, flow, expected, msg) in cases {
        assert_eq!(trace_disp(engine, node, flow), expected, "{msg}");
    }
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
    cfg.routing.bgp_processes.push(bgp);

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
    src: Ipv4Addr,
    dst: Ipv4Addr,
    port: u16,
    expected: FlowDisposition,
    required_hops: &[&str],
) {
    let traces = engine.trace(
        &StartLocation::node_vrf(node, "default"),
        tcp(src, dst, port),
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn onprem_bgp_host_snapshot(
    router_name: &str,
    local_asn: u32,
    p2p_cidr: &str,
    router_id: Ipv4Addr,
    peer_ip: Ipv4Addr,
    peer_asn: u32,
    lan_gw_cidr: &str,
    lan_net_cidr: &str,
    host_name: &str,
    host_cidr: &str,
    host_gw: Ipv4Addr,
) -> NetworkSnapshot {
    let mut onprem = NeutralConfig::new();
    onprem.system.hostname = Some(router_name.to_string());
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.l3_mut()
        .ipv4_addresses
        .push(p2p_cidr.parse().expect("p2p"));
    onprem.interfaces.insert(gi0.name.clone(), gi0);
    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.l3_mut()
        .ipv4_addresses
        .push(lan_gw_cidr.parse().expect("lan"));
    onprem.interfaces.insert(gi1.name.clone(), gi1);

    let mut bgp = BgpProcess::new(local_asn);
    bgp.router_id = Some(router_id);
    bgp.networks
        .push(IpPrefix::V4(lan_net_cidr.parse().expect("net")));
    let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
    nbr.remote_as = Some(peer_asn);
    bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
    onprem.routing.bgp_processes.push(bgp);

    let mut host = HostEndpoint::new(host_name, "eth0").with_ipv4(host_cidr.parse().expect("host"));
    host.gateway_ipv4 = Some(host_gw);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new(host_name, "eth0"),
        NodeInterface::new(router_name, "GigabitEthernet0/1"),
    ));

    NetworkSnapshot::new()
        .with_device(router_name, NeutralDeviceConfig::from_model(onprem))
        .with_host(host)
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
