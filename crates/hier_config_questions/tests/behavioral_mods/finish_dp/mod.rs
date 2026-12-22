//! Finishing sprint vendor-neutral behavioral tests recovering uncovered lines
//! in `hier_config_dataplane`: `rib.rs`, `evpn.rs`, `multicast/trace.rs`,
//! `convergence.rs`, `traceroute.rs`, and `control_plane.rs`.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::field_reassign_with_default,
    clippy::needless_update,
    clippy::assert_is_empty,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FailureMask, FlowDisposition, StartLocation, TracerouteEngine,
};
use hier_config_forwarding::multicast::trace_multicast;
use hier_config_forwarding::{FirewallSessionTable, MulticastDisposition, MulticastPhase};
use hier_config_ir::vrf_leak::{OspfAdvancedConfig, OspfVirtualLink};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, BierEncap, BierSubDomainConfig, BierUnderlay,
    BitStringLength, CbacInspectGroup, DEFAULT_VRF, EigrpNetwork, EigrpProcess,
    InterfaceMulticastConfig, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix,
    IsisInterfaceConfig, IsisNetAddress, IsisProcess, LabelBlock, LdpConfig, LoadBalancerPool,
    MplsMulticastConfig, MulticastGroupJoin, MvpnVrfConfig, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfArea, OspfNetwork, OspfProcess,
    OverlayTeConfig, PimMode, PmsiTunnelSpec, PoolMember, PortRange, PrefixList, PrefixListEntry,
    RipProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, SdWanOverlayConfig,
    SecurityZone, SrPrefixSid, StaticRoute, StaticRouteNextHop, StaticRpEntry, TunnelConfig,
    TunnelMode, VirtualServer, VrfConfig, VrfMulticastConfig, VxlanVniConfig, ZonePolicyRule,
};
use hier_config_route_arena::set_test_parallel_threshold;
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

fn v4p(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid ipv4 prefix")
}

fn v6p(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid ipv6 prefix")
}

fn ipp(s: &str) -> IpPrefix {
    s.parse().expect("valid ip prefix")
}

fn make_iface(
    name: &str,
    ipv4: Option<&str>,
    ipv6: Option<&str>,
    vrf: Option<&str>,
) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    if let Some(ip) = ipv4 {
        iface = iface.with_ipv4_address(v4p(ip));
    }
    if let Some(ip6) = ipv6 {
        iface = iface.with_ipv6_address(v6p(ip6));
    }
    if let Some(v) = vrf {
        iface = iface.with_vrf(v);
    }
    iface
}

fn make_vrf_static(prefix: &str, next_hop: StaticRouteNextHop, vrf: &str) -> StaticRoute {
    let mut sr = StaticRoute::new(ipp(prefix), next_hop);
    sr.vrf = vrf.to_string();
    sr
}

fn tcp_v4(src: &str, dst: &str, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src.parse().expect("v4")),
        dst_ip: IpAddr::V4(dst.parse().expect("v4")),
        ip_protocol: 6,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn deny_dst_v4_acl(name: &str, deny_dst: &str) -> IpAccessList {
    let mut deny_line = AclLine::new(AclAction::Deny);
    deny_line.dst_prefix = Some(v4p(deny_dst));
    IpAccessList {
        name: name.to_string(),
        lines: vec![deny_line, AclLine::new(AclAction::Permit)],
    }
}

mod pass2_to_pass3;
mod pass4_and_wave5;
mod wave1_to_wave3;
