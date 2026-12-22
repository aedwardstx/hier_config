//! Vendor-neutral behavioral test suite covering Traceroute, Trace Extensions,
//! NAT/PBR, Firewall, ACL, Linux TC, NFV/SD-WAN, Load Balancer, Multicast,
//! MPLS, and `SRv6` in `hier_config_dataplane`.

#![allow(
    clippy::assert_is_empty,
    clippy::cognitive_complexity,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::trace_extensions::{
    check_packet_mtu, collect_mpls_bypassed_acl_steps, device_is_stateful_firewall,
    effective_link_mtu, eval_concrete_nat64, extract_unverified_l7_predicates,
    firewall_nodes_share_state, resolve_firewall_ha_group, tunnel_encap_overhead_bytes,
    verify_ipv6_nd_on_link, verify_ipv6_pmtud_return,
};
use hier_config_dataplane::{
    ConcreteLbDecision, Dataplane, FailureMask, LinuxPolicyDecision, PacketMeta, SlaEvaluator,
    StartLocation, TraceHopStep, TracerouteEngine, apply_symbolic_inline_nfv_chain,
    classify_tc_qos, eval_concrete_inline_nfv_chain, eval_concrete_lb, eval_linux_mangle,
    eval_linux_policy_rules, eval_tc_filters, healthy_pool_members, ordered_virtual_servers,
    partition_symbolic_lb, resolve_snat_ip,
};
use hier_config_forwarding::{FirewallSessionTable, L7FlowContext};
use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, CbacInspectGroup, DEFAULT_VRF,
    FabricRedundancyMode, InterfaceFilterContext, IpAccessList, IpProtocol, Ipv4Prefix,
    Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, LinkSlaMetrics, LinuxMangleRule, LinuxPolicyRule,
    LinuxRuleAction, LoadBalancerPool, MlagDomain, NatDirection, NatKind, NatPool, NatRule,
    NetworkObjectGroup, NeutralConfig, NeutralDeviceConfig, NeutralInterface, PoolMember,
    PortRange, SdWanOverlayConfig, SdWanPathPolicy, SdWanSlaClass, SecurityZone,
    ServiceObjectEntry, ServiceObjectGroup, SharedStrSet, SnatMode, StaticRoute,
    StaticRouteNextHop, TcAction, TcClass, TcDirection, TcFilter, TcMatch, TcQdisc, TcQdiscKind,
    TunnelConfig, TunnelMode, VirtualServer, ZonePolicyRule,
};
use hier_config_route_arena::{FibAction, set_test_parallel_threshold};
use hier_config_symbolic::{BddArena, BddId, Flow, HeaderSpace, TcpFlags};
use hier_config_symbolic::{
    acl::compile_acl_to_bdds_for_interface, acl::compile_acl_to_bdds_with_config,
    acl::compile_acl_to_bdds_with_config_for_interface,
    acl::compile_ipv6_acl_to_bdds_for_interface,
    acl::compile_ipv6_acl_to_bdds_with_config_for_interface, acl::encode_ipv6_acl_line,
    acl::filter_line_reachability_with_config, acl::ipv6_filter_line_reachability_with_config,
    acl::test_filter_on_interface, acl::test_filter_with_config,
    acl::test_ipv6_filter_on_interface, acl::test_ipv6_filter_with_config,
};
use hier_config_topology::{
    HostEndpoint, InlineNfvHop, IsdbServiceEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot,
    NodeInterface, RuntimeResolutions,
};

fn tcp_v4_flow(src: &str, dst: &str, sport: u16, dport: u16) -> Flow {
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

fn tcp_v6_flow(src: &str, dst: &str, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V6(src.parse().expect("v6")),
        dst_ip: IpAddr::V6(dst.parse().expect("v6")),
        ip_protocol: 6,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn str_set(items: &[&str]) -> SharedStrSet {
    items.iter().map(|s| (*s).to_string()).collect()
}

mod core_clusters;
mod mcast_mpls_round2;
mod round3_wave5;
