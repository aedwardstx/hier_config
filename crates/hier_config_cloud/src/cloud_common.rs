//! Shared cloud-lowering primitives used across AWS, Azure, and GCP modules.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, PortRange, StaticRoute,
    StaticRouteNextHop, TcpFlags,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

/// Parses a cloud protocol token (`"tcp"`, `"udp"`, `"icmp"`, `"6"`, `"-1"`, `"*"`, etc.).
pub(crate) fn parse_cloud_proto(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => IpProtocol::Tcp,
        "udp" | "17" => IpProtocol::Udp,
        "icmp" | "1" => IpProtocol::Icmp,
        "all" | "ip" | "-1" | "*" | "" => IpProtocol::Any,
        other => other
            .parse::<u8>()
            .map_or(IpProtocol::Any, IpProtocol::Number),
    }
}

/// Parses a single port (`"80"`) or inclusive range (`"8000-8080"`) into a [`PortRange`].
pub(crate) fn parse_port_range_token(raw: &str) -> Option<PortRange> {
    let trimmed = raw.trim();
    if let Some((a, b)) = trimmed.split_once('-') {
        let s = a.trim().parse::<u16>().ok()?;
        let e = b.trim().parse::<u16>().ok()?;
        PortRange::new(s, e).ok()
    } else {
        let p = trimmed.parse::<u16>().ok()?;
        PortRange::new(p, p).ok()
    }
}

/// Registers a [`NeutralConfig`] under `name` in `snapshot`.
pub(crate) fn register_cloud_device(
    snapshot: &mut NetworkSnapshot,
    name: impl Into<String>,
    model: NeutralConfig,
) {
    snapshot
        .devices_mut()
        .insert(name.into(), NeutralDeviceConfig::from_model(model));
}

/// Returns [`StaticRouteNextHop::Ip`] for an IPv4 address.
pub(crate) const fn nh_v4(ip: Ipv4Addr) -> StaticRouteNextHop {
    StaticRouteNextHop::Ip {
        address: IpAddr::V4(ip),
    }
}

/// Adds a `/31` point-to-point interface with IP `ip` to `model`.
pub(crate) fn add_p2p_iface(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr) {
    add_p2p_iface_with_plen(model, name, ip, 31);
}

/// Adds an interface with `ip/plen` to `model`.
pub(crate) fn add_p2p_iface_with_plen(
    model: &mut NeutralConfig,
    name: &str,
    ip: Ipv4Addr,
    plen: u8,
) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, plen) {
        iface.l3_mut().ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

/// Pushes a [`Layer1Edge`] connecting `(a_node, a_iface)` and `(b_node, b_iface)`.
pub(crate) fn push_l1_edge(
    extra_l1: &mut Vec<Layer1Edge>,
    a_node: impl Into<String>,
    a_iface: impl Into<String>,
    b_node: impl Into<String>,
    b_iface: impl Into<String>,
) {
    extra_l1.push(Layer1Edge::new(
        NodeInterface::new(a_node, a_iface),
        NodeInterface::new(b_node, b_iface),
    ));
}

/// Appends `extra_l1` edges onto `snapshot`'s Layer 1 topology (if non-empty).
pub(crate) fn flush_l1_edges(snapshot: &mut NetworkSnapshot, extra_l1: Vec<Layer1Edge>) {
    if !extra_l1.is_empty() {
        let mut l1 = snapshot
            .raw_layer1()
            .cloned()
            .unwrap_or_else(Layer1Topology::new);
        for edge in extra_l1 {
            l1.add_edge(edge);
        }
        *snapshot = std::mem::take(snapshot).with_layer1(l1);
    }
}

/// Builds a default-VRF IPv4 [`StaticRoute`] with the given next-hop.
pub(crate) fn static_route_v4(prefix: Ipv4Prefix, next_hop: StaticRouteNextHop) -> StaticRoute {
    StaticRoute::new(IpPrefix::V4(prefix), next_hop)
}

/// Builds a default-VRF IPv4 [`StaticRoute`] via `IpAddr::V4(nh)`.
pub(crate) fn static_route_v4_ip(prefix: Ipv4Prefix, nh: Ipv4Addr) -> StaticRoute {
    static_route_v4(
        prefix,
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(nh),
        },
    )
}

/// Builds a default-VRF IPv4 [`StaticRoute`] with explicit `admin_distance`.
pub(crate) fn static_route_v4_with_ad(
    prefix: Ipv4Prefix,
    next_hop: StaticRouteNextHop,
    admin_distance: Option<u8>,
) -> StaticRoute {
    let mut route = static_route_v4(prefix, next_hop);
    route.admin_distance = admin_distance;
    route
}

/// Pushes a default-VRF IPv4 static route into `model` if an identical `(vrf, prefix, next_hop)`
/// route is not already present.
pub(crate) fn push_unique_static_route(
    model: &mut NeutralConfig,
    prefix: Ipv4Prefix,
    next_hop: StaticRouteNextHop,
) {
    let ip_pfx = IpPrefix::V4(prefix);
    if model
        .routing
        .static_routes
        .iter()
        .any(|r| r.vrf == DEFAULT_VRF && r.prefix == ip_pfx && r.next_hop == next_hop)
    {
        return;
    }
    model
        .routing
        .static_routes
        .push(static_route_v4(prefix, next_hop));
}

/// Builds an [`AclLine`] with `action` and optional `sequence`.
pub(crate) const fn acl_any(action: AclAction, sequence: Option<u32>) -> AclLine {
    let mut line = AclLine::new(action);
    line.sequence = sequence;
    line
}

/// Builds a named [`AclLine`] with `action` and `sequence`.
pub(crate) fn acl_named(name: impl Into<String>, sequence: u32, action: AclAction) -> AclLine {
    let mut line = acl_any(action, Some(sequence));
    line.name = Some(name.into());
    line
}

/// Builds a TCP-flag [`AclLine`] with `action`, `sequence`, and `tcp_flags`.
pub(crate) const fn acl_tcp_flags(
    action: AclAction,
    sequence: u32,
    tcp_flags: TcpFlags,
) -> AclLine {
    let mut line = acl_any(action, Some(sequence));
    line.protocol = IpProtocol::Tcp;
    line.tcp_flags = Some(tcp_flags);
    line
}

/// Builds an [`AclLine`] from the common cloud-firewall 5-tuple fields.
pub(crate) fn acl_rule(
    name: Option<String>,
    sequence: Option<u32>,
    action: AclAction,
    protocol: IpProtocol,
    src_prefix: Option<Ipv4Prefix>,
    dst_prefix: Option<Ipv4Prefix>,
    dst_ports: Vec<PortRange>,
) -> AclLine {
    let mut line = acl_any(action, sequence);
    line.name = name;
    line.protocol = protocol;
    line.src_prefix = src_prefix;
    line.dst_prefix = dst_prefix;
    line.dst_ports = dst_ports;
    line
}

/// Inserts an [`IpAccessList`] with `name` and `lines` into `model.security_mut().ipv4_acls`.
pub(crate) fn insert_ipv4_acl(
    model: &mut NeutralConfig,
    name: impl Into<String>,
    lines: Vec<AclLine>,
) {
    let name = name.into();
    model
        .security_mut()
        .ipv4_acls
        .insert(name.clone(), IpAccessList { name, lines });
}

/// Adds `prefix` to `bgp.networks` if not already present.
pub(crate) fn add_bgp_network_unique(bgp: &mut BgpProcess, prefix: Ipv4Prefix) {
    let pfx = IpPrefix::V4(prefix);
    if !bgp.networks.contains(&pfx) {
        bgp.networks.push(pfx);
    }
}

/// Inserts a BGP neighbor into `model`'s default-VRF [`BgpProcess`] (creating the process
/// with `local_asn` and `router_id` if absent).
pub(crate) fn upsert_default_bgp_neighbor(
    model: &mut NeutralConfig,
    local_asn: u32,
    router_id: Ipv4Addr,
    peer_ip: Ipv4Addr,
    nbr: BgpNeighbor,
) {
    if let Some(existing) = model
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == DEFAULT_VRF)
    {
        existing.neighbors.insert(IpAddr::V4(peer_ip), nbr);
    } else {
        let mut bgp = BgpProcess::new(local_asn);
        bgp.router_id = Some(router_id);
        bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
        model.routing.bgp_processes.push(bgp);
    }
}

/// Appends items from `src` into `dst` that are not already contained in `dst`.
pub(crate) fn extend_unique<T: PartialEq>(dst: &mut Vec<T>, src: impl IntoIterator<Item = T>) {
    for item in src {
        if !dst.contains(&item) {
            dst.push(item);
        }
    }
}

/// Merges `src` into `dst`: if an element matching `same_key(existing, &item)` exists,
/// calls `merge_into(existing, item)`; otherwise pushes `item`.
pub(crate) fn merge_unique_by<T>(
    dst: &mut Vec<T>,
    src: impl IntoIterator<Item = T>,
    same_key: impl Fn(&T, &T) -> bool,
    mut merge_into: impl FnMut(&mut T, T),
) {
    for item in src {
        if let Some(existing) = dst.iter_mut().find(|e| same_key(e, &item)) {
            merge_into(existing, item);
        } else {
            dst.push(item);
        }
    }
}
