//! Shared cloud-lowering primitives used across AWS, Azure, and GCP modules.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::load_balancer::{
    LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule, PbrEntry, PbrPolicy};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, PortRange,
    StaticRoute, StaticRouteNextHop, TcpFlags,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};

/// Generates `parse_*_snapshot_json`, `load_*_json_into_snapshot`, and
/// `load_*_json_with_source_into_snapshot` for a cloud provider module.
macro_rules! define_cloud_json_loaders {
    (
        snapshot_ty = $snap:ty, parse_fn = $parse_fn:ident, load_fn = $load_fn:ident,
        load_with_source_fn = $load_src_fn:ident, lower_fn = $lower_fn:ident,
        format = $fmt:literal, default_path = $path:literal, label = $label:literal
    ) => {
        #[doc = concat!("Parses ", $label, " JSON document into a [`", stringify!($snap), "`].\n\n# Errors\nReturns [`serde_json::Error`] if the JSON is malformed.")]
        pub fn $parse_fn(json_str: &str) -> Result<$snap, serde_json::Error> {
            serde_json::from_str(json_str)
        }
        #[doc = concat!("Lowers ", $label, " JSON document directly into `snapshot` under `\"", $path, "\"`.\n\n# Errors\nReturns [`serde_json::Error`] if the JSON is malformed.")]
        pub fn $load_fn(snapshot: &mut NetworkSnapshot, json_str: &str) -> Result<(), serde_json::Error> {
            $load_src_fn(snapshot, $path, json_str)
        }
        #[doc = concat!("Lowers ", $label, " JSON document into `snapshot` and records a `\"", $fmt, "\"` parse status under `file_name`.\n\n# Errors\nReturns [`serde_json::Error`] if the JSON is malformed.")]
        pub fn $load_src_fn(snapshot: &mut NetworkSnapshot, file_name: &str, json_str: &str) -> Result<(), serde_json::Error> {
            crate::record_cloud_parse_result(snapshot, file_name, $fmt, $parse_fn(json_str), $lower_fn)
        }
    };
}
pub(crate) use define_cloud_json_loaders;

/// Declares serde cloud-model structs sharing `Debug, Clone, PartialEq, Eq, Serialize, Deserialize`
/// and a uniform `#[serde(rename_all = ...)]`, with `= default` shorthand for `#[serde(default)]`.
macro_rules! cloud_models {
    ($rename:literal; $(
        $(#[$smeta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                pub $field:ident : $ty:ty $(= $def:ident)?,
            )*
        }
    )*) => {
        $(
            $(#[$smeta])*
            #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
            #[serde(rename_all = $rename)]
            pub struct $name {
                $(
                    $(#[$fmeta])*
                    $(#[serde($def)])?
                    pub $field: $ty,
                )*
            }
        )*
    };
}
pub(crate) use cloud_models;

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
    let t = raw.trim();
    match t.split_once('-') {
        Some((a, b)) => PortRange::new(a.trim().parse().ok()?, b.trim().parse().ok()?).ok(),
        None => PortRange::new(t.parse().ok()?, t.parse().ok()?).ok(),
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

/// Registers every `(name, model)` entry in `models` into `snapshot`.
pub(crate) fn register_all_devices(
    snapshot: &mut NetworkSnapshot,
    models: BTreeMap<String, NeutralConfig>,
) {
    for (name, model) in models {
        register_cloud_device(snapshot, name, model);
    }
}

/// Returns the first usable host IPv4 address (`network + 1`) for `pfx`.
pub(crate) fn first_usable_ip(pfx: Ipv4Prefix) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(pfx.network()) + 1)
}

/// Returns `network` for `/31`–`/32` prefixes, or `network + 1` otherwise.
pub(crate) fn host_or_first_usable_ip(pfx: Ipv4Prefix) -> Ipv4Addr {
    if pfx.prefix_len() >= 31 {
        pfx.network()
    } else {
        first_usable_ip(pfx)
    }
}

/// Parses `"allow"` / `"permit"` / `"pass"` (case-insensitive) as `Permit`, else `Deny`.
pub(crate) fn parse_allow_action(raw: &str) -> AclAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "permit" | "pass" => AclAction::Permit,
        _ => AclAction::Deny,
    }
}

/// Inserts an interface with a single IPv4 prefix and returns a mutable reference to it.
pub(crate) fn add_iface_v4(
    model: &mut NeutralConfig,
    name: impl Into<String>,
    pfx: Ipv4Prefix,
) -> &mut NeutralInterface {
    let name = name.into();
    let mut iface = NeutralInterface::new(name.clone());
    iface.l3_mut().ipv4_addresses.push(pfx);
    model.interfaces.entry(name).insert_entry(iface).into_mut()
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

/// Pushes a default-VRF IPv4 [`StaticRoute`] into `model`.
pub(crate) fn push_route_v4(
    model: &mut NeutralConfig,
    prefix: Ipv4Prefix,
    next_hop: StaticRouteNextHop,
) {
    model
        .routing_mut()
        .static_routes
        .push(static_route_v4(prefix, next_hop));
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
    if !model
        .routing
        .static_routes
        .iter()
        .any(|r| r.vrf == DEFAULT_VRF && r.prefix == ip_pfx && r.next_hop == next_hop)
    {
        push_route_v4(model, prefix, next_hop);
    }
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

/// Appends `line` to `lines` with `sequence = Some(*seq)` and advances `*seq` by 10.
pub(crate) fn push_acl_seq(lines: &mut Vec<AclLine>, seq: &mut u32, mut line: AclLine) {
    line.sequence = Some(*seq);
    *seq = seq.saturating_add(10);
    lines.push(line);
}

/// Inserts an [`IpAccessList`] with `name` and `lines` into `model.security_mut().ipv4_acls`.
pub(crate) fn insert_ipv4_acl(
    model: &mut NeutralConfig,
    name: impl Into<String>,
    lines: Vec<AclLine>,
) {
    let name = name.into();
    insert_acl_list(model, IpAccessList { name, lines });
}

/// Inserts an [`IpAccessList`] into `model.security_mut().ipv4_acls`.
pub(crate) fn insert_acl_list(model: &mut NeutralConfig, acl: IpAccessList) {
    model.security_mut().ipv4_acls.insert(acl.name.clone(), acl);
}

/// Attaches `acl_name` to `iface_name`'s ingress (`!is_egress`) or egress (`is_egress`) slot.
pub(crate) fn set_iface_acl(
    model: &mut NeutralConfig,
    iface_name: &str,
    is_egress: bool,
    acl_name: String,
) {
    if let Some(iface) = model.interfaces.get_mut(iface_name) {
        let sec = iface.security_mut();
        if is_egress {
            sec.egress_ipv4_acl = Some(acl_name);
        } else {
            sec.ingress_ipv4_acl = Some(acl_name);
        }
    }
}

/// Inserts `acl` and attaches it as `ingress_ipv4_acl` on every interface of `model`.
pub(crate) fn insert_and_attach_all_ingress_acl(model: &mut NeutralConfig, acl: IpAccessList) {
    let acl_name = acl.name.clone();
    insert_acl_list(model, acl);
    for iface in model.interfaces.values_mut() {
        iface.security_mut().ingress_ipv4_acl = Some(acl_name.clone());
    }
}

/// Inserts a [`PbrPolicy`] into `model.overlays_mut().pbr_policies`.
pub(crate) fn insert_pbr_policy(
    model: &mut NeutralConfig,
    name: impl Into<String>,
    entries: Vec<PbrEntry>,
) {
    let name = name.into();
    model
        .overlays_mut()
        .pbr_policies
        .insert(name.clone(), PbrPolicy { name, entries });
}

/// Appends an IP-any [`AclLine`] with optional `src_prefix` and `dst_prefix`, advancing `seq`.
pub(crate) fn push_acl_prefixes(
    lines: &mut Vec<AclLine>,
    seq: &mut u32,
    action: AclAction,
    src_prefix: Option<Ipv4Prefix>,
    dst_prefix: Option<Ipv4Prefix>,
) {
    push_acl_seq(
        lines,
        seq,
        AclLine {
            src_prefix,
            dst_prefix,
            ..AclLine::new(action)
        },
    );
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
        .routing_mut()
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == DEFAULT_VRF)
    {
        existing.neighbors.insert(IpAddr::V4(peer_ip), nbr);
    } else {
        let mut bgp = BgpProcess::new(local_asn);
        bgp.router_id = Some(router_id);
        bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
        model.routing_mut().bgp_processes.push(bgp);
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

/// Creates a new [`NeutralConfig`] with `system.hostname` set to `hostname`.
pub(crate) fn new_cloud_router(hostname: impl Into<String>) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(hostname.into());
    model
}

/// Parses an optional IPv4 CIDR string, treating `"*"` and `"any"` as `None`.
pub(crate) fn parse_opt_v4_prefix(raw: &str) -> Option<Ipv4Prefix> {
    let trimmed = raw.trim();
    if trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        None
    } else {
        trimmed.parse::<Ipv4Prefix>().ok()
    }
}

/// Resolves a cloud load-balancer protocol token to an IP protocol number (default TCP `6`).
pub(crate) fn parse_lb_proto_num(raw: Option<&str>) -> u8 {
    raw.and_then(|p| parse_cloud_proto(p).to_number())
        .unwrap_or(6)
}

/// Parameters for building a vendor-neutral cloud load balancer pool + virtual server pair.
pub(crate) struct CloudLbSpec<'a> {
    pub name: &'a str,
    pub vip: Ipv4Addr,
    pub vip_port: Option<u16>,
    pub protocol: u8,
    pub backend_ips: &'a [String],
    pub backend_port: u16,
    pub health_monitor: &'a str,
    pub snat: SnatMode,
    pub deny_self_hairpin: bool,
}

/// Builds a `(LoadBalancerPool, VirtualServer)` pair from `spec`.
pub(crate) fn build_cloud_lb_pair(spec: &CloudLbSpec<'_>) -> (LoadBalancerPool, VirtualServer) {
    let pool_name = format!("{}-pool", spec.name);
    let members: Vec<PoolMember> = spec
        .backend_ips
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .map(|ip| PoolMember {
            address: IpAddr::V4(ip),
            port: spec.backend_port,
            weight: 1,
            enabled: true,
            track_id: None,
        })
        .collect();
    let pool = LoadBalancerPool {
        name: pool_name.clone(),
        algorithm: LbAlgorithm::RoundRobin,
        members,
        health_monitor: Some(spec.health_monitor.to_string()),
    };
    let vs = VirtualServer {
        name: spec.name.to_string(),
        vrf: DEFAULT_VRF.to_string(),
        vip: IpAddr::V4(spec.vip),
        vip_port: spec.vip_port,
        protocol: Some(spec.protocol),
        pool_name,
        snat: spec.snat,
        enabled: true,
        source_filter_acl: None,
        deny_self_hairpin: spec.deny_self_hairpin,
        snat_pool_ips: Vec::new(),
    };
    (pool, vs)
}

/// Inserts a `(LoadBalancerPool, VirtualServer)` pair into `model.services_mut()`.
pub(crate) fn insert_lb_pair(model: &mut NeutralConfig, pool: LoadBalancerPool, vs: VirtualServer) {
    model
        .services_mut()
        .lb_pools
        .insert(pool.name.clone(), pool);
    model
        .services_mut()
        .virtual_servers
        .insert(vs.name.clone(), vs);
}

/// Parses an IPv4 address string into a `/32` host [`Ipv4Prefix`].
pub(crate) fn parse_v4_host_prefix(raw: &str) -> Option<Ipv4Prefix> {
    raw.parse::<Ipv4Addr>()
        .ok()
        .and_then(|ip| Ipv4Prefix::new(ip, 32).ok())
}

/// Connects two routers via symmetric `/31` interfaces named after each other and records the L1 edge.
pub(crate) fn link_p2p_devices(
    a_model: &mut NeutralConfig,
    (a_name, a_ip): (&str, Ipv4Addr),
    b_model: &mut NeutralConfig,
    (b_name, b_ip): (&str, Ipv4Addr),
    extra_l1: &mut Vec<Layer1Edge>,
) {
    add_p2p_iface(a_model, b_name, a_ip);
    add_p2p_iface(b_model, a_name, b_ip);
    push_l1_edge(extra_l1, a_name, b_name, b_name, a_name);
}

/// Creates a `/31` peering link between VPC/VNet routers `a` and `b` in `models`.
pub(crate) fn link_peered_vpcs(
    models: &mut BTreeMap<String, NeutralConfig>,
    a: &str,
    b: &str,
    ip_a: Ipv4Addr,
    ip_b: Ipv4Addr,
    peering_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
) {
    let iface_a = format!("peer-{b}");
    let iface_b = format!("peer-{a}");
    if let Some(m_a) = models.get_mut(a) {
        add_p2p_iface(m_a, &iface_a, ip_a);
    }
    if let Some(m_b) = models.get_mut(b) {
        add_p2p_iface(m_b, &iface_b, ip_b);
    }
    peering_next_hop.insert((a.to_string(), b.to_string()), ip_b);
    peering_next_hop.insert((b.to_string(), a.to_string()), ip_a);
    push_l1_edge(extra_l1, a, iface_a, b, iface_b);
}

/// Returns `preferred - 1` if `gw_asn == preferred`, otherwise `preferred`.
pub(crate) const fn fallback_internal_asn(gw_asn: u32, preferred: u32) -> u32 {
    if gw_asn == preferred {
        preferred - 1
    } else {
        preferred
    }
}

/// Wires an internal eBGP handoff between a cloud gateway's [`BgpProcess`] and its VPC/VNet router.
pub(crate) fn link_internal_bgp_handoff(
    gw_bgp: &mut BgpProcess,
    gw_asn: u32,
    vpc: &mut NeutralConfig,
    vpc_asn: u32,
    vpc_ip: Ipv4Addr,
    gw_ip: Ipv4Addr,
) {
    gw_bgp
        .neighbors
        .insert(IpAddr::V4(vpc_ip), bgp_neighbor(vpc_ip, vpc_asn, true));
    upsert_default_bgp_neighbor(
        vpc,
        vpc_asn,
        vpc_ip,
        gw_ip,
        bgp_neighbor(gw_ip, gw_asn, false),
    );
}

/// Deduplicates, links, and exchanges direct prefixes for a `(a, b)` VPC/VNet peering pair.
/// Returns `true` if both endpoints existed and were distinct.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_vpc_peering_pair(
    models: &mut BTreeMap<String, NeutralConfig>,
    prefixes: &BTreeMap<String, Vec<Ipv4Prefix>>,
    a: &str,
    b: &str,
    created_pairs: &mut BTreeSet<(String, String)>,
    peering_next_hop: &mut BTreeMap<(String, String), Ipv4Addr>,
    extra_l1: &mut Vec<Layer1Edge>,
    alloc_p2p: impl FnOnce() -> (Ipv4Addr, Ipv4Addr),
) -> bool {
    if a.is_empty() || b.is_empty() || a == b || !models.contains_key(a) || !models.contains_key(b)
    {
        return false;
    }
    let pair_key = if a < b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    };
    if created_pairs.insert(pair_key) {
        let (ip_a, ip_b) = alloc_p2p();
        link_peered_vpcs(models, a, b, ip_a, ip_b, peering_next_hop, extra_l1);
    }
    exchange_peering_prefixes(models, prefixes, peering_next_hop, a, b);
    exchange_peering_prefixes(models, prefixes, peering_next_hop, b, a);
    true
}

/// Installs unique static routes on `local` for every prefix in `remote` via their peering next-hop.
pub(crate) fn exchange_peering_prefixes(
    models: &mut BTreeMap<String, NeutralConfig>,
    prefixes: &BTreeMap<String, Vec<Ipv4Prefix>>,
    peering_next_hop: &BTreeMap<(String, String), Ipv4Addr>,
    local: &str,
    remote: &str,
) {
    if let Some(&nh) = peering_next_hop.get(&(local.to_string(), remote.to_string()))
        && let Some(remote_pfxs) = prefixes.get(remote)
        && let Some(local_m) = models.get_mut(local)
    {
        for &pfx in remote_pfxs {
            push_unique_static_route(local_m, pfx, nh_v4(nh));
        }
    }
}

/// Creates a [`HostEndpoint`] with optional ACLs, adds it to `snapshot`, and pushes its L1 edge.
pub(crate) fn attach_host_endpoint(
    snapshot: &mut NetworkSnapshot,
    extra_l1: &mut Vec<Layer1Edge>,
    (host_id, iface_name): (&str, &str),
    (ip, plen, gw_ip): (Ipv4Addr, u8, Ipv4Addr),
    (peer_node, peer_iface): (&str, &str),
    acls: Option<(Option<IpAccessList>, Option<IpAccessList>)>,
) -> bool {
    let Ok(host_pfx) = Ipv4Prefix::new(ip, plen) else {
        return false;
    };
    let mut host = HostEndpoint::new(host_id, iface_name).with_ipv4(host_pfx);
    host.gateway_ipv4 = Some(gw_ip);
    if let Some((in_acl, out_acl)) = acls {
        host.ingress_ipv4_acl = in_acl;
        host.egress_ipv4_acl = out_acl;
    }
    *snapshot = std::mem::take(snapshot).with_host(host);
    push_l1_edge(extra_l1, host_id, iface_name, peer_node, peer_iface);
    true
}

/// Pushes a default-VRF `0.0.0.0/0` IPv4 static route into `model`.
pub(crate) fn push_default_route_v4(model: &mut NeutralConfig, next_hop: StaticRouteNextHop) {
    if let Ok(default_pfx) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) {
        model
            .routing_mut()
            .static_routes
            .push(static_route_v4(default_pfx, next_hop));
    }
}

/// Builds a [`BgpNeighbor`] for IPv4 `ip` with `remote_as` and `next_hop_self`.
pub(crate) const fn bgp_neighbor(ip: Ipv4Addr, remote_as: u32, next_hop_self: bool) -> BgpNeighbor {
    let mut nbr = BgpNeighbor::new(IpAddr::V4(ip));
    nbr.remote_as = Some(remote_as);
    nbr.next_hop_self = next_hop_self;
    nbr
}

/// Parameters for wiring an eBGP peering interface, neighbor, and optional L1 edge.
pub(crate) struct EbgpPeerSpec<'a> {
    pub device_name: &'a str,
    pub iface_name: &'a str,
    pub local_ip: &'a str,
    pub remote_ip: &'a str,
    pub peer_asn: u32,
    pub plen: u8,
    pub next_hop_self: bool,
    pub remote_device: Option<&'a str>,
    pub remote_interface: Option<&'a str>,
}

/// Adds an eBGP peering interface + neighbor + optional L1 edge on `model` / `bgp`.
/// Returns `Some((local_ip, remote_ip))` if both IP strings parsed cleanly.
pub(crate) fn add_ebgp_peer_iface(
    model: &mut NeutralConfig,
    bgp: &mut BgpProcess,
    spec: &EbgpPeerSpec<'_>,
    extra_l1: &mut Vec<Layer1Edge>,
    configure_nbr: impl FnOnce(&mut BgpNeighbor),
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let local_ip = spec.local_ip.parse::<Ipv4Addr>().ok()?;
    let remote_ip = spec.remote_ip.parse::<Ipv4Addr>().ok()?;
    if bgp.router_id.is_none() {
        bgp.router_id = Some(local_ip);
    }
    add_p2p_iface_with_plen(model, spec.iface_name, local_ip, spec.plen);
    let mut nbr = bgp_neighbor(remote_ip, spec.peer_asn, spec.next_hop_self);
    configure_nbr(&mut nbr);
    bgp.neighbors.insert(IpAddr::V4(remote_ip), nbr);
    if let (Some(rem_dev), Some(rem_if)) = (spec.remote_device, spec.remote_interface) {
        push_l1_edge(extra_l1, spec.device_name, spec.iface_name, rem_dev, rem_if);
    }
    Some((local_ip, remote_ip))
}

fn nat_rule(
    name: String,
    direction: NatDirection,
    kind: NatKind,
    match_pfx: Option<Ipv4Prefix>,
    translated_pfx: Ipv4Prefix,
    interface: Option<String>,
    overload: bool,
) -> NatRule {
    NatRule {
        name,
        direction,
        kind,
        match_acl: None,
        match_prefix: match_pfx.map(IpPrefix::V4),
        translated_prefix: Some(IpPrefix::V4(translated_pfx)),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface,
        vrf: None,
        overload,
        match_route_map: None,
        reversible: false,
    }
}

/// Builds a static 1:1 [`NatRule`].
pub(crate) fn static_nat_rule(
    name: String,
    direction: NatDirection,
    match_pfx: Ipv4Prefix,
    translated_pfx: Ipv4Prefix,
) -> NatRule {
    nat_rule(
        name,
        direction,
        NatKind::Static,
        Some(match_pfx),
        translated_pfx,
        None,
        false,
    )
}

/// Builds a dynamic SNAT overload [`NatRule`].
pub(crate) fn snat_overload_rule(
    name: String,
    match_pfx: Option<Ipv4Prefix>,
    translated_pfx: Ipv4Prefix,
    interface: Option<String>,
) -> NatRule {
    nat_rule(
        name,
        NatDirection::Source,
        NatKind::DynamicPool,
        match_pfx,
        translated_pfx,
        interface,
        true,
    )
}

/// Inserts a [`NeutralVrf`] named `name` into `model.vrfs`.
pub(crate) fn insert_vrf(model: &mut NeutralConfig, name: &str) {
    model.vrfs.insert(
        name.to_string(),
        NeutralVrf {
            name: name.to_string(),
            ..Default::default()
        },
    );
}
