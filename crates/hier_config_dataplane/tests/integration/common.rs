//! Shared test helpers for `hier_config_dataplane` integration tests.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Mutex;

/// Serializes the heaviest scale-memory tests so their transient peak heaps do not overlap.
pub(crate) static SCALE_MEMORY_LOCK: Mutex<()> = Mutex::new(());

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_control_plane::BgpRoute;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, FlowDisposition, ReachabilityResult, StartLocation, SymbolicReachabilityEngine,
    Trace, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BgpNeighbor, BgpProcess,
    CommunityList, CommunityListEntry, DEFAULT_VRF, EigrpNetwork, EigrpProcess, IpAccessList,
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AclLine, Ipv6Prefix, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, OspfArea, OspfNetwork,
    OspfProcess, PbrEntry, PortRange as IrPortRange, PrefixList, PrefixListEntry, RenderMode,
    ResidualConfig, RoutePolicy, RoutePolicyAction, RoutePolicyContext, RoutePolicyStatement,
    SecurityZone, StaticRoute, StaticRouteNextHop, evaluate_route_policy_full,
};
use hier_config_minesweeper::{
    BgpRouteConstraints, RoutePolicyWitness, SearchRoutePolicyQuery, search_route_policy,
};
use hier_config_route_arena::{RibRoute, RouteProtocol};
use hier_config_symbolic::{
    BddArena, BddId, Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};

// IP & Prefix Parsing

pub(crate) fn v4_pfx(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

pub(crate) fn v6_pfx(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

pub(crate) fn ip_pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IP prefix")
}

pub(crate) fn v4_cidr(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid IPv4 prefix"))
}

pub(crate) fn v6_cidr(addr: Ipv6Addr, len: u8) -> IpPrefix {
    IpPrefix::V6(Ipv6Prefix::new(addr, len).expect("valid IPv6 prefix"))
}

pub(crate) const fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub(crate) const fn v4a(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

pub(crate) fn hs_v4(s: &str) -> HsIpv4Prefix {
    let p = v4_pfx(s);
    HsIpv4Prefix::new(p.addr(), p.prefix_len()).expect("valid HeaderSpace IPv4 prefix")
}

pub(crate) fn hs_v6(s: &str) -> HsIpv6Prefix {
    let p = v6_pfx(s);
    HsIpv6Prefix::new(p.addr(), p.prefix_len()).expect("valid HeaderSpace IPv6 prefix")
}

pub(crate) fn v4_addr(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4 address")
}

pub(crate) fn v6_addr(s: &str) -> Ipv6Addr {
    s.parse().expect("valid IPv6 address")
}

// Flow Constructors

pub(crate) const fn flow_with(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: TcpFlags,
) -> Flow {
    Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags,
    }
}

pub(crate) const fn tcp_flow_v4(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16) -> Flow {
    tcp_flow_ip(IpAddr::V4(src), IpAddr::V4(dst), sp, dp)
}

pub(crate) const fn tcp_flow_ip(src: IpAddr, dst: IpAddr, sp: u16, dp: u16) -> Flow {
    flow_with(src, dst, 6, sp, dp, TcpFlags::from_bits(TcpFlags::SYN))
}

pub(crate) const fn udp_flow_v4(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16) -> Flow {
    udp_flow_ip(IpAddr::V4(src), IpAddr::V4(dst), sp, dp)
}

pub(crate) const fn udp_flow_ip(src: IpAddr, dst: IpAddr, sp: u16, dp: u16) -> Flow {
    flow_with(src, dst, 17, sp, dp, TcpFlags::NONE)
}

pub(crate) const fn icmp_flow_v4(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    let mut f = flow_with(IpAddr::V4(src), IpAddr::V4(dst), 1, 0, 0, TcpFlags::NONE);
    f.icmp_type = 8;
    f
}

// Device, Interface, Route, ACL, BGP & IGP Builders

pub(crate) fn from_model(model: NeutralConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig::new(model, ResidualConfig::default())
}

pub(crate) fn make_device(hostname: &str) -> NeutralDeviceConfig {
    from_model(model_with_ifaces(hostname, &[]))
}

pub(crate) fn model_with_ifaces(name: &str, ifaces: &[(&str, &str)]) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name.to_string());
    for &(if_name, cidr) in ifaces {
        let mut iface = NeutralInterface::new(if_name);
        match ip_pfx(cidr) {
            IpPrefix::V4(v4) => iface.l3_mut().ipv4_addresses.push(v4),
            IpPrefix::V6(v6) => iface.l3_mut().ipv6_addresses.push(v6),
        }
        cfg.interfaces.insert(if_name.to_string(), iface);
    }
    cfg
}

pub(crate) fn make_iface(name: &str, v4_addrs: &[&str]) -> NeutralInterface {
    make_iface_dual(name, v4_addrs, &[])
}

pub(crate) fn make_iface_dual(name: &str, v4: &[&str], v6: &[&str]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    let l3 = iface.l3_mut();
    l3.ipv4_addresses.extend(v4.iter().map(|s| v4_pfx(s)));
    l3.ipv6_addresses.extend(v6.iter().map(|s| v6_pfx(s)));
    iface
}

pub(crate) fn add_iface(dev: &mut NeutralDeviceConfig, name: &str, cidr: &str) {
    let mut iface = NeutralInterface::new(name);
    match ip_pfx(cidr) {
        IpPrefix::V4(v4) => iface.l3_mut().ipv4_addresses.push(v4),
        IpPrefix::V6(v6) => iface.l3_mut().ipv6_addresses.push(v6),
    }
    dev.neutral.interfaces.insert(name.to_string(), iface);
}

pub(crate) fn insert_vrf(cfg: &mut NeutralConfig, name: &str) {
    let vrf = NeutralVrf {
        name: name.to_string(),
        ..NeutralVrf::default()
    };
    cfg.vrfs.insert(name.to_string(), vrf);
}

pub(crate) fn add_vrf(dev: &mut NeutralDeviceConfig, name: &str) {
    insert_vrf(&mut dev.neutral, name);
}

pub(crate) fn add_vrf_iface(dev: &mut NeutralDeviceConfig, name: &str, vrf: &str, cidr: &str) {
    add_iface(dev, name, cidr);
    dev.neutral
        .interfaces
        .get_mut(name)
        .expect("iface")
        .l3_mut()
        .vrf = Some(vrf.to_string());
}

pub(crate) fn static_route(vrf: &str, prefix: &str, next_hop: StaticRouteNextHop) -> StaticRoute {
    let mut r = StaticRoute::new(ip_pfx(prefix), next_hop);
    r.vrf = vrf.to_string();
    r
}

pub(crate) fn static_ip(vrf: &str, prefix: &str, nh: Ipv4Addr) -> StaticRoute {
    static_ip_addr(vrf, prefix, IpAddr::V4(nh))
}

pub(crate) fn static_ip_addr(vrf: &str, prefix: &str, address: IpAddr) -> StaticRoute {
    static_route(vrf, prefix, StaticRouteNextHop::Ip { address })
}

pub(crate) const fn empty_acl_line(action: AclAction) -> AclLine {
    AclLine::new(action)
}

pub(crate) const fn empty_ipv6_acl_line(action: AclAction) -> Ipv6AclLine {
    Ipv6AclLine::new(action)
}

pub(crate) fn insert_acl(cfg: &mut NeutralConfig, name: &str, lines: Vec<AclLine>) {
    cfg.security_mut().ipv4_acls.insert(
        name.to_string(),
        IpAccessList {
            name: name.to_string(),
            lines,
        },
    );
}

pub(crate) const fn make_bgp_neighbor(peer: IpAddr, remote_as: u32) -> BgpNeighbor {
    let mut nbr = BgpNeighbor::new(peer);
    nbr.remote_as = Some(remote_as);
    nbr
}

pub(crate) const fn make_bgp_neighbor_comm(peer: IpAddr, remote_as: u32) -> BgpNeighbor {
    let mut nbr = make_bgp_neighbor(peer, remote_as);
    nbr.send_community = true;
    nbr
}

pub(crate) fn make_bgp_device(
    hostname: &str,
    ifaces: &[(&str, &str)],
    local_as: u32,
    router_id: Ipv4Addr,
    networks: &[&str],
    neighbors: &[(IpAddr, u32)],
    send_community: bool,
) -> NeutralDeviceConfig {
    let mut dev = from_model(model_with_ifaces(hostname, ifaces));
    let mut bgp = BgpProcess::new(local_as);
    bgp.router_id = Some(router_id);
    bgp.networks.extend(networks.iter().map(|n| ip_pfx(n)));
    for &(ip, asn) in neighbors {
        let nbr = if send_community {
            make_bgp_neighbor_comm(ip, asn)
        } else {
            make_bgp_neighbor(ip, asn)
        };
        bgp.neighbors.insert(ip, nbr);
    }
    dev.neutral.routing_mut().bgp_processes.push(bgp);
    dev
}

pub(crate) fn make_eigrp(asn: u32, networks: &[&str]) -> EigrpProcess {
    let mut e = EigrpProcess::new(asn);
    e.networks
        .extend(networks.iter().map(|n| EigrpNetwork::new(v4_pfx(n))));
    e
}

pub(crate) fn make_ospf(rid: Ipv4Addr, areas: &[u32], networks: &[(&str, u32)]) -> OspfProcess {
    let mut o = OspfProcess::new("1");
    o.router_id = Some(rid);
    for &id in areas {
        o.areas.insert(
            id,
            OspfArea {
                id,
                stub: false,
                nssa: false,
            },
        );
    }
    for &(p, area) in networks {
        o.networks.push(OspfNetwork {
            prefix: v4_pfx(p),
            area,
        });
    }
    o
}

pub(crate) fn make_policy(name: &str, statements: Vec<RoutePolicyStatement>) -> RoutePolicy {
    RoutePolicy {
        name: name.to_string(),
        statements,
    }
}

pub(crate) fn insert_policy(cfg: &mut NeutralConfig, name: &str, stmts: Vec<RoutePolicyStatement>) {
    cfg.policy_mut()
        .route_policies
        .insert(name.to_string(), make_policy(name, stmts));
}

pub(crate) fn pl_entry(seq: u32, prefix: &str, range: Option<(u8, u8)>) -> PrefixListEntry {
    PrefixListEntry {
        sequence: Some(seq),
        action: AclAction::Permit,
        prefix: ip_pfx(prefix),
        min_prefix_len: range.map(|(lo, _)| lo),
        max_prefix_len: range.map(|(_, hi)| hi),
    }
}

pub(crate) fn insert_prefix_list(
    cfg: &mut NeutralConfig,
    name: &str,
    entries: Vec<PrefixListEntry>,
) {
    cfg.policy_mut().prefix_lists.insert(
        name.to_string(),
        PrefixList {
            name: name.to_string(),
            entries,
        },
    );
}

pub(crate) fn make_prefix_list(name: &str, prefix: &str) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: vec![pl_entry(10, prefix, None)],
    }
}

pub(crate) fn insert_community_list(cfg: &mut NeutralConfig, name: &str, communities: &[&str]) {
    cfg.policy_mut().community_lists.insert(
        name.to_string(),
        CommunityList {
            name: name.to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: communities.iter().map(|s| (*s).to_string()).collect(),
            }],
        },
    );
}

pub(crate) fn dataplane_from_models<'a>(
    devices: impl IntoIterator<Item = (&'a str, NeutralConfig)>,
) -> Dataplane {
    dataplane_from_devices(devices.into_iter().map(|(n, c)| (n, from_model(c))))
}

pub(crate) fn dataplane_from_devices<'a>(
    devices: impl IntoIterator<Item = (&'a str, NeutralDeviceConfig)>,
) -> Dataplane {
    let mut snap = NetworkSnapshot::new();
    for (name, dev) in devices {
        snap = snap.with_device(name, dev);
    }
    Dataplane::from_snapshot(&snap)
}

// Parsing & Round-trip Helpers

pub(crate) fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

pub(crate) fn render_platform(dev: &NeutralDeviceConfig, platform: Platform) -> String {
    let out = render_tree(dev, platform, RenderMode::Strict).expect("render strict");
    out.tree.lines(out.tree.root, false).join("\n")
}

pub(crate) fn has_no_residual(dev: &NeutralDeviceConfig) -> bool {
    dev.residual
        .tree
        .lines(dev.residual.tree.root, false)
        .is_empty()
}

pub(crate) fn lower_and_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let dev = parse_device(platform, raw);
    assert!(
        has_no_residual(&dev),
        "expected zero residual nodes for {platform:?}, got: {:?}",
        dev.residual.tree.lines(dev.residual.tree.root, false)
    );
    let rendered = render_tree(&dev, platform, RenderMode::Strict).expect("render strict");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower rendered config");
    let targets = |d: &NeutralDeviceConfig| -> BTreeSet<_> {
        hier_config_ir::StructureGraph::from_device(d)
            .references
            .into_iter()
            .map(|r| r.target)
            .collect()
    };
    assert_eq!(
        targets(&dev),
        targets(&re_lowered),
        "referenced structures mismatch"
    );
    assert_eq!(
        dev.neutral, re_lowered.neutral,
        "lossless round-trip mismatch on {platform:?}"
    );
    dev
}

pub(crate) fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    use std::path::Path;
    if let Ok(p) = std::env::var("BATFISH_CORPUS_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    if let Ok(workspace_root) = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
    {
        let direct = workspace_root.join(".cache/batfish-corpus");
        if direct.is_dir() {
            return Some(direct);
        }
        let dot_git = workspace_root.join(".git");
        if dot_git.is_file()
            && let Ok(content) = std::fs::read_to_string(&dot_git)
            && let Some(gitdir) = content.trim().strip_prefix("gitdir:").map(str::trim)
            && let Some(main_repo) = PathBuf::from(gitdir)
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
        {
            let candidate = main_repo.join(".cache/batfish-corpus");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

// BDD Helpers

pub(crate) fn bdd_and(arena: &mut BddArena, a: BddId, b: BddId) -> BddId {
    arena.and(a, b).expect("bdd and")
}

pub(crate) fn bdd_or(arena: &mut BddArena, a: BddId, b: BddId) -> BddId {
    arena.or(a, b).expect("bdd or")
}

pub(crate) fn bdd_and_all(arena: &mut BddArena, items: &[BddId]) -> BddId {
    items
        .iter()
        .fold(BddId::TRUE, |acc, &b| arena.and(acc, b).expect("bdd and"))
}

pub(crate) fn bdd_src_v4(arena: &mut BddArena, prefix: &str) -> BddId {
    HeaderSpace::encode_src_ipv4_prefix(arena, hs_v4(prefix)).expect("encode src v4")
}

pub(crate) fn bdd_dst_v4(arena: &mut BddArena, prefix: &str) -> BddId {
    HeaderSpace::encode_dst_ipv4_prefix(arena, hs_v4(prefix)).expect("encode dst v4")
}

pub(crate) fn bdd_proto(arena: &mut BddArena, proto: u8) -> BddId {
    HeaderSpace::encode_ip_protocol(arena, proto).expect("encode proto")
}

pub(crate) fn bdd_dst_port(arena: &mut BddArena, port: u16) -> BddId {
    HeaderSpace::encode_dst_port_range(arena, HsPortRange::single(port)).expect("encode dst port")
}

// Dataplane Query & Assertion Helpers

pub(crate) fn dataplane_from_configs<'a>(
    platform: Platform,
    cfgs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Dataplane {
    dataplane_from_devices(
        cfgs.into_iter()
            .map(|(n, raw)| (n, parse_device(platform, raw))),
    )
}

pub(crate) fn bgp_route_vrf<'a>(
    dp: &'a Dataplane,
    node: &str,
    vrf: &str,
    prefix: &str,
) -> &'a BgpRoute {
    dp.bgp_routes(node, vrf)
        .unwrap_or_else(|| panic!("{node}/{vrf} bgp rib missing"))
        .get(&ip_pfx(prefix))
        .unwrap_or_else(|| panic!("{node}/{vrf} missing bgp route {prefix}"))
}

pub(crate) fn bgp_route<'a>(dp: &'a Dataplane, node: &str, prefix: &str) -> &'a BgpRoute {
    bgp_route_vrf(dp, node, DEFAULT_VRF, prefix)
}

pub(crate) fn bgp_has_vrf(dp: &Dataplane, node: &str, vrf: &str, prefix: &str) -> bool {
    dp.bgp_routes(node, vrf)
        .is_some_and(|m| m.contains_key(&ip_pfx(prefix)))
}

pub(crate) fn bgp_has(dp: &Dataplane, node: &str, prefix: &str) -> bool {
    bgp_has_vrf(dp, node, DEFAULT_VRF, prefix)
}

pub(crate) fn rib_routes_vrf<'a>(
    dp: &'a Dataplane,
    node: &str,
    vrf: &str,
    prefix: &str,
) -> &'a [RibRoute] {
    dp.vrf_rib(node, vrf)
        .unwrap_or_else(|| panic!("{node}/{vrf} rib missing"))
        .routes_for_prefix(ip_pfx(prefix))
        .unwrap_or_else(|| panic!("{node}/{vrf} missing rib route {prefix}"))
}

pub(crate) fn rib_routes<'a>(dp: &'a Dataplane, node: &str, prefix: &str) -> &'a [RibRoute] {
    rib_routes_vrf(dp, node, DEFAULT_VRF, prefix)
}

pub(crate) fn rib_has_vrf(dp: &Dataplane, node: &str, vrf: &str, prefix: &str) -> bool {
    dp.vrf_rib(node, vrf)
        .is_some_and(|r| r.routes_for_prefix(ip_pfx(prefix)).is_some())
}

pub(crate) fn rib_has(dp: &Dataplane, node: &str, prefix: &str) -> bool {
    rib_has_vrf(dp, node, DEFAULT_VRF, prefix)
}

pub(crate) fn trace_vrf(dp: &Dataplane, node: &str, vrf: &str, flow: Flow) -> Vec<Trace> {
    TracerouteEngine::new(dp).trace(&StartLocation::node_vrf(node, vrf), flow)
}

pub(crate) fn trace_default(dp: &Dataplane, node: &str, flow: Flow) -> Vec<Trace> {
    trace_vrf(dp, node, DEFAULT_VRF, flow)
}

pub(crate) fn assert_trace_disp(
    dp: &Dataplane,
    node: &str,
    flow: Flow,
    expected: FlowDisposition,
) -> Trace {
    let mut traces = trace_default(dp, node, flow);
    assert_eq!(traces.len(), 1, "expected 1 trace from {node}");
    assert_eq!(traces[0].disposition, expected);
    traces.remove(0)
}

pub(crate) fn bgp_nbr_mut(dev: &mut NeutralDeviceConfig, peer: IpAddr) -> &mut BgpNeighbor {
    dev.neutral.routing_mut().bgp_processes[0]
        .neighbors
        .get_mut(&peer)
        .unwrap_or_else(|| panic!("missing bgp neighbor {peer}"))
}

pub(crate) fn add_as_path_list(cfg: &mut NeutralConfig, name: &str, regex: &str) {
    cfg.policy_mut().as_path_lists.insert(
        name.to_string(),
        AsPathAccessList {
            name: name.to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: regex.to_string(),
            }],
        },
    );
}

pub(crate) fn add_zones(cfg: &mut NeutralConfig, zones: &[(&str, &str)]) {
    for &(zone, iface) in zones {
        cfg.security_mut().security_zones.insert(
            zone.to_string(),
            SecurityZone::new(zone).with_interface(iface),
        );
    }
}

pub(crate) fn host_v4(name: &str, cidr: &str, gw: Ipv4Addr) -> HostEndpoint {
    HostEndpoint::new(name, "eth0")
        .with_ipv4(v4_pfx(cidr))
        .with_gateway_ipv4(gw)
}

pub(crate) fn make_nat_rule(
    name: &str,
    iface: Option<&str>,
    direction: NatDirection,
    kind: NatKind,
    match_prefix: Option<&str>,
    translated_prefix: Option<&str>,
) -> NatRule {
    NatRule {
        name: name.to_string(),
        vrf: None,
        interface: iface.map(str::to_string),
        direction,
        kind,
        match_prefix: match_prefix.map(ip_pfx),
        match_acl: None,
        translated_prefix: translated_prefix.map(ip_pfx),
        pool_name: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    }
}

// Compact Vendor Config & Assertion Helpers

fn expand_ios_if(short: &str) -> String {
    if let Some(rest) = short.strip_prefix("Lo") {
        format!("Loopback{rest}")
    } else if let Some(rest) = short.strip_prefix("Gi") {
        format!("GigabitEthernet{rest}")
    } else {
        short.to_string()
    }
}

fn ipv4_mask(prefix_len: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    })
}

/// Compact Cisco IOS OSPF config builder.
/// `spec` is semicolon-separated entries: `"Lo0 192.0.2.1/32@0; Gi0/0 198.51.100.1/30:10@0"`.
/// Optional `:cost` sets `ip ospf cost`; optional `@area` adds a `network <net> <wc> area <area>` line.
pub(crate) fn ios_ospf(host: &str, rid: &str, spec: &str, extra: &str) -> String {
    let mut s = format!("hostname {host}\n");
    let mut nets = Vec::new();
    for part in spec.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (if_short, rest) = part.split_once(' ').expect("if cidr");
        let (cidr_cost, area) = rest
            .split_once('@')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let (cidr, cost) = cidr_cost
            .split_once(':')
            .map_or((cidr_cost, None), |(a, b)| (a, Some(b)));
        let p = v4_pfx(cidr);
        let mask = ipv4_mask(p.prefix_len());
        let _ = writeln!(
            s,
            "interface {}\n ip address {} {mask}",
            expand_ios_if(if_short),
            p.addr()
        );
        if let Some(c) = cost {
            let _ = writeln!(s, " ip ospf cost {c}");
        }
        if let Some(a) = area {
            let wc = Ipv4Addr::from(!u32::from(mask));
            let net = Ipv4Addr::from(u32::from(p.addr()) & u32::from(mask));
            nets.push(format!(" network {net} {wc} area {a}\n"));
        }
    }
    let _ = writeln!(s, "router ospf 1\n router-id {rid}");
    for n in nets {
        s.push_str(&n);
    }
    s.push_str(extra);
    s
}

/// Compact Cisco IOS IS-IS config builder.
/// `spec`: semicolon-separated `"<if> <cidr|->[:<metric>][!|~]"`.
/// `!` = passive, `~` = non-p2p, default = `isis network point-to-point`.
pub(crate) fn ios_isis(
    host: &str,
    tag: &str,
    net: &str,
    is_type: &str,
    spec: &str,
    extra: &str,
) -> String {
    let mut s = format!("hostname {host}\n");
    let tag_sp = if tag.is_empty() {
        String::new()
    } else {
        format!(" {tag}")
    };
    for part in spec.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (if_short, mut rest) = part.split_once(' ').expect("if cidr");
        let passive = rest.ends_with('!');
        let no_p2p = rest.ends_with('~');
        if passive || no_p2p {
            rest = &rest[..rest.len() - 1];
        }
        let (cidr, metric) = rest
            .split_once('@')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let _ = writeln!(s, "interface {}", expand_ios_if(if_short));
        if cidr != "-" {
            if cidr.contains(':') {
                let _ = writeln!(s, " ipv6 address {cidr}");
            } else {
                let p = v4_pfx(cidr);
                let _ = writeln!(s, " ip address {} {}", p.addr(), ipv4_mask(p.prefix_len()));
            }
        }
        let _ = writeln!(s, " ip router isis{tag_sp}");
        if passive {
            s.push_str(" isis passive\n");
        } else if !no_p2p {
            s.push_str(" isis network point-to-point\n");
        }
        if let Some(m) = metric {
            let _ = writeln!(s, " isis metric {m}");
        }
    }
    let _ = writeln!(s, "router isis{tag_sp}\n net {net}");
    if !is_type.is_empty() {
        let _ = writeln!(s, " is-type {is_type}");
    }
    s.push_str(extra);
    s
}

/// Compact BGP node from semicolon-separated `"local_cidr:peer_ip@peer_as"` links
/// and optional advertised `Loopback0` CIDR (`lo`).
pub(crate) fn bgp_node(
    name: &str,
    asn: u32,
    rid: u8,
    links: &str,
    lo: Option<&str>,
    send_comm: bool,
) -> NeutralDeviceConfig {
    let mut ifaces = Vec::new();
    let mut nbrs = Vec::new();
    for (idx, part) in links
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .enumerate()
    {
        let slash = part.find('/').expect("cidr/");
        let colon = slash + part[slash..].find(':').expect("cidr:peer@as");
        let (cidr, rest) = (&part[..colon], &part[colon + 1..]);
        let (peer, pas) = rest.split_once('@').expect("peer@as");
        ifaces.push((format!("GigabitEthernet0/{idx}"), cidr.to_string()));
        nbrs.push((
            peer.parse::<IpAddr>().expect("peer ip"),
            pas.parse::<u32>().expect("peer as"),
        ));
    }
    let mut net_owned = String::new();
    if let Some(lo_cidr) = lo {
        ifaces.push(("Loopback0".to_string(), lo_cidr.to_string()));
        let p = v4_pfx(lo_cidr);
        let mask = ipv4_mask(p.prefix_len());
        let net = Ipv4Addr::from(u32::from(p.addr()) & u32::from(mask));
        net_owned = format!("{net}/{}", p.prefix_len());
    }
    let if_refs: Vec<(&str, &str)> = ifaces
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_str()))
        .collect();
    let nets: Vec<&str> = if net_owned.is_empty() {
        vec![]
    } else {
        vec![net_owned.as_str()]
    };
    make_bgp_device(
        name,
        &if_refs,
        asn,
        v4a(rid, rid, rid, rid),
        &nets,
        &nbrs,
        send_comm,
    )
}

pub(crate) fn vpn_vrf(name: &str, rd: &str, rt: &str) -> NeutralVrf {
    NeutralVrf {
        name: name.to_string(),
        route_distinguisher: Some(rd.to_string()),
        import_route_targets: BTreeSet::from([rt.to_string()]),
        export_route_targets: BTreeSet::from([rt.to_string()]),
        ..NeutralVrf::default()
    }
}

pub(crate) fn proto_port_line(
    action: AclAction,
    protocol: IpProtocol,
    dst_port: Option<u16>,
) -> AclLine {
    let mut l = empty_acl_line(action);
    l.protocol = protocol;
    if let Some(p) = dst_port {
        l.dst_ports = vec![IrPortRange::single(p)];
    }
    l
}

pub(crate) fn tcp_port_line(action: AclAction, port: u16) -> AclLine {
    proto_port_line(action, IpProtocol::Tcp, Some(port))
}

pub(crate) fn l1_dp<'a>(
    devices: impl IntoIterator<Item = (&'a str, NeutralDeviceConfig)>,
    edges: &[(&str, &str, &str, &str)],
) -> Dataplane {
    let l1 = edges
        .iter()
        .fold(Layer1Topology::new(), |t, &(a, ai, b, bi)| {
            t.with_bidirectional_edge(NodeInterface::new(a, ai), NodeInterface::new(b, bi))
        });
    let snap = devices
        .into_iter()
        .fold(NetworkSnapshot::new(), |s, (n, d)| s.with_device(n, d))
        .with_layer1(l1);
    Dataplane::from_snapshot(&snap)
}

pub(crate) fn eval_bdd(arena: &BddArena, bdd: BddId, flow: Flow) -> bool {
    HeaderSpace::eval_flow(arena, bdd, flow)
}

pub(crate) fn hop_nodes(trace: &Trace) -> Vec<&str> {
    trace.hops.iter().map(|h| h.node.as_str()).collect()
}

pub(crate) fn assert_rib_proto_ad(
    dp: &Dataplane,
    node: &str,
    prefix: &str,
    proto: RouteProtocol,
    ad: u8,
) {
    let r = &rib_routes(dp, node, prefix)[0];
    assert_eq!((r.protocol, r.admin_distance), (proto, ad));
}

/// Compact Cisco IOS BGP config text from `"host asn rid g0_ip->peer_ip@peer_as"`.
pub(crate) fn ios_bgp_raw(spec: &str, extra: &str) -> String {
    let p: Vec<&str> = spec.split_whitespace().collect();
    let (g0, rest) = p[3].split_once("->").expect("g0->peer@as");
    let (peer, pas) = rest.split_once('@').expect("peer@as");
    format!(
        "hostname {}\ninterface GigabitEthernet0/0\n ip address {g0} 255.255.255.252\n\
         router bgp {}\n bgp router-id {}\n neighbor {peer} remote-as {pas}\n{extra}",
        p[0], p[1], p[2]
    )
}

/// Compact Cisco IOS BGP peer from `"host asn rid g0_ip->peer_ip@peer_as"`.
pub(crate) fn ios_bgp(spec: &str, extra: &str) -> NeutralDeviceConfig {
    parse_device(Platform::CiscoIos, &ios_bgp_raw(spec, extra))
}

pub(crate) fn ios_bgp_rt(spec: &str, extra: &str) -> NeutralDeviceConfig {
    lower_and_roundtrip(Platform::CiscoIos, &ios_bgp_raw(spec, extra))
}

/// Expands semicolon-separated Junos `set <prefix> <item>` lines.
pub(crate) fn junos_set(prefix: &str, items: &str) -> String {
    let mut s = String::new();
    for item in items.split(';').map(str::trim).filter(|i| !i.is_empty()) {
        let _ = writeln!(s, "set {prefix} {item}");
    }
    s
}

pub(crate) fn router_v4(name: &str, ifaces: &str, statics: &[(&str, &str)]) -> NeutralConfig {
    let pairs: Vec<(&str, &str)> = ifaces
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').expect("if=cidr"))
        .collect();
    let mut cfg = model_with_ifaces(name, &pairs);
    for &(pfx, nh) in statics {
        cfg.routing_mut()
            .static_routes
            .push(static_ip(DEFAULT_VRF, pfx, v4_addr(nh)));
    }
    cfg
}

pub(crate) fn src_acl_line(action: AclAction, prefix: &str) -> AclLine {
    let mut l = empty_acl_line(action);
    l.src_prefix = Some(v4_pfx(prefix));
    l
}

pub(crate) fn assert_traces_disp(traces: &[Trace], len: usize, expected: FlowDisposition) {
    assert_eq!(traces.len(), len);
    assert!(traces.iter().all(|t| t.disposition == expected));
}

pub(crate) fn brc() -> BgpRouteConstraints {
    BgpRouteConstraints::new()
}

pub(crate) fn two_host_l1_dp(
    dev_name: &str,
    dev: NeutralDeviceConfig,
    h1: (&str, &str, &str, Ipv4Addr),
    h2: (&str, &str, &str, Ipv4Addr),
) -> Dataplane {
    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new(dev_name, h1.0),
            NodeInterface::new(h1.1, "eth0"),
        )
        .with_bidirectional_edge(
            NodeInterface::new(dev_name, h2.0),
            NodeInterface::new(h2.1, "eth0"),
        );
    Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device(dev_name, dev)
            .with_host(host_v4(h1.1, h1.2, h1.3))
            .with_host(host_v4(h2.1, h2.2, h2.3))
            .with_layer1(l1),
    )
}

pub(crate) fn assert_sym_has(
    sym: &SymbolicReachabilityEngine<'_>,
    arena: &mut BddArena,
    start: &StartLocation,
    flow: Flow,
    expected: FlowDisposition,
) {
    let fbdd = HeaderSpace::encode_flow(arena, flow).expect("encode flow");
    let res = sym.reachability(arena, start, fbdd).expect("reachability");
    assert!(
        !res.bdd_for(expected).is_false(),
        "symbolic mismatch for {flow:?}: expected {expected:?}"
    );
}

pub(crate) fn assert_conc_and_sym(
    dp: &Dataplane,
    arena: &mut BddArena,
    cases: &[(&StartLocation, Flow, FlowDisposition)],
) {
    let (tr, sym) = (
        TracerouteEngine::new(dp),
        SymbolicReachabilityEngine::new(dp),
    );
    for &(start, flow, expected) in cases {
        assert_eq!(tr.trace(start, flow)[0].disposition, expected);
        assert_sym_has(&sym, arena, start, flow, expected);
    }
}

pub(crate) fn assert_rib_proto(dp: &Dataplane, node: &str, prefix: &str, proto: RouteProtocol) {
    assert_eq!(rib_routes(dp, node, prefix)[0].protocol, proto);
}

pub(crate) fn assert_rib_proto_metric(
    dp: &Dataplane,
    node: &str,
    prefix: &str,
    proto: RouteProtocol,
    metric: u32,
) {
    let r = &rib_routes(dp, node, prefix)[0];
    assert_eq!((r.protocol, r.metric), (proto, metric));
}

pub(crate) fn assert_trace_hops(dp: &Dataplane, node: &str, flow: Flow, expected_hops: &[&str]) {
    let trace = assert_trace_disp(dp, node, flow, FlowDisposition::Accepted);
    assert_eq!(hop_nodes(&trace), expected_hops);
}

pub(crate) fn assert_empty_residual(dev: &NeutralDeviceConfig, label: &str) {
    assert!(
        dev.residual.is_empty(),
        "{label} residual: {:?}",
        dev.residual.leaf_lineages()
    );
}

pub(crate) fn assert_neutral_roundtrip(dev: &NeutralDeviceConfig, platform: Platform) {
    let re = parse_device(platform, &render_platform(dev, platform));
    assert_eq!(re.neutral, dev.neutral);
}

pub(crate) fn corpus_dir(test: &str, rel: &str) -> Option<PathBuf> {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping {test}: .cache/batfish-corpus not found");
        return None;
    };
    Some(corpus.join(rel))
}

pub(crate) fn add_pl(cfg: &mut NeutralConfig, name: &str, cidr: &str, range: Option<(u8, u8)>) {
    insert_prefix_list(cfg, name, vec![pl_entry(10, cidr, range)]);
}

pub(crate) fn rp_stmt(
    action: RoutePolicyAction,
    f: impl FnOnce(&mut RoutePolicyStatement),
) -> RoutePolicyStatement {
    let mut s = RoutePolicyStatement::new(action);
    f(&mut s);
    s
}

pub(crate) fn permit_rp(
    cfg: &NeutralConfig,
    pol: &str,
    inp: &BgpRouteConstraints,
    out: Option<&BgpRouteConstraints>,
) -> Option<RoutePolicyWitness> {
    search_route_policy(cfg, pol, inp, RoutePolicyAction::Permit, out)
}

pub(crate) fn deny_rp(
    cfg: &NeutralConfig,
    pol: &str,
    inp: &BgpRouteConstraints,
) -> Option<RoutePolicyWitness> {
    search_route_policy(cfg, pol, inp, RoutePolicyAction::Deny, None)
}

pub(crate) fn insert_permit_policy(
    cfg: &mut NeutralConfig,
    name: &str,
    f: impl FnOnce(&mut RoutePolicyStatement),
) {
    insert_policy(cfg, name, vec![rp_stmt(RoutePolicyAction::Permit, f)]);
}

pub(crate) fn set_export_policy(
    dev: &mut NeutralDeviceConfig,
    peer: IpAddr,
    name: &str,
    f: impl FnOnce(&mut RoutePolicyStatement),
) {
    insert_permit_policy(&mut dev.neutral, name, f);
    bgp_nbr_mut(dev, peer).export_policy = Some(name.to_string());
}

pub(crate) fn set_import_policy(
    dev: &mut NeutralDeviceConfig,
    peer: IpAddr,
    name: &str,
    f: impl FnOnce(&mut RoutePolicyStatement),
) {
    insert_permit_policy(&mut dev.neutral, name, f);
    bgp_nbr_mut(dev, peer).import_policy = Some(name.to_string());
}

pub(crate) fn bgp_route_opt<'a>(
    dp: &'a Dataplane,
    node: &str,
    prefix: &str,
) -> Option<&'a BgpRoute> {
    dp.bgp_routes(node, DEFAULT_VRF)
        .and_then(|m| m.get(&ip_pfx(prefix)))
}

pub(crate) fn set_confed(dev: &mut NeutralDeviceConfig, id: u32, peers: &[u32]) {
    let b = &mut dev.neutral.routing_mut().bgp_processes[0];
    b.confederation_id = Some(id);
    b.confederation_peers = peers.to_vec();
}

pub(crate) fn static_discard(vrf: &str, prefix: &str) -> StaticRoute {
    static_route(vrf, prefix, StaticRouteNextHop::Discard)
}

pub(crate) fn static_iface(vrf: &str, prefix: &str, iface: &str) -> StaticRoute {
    static_route(
        vrf,
        prefix,
        StaticRouteNextHop::Interface {
            interface: iface.to_string(),
        },
    )
}

pub(crate) fn attach_acl(
    cfg: &mut NeutralConfig,
    iface: &str,
    name: &str,
    ingress: bool,
    lines: Vec<AclLine>,
) {
    let sec = cfg.interfaces.get_mut(iface).expect(iface).security_mut();
    if ingress {
        sec.ingress_ipv4_acl = Some(name.to_string());
    } else {
        sec.egress_ipv4_acl = Some(name.to_string());
    }
    insert_acl(cfg, name, lines);
}

pub(crate) fn assert_witnesses_reproduce(
    dp: &Dataplane,
    start: &StartLocation,
    arena: &BddArena,
    reach: &ReachabilityResult,
) {
    let tr = TracerouteEngine::new(dp);
    for (disp, witness) in reach.witnesses(arena) {
        let traces = tr.trace(start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "witness {witness:?} did not reproduce {disp:?}; traces={traces:?}"
        );
    }
}

pub(crate) fn sym_reach(
    dp: &Dataplane,
    arena: &mut BddArena,
    start: &StartLocation,
    query: BddId,
) -> ReachabilityResult {
    SymbolicReachabilityEngine::new(dp)
        .reachability(arena, start, query)
        .expect("reach")
}

pub(crate) fn pbr_entry(
    seq: u32,
    acl: &str,
    nh: Option<IpAddr>,
    vrf: Option<&str>,
    drop: bool,
) -> PbrEntry {
    PbrEntry {
        sequence: Some(seq),
        match_acl: Some(acl.to_string()),
        set_next_hop: nh,
        set_next_vrf: vrf.map(str::to_string),
        drop,
        ..PbrEntry::default()
    }
}

pub(crate) fn host1_l1_dp(
    dev_name: &str,
    dev: NeutralDeviceConfig,
    dev_if: &str,
    host: (&str, &str, &str),
) -> Dataplane {
    Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device(dev_name, dev)
            .with_host(host_v4(host.0, host.1, v4_addr(host.2)))
            .with_layer1(Layer1Topology::new().with_bidirectional_edge(
                NodeInterface::new(dev_name, dev_if),
                NodeInterface::new(host.0, "eth0"),
            )),
    )
}

pub(crate) fn eval_rp(cfg: &NeutralConfig, name: &str, ctx: &mut RoutePolicyContext) -> bool {
    evaluate_route_policy_full(
        &cfg.policy.route_policies[name],
        ctx,
        &cfg.policy.prefix_lists,
        &cfg.policy.community_lists,
        &cfg.policy.as_path_lists,
        cfg.ipv4_acls_or_empty(),
        &cfg.policy.route_policies,
    )
}

pub(crate) fn violated_rp(
    cfg: &NeutralConfig,
    pol: &str,
    input: BgpRouteConstraints,
    desired: BgpRouteConstraints,
) -> Option<RoutePolicyWitness> {
    SearchRoutePolicyQuery::new(pol, input, RoutePolicyAction::Permit)
        .with_violated_output(desired)
        .execute(cfg)
}

pub(crate) fn fw_two_hosts(
    dev: &str,
    cfg: NeutralConfig,
    c_cidr: &str,
    c_gw: &str,
    s_cidr: &str,
    s_gw: &str,
) -> Dataplane {
    Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device(dev, from_model(cfg))
            .with_host(host_v4("client", c_cidr, v4_addr(c_gw)))
            .with_host(host_v4("server", s_cidr, v4_addr(s_gw))),
    )
}
