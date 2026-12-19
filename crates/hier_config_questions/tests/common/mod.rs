//! Shared test fixtures and builders for `hier_config_questions` integration tests.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hier_config_codecs::lower_tree;
use hier_config_core::{Driver, Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, TcpFlags,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, PrefixList, PrefixListEntry,
    ResidualConfig, SecurityZone, StaticRoute, StaticRouteNextHop, SwitchportMode,
};
use hier_config_questions::{AnswerRow, AnswerTable, AnswerValue};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

static NEXT_TEMP_DIR_ID: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory containing a `configs/` subdirectory for snapshot tests.
pub(crate) struct TempDirGuard {
    pub(crate) path: PathBuf,
}

impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hier_config_test_{prefix}_{}_{id}",
            std::process::id()
        ));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(path.join("configs")).expect("create temp configs dir");
        Self { path }
    }

    pub(crate) fn configs_dir(&self) -> PathBuf {
        self.path.join("configs")
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid IPv4 prefix")
}

pub(crate) fn v4_str(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

pub(crate) fn v6(segments: [u16; 8], len: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(Ipv6Addr::from(segments), len).expect("valid IPv6 prefix")
}

pub(crate) fn v6_str(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

pub(crate) fn hs_v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> HsIpv4Prefix {
    HsIpv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid hs IPv4 prefix")
}

pub(crate) fn hs_v6(segments: [u16; 8], len: u8) -> HsIpv6Prefix {
    HsIpv6Prefix::new(Ipv6Addr::from(segments), len).expect("valid hs IPv6 prefix")
}

pub(crate) fn ip_pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IP prefix")
}

pub(crate) fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse config");
    lower_tree(&tree).expect("lower config")
}

pub(crate) fn parse_ios(raw: &str) -> NeutralDeviceConfig {
    parse_device(Platform::CiscoIos, raw)
}

pub(crate) fn snapshot_from_ios(configs: &[(&str, &str)]) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    snap.insert_devices(
        configs
            .iter()
            .map(|(name, raw)| ((*name).to_string(), parse_ios(raw))),
    );
    snap
}

pub(crate) fn dp_from_ios(configs: &[(&str, &str)]) -> (NetworkSnapshot, Dataplane) {
    let snap = snapshot_from_ios(configs);
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

pub(crate) fn snapshot_from_configs(configs: &[(&str, Platform, &str)]) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    snap.insert_devices(
        configs
            .iter()
            .map(|(name, platform, raw)| ((*name).to_string(), parse_device(*platform, raw))),
    );
    snap
}

pub(crate) fn named_config(hostname: &str) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(hostname.to_string());
    cfg
}

pub(crate) fn device_with_platform(
    platform: Platform,
    neutral: NeutralConfig,
) -> NeutralDeviceConfig {
    let mut dev = NeutralDeviceConfig::from_model(neutral);
    dev.residual = residual_from_lines(platform, &[]);
    dev
}

pub(crate) fn residual_from_lines(platform: Platform, lines: &[&str]) -> ResidualConfig {
    let driver = (*Driver::cached_for_platform(platform)).clone();
    let mut tree = Tree::new(driver);
    for line in lines {
        tree.add_child(tree.root, line, false, false)
            .expect("add residual line");
    }
    ResidualConfig {
        source_platform: Some(platform),
        tree: Box::new(tree),
        dormant_roots: BTreeSet::new(),
    }
}

pub(crate) fn iface_v4(name: &str, cidr: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4_str(cidr));
    iface
}

pub(crate) fn iface_v4_octets(name: &str, a: u8, b: u8, c: u8, d: u8, len: u8) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(a, b, c, d, len));
    iface
}

pub(crate) fn routed_iface(name: &str, ipv4: &str, vrf: Option<&str>) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().vrf = vrf.map(str::to_string);
    iface.l3_mut().ipv4_addresses.push(v4_str(ipv4));
    iface
}

pub(crate) fn static_route_v4(prefix: Ipv4Prefix, next_hop: Ipv4Addr) -> StaticRoute {
    static_route_v4_ad(prefix, next_hop, None)
}

pub(crate) fn static_route_v4_ad(
    prefix: Ipv4Prefix,
    next_hop: Ipv4Addr,
    admin_distance: Option<u8>,
) -> StaticRoute {
    StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(prefix),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(next_hop),
        },
        admin_distance,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

pub(crate) fn static_route_ip(vrf: &str, prefix: &str, next_hop: &str) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: ip_pfx(prefix),
        next_hop: StaticRouteNextHop::Ip {
            address: next_hop.parse().expect("valid next-hop IP"),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

pub(crate) fn flow(src_ip: IpAddr, dst_ip: IpAddr) -> Flow {
    Flow {
        src_ip,
        dst_ip,
        ip_protocol: 0,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

pub(crate) fn tcp_flow(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

pub(crate) fn tcp_syn_flow(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Flow {
    Flow {
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        ..tcp_flow(src_ip, dst_ip, src_port, dst_port)
    }
}

pub(crate) fn tcp_flow_str(src: &str, dst: &str, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: src.parse().expect("valid src IP"),
        dst_ip: dst.parse().expect("valid dst IP"),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

pub(crate) fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

pub(crate) const fn ipv4_line(action: AclAction, protocol: IpProtocol) -> AclLine {
    AclLine {
        name: None,
        sequence: None,
        action,
        protocol,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    }
}

pub(crate) const fn ipv6_line(action: AclAction, protocol: IpProtocol) -> Ipv6AclLine {
    Ipv6AclLine {
        name: None,
        sequence: None,
        action,
        protocol,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    }
}

pub(crate) fn nat_rule(
    name: &str,
    direction: NatDirection,
    kind: NatKind,
    match_prefix: Option<&str>,
    translated_prefix: Option<&str>,
) -> NatRule {
    NatRule {
        name: name.to_string(),
        direction,
        kind,
        match_acl: None,
        match_prefix: match_prefix.map(ip_pfx),
        translated_prefix: translated_prefix.map(ip_pfx),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: None,
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    }
}

pub(crate) fn permit_pl(name: &str, prefixes: &[&str]) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: prefixes
            .iter()
            .enumerate()
            .map(|(idx, pfx)| PrefixListEntry {
                sequence: Some(u32::try_from((idx + 1) * 10).expect("seq fits u32")),
                action: AclAction::Permit,
                prefix: ip_pfx(pfx),
                min_prefix_len: None,
                max_prefix_len: None,
            })
            .collect(),
    }
}

pub(crate) trait RowLookup {
    fn lookup(&self, col: &str) -> Option<&AnswerValue>;
}

impl<T: RowLookup + ?Sized> RowLookup for &T {
    fn lookup(&self, col: &str) -> Option<&AnswerValue> {
        (**self).lookup(col)
    }
}

impl RowLookup for AnswerRow {
    fn lookup(&self, col: &str) -> Option<&AnswerValue> {
        self.get(col)
    }
}

impl RowLookup for std::borrow::Cow<'_, AnswerRow> {
    fn lookup(&self, col: &str) -> Option<&AnswerValue> {
        self.as_ref().get(col)
    }
}

impl RowLookup for std::collections::BTreeMap<String, AnswerValue> {
    fn lookup(&self, col: &str) -> Option<&AnswerValue> {
        self.get(col)
    }
}

pub(crate) fn row_str<'a, R: RowLookup + ?Sized>(row: &'a R, col: &str) -> Option<&'a str> {
    row.lookup(col).and_then(AnswerValue::as_str)
}

pub(crate) fn row_u64<R: RowLookup + ?Sized>(row: &R, col: &str) -> Option<u64> {
    row.lookup(col).and_then(AnswerValue::as_u64)
}

pub(crate) fn row_bool<R: RowLookup + ?Sized>(row: &R, col: &str) -> Option<bool> {
    row.lookup(col).and_then(AnswerValue::as_bool)
}

pub(crate) fn row_list<'a, R: RowLookup + ?Sized>(
    row: &'a R,
    col: &str,
) -> Option<&'a [AnswerValue]> {
    row.lookup(col).and_then(AnswerValue::as_list)
}

pub(crate) fn static_route_discard(vrf: &str, prefix: &str) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: ip_pfx(prefix),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

pub(crate) fn static_route_next_vrf(vrf: &str, prefix: &str, next_vrf: &str) -> StaticRoute {
    StaticRoute {
        next_hop: StaticRouteNextHop::NextVrf {
            vrf: next_vrf.to_string(),
        },
        ..static_route_discard(vrf, prefix)
    }
}

pub(crate) fn snap_from_models(
    models: impl IntoIterator<Item = (&'static str, NeutralConfig)>,
) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for (name, model) in models {
        snap = snap.with_device(name, NeutralDeviceConfig::from_model(model));
    }
    snap
}

pub(crate) fn dp_from_models(
    models: impl IntoIterator<Item = (&'static str, NeutralConfig)>,
) -> (NetworkSnapshot, Dataplane) {
    let snap = snap_from_models(models);
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

pub(crate) fn host_v4(name: &str, iface: &str, cidr: &str, gw: &str) -> HostEndpoint {
    HostEndpoint::new(name, iface)
        .with_ipv4(v4_str(cidr))
        .with_gateway_ipv4(gw.parse().expect("valid gateway IPv4"))
}

pub(crate) fn col_strs<'a>(table: &'a AnswerTable, col: &str) -> Vec<&'a str> {
    table
        .rows()
        .iter()
        .filter_map(|r| row_str(r, col))
        .collect()
}

pub(crate) fn find_row<'a>(table: &'a AnswerTable, col: &str, val: &str) -> &'a AnswerRow {
    table
        .rows()
        .iter()
        .find(|r| row_str(r, col) == Some(val))
        .unwrap_or_else(|| panic!("expected row with {col} == {val:?}"))
}

pub(crate) fn add_v4(cfg: &mut NeutralConfig, name: &str, cidr: &str) {
    cfg.interfaces
        .insert(name.to_string(), iface_v4(name, cidr));
}

pub(crate) fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

pub(crate) fn parse_eos(raw: &str) -> NeutralDeviceConfig {
    parse_device(Platform::AristaEos, raw)
}

pub(crate) fn add_v4_many(cfg: &mut NeutralConfig, ifaces: &[(&str, &str)]) {
    for &(name, cidr) in ifaces {
        add_v4(cfg, name, cidr);
    }
}

pub(crate) fn add_ipv4_acl(cfg: &mut NeutralConfig, name: &str, lines: Vec<AclLine>) {
    cfg.security_mut().ipv4_acls.insert(
        name.to_string(),
        IpAccessList {
            name: name.to_string(),
            lines,
        },
    );
}

pub(crate) fn add_ipv6_acl(cfg: &mut NeutralConfig, name: &str, lines: Vec<Ipv6AclLine>) {
    cfg.security_mut().ipv6_acls.insert(
        name.to_string(),
        Ipv6AccessList {
            name: name.to_string(),
            lines,
        },
    );
}

pub(crate) fn add_zone(cfg: &mut NeutralConfig, name: &str, ifaces: &[&str]) {
    let mut z = SecurityZone::new(name);
    for &i in ifaces {
        z = z.with_interface(i);
    }
    cfg.security_mut().security_zones.insert(name.into(), z);
}

pub(crate) fn add_bgp_peer<'a>(
    bgp: &'a mut BgpProcess,
    peer_ip: &str,
    remote_as: u32,
) -> &'a mut BgpNeighbor {
    let ip: IpAddr = peer_ip.parse().expect("valid peer IP");
    let mut n = BgpNeighbor::new(ip);
    n.remote_as = Some(remote_as);
    bgp.neighbors.entry(ip).or_insert(n)
}

pub(crate) fn col_names(table: &AnswerTable) -> Vec<&str> {
    table.columns().iter().map(|c| c.name.as_str()).collect()
}

pub(crate) fn find_row2<'a>(
    table: &'a AnswerTable,
    c1: &str,
    v1: &str,
    c2: &str,
    v2: &str,
) -> &'a AnswerRow {
    table
        .rows()
        .iter()
        .find(|r| row_str(r, c1) == Some(v1) && row_str(r, c2) == Some(v2))
        .unwrap_or_else(|| panic!("expected row with {c1}=={v1:?} and {c2}=={v2:?}"))
}

pub(crate) fn has_row(table: &AnswerTable, preds: &[(&str, &str)]) -> bool {
    table
        .rows()
        .iter()
        .any(|r| preds.iter().all(|&(c, v)| row_str(r, c) == Some(v)))
}

pub(crate) fn assert_row_strs(row: &AnswerRow, expected: &[(&str, &str)]) {
    for &(col, val) in expected {
        assert_eq!(row_str(row, col), Some(val), "col {col}");
    }
}

pub(crate) fn assert_row_vals(row: &AnswerRow, expected: &[(&str, AnswerValue)]) {
    for (col, val) in expected {
        assert_eq!(row.get(col), Some(val), "col {col}");
    }
}
