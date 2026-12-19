//! Shared `#[cfg(test)]` builders and table-parity helpers for inline unit tests.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{Flow, TcpFlags};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, StaticRoute, StaticRouteNextHop,
};

use crate::answer::AnswerTable;

pub(crate) fn v4_pfx(cidr: &str) -> Ipv4Prefix {
    cidr.parse().expect("valid ipv4 prefix")
}

pub(crate) fn ip_pfx(cidr: &str) -> IpPrefix {
    cidr.parse().expect("valid ip prefix")
}

pub(crate) fn v4_ip(ip: &str) -> IpAddr {
    IpAddr::V4(ip.parse::<Ipv4Addr>().expect("valid ipv4 addr"))
}

pub(crate) fn cfg(hostname: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(hostname.to_string());
    model
}

pub(crate) fn dev(hostname: &str) -> NeutralDeviceConfig {
    NeutralDeviceConfig::from_model(cfg(hostname))
}

pub(crate) fn add_v4_iface<'a>(
    model: &'a mut NeutralConfig,
    name: &str,
    cidr: &str,
) -> &'a mut NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4_pfx(cidr));
    model.interfaces.entry(name.to_string()).or_insert(iface)
}

pub(crate) fn static_route(prefix: &str, next_hop: StaticRouteNextHop) -> StaticRoute {
    StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: ip_pfx(prefix),
        next_hop,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

pub(crate) fn push_static_ip(model: &mut NeutralConfig, prefix: &str, next_hop_ip: &str) {
    model.routing.static_routes.push(static_route(
        prefix,
        StaticRouteNextHop::Ip {
            address: v4_ip(next_hop_ip),
        },
    ));
}

pub(crate) fn push_static_iface_ip(
    model: &mut NeutralConfig,
    prefix: &str,
    iface: &str,
    next_hop_ip: &str,
) {
    model.routing.static_routes.push(static_route(
        prefix,
        StaticRouteNextHop::InterfaceAndIp {
            interface: iface.to_string(),
            address: v4_ip(next_hop_ip),
        },
    ));
}

pub(crate) fn push_static_discard(model: &mut NeutralConfig, prefix: &str) {
    model
        .routing
        .static_routes
        .push(static_route(prefix, StaticRouteNextHop::Discard));
}

pub(crate) fn tcp_flow(
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    tcp_flags: TcpFlags,
) -> Flow {
    Flow {
        src_ip: v4_ip(src_ip),
        dst_ip: v4_ip(dst_ip),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags,
    }
}

pub(crate) fn deny_all_acl(name: &str) -> IpAccessList {
    IpAccessList {
        name: name.to_string(),
        lines: vec![AclLine {
            sequence: Some(10),
            name: None,
            action: AclAction::Deny,
            protocol: IpProtocol::Any,
            src_prefix: None,
            src_object_group: None,
            dst_prefix: None,
            dst_object_group: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            service_object_group: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log: false,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        }],
    }
}

pub(crate) fn zone_firewall_base(allow_https_log: bool) -> NeutralConfig {
    let mut fw = NeutralConfig::new();
    add_v4_iface(&mut fw, "port1", "192.0.2.1/24");
    add_v4_iface(&mut fw, "port2", "198.51.100.1/24");
    for (z, iface) in [("trust", "port1"), ("untrust", "port2")] {
        fw.security_mut().security_zones.insert(
            z.to_string(),
            hier_config_ir::SecurityZone::new(z).with_interface(iface),
        );
    }
    let mut rule = hier_config_ir::ZonePolicyRule::new("allow-https", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_src_prefix(ip_pfx("192.0.2.0/24"))
        .with_dst_prefix(ip_pfx("198.51.100.0/24"))
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(hier_config_ir::PortRange::single(443));
    if allow_https_log {
        rule = rule.with_application("HTTPS").with_log(true);
    }
    fw.security_mut()
        .zone_policies
        .push(std::sync::Arc::new(rule));
    fw
}

pub(crate) fn wrap_fw_client_server(fw: NeutralConfig) -> hier_config_topology::NetworkSnapshot {
    hier_config_topology::NetworkSnapshot::new()
        .with_device("fw1", NeutralDeviceConfig::from_model(fw))
        .with_host(
            hier_config_topology::HostEndpoint::new("client", "eth0")
                .with_ipv4(v4_pfx("192.0.2.10/24"))
                .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        )
        .with_host(
            hier_config_topology::HostEndpoint::new("server", "eth0")
                .with_ipv4(v4_pfx("198.51.100.10/24"))
                .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
        )
}

pub(crate) fn assert_table_parity(actual: &AnswerTable, expected: &AnswerTable) {
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual, expected);
    assert_eq!(expected, actual);
    for i in 0..expected.len() {
        assert_eq!(actual.row_at(i), expected.row_at(i));
    }
    assert!(actual.row_at(expected.len()).is_none());
    assert_eq!(actual.iter().len(), expected.len());
    assert!(actual.iter().eq(expected.iter()));
    assert_eq!(
        actual.to_json_value().expect("actual json"),
        expected.to_json_value().expect("expected json")
    );
}

#[allow(unused_macros)]
macro_rules! assert_row_cols {
    ($row:expr, $( $col:literal => $val:expr ),* $(,)?) => {{
        let __row = &$row;
        $(
            assert_eq!(
                __row.get($col),
                Some(&$crate::answer::AnswerValue::from($val)),
                "column {} mismatch",
                $col
            );
        )*
    }};
}
#[allow(unused_imports)]
pub(crate) use assert_row_cols;
