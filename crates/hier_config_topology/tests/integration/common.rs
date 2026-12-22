#![allow(dead_code)]

use hier_config_core::Platform;
use hier_config_ir::{
    FhrpProtocol, FirstHopRedundancyGroup, Ipv4Prefix, Ipv6Prefix, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVlan, ResidualConfig, SecretValue,
    SwitchportMode, TunnelConfig,
};
use hier_config_topology::{
    Layer1Edge, Layer1Topology, Layer2Topology, Layer3Topology, NetworkSnapshot, NodeInterface,
};
use std::net::{IpAddr, Ipv4Addr};

pub(crate) fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

pub(crate) fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

pub(crate) const fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub(crate) fn ni(node: &str, iface: &str) -> NodeInterface {
    NodeInterface::new(node, iface)
}

pub(crate) fn routed_iface(name: &str, ipv4: &[&str]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().ipv4_addresses = ipv4.iter().map(|s| v4(s)).collect();
    iface
}

pub(crate) fn routed_iface1(name: &str, ipv4: &str) -> NeutralInterface {
    routed_iface(name, &[ipv4])
}

pub(crate) fn access_iface(name: &str, vlan: u16) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Access);
    iface.l2_mut().access_vlan = Some(vlan);
    iface
}

pub(crate) fn trunk_iface(name: &str, native: Option<u16>, allowed: &[u16]) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    iface.l2_mut().native_vlan = native;
    iface.l2_mut().allowed_vlans = allowed.iter().copied().collect();
    iface
}

pub(crate) fn svi_iface(name: &str, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(ipv4));
    iface
}

pub(crate) fn dot1q_subiface(name: &str, vlan: u16, ipv4: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().native_vlan = Some(vlan);
    iface.l3_mut().ipv4_addresses.push(v4(ipv4));
    iface
}

pub(crate) fn bundle_member_iface(name: &str, bundle_id: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.set_bundle_id(bundle_id.to_string());
    iface
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn fhrp_iface(
    name: &str,
    ipv4: Option<&str>,
    ipv6: Option<&str>,
    protocol: FhrpProtocol,
    group_id: u16,
    virtual_ip: IpAddr,
    priority: u16,
    preempt: bool,
) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    if let Some(ip) = ipv4 {
        iface.l2_mut().mode = Some(SwitchportMode::Routed);
        iface.l3_mut().ipv4_addresses.push(v4(ip));
    }
    if let Some(ip) = ipv6 {
        iface.l3_mut().ipv6_addresses.push(v6(ip));
    }
    iface
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol,
            group_id,
            virtual_ip,
            priority,
            preempt,
            virtual_mac: None,
            auth: None,
        });
    iface
}

pub(crate) fn tunnel_iface(
    name: &str,
    ipv4: Option<&str>,
    source_ip: Option<IpAddr>,
    destination_ip: Option<IpAddr>,
    tunnel_key: Option<u32>,
    ipsec: Option<(&str, &str)>,
) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    if let Some(ip) = ipv4 {
        iface.l2_mut().mode = Some(SwitchportMode::Routed);
        iface.l3_mut().ipv4_addresses.push(v4(ip));
    }
    iface.tunnel = Some(Box::new(TunnelConfig {
        source_ip,
        destination_ip,
        mode: None,
        tunnel_key,
        ipsec_profile: ipsec.map(|(p, _)| p.to_string()),
        pre_shared_key: ipsec.map(|(_, k)| SecretValue::new(k)),
    }));
    iface
}

pub(crate) fn ifaces_model(
    interfaces: impl IntoIterator<Item = NeutralInterface>,
) -> NeutralConfig {
    model_with_interfaces(None, &[], interfaces)
}

pub(crate) fn model_with_interfaces(
    hostname: Option<&str>,
    vlans: &[u16],
    interfaces: impl IntoIterator<Item = NeutralInterface>,
) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = hostname.map(str::to_string);
    for &vid in vlans {
        cfg.switching_mut().vlans.insert(vid, NeutralVlan::new(vid));
    }
    for iface in interfaces {
        cfg.interfaces.insert(iface.name.to_string(), iface);
    }
    cfg
}

pub(crate) fn device_with_interfaces(
    hostname: &str,
    interfaces: impl IntoIterator<Item = NeutralInterface>,
) -> NeutralDeviceConfig {
    NeutralDeviceConfig::from_model(model_with_interfaces(Some(hostname), &[], interfaces))
}

pub(crate) fn device_with_platform(
    model: NeutralConfig,
    platform: Platform,
) -> NeutralDeviceConfig {
    let mut residual = ResidualConfig::empty();
    residual.source_platform = Some(platform);
    NeutralDeviceConfig::new(model, residual)
}

pub(crate) fn l1_bidir(edges: &[(&str, &str, &str, &str)]) -> Layer1Topology {
    let mut l1 = Layer1Topology::new();
    for &(n1, i1, n2, i2) in edges {
        l1.add_bidirectional_edge(ni(n1, i1), ni(n2, i2));
    }
    l1
}

pub(crate) fn l1_edges(edges: &[(&str, &str, &str, &str)]) -> Layer1Topology {
    Layer1Topology::from_edges(
        edges
            .iter()
            .map(|&(n1, i1, n2, i2)| Layer1Edge::new(ni(n1, i1), ni(n2, i2))),
    )
}

pub(crate) fn snap_models<'a>(
    devs: impl IntoIterator<Item = (&'a str, NeutralConfig)>,
) -> NetworkSnapshot {
    devs.into_iter().fold(NetworkSnapshot::new(), |s, (n, c)| {
        s.with_device(n, NeutralDeviceConfig::from_model(c))
    })
}

pub(crate) fn snap_devs<'a>(
    devs: impl IntoIterator<Item = (&'a str, NeutralDeviceConfig)>,
) -> NetworkSnapshot {
    devs.into_iter()
        .fold(NetworkSnapshot::new(), |s, (n, d)| s.with_device(n, d))
}

pub(crate) fn assert_l2_same(l2: &Layer2Topology, a: (&str, &str), b: (&str, &str), same: bool) {
    assert_eq!(
        l2.in_same_broadcast_domain(&ni(a.0, a.1), &ni(b.0, b.1)),
        same
    );
}

pub(crate) fn assert_l3_edge(l3: &Layer3Topology, a: (&str, &str), b: (&str, &str), present: bool) {
    assert_eq!(l3.contains_endpoints(&ni(a.0, a.1), &ni(b.0, b.1)), present);
}

pub(crate) type Ep<'a> = (&'a str, &'a str);

pub(crate) fn assert_l2_pairs(l2: &Layer2Topology, pairs: &[(Ep<'_>, Ep<'_>, bool)]) {
    for &(a, b, same) in pairs {
        assert_l2_same(l2, a, b, same);
    }
}

pub(crate) fn assert_l3_edges(l3: &Layer3Topology, pairs: &[(Ep<'_>, Ep<'_>, bool)]) {
    for &(a, b, present) in pairs {
        assert_l3_edge(l3, a, b, present);
    }
}
