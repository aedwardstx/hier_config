//! Cisco ASA (`cisco_asa`) firewall configuration codec.
//!
//! Lowers Cisco ASA `nameif`, `security-level`, interface IPv4 addressing,
//! `object network` / `object-group network`, extended & standard `access-list`
//! rules, `access-group` bindings, `route <nameif>` static routes, and ASA
//! `nat` statements into [`NeutralConfig`] (including synthesized security zones
//! per `nameif` and stateful higher-to-lower security-level zone policies).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::frr_cumulus_codecs::make_static_route;
use crate::mpls_codecs::ensure_iface;
use crate::platforms::vrp_comware_common::mask_bits_to_plen;
use hier_config_ir::CatalogMap;
use hier_config_ir::eigrp_rip::{
    EigrpInterfaceConfig, EigrpKValues, EigrpNetwork, EigrpProcess, EigrpSeedMetric,
};
use hier_config_ir::firewall::{SecurityZone, ZonePolicyRule};
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, ServiceObjectEntry,
    ServiceObjectGroup,
};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::schema::{
    AaaLoginMethodList, AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralVrf,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef,
};
use hier_config_ir::secret::SecretValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsaServiceGroupProto {
    Untyped,
    Tcp,
    Udp,
    TcpUdp,
}

#[derive(Debug, Default)]
struct AsaProtocolObjectGroup {
    protocols: Vec<IpProtocol>,
    nested_groups: Vec<String>,
}

enum AsaStanza {
    Interface(String),
    Context(String),
    RouterEigrp(usize),
    AaaServerHost {
        group: String,
        host: String,
    },
    NetworkObjectGroup {
        name: String,
        is_single_object: bool,
    },
    ServiceObjectGroup {
        name: String,
        proto: AsaServiceGroupProto,
    },
    ProtocolObjectGroup(String),
}

struct PendingAsaAaaHost {
    group: String,
    nameif: String,
    host: String,
    line: String,
}

struct PendingAsaEigrpPassive {
    proc_idx: usize,
    nameif: String,
    active: bool,
}

const BUILTIN_ASA_SERVICES: &[(&str, IpProtocol)] = &[
    ("icmp", IpProtocol::Icmp),
    ("tcp", IpProtocol::Tcp),
    ("udp", IpProtocol::Udp),
    ("ip", IpProtocol::Any),
    ("esp", IpProtocol::Esp),
    ("ah", IpProtocol::Ah),
    ("gre", IpProtocol::Gre),
];

fn populate_builtin_asa_service_objects(model: &mut NeutralConfig) {
    for &(name, protocol) in BUILTIN_ASA_SERVICES {
        let mut grp = ServiceObjectGroup::new(name);
        grp.entries.push(ServiceObjectEntry {
            protocol,
            ..ServiceObjectEntry::default()
        });
        model
            .security_mut()
            .service_object_groups
            .insert(name.to_string(), Arc::new(grp));
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::ServiceObjectGroup, name));
    }
}

/// Parses a Cisco ASA running configuration into a [`NeutralConfig`].
fn ensure_asa_network_group(model: &mut NeutralConfig, gname: &str) {
    model
        .security_mut()
        .network_object_groups
        .entry(gname.to_string())
        .or_insert_with(|| Arc::new(NetworkObjectGroup::new(gname)));
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::NetworkObjectGroup, gname));
}

fn ensure_asa_service_group(model: &mut NeutralConfig, gname: &str) {
    model
        .security_mut()
        .service_object_groups
        .entry(gname.to_string())
        .or_insert_with(|| Arc::new(ServiceObjectGroup::new(gname)));
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::ServiceObjectGroup, gname));
}

fn parse_ip_mask_prefix(ip_tok: &str, mask_tok: &str) -> Option<Ipv4Prefix> {
    let (ip, mask) = (
        ip_tok.parse::<Ipv4Addr>().ok()?,
        mask_tok.parse::<Ipv4Addr>().ok()?,
    );
    Ipv4Prefix::new(ip, mask_bits_to_plen(u32::from(mask))?).ok()
}

fn push_asa_ref(
    model: &mut NeutralConfig,
    kind: StructureKind,
    target: impl Into<String>,
    context: impl Into<String>,
    line: &str,
) {
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(kind, target),
        context: context.into(),
        line_text: Some(line.to_string()),
    });
}

#[must_use]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_cisco_asa_config(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    populate_builtin_asa_service_objects(&mut model);

    // Lowercased `nameif` -> canonical interface name for case-insensitive ASA lookups.
    let mut nameif_to_iface: BTreeMap<String, String> = BTreeMap::new();
    let mut iface_to_nameif: BTreeMap<String, String> = BTreeMap::new();
    let mut iface_sec_level: BTreeMap<String, u8> = BTreeMap::new();
    let mut protocol_object_groups: BTreeMap<String, AsaProtocolObjectGroup> = BTreeMap::new();

    let mut current_stanza: Option<AsaStanza> = None;

    // Deferred bindings so config ordering never breaks nameif or object-group resolution.
    let mut pending_acls: Vec<String> = Vec::new();
    let mut pending_access_groups: Vec<String> = Vec::new();
    let mut pending_routes: Vec<String> = Vec::new();
    let mut pending_aaa_hosts: Vec<PendingAsaAaaHost> = Vec::new();
    let mut pending_eigrp_passive: Vec<PendingAsaEigrpPassive> = Vec::new();
    let mut aaa_groups: BTreeMap<String, AaaLoginMethodList> = BTreeMap::new();

    // ASA NAT evaluation order:
    // Section 1: Manual Twice-NAT (before-auto)
    // Section 2: Object Auto-NAT (indented under `object network <name>`)
    // Section 3: Manual Twice-NAT (`after-auto`)
    let mut section1_nat: Vec<PendingAsaNat> = Vec::new();
    let mut section2_nat: Vec<PendingAsaNat> = Vec::new();
    let mut section3_nat: Vec<PendingAsaNat> = Vec::new();

    for raw_line in input.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with("ASA Version") {
            continue;
        }
        let indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');

        if !indented {
            current_stanza = None;

            if let Some(rest) = trimmed.strip_prefix("hostname ") {
                model.system.hostname = Some(rest.trim().to_string());
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("interface ") {
                let ifname = rest.trim().to_string();
                let _ = ensure_iface(&mut model, &ifname);
                current_stanza = Some(AsaStanza::Interface(ifname));
                continue;
            }
            if let Some((gname, is_single_object)) = trimmed
                .strip_prefix("object-group network ")
                .map(|r| (r.trim().to_string(), false))
                .or_else(|| {
                    trimmed
                        .strip_prefix("object network ")
                        .map(|r| (r.trim().to_string(), true))
                })
            {
                ensure_asa_network_group(&mut model, &gname);
                current_stanza = Some(AsaStanza::NetworkObjectGroup {
                    name: gname,
                    is_single_object,
                });
                continue;
            }
            if let Some(rest) = trimmed
                .strip_prefix("object-group service ")
                .or_else(|| trimmed.strip_prefix("object service "))
            {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if let Some(&gname_tok) = toks.first() {
                    let gname = gname_tok.to_string();
                    let proto = if trimmed.starts_with("object-group ") {
                        match toks.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                            Some("tcp") => AsaServiceGroupProto::Tcp,
                            Some("udp") => AsaServiceGroupProto::Udp,
                            Some("tcp-udp") => AsaServiceGroupProto::TcpUdp,
                            _ => AsaServiceGroupProto::Untyped,
                        }
                    } else {
                        AsaServiceGroupProto::Untyped
                    };
                    ensure_asa_service_group(&mut model, &gname);
                    current_stanza = Some(AsaStanza::ServiceObjectGroup { name: gname, proto });
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("object-group protocol ") {
                let gname = rest.trim().to_string();
                if !gname.is_empty() {
                    protocol_object_groups.entry(gname.clone()).or_default();
                    ensure_asa_service_group(&mut model, &gname);
                    current_stanza = Some(AsaStanza::ProtocolObjectGroup(gname));
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("context ") {
                let ctx_name = rest.split_whitespace().next().unwrap_or("").to_string();
                if !ctx_name.is_empty() {
                    model
                        .vrfs
                        .entry(ctx_name.clone())
                        .or_insert_with(|| NeutralVrf {
                            name: ctx_name.clone(),
                            ..NeutralVrf::default()
                        });
                    model
                        .defined_structures_mut()
                        .insert(StructureId::new(StructureKind::Vrf, ctx_name.clone()));
                    current_stanza = Some(AsaStanza::Context(ctx_name));
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("router eigrp ") {
                if let Ok(asn) = rest.trim().parse::<u32>() {
                    let idx = model.routing.eigrp_processes.len();
                    model.routing.eigrp_processes.push(EigrpProcess::new(asn));
                    current_stanza = Some(AsaStanza::RouterEigrp(idx));
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("aaa-server ") {
                if let Some((group, host)) =
                    parse_asa_aaa_server_top(rest, trimmed, &mut aaa_groups, &mut pending_aaa_hosts)
                {
                    current_stanza = Some(AsaStanza::AaaServerHost { group, host });
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("aaa authentication ") {
                parse_asa_aaa_authentication(rest, trimmed, &mut model);
                continue;
            }
            if trimmed.starts_with("nat ") {
                if let Some((is_after_auto, pending)) = parse_asa_manual_nat_line(trimmed) {
                    if is_after_auto {
                        section3_nat.push(pending);
                    } else {
                        section1_nat.push(pending);
                    }
                }
                continue;
            }
            if trimmed.starts_with("access-list ") {
                pending_acls.push(trimmed.to_string());
                continue;
            }
            if trimmed.starts_with("access-group ") {
                pending_access_groups.push(trimmed.to_string());
                continue;
            }
            if trimmed.starts_with("route ") {
                pending_routes.push(trimmed.to_string());
            }
            continue;
        }

        // Indented children inside active stanza.
        match &current_stanza {
            Some(AsaStanza::Interface(ifname)) => {
                if let Some(rest) = trimmed.strip_prefix("nameif ") {
                    let zname = rest.trim().to_string();
                    nameif_to_iface.insert(zname.to_ascii_lowercase(), ifname.clone());
                    iface_to_nameif.insert(ifname.clone(), zname.clone());
                    let zone = model
                        .security_mut()
                        .security_zones
                        .entry(zname.clone())
                        .or_insert_with(|| SecurityZone::new(zname));
                    zone.interfaces.insert(ifname.clone());
                } else if let Some(rest) = trimmed.strip_prefix("security-level ") {
                    if let Ok(level) = rest.trim().parse::<u8>() {
                        iface_sec_level.insert(ifname.clone(), level);
                    }
                } else if let Some(rest) = trimmed.strip_prefix("ip address ") {
                    let toks: Vec<&str> = rest.split_whitespace().collect();
                    if toks.len() >= 2
                        && let Some(pfx) = parse_ip_mask_prefix(toks[0], toks[1])
                        && let Some(iface) = model.interfaces.get_mut(ifname)
                        && !iface.ipv4_addresses().contains(&pfx)
                    {
                        iface.l3_mut().ipv4_addresses.push(pfx);
                    }
                } else if let Some(rest) = trimmed.strip_prefix("channel-group ") {
                    let toks: Vec<&str> = rest.split_whitespace().collect();
                    if let Some(Ok(gid)) = toks.first().map(|t| t.parse::<u32>())
                        && let Some(iface) = model.interfaces.get_mut(ifname)
                    {
                        iface.set_bundle_id(format!("Port-channel{gid}"));
                    }
                } else if let Some((is_bw, val_s)) = trimmed
                    .strip_prefix("bandwidth ")
                    .map(|s| (true, s))
                    .or_else(|| trimmed.strip_prefix("delay ").map(|s| (false, s)))
                {
                    if let Ok(val) = val_s.trim().parse::<u32>()
                        && let Some(iface) = model.interfaces.get_mut(ifname)
                    {
                        let e = iface
                            .protocols_mut()
                            .eigrp
                            .get_or_insert_with(EigrpInterfaceConfig::default);
                        if is_bw {
                            e.bandwidth_kbps = Some(val);
                        } else {
                            e.delay_tens_usec = Some(val);
                        }
                    }
                } else if matches!(trimmed, "shutdown" | "no shutdown")
                    && let Some(iface) = model.interfaces.get_mut(ifname)
                {
                    iface.enabled = trimmed == "no shutdown";
                }
            }
            Some(AsaStanza::Context(ctx_name)) => {
                parse_asa_context_child(ctx_name, trimmed, &mut model);
            }
            Some(AsaStanza::RouterEigrp(proc_idx)) => {
                parse_asa_eigrp_child(*proc_idx, trimmed, &mut pending_eigrp_passive, &mut model);
            }
            Some(AsaStanza::AaaServerHost { group, host }) => {
                if let Some(secret) = trimmed.strip_prefix("key ") {
                    let secret = secret.trim();
                    if !secret.is_empty() {
                        model.secrets_mut().insert(
                            format!("aaa-server:{group}:{host}:key"),
                            SecretValue::new(secret),
                        );
                    }
                }
            }
            Some(AsaStanza::NetworkObjectGroup {
                name: gname,
                is_single_object,
            }) => {
                if *is_single_object && trimmed.starts_with("nat ") {
                    if let Some(pending) = parse_asa_object_auto_nat_line(gname, trimmed) {
                        section2_nat.push(pending);
                    }
                    continue;
                }
                let toks: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(grp_arc) = model.security_mut().network_object_groups.get_mut(gname) {
                    let grp = Arc::make_mut(grp_arc);
                    match toks.as_slice() {
                        ["host", ip_s, ..] | ["network-object", "host", ip_s, ..] => {
                            if let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                                && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
                            {
                                grp.prefixes.push(pfx);
                            }
                        }
                        ["subnet", ip_s, mask_s, ..] => {
                            if let Some(pfx) = parse_ip_mask_prefix(ip_s, mask_s) {
                                grp.prefixes.push(pfx);
                            }
                        }
                        ["network-object", a, b, ..] => {
                            if a.eq_ignore_ascii_case("host")
                                && let Ok(ip) = b.parse::<Ipv4Addr>()
                                && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
                            {
                                grp.prefixes.push(pfx);
                            } else if a.eq_ignore_ascii_case("object") {
                                grp.nested_groups.push((*b).to_string());
                            } else if let Some(pfx) = parse_ip_mask_prefix(a, b) {
                                grp.prefixes.push(pfx);
                            }
                        }
                        ["range", s_ip, e_ip, ..] => {
                            if let (Ok(start_ip), Ok(end_ip)) =
                                (s_ip.parse::<Ipv4Addr>(), e_ip.parse::<Ipv4Addr>())
                            {
                                if let Ok(pfx) = Ipv4Prefix::new(start_ip, 32) {
                                    grp.prefixes.push(pfx);
                                }
                                model.security_mut().nat_pools.insert(
                                    gname.clone(),
                                    NatPool {
                                        name: gname.clone(),
                                        start_ip,
                                        end_ip,
                                        prefix_len: 32,
                                    },
                                );
                                model.defined_structures_mut().insert(StructureId::new(
                                    StructureKind::NatPool,
                                    gname.clone(),
                                ));
                            }
                        }
                        ["group-object", name, ..] => grp.nested_groups.push((*name).to_string()),
                        _ => {}
                    }
                }
            }
            Some(AsaStanza::ServiceObjectGroup { name: gname, proto }) => {
                parse_asa_service_group_child(gname, *proto, trimmed, &mut model);
            }
            Some(AsaStanza::ProtocolObjectGroup(gname)) => {
                parse_asa_protocol_group_child(
                    gname,
                    trimmed,
                    &mut protocol_object_groups,
                    &mut model,
                );
            }
            None => {}
        }
    }

    // Materialize ACLs, access-groups, and static routes now that all interfaces
    // and object-groups are populated.
    for line in &pending_acls {
        parse_asa_acl_line(line, &protocol_object_groups, &mut model);
    }
    for line in &pending_access_groups {
        parse_asa_access_group(line, &nameif_to_iface, &mut model);
    }
    for line in &pending_routes {
        parse_asa_route(line, &nameif_to_iface, &mut model);
    }
    for entry in &pending_aaa_hosts {
        let resolved_iface = resolve_asa_nameif_or_iface(&entry.nameif, &nameif_to_iface, &model);
        push_asa_ref(
            &mut model,
            StructureKind::Interface,
            &resolved_iface,
            format!("aaa-server {} host {}", entry.group, entry.host),
            &entry.line,
        );
        let list = aaa_groups
            .entry(entry.group.clone())
            .or_insert_with(|| AaaLoginMethodList {
                list_name: entry.group.clone(),
                methods: Vec::new(),
                source_line: Some(entry.line.clone()),
            });
        list.methods
            .push(format!("host:{}@{resolved_iface}", entry.host));
    }
    for list in aaa_groups.into_values() {
        model.management_mut().aaa.login_lists.push(list);
    }
    for entry in &pending_eigrp_passive {
        let resolved_iface = resolve_asa_nameif_or_iface(&entry.nameif, &nameif_to_iface, &model);
        if let Some(proc) = model.routing.eigrp_processes.get_mut(entry.proc_idx) {
            if entry.active {
                proc.active_interfaces.insert(resolved_iface);
            } else {
                proc.passive_interfaces.insert(resolved_iface);
            }
        }
    }

    // Materialize ASA NAT rules in strict 3-section order:
    // Section 1 (before-auto) -> Section 2 (object auto-NAT, sorted by ASA precedence) -> Section 3 (after-auto).
    sort_asa_object_auto_nat(&mut section2_nat, &nameif_to_iface, &model);
    materialize_asa_nat_section("s1", &section1_nat, &nameif_to_iface, &mut model);
    materialize_asa_nat_section("s2", &section2_nat, &nameif_to_iface, &mut model);
    materialize_asa_nat_section("s3", &section3_nat, &nameif_to_iface, &mut model);

    // Synthesize ASA's default stateful higher-security-level -> lower-security-level
    // permit policy when multiple zones have security levels configured.
    let mut nameif_sec_level: BTreeMap<String, u8> = BTreeMap::new();
    for (ifname, &level) in &iface_sec_level {
        if let Some(zname) = iface_to_nameif.get(ifname) {
            nameif_sec_level.insert(zname.clone(), level);
        }
    }
    for (src_z, &src_lvl) in &nameif_sec_level {
        for (dst_z, &dst_lvl) in &nameif_sec_level {
            if src_z == dst_z {
                continue;
            }
            let action = if src_lvl > dst_lvl {
                AclAction::Permit
            } else {
                AclAction::Deny
            };
            let mut rule = ZonePolicyRule::new(format!("asa-seclevel-{src_z}-to-{dst_z}"), action);
            rule.src_zones.insert(src_z.clone());
            rule.dst_zones.insert(dst_z.clone());
            model.security_mut().zone_policies.push(Arc::new(rule));
        }
    }

    model
}

fn parse_asa_protocol_token(tok: &str) -> Option<IpProtocol> {
    match tok.to_ascii_lowercase().as_str() {
        "ip" => Some(IpProtocol::Any),
        "tcp" => Some(IpProtocol::Tcp),
        "udp" => Some(IpProtocol::Udp),
        "icmp" => Some(IpProtocol::Icmp),
        "icmp6" | "icmpv6" => Some(IpProtocol::Icmpv6),
        "esp" => Some(IpProtocol::Esp),
        "ah" => Some(IpProtocol::Ah),
        "gre" => Some(IpProtocol::Gre),
        "igmp" => Some(IpProtocol::Igmp),
        "ospf" => Some(IpProtocol::Ospf),
        other => other.parse::<u8>().ok().map(IpProtocol::Number),
    }
}

fn parse_asa_port_op(toks: &[&str]) -> Option<(PortRange, usize)> {
    let op = toks.first()?.to_ascii_lowercase();
    match op.as_str() {
        "eq" if toks.len() >= 2 => {
            let port = parse_asa_port(toks[1])?;
            Some((PortRange::single(port), 2))
        }
        "range" if toks.len() >= 3 => {
            let lo = parse_asa_port(toks[1])?;
            let hi = parse_asa_port(toks[2])?;
            Some((PortRange::new(lo, hi).ok()?, 3))
        }
        "gt" if toks.len() >= 2 => {
            let bound = parse_asa_port(toks[1])?;
            let start = bound.checked_add(1)?;
            Some((PortRange::new(start, u16::MAX).ok()?, 2))
        }
        "lt" if toks.len() >= 2 => {
            let bound = parse_asa_port(toks[1])?;
            let end = bound.checked_sub(1)?;
            Some((PortRange::new(0, end).ok()?, 2))
        }
        _ => None,
    }
}

fn push_port_object_entries(
    grp: &mut ServiceObjectGroup,
    group_proto: AsaServiceGroupProto,
    range: PortRange,
) {
    let protos: &[IpProtocol] = match group_proto {
        AsaServiceGroupProto::Tcp => &[IpProtocol::Tcp],
        AsaServiceGroupProto::Udp => &[IpProtocol::Udp],
        AsaServiceGroupProto::TcpUdp => &[IpProtocol::Tcp, IpProtocol::Udp],
        AsaServiceGroupProto::Untyped => &[IpProtocol::Any],
    };
    for &protocol in protos {
        grp.entries.push(ServiceObjectEntry {
            protocol,
            dst_ports: vec![range],
            ..ServiceObjectEntry::default()
        });
    }
}

fn push_service_object_entries(grp: &mut ServiceObjectGroup, toks: &[&str]) -> Option<String> {
    if (toks[1].eq_ignore_ascii_case("object") || toks[1].eq_ignore_ascii_case("object-group"))
        && toks.len() >= 3
    {
        let nested = toks[2].to_string();
        grp.nested_groups.push(nested.clone());
        return Some(nested);
    }
    let protos: Vec<IpProtocol> = if toks[1].eq_ignore_ascii_case("tcp-udp") {
        vec![IpProtocol::Tcp, IpProtocol::Udp]
    } else {
        vec![parse_asa_protocol_token(toks[1])?]
    };
    let mut src_ports = Vec::new();
    let mut dst_ports = Vec::new();
    let mut idx = 2;
    while idx < toks.len() {
        let target = if toks[idx].eq_ignore_ascii_case("source") {
            Some(&mut src_ports)
        } else if toks[idx].eq_ignore_ascii_case("destination") {
            Some(&mut dst_ports)
        } else {
            None
        };
        idx += 1;
        if let Some(out) = target
            && let Some((r, used)) = parse_asa_port_op(&toks[idx..])
        {
            out.push(r);
            idx += used;
        }
    }
    for protocol in protos {
        grp.entries.push(ServiceObjectEntry {
            protocol,
            src_ports: src_ports.clone(),
            dst_ports: dst_ports.clone(),
            ..ServiceObjectEntry::default()
        });
    }
    None
}

fn parse_asa_service_group_child(
    gname: &str,
    group_proto: AsaServiceGroupProto,
    line: &str,
    model: &mut NeutralConfig,
) {
    let toks: Vec<&str> = line.split_whitespace().collect();
    let Some(first) = toks.first().map(|s| s.to_ascii_lowercase()) else {
        return;
    };
    let mut nested_ref: Option<String> = None;

    if let Some(grp_arc) = model.security_mut().service_object_groups.get_mut(gname) {
        let grp = Arc::make_mut(grp_arc);
        match first.as_str() {
            "port-object" => {
                if let Some((range, _)) = parse_asa_port_op(&toks[1..]) {
                    push_port_object_entries(grp, group_proto, range);
                }
            }
            "group-object" | "port-object-group" if toks.len() >= 2 => {
                let nested = toks[1].to_string();
                grp.nested_groups.push(nested.clone());
                nested_ref = Some(nested);
            }
            "service-object" | "service" if toks.len() >= 2 => {
                nested_ref = push_service_object_entries(grp, &toks);
            }
            _ => {}
        }
    }

    if let Some(nested) = nested_ref {
        push_asa_ref(
            model,
            StructureKind::ServiceObjectGroup,
            nested,
            format!("object-group service {gname}"),
            line,
        );
    }
}

fn parse_asa_protocol_group_child(
    gname: &str,
    line: &str,
    protocol_object_groups: &mut BTreeMap<String, AsaProtocolObjectGroup>,
    model: &mut NeutralConfig,
) {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 2 {
        return;
    }
    let first = toks[0].to_ascii_lowercase();
    match first.as_str() {
        "protocol-object" => {
            if let Some(proto) = parse_asa_protocol_token(toks[1]) {
                protocol_object_groups
                    .entry(gname.to_string())
                    .or_default()
                    .protocols
                    .push(proto);
                if let Some(grp_arc) = model.security_mut().service_object_groups.get_mut(gname) {
                    Arc::make_mut(grp_arc).entries.push(ServiceObjectEntry {
                        protocol: proto,
                        ..ServiceObjectEntry::default()
                    });
                }
            }
        }
        "group-object" => {
            let nested = toks[1].to_string();
            protocol_object_groups
                .entry(gname.to_string())
                .or_default()
                .nested_groups
                .push(nested.clone());
            if let Some(grp_arc) = model.security_mut().service_object_groups.get_mut(gname) {
                Arc::make_mut(grp_arc).nested_groups.push(nested.clone());
            }
            push_asa_ref(
                model,
                StructureKind::ServiceObjectGroup,
                nested,
                format!("object-group protocol {gname}"),
                line,
            );
        }
        _ => {}
    }
}

fn expand_protocol_object_group(
    name: &str,
    groups: &BTreeMap<String, AsaProtocolObjectGroup>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<IpProtocol>,
) {
    if !visited.insert(name.to_string()) {
        return;
    }
    if let Some(grp) = groups.get(name) {
        for &p in &grp.protocols {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        for nested in &grp.nested_groups {
            expand_protocol_object_group(nested, groups, visited, out);
        }
    }
}

fn expand_service_object_group(
    name: &str,
    groups: &CatalogMap<ServiceObjectGroup>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<ServiceObjectEntry>,
) {
    if !visited.insert(name.to_string()) {
        return;
    }
    if let Some(grp) = groups.get(name) {
        out.extend(grp.entries.iter().cloned());
        for nested in &grp.nested_groups {
            expand_service_object_group(nested, groups, visited, out);
        }
    }
}

fn parse_asa_acl_port_clause(toks: &[&str]) -> (Vec<PortRange>, Option<String>, usize) {
    if let Some((range, used)) = parse_asa_port_op(toks) {
        return (vec![range], None, used);
    }
    if toks.len() >= 2
        && (toks[0].eq_ignore_ascii_case("object-group") || toks[0].eq_ignore_ascii_case("object"))
    {
        return (Vec::new(), Some(toks[1].to_string()), 2);
    }
    (Vec::new(), None, 0)
}

struct ExpandedAsaAce {
    protocol: IpProtocol,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    service_group: Option<String>,
}

fn resolve_port_object_group(
    og_name: &str,
    direct_protocol: IpProtocol,
    service_groups: &CatalogMap<ServiceObjectGroup>,
    include_src_ports: bool,
    out: &mut Vec<PortRange>,
) {
    let mut resolved = Vec::new();
    let mut visited = BTreeSet::new();
    expand_service_object_group(og_name, service_groups, &mut visited, &mut resolved);
    for entry in resolved {
        if entry.protocol == IpProtocol::Any
            || direct_protocol == IpProtocol::Any
            || entry.protocol == direct_protocol
        {
            out.extend(entry.dst_ports);
            if include_src_ports {
                out.extend(entry.src_ports);
            }
        }
    }
}

fn expand_asa_acl_specs(
    proto_obj_ref: Option<String>,
    direct_protocol: IpProtocol,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    fallback_service_group: Option<String>,
    protocol_object_groups: &BTreeMap<String, AsaProtocolObjectGroup>,
    service_groups: &CatalogMap<ServiceObjectGroup>,
) -> Vec<ExpandedAsaAce> {
    let Some(ref_name) = proto_obj_ref else {
        return vec![ExpandedAsaAce {
            protocol: direct_protocol,
            src_ports,
            dst_ports,
            service_group: fallback_service_group,
        }];
    };

    if protocol_object_groups.contains_key(&ref_name) {
        let mut protos = Vec::new();
        let mut visited = BTreeSet::new();
        expand_protocol_object_group(&ref_name, protocol_object_groups, &mut visited, &mut protos);
        if !protos.is_empty() {
            return protos
                .into_iter()
                .map(|protocol| ExpandedAsaAce {
                    protocol,
                    src_ports: src_ports.clone(),
                    dst_ports: dst_ports.clone(),
                    service_group: Some(ref_name.clone()),
                })
                .collect();
        }
    } else if service_groups.contains_key(&ref_name) {
        let mut resolved = Vec::new();
        let mut visited = BTreeSet::new();
        expand_service_object_group(&ref_name, service_groups, &mut visited, &mut resolved);
        if !resolved.is_empty() {
            let mut proto_order: Vec<IpProtocol> = Vec::new();
            let mut per_proto: BTreeMap<u16, (Vec<PortRange>, Vec<PortRange>)> = BTreeMap::new();
            for entry in resolved {
                let key = proto_sort_key(entry.protocol);
                if !per_proto.contains_key(&key) {
                    proto_order.push(entry.protocol);
                }
                let bucket = per_proto.entry(key).or_default();
                bucket.0.extend(entry.src_ports);
                bucket.1.extend(entry.dst_ports);
            }
            return proto_order
                .into_iter()
                .map(|protocol| {
                    let key = proto_sort_key(protocol);
                    let (mut sp, mut dp) = per_proto.remove(&key).unwrap_or_default();
                    sp.extend(src_ports.iter().copied());
                    dp.extend(dst_ports.iter().copied());
                    ExpandedAsaAce {
                        protocol,
                        src_ports: sp,
                        dst_ports: dp,
                        service_group: Some(ref_name.clone()),
                    }
                })
                .collect();
        }
    }

    vec![ExpandedAsaAce {
        protocol: IpProtocol::Any,
        src_ports,
        dst_ports,
        service_group: Some(ref_name),
    }]
}

#[allow(clippy::too_many_lines)]
fn parse_asa_acl_line(
    line: &str,
    protocol_object_groups: &BTreeMap<String, AsaProtocolObjectGroup>,
    model: &mut NeutralConfig,
) {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 4 || toks[2].eq_ignore_ascii_case("remark") {
        return;
    }
    let acl_name = toks[1].to_string();
    let mut cursor = 2;
    if toks[cursor].eq_ignore_ascii_case("extended")
        || toks[cursor].eq_ignore_ascii_case("standard")
    {
        cursor += 1;
    }
    let Some(act_tok) = toks.get(cursor) else {
        return;
    };
    let action = match act_tok.to_ascii_lowercase().as_str() {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return,
    };
    cursor += 1;

    let mut proto_obj_ref: Option<String> = None;
    let (direct_protocol, proto_used) =
        match toks.get(cursor).map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("object" | "object-group") if cursor + 1 < toks.len() => {
                proto_obj_ref = Some(toks[cursor + 1].to_string());
                (IpProtocol::Any, 2)
            }
            Some(p_tok) => parse_asa_protocol_token(p_tok).map_or((IpProtocol::Any, 0), |p| (p, 1)),
            None => (IpProtocol::Any, 0),
        };
    cursor += proto_used;

    let (src_prefix, src_og, src_used) = parse_asa_addr(&toks[cursor..]);
    cursor += src_used;
    let (mut src_ports, src_port_og, src_port_used) = parse_asa_acl_port_clause(&toks[cursor..]);
    cursor += src_port_used;

    let (dst_prefix, dst_og, dst_used) = parse_asa_addr(&toks[cursor..]);
    cursor += dst_used;
    let (mut dst_ports, dst_port_og, dst_port_used) = parse_asa_acl_port_clause(&toks[cursor..]);
    cursor += dst_port_used;

    let log = toks[cursor..].iter().any(|t| t.eq_ignore_ascii_case("log"));

    for (og_opt, dir) in [(&src_og, "src"), (&dst_og, "dst")] {
        if let Some(og) = og_opt {
            push_asa_ref(
                model,
                StructureKind::NetworkObjectGroup,
                og,
                format!("access-list {acl_name} {dir}"),
                line,
            );
        }
    }
    for svc_ref in [&proto_obj_ref, &src_port_og, &dst_port_og]
        .into_iter()
        .flatten()
    {
        push_asa_ref(
            model,
            StructureKind::ServiceObjectGroup,
            svc_ref,
            format!("access-list {acl_name} service"),
            line,
        );
    }

    if let Some(sec) = model.security.as_deref() {
        for (og, is_src, out) in [
            (&src_port_og, true, &mut src_ports),
            (&dst_port_og, false, &mut dst_ports),
        ] {
            if let Some(name) = og {
                resolve_port_object_group(
                    name,
                    direct_protocol,
                    &sec.service_object_groups,
                    is_src,
                    out,
                );
            }
        }
    }

    let empty_service_ogs = CatalogMap::new();
    let expanded_specs = expand_asa_acl_specs(
        proto_obj_ref,
        direct_protocol,
        src_ports,
        dst_ports,
        dst_port_og.or(src_port_og),
        protocol_object_groups,
        model
            .security
            .as_deref()
            .map_or(&empty_service_ogs, |s| &s.service_object_groups),
    );

    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(acl_name.clone())
        .or_insert_with(|| IpAccessList {
            name: acl_name.clone(),
            lines: Vec::new(),
        });
    for spec in expanded_specs {
        let seq = u32::try_from((acl.lines.len() + 1) * 10).unwrap_or(u32::MAX);
        acl.lines.push(AclLine {
            name: None,
            sequence: Some(seq),
            action,
            protocol: spec.protocol,
            src_prefix,
            dst_prefix,
            src_ports: spec.src_ports,
            dst_ports: spec.dst_ports,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log,
            src_object_group: src_og.clone(),
            dst_object_group: dst_og.clone(),
            service_object_group: spec.service_group,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        });
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, acl_name));
}

const fn proto_sort_key(proto: IpProtocol) -> u16 {
    match proto.to_number() {
        Some(n) => n as u16,
        None => 256,
    }
}

fn parse_asa_addr(toks: &[&str]) -> (Option<Ipv4Prefix>, Option<String>, usize) {
    let Some(&first) = toks.first() else {
        return (None, None, 0);
    };
    if first.eq_ignore_ascii_case("any")
        || first.eq_ignore_ascii_case("any4")
        || first.eq_ignore_ascii_case("any6")
    {
        return (None, None, 1);
    }
    if first.eq_ignore_ascii_case("host") && toks.len() >= 2 {
        if let Ok(ip) = toks[1].parse::<Ipv4Addr>()
            && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
        {
            return (Some(pfx), None, 2);
        }
        return (None, None, 2);
    }
    if (first.eq_ignore_ascii_case("object-group") || first.eq_ignore_ascii_case("object"))
        && toks.len() >= 2
    {
        return (None, Some(toks[1].to_string()), 2);
    }
    if first.eq_ignore_ascii_case("interface") && toks.len() >= 2 {
        return (None, None, 2);
    }
    if toks.len() >= 2
        && let Some(pfx) = parse_ip_mask_prefix(first, toks[1])
    {
        return (Some(pfx), None, 2);
    }
    (None, None, 0)
}

const ASA_WELL_KNOWN_PORTS: &[(&str, u16)] = &[
    ("ftp-data", 20),
    ("ftp", 21),
    ("ssh", 22),
    ("telnet", 23),
    ("smtp", 25),
    ("tacacs", 49),
    ("dns", 53),
    ("domain", 53),
    ("tftp", 69),
    ("www", 80),
    ("http", 80),
    ("pop3", 110),
    ("ntp", 123),
    ("netbios-ns", 137),
    ("netbios-dgm", 138),
    ("netbios-ssn", 139),
    ("imap4", 143),
    ("snmp", 161),
    ("snmptrap", 162),
    ("bgp", 179),
    ("ldap", 389),
    ("https", 443),
    ("cifs", 445),
    ("isakmp", 500),
    ("syslog", 514),
    ("ldaps", 636),
    ("sqlnet", 1521),
    ("h323", 1720),
    ("radius", 1812),
    ("nfs", 2049),
    ("rdp", 3389),
    ("sip", 5060),
];

fn parse_asa_port(tok: &str) -> Option<u16> {
    tok.parse::<u16>().ok().or_else(|| {
        ASA_WELL_KNOWN_PORTS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(tok))
            .map(|&(_, port)| port)
    })
}

fn resolve_asa_nameif_or_iface(
    target: &str,
    nameif_to_iface: &BTreeMap<String, String>,
    model: &NeutralConfig,
) -> String {
    if let Some(ifname) = nameif_to_iface.get(&target.to_ascii_lowercase()) {
        return ifname.clone();
    }
    if let Some(existing) = model
        .interfaces
        .keys()
        .find(|k| k.eq_ignore_ascii_case(target))
    {
        return existing.clone();
    }
    target.to_string()
}

fn parse_asa_access_group(
    line: &str,
    nameif_to_iface: &BTreeMap<String, String>,
    model: &mut NeutralConfig,
) {
    let toks: Vec<&str> = line.split_whitespace().collect();
    // `access-group <acl> global` applies across all interfaces.
    if toks.len() >= 3 && toks[2].eq_ignore_ascii_case("global") {
        push_asa_ref(
            model,
            StructureKind::Ipv4Acl,
            toks[1],
            "access-group global",
            line,
        );
        return;
    }
    if toks.len() < 5 || !toks[3].eq_ignore_ascii_case("interface") {
        return;
    }
    // Validate optional trailing keywords (`per-user-override`, `control-plane`).
    for &extra in &toks[5..] {
        if !extra.eq_ignore_ascii_case("per-user-override")
            && !extra.eq_ignore_ascii_case("control-plane")
        {
            return;
        }
    }
    let acl_name = toks[1].to_string();
    let dir = toks[2];
    let nameif = toks[4];
    let ifname = resolve_asa_nameif_or_iface(nameif, nameif_to_iface, model);
    let is_in = if dir.eq_ignore_ascii_case("in") {
        true
    } else if dir.eq_ignore_ascii_case("out") {
        false
    } else {
        return;
    };
    let iface = ensure_iface(model, &ifname);
    if is_in {
        iface.security_mut().ingress_ipv4_acl = Some(acl_name.clone());
    } else {
        iface.security_mut().egress_ipv4_acl = Some(acl_name.clone());
    }
    let dir_label = if is_in { "ingress" } else { "egress" };
    push_asa_ref(
        model,
        StructureKind::Ipv4Acl,
        &acl_name,
        format!("interface {ifname} {dir_label}_ipv4_acl"),
        line,
    );
}

struct PendingAsaNat {
    src_if: String,
    dst_if: String,
    src_kind: NatKind,
    src_real: String,
    src_mapped: String,
    src_overload: bool,
    src_pool_name: Option<String>,
    dst_mapped: Option<String>,
    dst_real: Option<String>,
    service_proto: Option<u8>,
    real_port: Option<u16>,
    mapped_port: Option<u16>,
    is_object_auto_nat: bool,
    label: Option<String>,
}

fn parse_asa_nat_interfaces(tok: &str) -> Option<(String, String)> {
    let inner = tok.trim().strip_prefix('(')?.strip_suffix(')')?;
    let (src, dst) = inner.split_once(',')?;
    Some((src.trim().to_string(), dst.trim().to_string()))
}

const fn parse_asa_nat_kind(tok: &str) -> Option<NatKind> {
    if tok.eq_ignore_ascii_case("static") {
        Some(NatKind::Static)
    } else if tok.eq_ignore_ascii_case("dynamic") {
        Some(NatKind::DynamicPool)
    } else {
        None
    }
}

fn parse_asa_nat_mapped(
    toks: &[&str],
    cursor: &mut usize,
    src_kind: NatKind,
    skip_ip_as_pool: bool,
) -> Option<(String, bool, Option<String>)> {
    let mut src_overload = false;
    let mut src_pool_name = None;
    let src_mapped = if toks
        .get(*cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("pat-pool"))
    {
        *cursor += 1;
        src_overload = true;
        let pool = (*toks.get(*cursor)?).to_string();
        src_pool_name = Some(pool.clone());
        *cursor += 1;
        pool
    } else {
        let mapped = (*toks.get(*cursor)?).to_string();
        *cursor += 1;
        if src_kind == NatKind::DynamicPool {
            if mapped.eq_ignore_ascii_case("interface") {
                src_overload = true;
            } else if !skip_ip_as_pool
                || (mapped.parse::<Ipv4Addr>().is_err() && mapped.parse::<Ipv4Prefix>().is_err())
            {
                src_pool_name = Some(mapped.clone());
            }
        }
        mapped
    };
    if src_kind == NatKind::DynamicPool
        && toks
            .get(*cursor)
            .is_some_and(|t| t.eq_ignore_ascii_case("interface"))
    {
        src_overload = true;
        *cursor += 1;
    }
    Some((src_mapped, src_overload, src_pool_name))
}

/// Parses a top-level manual Twice-NAT line:
/// `nat (<src_if>,<dst_if>) [after-auto] [<line>] source static|dynamic <real> <mapped> [destination static <dst_mapped> <dst_real>] [service <svc> <mapped_svc>]`
///
/// Returns `(is_after_auto, PendingAsaNat)`.
fn parse_asa_manual_nat_line(line: &str) -> Option<(bool, PendingAsaNat)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 5 || !toks[0].eq_ignore_ascii_case("nat") {
        return None;
    }
    let (src_if, dst_if) = parse_asa_nat_interfaces(toks[1])?;
    let mut cursor = 2;
    let is_after_auto = toks
        .get(cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("after-auto"));
    if is_after_auto {
        cursor += 1;
    }
    if toks.get(cursor).is_some_and(|t| t.parse::<u32>().is_ok()) {
        cursor += 1;
    }
    if !toks
        .get(cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("source"))
    {
        return None;
    }
    cursor += 1;

    let src_kind = parse_asa_nat_kind(toks.get(cursor)?)?;
    cursor += 1;
    let src_real = (*toks.get(cursor)?).to_string();
    cursor += 1;
    let (src_mapped, src_overload, src_pool_name) =
        parse_asa_nat_mapped(&toks, &mut cursor, src_kind, false)?;

    let mut dst_mapped = None;
    let mut dst_real = None;
    if let Some(dst_pos) = toks[cursor..]
        .iter()
        .position(|t| t.eq_ignore_ascii_case("destination"))
    {
        let idx = cursor + dst_pos;
        if toks
            .get(idx + 1)
            .is_some_and(|t| t.eq_ignore_ascii_case("static"))
            && idx + 3 < toks.len()
        {
            dst_mapped = Some(toks[idx + 2].to_string());
            dst_real = Some(toks[idx + 3].to_string());
        }
    }

    Some((
        is_after_auto,
        PendingAsaNat {
            src_if,
            dst_if,
            src_kind,
            src_real,
            src_mapped,
            src_overload,
            src_pool_name,
            dst_mapped,
            dst_real,
            service_proto: None,
            real_port: None,
            mapped_port: None,
            is_object_auto_nat: false,
            label: None,
        },
    ))
}

/// Parses an indented Section 2 object auto-NAT line inside `object network <obj_name>`:
/// `nat (<src_if>,<dst_if>) static|dynamic <mapped> [interface] [service tcp|udp <real_port> <mapped_port>]`
fn parse_asa_object_auto_nat_line(obj_name: &str, line: &str) -> Option<PendingAsaNat> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 4 || !toks[0].eq_ignore_ascii_case("nat") {
        return None;
    }
    let (src_if, dst_if) = parse_asa_nat_interfaces(toks[1])?;
    let src_kind = parse_asa_nat_kind(toks[2])?;
    let mut cursor = 3;
    let (src_mapped, src_overload, src_pool_name) =
        parse_asa_nat_mapped(&toks, &mut cursor, src_kind, true)?;

    let mut service_proto = None;
    let mut real_port = None;
    let mut mapped_port = None;
    if let Some(svc_pos) = toks[cursor..]
        .iter()
        .position(|t| t.eq_ignore_ascii_case("service"))
    {
        let idx = cursor + svc_pos;
        if idx + 3 < toks.len() {
            service_proto = match toks[idx + 1].to_ascii_lowercase().as_str() {
                "tcp" => Some(6),
                "udp" => Some(17),
                _ => None,
            };
            real_port = parse_asa_port(toks[idx + 2]);
            mapped_port = parse_asa_port(toks[idx + 3]);
        }
    }

    Some(PendingAsaNat {
        src_if,
        dst_if,
        src_kind,
        src_real: obj_name.to_string(),
        src_mapped,
        src_overload,
        src_pool_name,
        dst_mapped: None,
        dst_real: None,
        service_proto,
        real_port,
        mapped_port,
        is_object_auto_nat: true,
        label: Some(obj_name.to_string()),
    })
}

/// Sorts Section 2 Object Auto-NAT rules per Cisco ASA precedence:
/// 1. Static before Dynamic
/// 2. Longer prefix length (more specific subnet/host) before shorter
/// 3. Lower starting IPv4 address
/// 4. Lexicographical object name
fn sort_asa_object_auto_nat(
    entries: &mut [PendingAsaNat],
    nameif_to_iface: &BTreeMap<String, String>,
    model: &NeutralConfig,
) {
    entries.sort_by_key(|entry| {
        let is_dynamic = u8::from(entry.src_kind != NatKind::Static);
        let pfx = resolve_asa_nat_token(&entry.src_real, &entry.src_if, nameif_to_iface, model);
        let rev_plen = std::cmp::Reverse(pfx.map_or(0, Ipv4Prefix::prefix_len));
        let start_ip = pfx.map_or(u32::MAX, |p| u32::from(p.network()));
        let name = entry.label.clone().unwrap_or_default();
        (is_dynamic, rev_plen, start_ip, name)
    });
}

fn resolve_asa_nat_token(
    tok: &str,
    iface_hint: &str,
    nameif_to_iface: &BTreeMap<String, String>,
    model: &NeutralConfig,
) -> Option<Ipv4Prefix> {
    if tok.eq_ignore_ascii_case("any") || tok.eq_ignore_ascii_case("any4") {
        return None;
    }
    if tok.eq_ignore_ascii_case("interface") {
        let ifname = nameif_to_iface
            .get(&iface_hint.to_ascii_lowercase())
            .map_or(iface_hint, String::as_str);
        return model
            .interfaces
            .get(ifname)
            .and_then(|i| i.ipv4_addresses().first())
            .and_then(|p| Ipv4Prefix::new(p.addr(), 32).ok());
    }
    if let Ok(pfx) = tok.parse::<Ipv4Prefix>() {
        return Some(pfx);
    }
    if let Ok(ip) = tok.parse::<Ipv4Addr>() {
        return Ipv4Prefix::new(ip, 32).ok();
    }
    model
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(tok))
        .and_then(|g| g.prefixes.first().copied())
}

fn resolve_asa_iface(nameif: &str, nameif_to_iface: &BTreeMap<String, String>) -> Option<String> {
    if nameif.eq_ignore_ascii_case("any") {
        None
    } else {
        Some(
            nameif_to_iface
                .get(&nameif.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| nameif.to_string()),
        )
    }
}

fn new_asa_nat_rule(
    name: String,
    direction: NatDirection,
    kind: NatKind,
    match_prefix: Option<Ipv4Prefix>,
    translated_prefix: Option<Ipv4Prefix>,
    interface: Option<String>,
) -> NatRule {
    NatRule {
        name,
        direction,
        kind,
        match_acl: None,
        match_prefix: match_prefix.map(IpPrefix::V4),
        translated_prefix: translated_prefix.map(IpPrefix::V4),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface,
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    }
}

fn materialize_asa_nat_section(
    section_tag: &str,
    entries: &[PendingAsaNat],
    nameif_to_iface: &BTreeMap<String, String>,
    model: &mut NeutralConfig,
) {
    for (idx, entry) in entries.iter().enumerate() {
        let base_name = entry.label.as_ref().map_or_else(
            || format!("asa-nat-{section_tag}-{}", idx + 1),
            |lbl| format!("asa-nat-{section_tag}-{lbl}"),
        );
        let match_prefix =
            resolve_asa_nat_token(&entry.src_real, &entry.src_if, nameif_to_iface, model);
        let translated_prefix =
            resolve_asa_nat_token(&entry.src_mapped, &entry.dst_if, nameif_to_iface, model);
        let dst_iface_name = resolve_asa_iface(&entry.dst_if, nameif_to_iface);
        let mut src_rule = new_asa_nat_rule(
            base_name.clone(),
            NatDirection::Source,
            entry.src_kind,
            match_prefix,
            translated_prefix,
            dst_iface_name.clone(),
        );
        src_rule.ip_protocol = entry.service_proto;
        src_rule.match_port = entry.real_port;
        src_rule.translated_port = entry.mapped_port;
        src_rule.pool_name.clone_from(&entry.src_pool_name);
        src_rule.overload = entry.src_overload;
        model.security_mut().nat_rules.push(src_rule);

        // ASA Static Object Auto-NAT is bidirectional: when port-forwarding (`service`)
        // or an ingress ACL on `dst_if` is present, emit the inbound pre-ACL DNAT rule
        // so pre-NAT -> post-NAT ingress ACL evaluation works accurately (#3086).
        let dst_has_ingress_acl = dst_iface_name
            .as_deref()
            .and_then(|ifn| model.interfaces.get(ifn))
            .is_some_and(|iface| iface.ingress_ipv4_acl().is_some());
        if entry.is_object_auto_nat
            && entry.src_kind == NatKind::Static
            && (entry.service_proto.is_some() || dst_has_ingress_acl)
        {
            let mut dnat = new_asa_nat_rule(
                format!("{base_name}-inbound-dnat"),
                NatDirection::Destination,
                NatKind::Static,
                translated_prefix,
                match_prefix,
                dst_iface_name,
            );
            dnat.ip_protocol = entry.service_proto;
            dnat.match_port = entry.mapped_port;
            dnat.translated_port = entry.real_port;
            model.security_mut().nat_rules.push(dnat);
        }

        if let (Some(dst_mapped), Some(dst_real)) = (&entry.dst_mapped, &entry.dst_real) {
            let d_match = resolve_asa_nat_token(dst_mapped, &entry.dst_if, nameif_to_iface, model);
            let d_trans = resolve_asa_nat_token(dst_real, &entry.src_if, nameif_to_iface, model);
            model.security_mut().nat_rules.push(new_asa_nat_rule(
                format!("{base_name}-dst"),
                NatDirection::Destination,
                NatKind::Static,
                d_match,
                d_trans,
                resolve_asa_iface(&entry.src_if, nameif_to_iface),
            ));
        }
    }
}

fn parse_asa_route(
    line: &str,
    nameif_to_iface: &BTreeMap<String, String>,
    model: &mut NeutralConfig,
) {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 5 {
        return;
    }
    let nameif = toks[1];
    let Some(prefix) = parse_ip_mask_prefix(toks[2], toks[3]) else {
        return;
    };
    let Ok(nh) = toks[4].parse::<Ipv4Addr>() else {
        return;
    };
    let ad = toks.get(5).and_then(|s| s.parse::<u8>().ok());
    let next_hop = nameif_to_iface.get(&nameif.to_ascii_lowercase()).map_or(
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(nh),
        },
        |iface| StaticRouteNextHop::InterfaceAndIp {
            interface: iface.clone(),
            address: IpAddr::V4(nh),
        },
    );
    model.routing.static_routes.push(make_static_route(
        DEFAULT_VRF.to_string(),
        IpPrefix::V4(prefix),
        next_hop,
        ad,
    ));
}

fn parse_asa_context_child(ctx_name: &str, line: &str, model: &mut NeutralConfig) {
    if let Some(desc) = line.strip_prefix("description ") {
        if let Some(vrf) = model.vrfs.get_mut(ctx_name) {
            vrf.description = Some(desc.trim().to_string());
        }
        return;
    }
    if let Some(rest) = line.strip_prefix("allocate-interface ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let Some(&phys_if) = toks.first() else {
            return;
        };
        let mapped_if = toks
            .get(1)
            .copied()
            .filter(|t| !t.eq_ignore_ascii_case("visible") && !t.eq_ignore_ascii_case("invisible"))
            .unwrap_or(phys_if);
        let iface = ensure_iface(model, mapped_if);
        iface.l3_mut().vrf = Some(ctx_name.to_string());
        if mapped_if != phys_if && iface.description.is_none() {
            iface.set_description(format!("allocated from {phys_if}"));
        }
        push_asa_ref(
            model,
            StructureKind::Vrf,
            ctx_name,
            format!("context {ctx_name} allocate-interface {mapped_if}"),
            line,
        );
    }
}

fn parse_asa_aaa_server_top(
    rest: &str,
    full_line: &str,
    aaa_groups: &mut BTreeMap<String, AaaLoginMethodList>,
    pending_aaa_hosts: &mut Vec<PendingAsaAaaHost>,
) -> Option<(String, String)> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let group = (*toks.first()?).to_string();
    if toks.len() >= 3 && toks[1].eq_ignore_ascii_case("protocol") {
        let proto = toks[2].to_ascii_lowercase();
        let list = aaa_groups
            .entry(group.clone())
            .or_insert_with(|| AaaLoginMethodList {
                list_name: group,
                methods: Vec::new(),
                source_line: Some(full_line.to_string()),
            });
        if !list.methods.contains(&proto) {
            list.methods.push(proto);
        }
        return None;
    }
    if toks.len() >= 4
        && toks[1].starts_with('(')
        && toks[1].ends_with(')')
        && toks[2].eq_ignore_ascii_case("host")
    {
        let nameif = toks[1][1..toks[1].len() - 1].trim().to_string();
        let host = toks[3].to_string();
        pending_aaa_hosts.push(PendingAsaAaaHost {
            group: group.clone(),
            nameif,
            host: host.clone(),
            line: full_line.to_string(),
        });
        return Some((group, host));
    }
    None
}

fn parse_asa_aaa_authentication(rest: &str, full_line: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 {
        return;
    }
    let list_name = format!("{}:{}", toks[0], toks[1]);
    let methods: Vec<String> = toks[2..].iter().map(|t| (*t).to_string()).collect();
    model
        .management_mut()
        .aaa
        .login_lists
        .push(AaaLoginMethodList {
            list_name,
            methods,
            source_line: Some(full_line.to_string()),
        });
}

fn parse_asa_eigrp_child(
    proc_idx: usize,
    line: &str,
    pending_passive: &mut Vec<PendingAsaEigrpPassive>,
    model: &mut NeutralConfig,
) {
    let Some(proc) = model.routing.eigrp_processes.get_mut(proc_idx) else {
        return;
    };
    let toks: Vec<&str> = line.split_whitespace().collect();
    match toks.as_slice() {
        ["eigrp", "router-id", rid_s] | ["router-id", rid_s] => {
            if let Ok(rid) = rid_s.parse::<Ipv4Addr>() {
                proc.router_id = Some(rid);
            }
        }
        ["network", ip_s] => {
            if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                let plen = match ip.octets()[0] {
                    0..=127 => 8,
                    128..=191 => 16,
                    _ => 24,
                };
                if let Ok(pfx) = Ipv4Prefix::new(ip, plen) {
                    proc.networks.push(EigrpNetwork::new(pfx));
                }
            }
        }
        ["network", ip_s, mask_s] => {
            if let Some(pfx) = parse_ip_mask_prefix(ip_s, mask_s) {
                proc.networks.push(EigrpNetwork::new(pfx));
            }
        }
        ["passive-interface", "default"] => proc.passive_interface_default = true,
        ["passive-interface", nameif] => pending_passive.push(PendingAsaEigrpPassive {
            proc_idx,
            nameif: (*nameif).to_string(),
            active: false,
        }),
        ["no", "passive-interface", nameif] => pending_passive.push(PendingAsaEigrpPassive {
            proc_idx,
            nameif: (*nameif).to_string(),
            active: true,
        }),
        ["redistribute", "connected", ..] => proc.redistribute_connected = true,
        ["redistribute", "static", ..] => proc.redistribute_static = true,
        ["redistribute", "bgp", ..] => proc.redistribute_bgp = true,
        ["default-metric", bw, dly, rel, load, mtu] => {
            if let (Ok(b), Ok(d), Ok(r), Ok(l), Ok(m)) = (
                bw.parse::<u32>(),
                dly.parse::<u32>(),
                rel.parse::<u8>(),
                load.parse::<u8>(),
                mtu.parse::<u16>(),
            ) {
                proc.default_metric = Some(EigrpSeedMetric {
                    bandwidth_kbps: b,
                    delay_tens_usec: d,
                    reliability: r,
                    load: l,
                    mtu: m,
                });
            }
        }
        ["metric", "weights", _, ks @ ..] if ks.len() == 5 => {
            if let Ok(v) = ks
                .iter()
                .map(|s| s.parse::<u8>())
                .collect::<Result<Vec<_>, _>>()
            {
                proc.k_values = EigrpKValues::new(v[0], v[1], v[2], v[3], v[4]);
            }
        }
        ["distance", "eigrp", int_ad, ext_ad] => {
            if let (Ok(i), Ok(e)) = (int_ad.parse::<u8>(), ext_ad.parse::<u8>()) {
                proc.internal_ad = i;
                proc.external_ad = e;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cisco_asa_zones_acls_objects_and_routes() {
        let cfg = concat!(
            "ASA Version 9.9\n",
            "hostname asa-edge-01\n",
            "interface GigabitEthernet0/0\n",
            " nameif outside\n",
            " security-level 0\n",
            " ip address 203.0.113.1 255.255.255.252\n",
            " no shutdown\n",
            "interface GigabitEthernet0/1\n",
            " nameif inside\n",
            " security-level 100\n",
            " ip address 192.0.2.1 255.255.255.0\n",
            " no shutdown\n",
            "object-group network WEB_SERVERS\n",
            " network-object host 192.0.2.10\n",
            "access-list outside_in extended permit tcp any4 object-group WEB_SERVERS eq https\n",
            "access-group outside_in in interface outside\n",
            "route outside 0.0.0.0 0.0.0.0 203.0.113.2 1\n",
        );

        let model = parse_cisco_asa_config(cfg);
        assert_eq!(model.system.hostname.as_deref(), Some("asa-edge-01"));
        assert_eq!(model.interfaces.len(), 2);
        assert_eq!(model.security_zones().map_or(0, BTreeMap::len), 2);
        assert_eq!(model.zone_policies().len(), 2);
        assert!(
            model
                .security
                .as_ref()
                .is_some_and(|s| s.network_object_groups.contains_key("WEB_SERVERS"))
        );
        assert!(
            model
                .ipv4_acls()
                .is_some_and(|m| m.contains_key("outside_in"))
        );
        assert_eq!(
            model.interfaces["GigabitEthernet0/0"].ingress_ipv4_acl(),
            Some("outside_in")
        );
        assert_eq!(model.routing.static_routes.len(), 1);
    }
}
