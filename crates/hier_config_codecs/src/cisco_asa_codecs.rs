//! Cisco ASA (`cisco_asa`) firewall configuration codec.
//!
//! Lowers Cisco ASA `nameif`, `security-level`, interface IPv4 addressing,
//! `object network` / `object-group network`, extended & standard `access-list`
//! rules, `access-group` bindings, `route <nameif>` static routes, and ASA
//! `nat` statements into [`NeutralConfig`] (including synthesized security zones
//! per `nameif` and stateful higher-to-lower security-level zone policies).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::{SecurityZone, ZonePolicyRule};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule, NetworkObjectGroup};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralInterface, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind,
};

/// Parses a Cisco ASA running configuration into a [`NeutralConfig`].
#[must_use]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_cisco_asa_config(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut nameif_to_iface: BTreeMap<String, String> = BTreeMap::new();
    let mut nameif_sec_level: BTreeMap<String, u8> = BTreeMap::new();

    let mut current_iface: Option<String> = None;
    let mut current_obj_group: Option<String> = None;
    let mut current_is_single_object = false;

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
            current_iface = None;
            current_obj_group = None;
            current_is_single_object = false;

            if let Some(rest) = trimmed.strip_prefix("hostname ") {
                model.hostname = Some(rest.trim().to_string());
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("interface ") {
                let ifname = rest.trim().to_string();
                model
                    .interfaces
                    .entry(ifname.clone())
                    .or_insert_with(|| NeutralInterface::new(ifname.clone()));
                model
                    .defined_structures
                    .insert(StructureId::new(StructureKind::Interface, ifname.clone()));
                current_iface = Some(ifname);
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("object-group network ") {
                let gname = rest.trim().to_string();
                model
                    .network_object_groups
                    .entry(gname.clone())
                    .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(gname.clone())));
                current_obj_group = Some(gname);
                current_is_single_object = false;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("object network ") {
                let gname = rest.trim().to_string();
                model
                    .network_object_groups
                    .entry(gname.clone())
                    .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(gname.clone())));
                current_obj_group = Some(gname);
                current_is_single_object = true;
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
                parse_asa_acl_line(trimmed, &mut model);
                continue;
            }
            if trimmed.starts_with("access-group ") {
                parse_asa_access_group(trimmed, &nameif_to_iface, &mut model);
                continue;
            }
            if trimmed.starts_with("route ") {
                parse_asa_route(trimmed, &nameif_to_iface, &mut model);
            }
            continue;
        }

        // Indented children inside `interface` or `object-group network` / `object network`.
        if let Some(ifname) = &current_iface {
            if let Some(rest) = trimmed.strip_prefix("nameif ") {
                let zname = rest.trim().to_string();
                nameif_to_iface.insert(zname.clone(), ifname.clone());
                let zone = model
                    .security_zones
                    .entry(zname.clone())
                    .or_insert_with(|| SecurityZone::new(zname));
                zone.interfaces.insert(ifname.clone());
            } else if let Some(rest) = trimmed.strip_prefix("security-level ") {
                if let Ok(level) = rest.trim().parse::<u8>()
                    && let Some((zname, _)) =
                        nameif_to_iface.iter().find(|(_, v)| v.as_str() == ifname)
                {
                    nameif_sec_level.insert(zname.clone(), level);
                }
            } else if let Some(rest) = trimmed.strip_prefix("ip address ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() >= 2
                    && let (Ok(ip), Ok(mask)) =
                        (toks[0].parse::<Ipv4Addr>(), toks[1].parse::<Ipv4Addr>())
                    && let Some(plen) = mask_to_prefix_len(mask)
                    && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
                    && let Some(iface) = model.interfaces.get_mut(ifname)
                    && !iface.ipv4_addresses.contains(&pfx)
                {
                    iface.ipv4_addresses.push(pfx);
                }
            } else if trimmed == "shutdown"
                && let Some(iface) = model.interfaces.get_mut(ifname)
            {
                iface.enabled = false;
            } else if trimmed == "no shutdown"
                && let Some(iface) = model.interfaces.get_mut(ifname)
            {
                iface.enabled = true;
            }
        } else if let Some(gname) = &current_obj_group {
            if current_is_single_object && trimmed.starts_with("nat ") {
                if let Some(pending) = parse_asa_object_auto_nat_line(gname, trimmed) {
                    section2_nat.push(pending);
                }
                continue;
            }
            let toks: Vec<&str> = trimmed.split_whitespace().collect();
            if let Some(grp_arc) = model.network_object_groups.get_mut(gname) {
                let grp = std::sync::Arc::make_mut(grp_arc);
                match toks.first().copied() {
                    Some("host") if toks.len() >= 2 => {
                        if let Ok(ip) = toks[1].parse::<Ipv4Addr>()
                            && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
                        {
                            grp.prefixes.push(pfx);
                        }
                    }
                    Some("subnet") if toks.len() >= 3 => {
                        if let (Ok(ip), Ok(mask)) =
                            (toks[1].parse::<Ipv4Addr>(), toks[2].parse::<Ipv4Addr>())
                            && let Some(plen) = mask_to_prefix_len(mask)
                            && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
                        {
                            grp.prefixes.push(pfx);
                        }
                    }
                    Some("network-object") if toks.len() >= 3 => {
                        if toks[1] == "host"
                            && let Ok(ip) = toks[2].parse::<Ipv4Addr>()
                            && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
                        {
                            grp.prefixes.push(pfx);
                        } else if let (Ok(ip), Ok(mask)) =
                            (toks[1].parse::<Ipv4Addr>(), toks[2].parse::<Ipv4Addr>())
                            && let Some(plen) = mask_to_prefix_len(mask)
                            && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
                        {
                            grp.prefixes.push(pfx);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // Materialize ASA NAT rules in strict 3-section order:
    // Section 1 (before-auto) -> Section 2 (object auto-NAT) -> Section 3 (after-auto).
    materialize_asa_nat_section("s1", &section1_nat, &nameif_to_iface, &mut model);
    materialize_asa_nat_section("s2", &section2_nat, &nameif_to_iface, &mut model);
    materialize_asa_nat_section("s3", &section3_nat, &nameif_to_iface, &mut model);

    // Synthesize ASA's default stateful higher-security-level -> lower-security-level
    // permit policy when multiple zones have security levels configured.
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
            model.zone_policies.push(std::sync::Arc::new(rule));
        }
    }

    model
}

fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    let expected = if ones == 0 { 0 } else { !0_u32 << (32 - ones) };
    if bits == expected {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

fn parse_asa_acl_line(line: &str, model: &mut NeutralConfig) {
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

    let (protocol, proto_used) = match toks.get(cursor).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("ip") => (IpProtocol::Any, 1),
        Some("tcp") => (IpProtocol::Tcp, 1),
        Some("udp") => (IpProtocol::Udp, 1),
        Some("icmp") => (IpProtocol::Icmp, 1),
        Some("object" | "object-group") if cursor + 1 < toks.len() => (IpProtocol::Any, 2),
        _ => (IpProtocol::Any, 0),
    };
    cursor += proto_used;

    let (src_prefix, src_og, src_used) = parse_asa_addr(&toks[cursor..]);
    cursor += src_used;
    let (dst_prefix, dst_og, dst_used) = parse_asa_addr(&toks[cursor..]);
    cursor += dst_used;

    let mut dst_ports = Vec::new();
    if cursor + 1 < toks.len()
        && toks[cursor].eq_ignore_ascii_case("eq")
        && let Some(port) = parse_asa_port(toks[cursor + 1])
        && let Ok(range) = PortRange::new(port, port)
    {
        dst_ports.push(range);
    }

    let acl = model
        .ipv4_acls
        .entry(acl_name.clone())
        .or_insert_with(|| IpAccessList {
            name: acl_name.clone(),
            lines: Vec::new(),
        });
    let seq = u32::try_from((acl.lines.len() + 1) * 10).unwrap_or(u32::MAX);
    acl.lines.push(AclLine {
        name: None,
        sequence: Some(seq),
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports: Vec::new(),
        dst_ports,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: src_og,
        dst_object_group: dst_og,
        service_object_group: None,
    });
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Ipv4Acl, acl_name));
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
        && let (Ok(ip), Ok(mask)) = (first.parse::<Ipv4Addr>(), toks[1].parse::<Ipv4Addr>())
        && let Some(plen) = mask_to_prefix_len(mask)
        && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
    {
        return (Some(pfx), None, 2);
    }
    (None, None, 0)
}

fn parse_asa_port(tok: &str) -> Option<u16> {
    if let Ok(p) = tok.parse::<u16>() {
        return Some(p);
    }
    match tok.to_ascii_lowercase().as_str() {
        "www" | "http" => Some(80),
        "https" => Some(443),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "dns" | "domain" => Some(53),
        "tftp" => Some(69),
        "smtp" => Some(25),
        "bgp" => Some(179),
        _ => None,
    }
}

fn parse_asa_access_group(
    line: &str,
    nameif_to_iface: &BTreeMap<String, String>,
    model: &mut NeutralConfig,
) {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 5 || !toks[3].eq_ignore_ascii_case("interface") {
        return;
    }
    let acl_name = toks[1].to_string();
    let dir = toks[2];
    let nameif = toks[4];
    let ifname = nameif_to_iface
        .get(nameif)
        .cloned()
        .unwrap_or_else(|| nameif.to_string());
    let iface = model
        .interfaces
        .entry(ifname.clone())
        .or_insert_with(|| NeutralInterface::new(ifname));
    if dir.eq_ignore_ascii_case("in") {
        iface.ingress_ipv4_acl = Some(acl_name);
    } else if dir.eq_ignore_ascii_case("out") {
        iface.egress_ipv4_acl = Some(acl_name);
    }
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
    label: Option<String>,
}

fn parse_asa_nat_interfaces(tok: &str) -> Option<(String, String)> {
    let inner = tok.trim().strip_prefix('(')?.strip_suffix(')')?;
    let (src, dst) = inner.split_once(',')?;
    Some((src.trim().to_string(), dst.trim().to_string()))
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
    let mut is_after_auto = false;

    if toks
        .get(cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("after-auto"))
    {
        is_after_auto = true;
        cursor += 1;
    }
    // Optional explicit line number before `source`.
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

    let kind_tok = toks.get(cursor)?;
    let src_kind = if kind_tok.eq_ignore_ascii_case("static") {
        NatKind::Static
    } else if kind_tok.eq_ignore_ascii_case("dynamic") {
        NatKind::DynamicPool
    } else {
        return None;
    };
    cursor += 1;

    let src_real = (*toks.get(cursor)?).to_string();
    cursor += 1;

    let mut src_overload = false;
    let mut src_pool_name = None;
    let src_mapped = if toks
        .get(cursor)
        .is_some_and(|t| t.eq_ignore_ascii_case("pat-pool"))
    {
        cursor += 1;
        src_overload = true;
        let pool = (*toks.get(cursor)?).to_string();
        src_pool_name = Some(pool.clone());
        cursor += 1;
        pool
    } else {
        let mapped = (*toks.get(cursor)?).to_string();
        cursor += 1;
        if src_kind == NatKind::DynamicPool {
            if mapped.eq_ignore_ascii_case("interface") {
                src_overload = true;
            } else {
                src_pool_name = Some(mapped.clone());
            }
        }
        mapped
    };

    // Optional trailing `interface` PAT fallback after dynamic mapped object.
    if src_kind == NatKind::DynamicPool
        && toks
            .get(cursor)
            .is_some_and(|t| t.eq_ignore_ascii_case("interface"))
    {
        src_overload = true;
        cursor += 1;
    }

    // Optional `[destination static <dst_mapped> <dst_real>]`.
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
            label: None,
        },
    ))
}

/// Parses an indented Section 2 object auto-NAT line inside `object network <obj_name>`:
/// `nat (<src_if>,<dst_if>) static|dynamic <mapped> [...]`
fn parse_asa_object_auto_nat_line(obj_name: &str, line: &str) -> Option<PendingAsaNat> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 4 || !toks[0].eq_ignore_ascii_case("nat") {
        return None;
    }
    let (src_if, dst_if) = parse_asa_nat_interfaces(toks[1])?;
    let src_kind = if toks[2].eq_ignore_ascii_case("static") {
        NatKind::Static
    } else if toks[2].eq_ignore_ascii_case("dynamic") {
        NatKind::DynamicPool
    } else {
        return None;
    };

    let mut src_overload = false;
    let mut src_pool_name = None;
    let src_mapped = if toks[3].eq_ignore_ascii_case("pat-pool") {
        src_overload = true;
        let pool = (*toks.get(4)?).to_string();
        src_pool_name = Some(pool.clone());
        pool
    } else {
        let mapped = toks[3].to_string();
        if src_kind == NatKind::DynamicPool {
            if mapped.eq_ignore_ascii_case("interface") {
                src_overload = true;
            } else if mapped.parse::<Ipv4Addr>().is_err() && mapped.parse::<Ipv4Prefix>().is_err() {
                src_pool_name = Some(mapped.clone());
            }
        }
        mapped
    };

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
        label: Some(obj_name.to_string()),
    })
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
            .get(iface_hint)
            .map_or(iface_hint, String::as_str);
        return model
            .interfaces
            .get(ifname)
            .and_then(|i| i.ipv4_addresses.first())
            .and_then(|p| Ipv4Prefix::new(p.addr(), 32).ok());
    }
    if let Ok(pfx) = tok.parse::<Ipv4Prefix>() {
        return Some(pfx);
    }
    if let Ok(ip) = tok.parse::<Ipv4Addr>() {
        return Ipv4Prefix::new(ip, 32).ok();
    }
    model
        .network_object_groups
        .get(tok)
        .and_then(|g| g.prefixes.first().copied())
}

fn resolve_asa_iface(nameif: &str, nameif_to_iface: &BTreeMap<String, String>) -> Option<String> {
    if nameif.eq_ignore_ascii_case("any") {
        None
    } else {
        Some(
            nameif_to_iface
                .get(nameif)
                .cloned()
                .unwrap_or_else(|| nameif.to_string()),
        )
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
        model.nat_rules.push(NatRule {
            name: base_name.clone(),
            direction: NatDirection::Source,
            kind: entry.src_kind,
            match_acl: None,
            match_prefix: match_prefix.map(IpPrefix::V4),
            translated_prefix: translated_prefix.map(IpPrefix::V4),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: entry.src_pool_name.clone(),
            interface: resolve_asa_iface(&entry.dst_if, nameif_to_iface),
            vrf: None,
            overload: entry.src_overload,
        });

        if let (Some(dst_mapped), Some(dst_real)) = (&entry.dst_mapped, &entry.dst_real) {
            let d_match = resolve_asa_nat_token(dst_mapped, &entry.dst_if, nameif_to_iface, model);
            let d_trans = resolve_asa_nat_token(dst_real, &entry.src_if, nameif_to_iface, model);
            model.nat_rules.push(NatRule {
                name: format!("{base_name}-dst"),
                direction: NatDirection::Destination,
                kind: NatKind::Static,
                match_acl: None,
                match_prefix: d_match.map(IpPrefix::V4),
                translated_prefix: d_trans.map(IpPrefix::V4),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: resolve_asa_iface(&entry.src_if, nameif_to_iface),
                vrf: None,
                overload: false,
            });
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
    let (Ok(ip), Ok(mask), Ok(nh)) = (
        toks[2].parse::<Ipv4Addr>(),
        toks[3].parse::<Ipv4Addr>(),
        toks[4].parse::<Ipv4Addr>(),
    ) else {
        return;
    };
    let Some(plen) = mask_to_prefix_len(mask) else {
        return;
    };
    let Ok(prefix) = Ipv4Prefix::new(ip, plen) else {
        return;
    };
    let ad = toks.get(5).and_then(|s| s.parse::<u8>().ok());
    let next_hop = nameif_to_iface.get(nameif).map_or(
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(nh),
        },
        |iface| StaticRouteNextHop::InterfaceAndIp {
            interface: iface.clone(),
            address: IpAddr::V4(nh),
        },
    );
    model.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(prefix),
        next_hop,
        admin_distance: ad,
        tag: None,
        track_id: None,
    });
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
        assert_eq!(model.hostname.as_deref(), Some("asa-edge-01"));
        assert_eq!(model.interfaces.len(), 2);
        assert_eq!(model.security_zones.len(), 2);
        assert_eq!(model.zone_policies.len(), 2);
        assert!(model.network_object_groups.contains_key("WEB_SERVERS"));
        assert!(model.ipv4_acls.contains_key("outside_in"));
        assert_eq!(
            model.interfaces["GigabitEthernet0/0"]
                .ingress_ipv4_acl
                .as_deref(),
            Some("outside_in")
        );
        assert_eq!(model.static_routes.len(), 1);
    }
}
