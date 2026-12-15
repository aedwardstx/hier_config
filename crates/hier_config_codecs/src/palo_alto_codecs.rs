//! Palo Alto Networks PAN-OS / Panorama / Strata Cloud Manager (SCM) codec.
//!
//! Parses three widely used Palo Alto formats into [`NeutralConfig`]:
//!
//! 1. **Flat `set` CLI format** (`set deviceconfig system hostname ...`,
//!    `set network interface ethernet ...`, `set vsys vsys1 zone ...`,
//!    `set vsys vsys1 rulebase security rules ...`, `set vsys vsys1 rulebase nat rules ...`).
//! 2. **Nested curly-brace format** (`config { devices { ... } }`, as used in
//!    Batfish `tests/parsing-tests/networks/unit-tests/configs/palo_alto/*`),
//!    flattened into canonical `set`-equivalent paths.
//! 3. **Strata Cloud Manager (SCM) Terraform Plan JSON** (`planned_values` /
//!    `scm_security_rule`, `scm_address_object`, `scm_nat_rule`), enabling
//!    rate-limit-free pre-apply CI verification.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::{ApplicationGroup, SecurityZone, ZonePolicyRule};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule, NetworkObjectGroup};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, StaticRoute, StaticRouteNextHop,
};

/// Parses a Palo Alto PAN-OS (flat `set` or curly-brace nested) or SCM
/// Terraform Plan JSON configuration into a [`NeutralConfig`].
#[must_use]
pub fn parse_palo_alto_config(input: &str) -> NeutralConfig {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return parse_scm_terraform_plan_json(&val);
    }

    let flat_lines = if looks_nested_braces(trimmed) {
        flatten_brace_config(trimmed)
    } else {
        trimmed
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
            .map(ToOwned::to_owned)
            .collect()
    };

    parse_flat_set_lines(&flat_lines)
}

/// Emits a [`NeutralConfig`] as Palo Alto PAN-OS flat `set` CLI commands.
#[must_use]
pub fn emit_palo_alto_set(model: &NeutralConfig) -> String {
    let mut lines = Vec::new();
    if let Some(hostname) = &model.hostname {
        lines.push(format!("set deviceconfig system hostname {hostname}"));
    }
    for iface in model.interfaces.values() {
        for pfx in &iface.ipv4_addresses {
            lines.push(format!(
                "set network interface ethernet {} layer3 ip {pfx}",
                iface.name
            ));
        }
    }
    for zone in model.security_zones.values() {
        for iface in &zone.interfaces {
            lines.push(format!(
                "set vsys vsys1 zone {} network layer3 {iface}",
                zone.name
            ));
        }
    }
    for route in &model.static_routes {
        if let IpPrefix::V4(v4) = route.prefix {
            let rname = format!(
                "r_{}_{}",
                v4.addr().to_string().replace('.', "_"),
                v4.prefix_len()
            );
            lines.push(format!(
                "set network virtual-router default routing-table ip static-route {rname} destination {v4}"
            ));
            if let StaticRouteNextHop::Ip { address } = route.next_hop {
                lines.push(format!(
                    "set network virtual-router default routing-table ip static-route {rname} nexthop ip-address {address}"
                ));
            }
        }
    }
    for group in model.application_groups.values() {
        if !group.members.is_empty() {
            lines.push(format!(
                "set vsys vsys1 application-group {} members [ {} ]",
                group.name,
                group.members.join(" ")
            ));
        }
    }
    for rule in &model.zone_policies {
        let base = format!("set vsys vsys1 rulebase security rules {}", rule.name);
        if !rule.src_zones.is_empty() {
            let zs: Vec<&str> = rule.src_zones.iter().collect();
            lines.push(format!("{base} from [ {} ]", zs.join(" ")));
        }
        if !rule.dst_zones.is_empty() {
            let zs: Vec<&str> = rule.dst_zones.iter().collect();
            lines.push(format!("{base} to [ {} ]", zs.join(" ")));
        }
        let act = match rule.action {
            AclAction::Permit => "allow",
            AclAction::Deny => "deny",
        };
        lines.push(format!("{base} action {act}"));
    }
    lines.join("\n")
}

fn looks_nested_braces(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('!') && !t.starts_with('#') && (t.ends_with('{') || t == "}")
    })
}

/// Flattens PAN-OS curly-brace blocks into space-separated path lines.
fn flatten_brace_config(text: &str) -> Vec<String> {
    let mut stack: Vec<String> = Vec::new();
    let mut out = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        if line == "}" || line == "};" {
            let _ = stack.pop();
            continue;
        }
        if let Some(prefix) = line.strip_suffix('{') {
            let header = prefix.trim();
            if !header.is_empty() {
                stack.push(header.to_string());
            }
            continue;
        }
        let leaf = line.trim_end_matches(';').trim();
        if !leaf.is_empty() {
            if stack.is_empty() {
                out.push(leaf.to_string());
            } else {
                out.push(format!("{} {leaf}", stack.join(" ")));
            }
        }
    }
    out
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_bracket_list(tokens: &[&str]) -> Vec<String> {
    let joined = tokens.join(" ");
    let trimmed = joined.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split_whitespace()
        .map(unquote)
        .filter(|s| !s.is_empty())
        .collect()
}

#[derive(Default)]
struct PendingRule {
    src_zones: Vec<String>,
    dst_zones: Vec<String>,
    src_addrs: Vec<String>,
    dst_addrs: Vec<String>,
    applications: Vec<String>,
    services: Vec<String>,
    action: Option<AclAction>,
    disabled: bool,
}

#[derive(Default)]
struct PendingStaticRoute {
    destination: Option<Ipv4Prefix>,
    next_hop: Option<Ipv4Addr>,
    interface: Option<String>,
    metric: Option<u8>,
}

#[derive(Default)]
struct PendingNatRule {
    src_zones: Vec<String>,
    dst_zones: Vec<String>,
    src_addrs: Vec<String>,
    dst_addrs: Vec<String>,
    translated_src: Option<Ipv4Addr>,
    translated_dst: Option<Ipv4Addr>,
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_flat_set_lines(lines: &[String]) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut addresses: BTreeMap<String, Ipv4Prefix> = BTreeMap::new();
    let mut rules: BTreeMap<String, PendingRule> = BTreeMap::new();
    let mut static_routes: BTreeMap<String, PendingStaticRoute> = BTreeMap::new();
    let mut nat_rules: BTreeMap<String, PendingNatRule> = BTreeMap::new();

    for raw in lines {
        let line = raw.strip_prefix("set ").unwrap_or(raw.as_str()).trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        // Hostname: `... deviceconfig system hostname <name>`
        if let Some(pos) = tokens.iter().position(|&t| t == "hostname")
            && pos + 1 < tokens.len()
        {
            model.hostname = Some(unquote(tokens[pos + 1]));
            continue;
        }

        // Application groups: `... application-group <name> members [ <m1> <m2> ... ]`
        if let Some(pos) = tokens.iter().position(|&t| t == "application-group")
            && pos + 3 < tokens.len()
            && tokens[pos + 2] == "members"
        {
            let gname = unquote(tokens[pos + 1]);
            let members = parse_bracket_list(&tokens[pos + 3..]);
            let grp = model
                .application_groups
                .entry(gname.clone())
                .or_insert_with(|| ApplicationGroup::new(gname));
            for member in members {
                if !grp.members.contains(&member) {
                    grp.members.push(member);
                }
            }
            continue;
        }

        // Address objects: `... address <name> ip-netmask <cidr>`
        if let Some(pos) = tokens.iter().position(|&t| t == "address")
            && pos + 3 < tokens.len()
            && tokens[pos + 2] == "ip-netmask"
        {
            let name = unquote(tokens[pos + 1]);
            let pfx_str = unquote(tokens[pos + 3]);
            if let Some(pfx) = parse_host_or_cidr(&pfx_str) {
                addresses.insert(name.clone(), pfx);
                let grp = std::sync::Arc::make_mut(
                    model
                        .network_object_groups
                        .entry(name.clone())
                        .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(name))),
                );
                if !grp.prefixes.contains(&pfx) {
                    grp.prefixes.push(pfx);
                }
            }
            continue;
        }

        // Interfaces: `... network interface ethernet <name> layer3 ip <cidr>`
        if let Some(pos) = tokens.iter().position(|&t| t == "ethernet")
            && pos + 1 < tokens.len()
        {
            let iface_name = unquote(tokens[pos + 1]);
            let iface = model
                .interfaces
                .entry(iface_name.clone())
                .or_insert_with(|| NeutralInterface::new(iface_name));
            if let Some(ip_pos) = tokens.iter().position(|&t| t == "ip")
                && ip_pos + 1 < tokens.len()
                && let Some(pfx) = parse_host_or_cidr(&unquote(tokens[ip_pos + 1]))
                && !iface.ipv4_addresses.contains(&pfx)
            {
                iface.ipv4_addresses.push(pfx);
            }
            continue;
        }

        // Zones: `... zone <name> network layer3 [ <ifaces...> ]`
        if let Some(pos) = tokens.iter().position(|&t| t == "zone")
            && pos + 3 < tokens.len()
            && tokens[pos + 2] == "network"
        {
            let zname = unquote(tokens[pos + 1]);
            let zone = model
                .security_zones
                .entry(zname.clone())
                .or_insert_with(|| SecurityZone::new(zname));
            let iface_list = parse_bracket_list(&tokens[pos + 4..]);
            for ifname in iface_list {
                zone.interfaces.insert(ifname);
            }
            continue;
        }

        // Static routes: `... static-route <name> destination|nexthop|interface ...`
        if let Some(pos) = tokens.iter().position(|&t| t == "static-route")
            && pos + 3 <= tokens.len()
        {
            let rname = unquote(tokens[pos + 1]);
            let entry = static_routes.entry(rname).or_default();
            match tokens.get(pos + 2).copied() {
                Some("destination") if pos + 3 < tokens.len() => {
                    entry.destination = parse_host_or_cidr(&unquote(tokens[pos + 3]));
                }
                Some("nexthop") if pos + 4 < tokens.len() && tokens[pos + 3] == "ip-address" => {
                    entry.next_hop = unquote(tokens[pos + 4]).parse::<Ipv4Addr>().ok();
                }
                Some("interface") if pos + 3 < tokens.len() => {
                    entry.interface = Some(unquote(tokens[pos + 3]));
                }
                Some("admin-dist") if pos + 3 < tokens.len() => {
                    entry.metric = unquote(tokens[pos + 3]).parse::<u8>().ok();
                }
                _ => {}
            }
            continue;
        }

        // Security rules: `... security rules <name> <field> <value...>`
        if let Some(pos) = tokens.windows(2).position(|w| w == ["security", "rules"])
            && pos + 3 < tokens.len()
        {
            let rname = unquote(tokens[pos + 2]);
            let rule = rules.entry(rname).or_default();
            let field = tokens[pos + 3];
            let rest = &tokens[pos + 4..];
            match field {
                "from" => rule.src_zones.extend(parse_bracket_list(rest)),
                "to" => rule.dst_zones.extend(parse_bracket_list(rest)),
                "source" => rule.src_addrs.extend(parse_bracket_list(rest)),
                "destination" => rule.dst_addrs.extend(parse_bracket_list(rest)),
                "application" => rule.applications.extend(parse_bracket_list(rest)),
                "service" => rule.services.extend(parse_bracket_list(rest)),
                "action" if !rest.is_empty() => {
                    let act = unquote(rest[0]).to_ascii_lowercase();
                    rule.action = Some(if act == "allow" {
                        AclAction::Permit
                    } else {
                        AclAction::Deny
                    });
                }
                "disabled" if !rest.is_empty() => {
                    rule.disabled = unquote(rest[0]).eq_ignore_ascii_case("yes");
                }
                _ => {}
            }
            continue;
        }

        // NAT rules: `... nat rules <name> ...`
        if let Some(pos) = tokens.windows(2).position(|w| w == ["nat", "rules"])
            && pos + 3 < tokens.len()
        {
            let rname = unquote(tokens[pos + 2]);
            let nat = nat_rules.entry(rname).or_default();
            let field = tokens[pos + 3];
            let rest = &tokens[pos + 4..];
            match field {
                "from" => nat.src_zones.extend(parse_bracket_list(rest)),
                "to" => nat.dst_zones.extend(parse_bracket_list(rest)),
                "source" => nat.src_addrs.extend(parse_bracket_list(rest)),
                "destination" => nat.dst_addrs.extend(parse_bracket_list(rest)),
                "source-translation" => {
                    for tok in rest {
                        if let Some(pfx) = parse_host_or_cidr(&unquote(tok)) {
                            nat.translated_src = Some(pfx.addr());
                        }
                    }
                }
                "destination-translation" => {
                    for tok in rest {
                        if let Some(pfx) = parse_host_or_cidr(&unquote(tok)) {
                            nat.translated_dst = Some(pfx.addr());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Materialize static routes.
    for pending in static_routes.into_values() {
        let Some(dest) = pending.destination else {
            continue;
        };
        let next_hop = match (pending.next_hop, pending.interface) {
            (Some(ip), Some(iface)) => StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address: IpAddr::V4(ip),
            },
            (Some(ip), None) => StaticRouteNextHop::Ip {
                address: IpAddr::V4(ip),
            },
            (None, Some(iface)) => StaticRouteNextHop::Interface { interface: iface },
            (None, None) => continue,
        };
        model.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IpPrefix::V4(dest),
            next_hop,
            admin_distance: pending.metric,
            tag: None,
            track_id: None,
        });
    }

    // Materialize security rules into ZonePolicyRule.
    for (name, pending) in rules {
        if pending.disabled {
            continue;
        }
        let mut policy = ZonePolicyRule::new(name, pending.action.unwrap_or(AclAction::Deny));
        policy.src_zones = pending.src_zones.into_iter().collect();
        policy.dst_zones = pending.dst_zones.into_iter().collect();
        policy.src_prefixes = resolve_addr_refs(&pending.src_addrs, &addresses)
            .into_iter()
            .map(IpPrefix::V4)
            .collect();
        policy.dst_prefixes = resolve_addr_refs(&pending.dst_addrs, &addresses)
            .into_iter()
            .map(IpPrefix::V4)
            .collect();
        policy.applications = pending.applications.into_iter().collect();
        for svc in &pending.services {
            apply_panos_service(svc, &mut policy);
        }
        model.zone_policies.push(std::sync::Arc::new(policy));
    }

    // Materialize NAT rules.
    for (name, pending) in nat_rules {
        let src_prefix = resolve_addr_refs(&pending.src_addrs, &addresses)
            .into_iter()
            .next();
        let dst_prefix = resolve_addr_refs(&pending.dst_addrs, &addresses)
            .into_iter()
            .next();
        if let Some(t_src) = pending.translated_src
            && let Ok(t_pfx) = Ipv4Prefix::new(t_src, 32)
        {
            model.nat_rules.push(NatRule {
                name: name.clone(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: src_prefix.map(IpPrefix::V4),
                translated_prefix: Some(IpPrefix::V4(t_pfx)),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: pending.dst_zones.first().cloned(),
                vrf: None,
                overload: true,
            });
        }
        if let Some(t_dst) = pending.translated_dst
            && let Ok(t_pfx) = Ipv4Prefix::new(t_dst, 32)
        {
            model.nat_rules.push(NatRule {
                name,
                direction: NatDirection::Destination,
                kind: NatKind::Static,
                match_acl: None,
                match_prefix: dst_prefix.map(IpPrefix::V4),
                translated_prefix: Some(IpPrefix::V4(t_pfx)),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: pending.src_zones.first().cloned(),
                vrf: None,
                overload: false,
            });
        }
    }

    model
}

fn parse_scm_terraform_plan_json(root: &serde_json::Value) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut addresses: BTreeMap<String, Ipv4Prefix> = BTreeMap::new();
    let mut resources: Vec<&serde_json::Value> = Vec::new();

    if let Some(arr) = root
        .pointer("/planned_values/root_module/resources")
        .and_then(serde_json::Value::as_array)
    {
        resources.extend(arr.iter());
    }
    if let Some(arr) = root
        .pointer("/resources")
        .and_then(serde_json::Value::as_array)
    {
        resources.extend(arr.iter());
    }

    // Pass 1: address objects
    for res in &resources {
        if res.get("type").and_then(serde_json::Value::as_str) == Some("scm_address_object")
            && let Some(vals) = res.get("values")
            && let (Some(name), Some(cidr)) = (
                vals.get("name").and_then(serde_json::Value::as_str),
                vals.get("ip_netmask").and_then(serde_json::Value::as_str),
            )
            && let Some(pfx) = parse_host_or_cidr(cidr)
        {
            addresses.insert(name.to_string(), pfx);
            std::sync::Arc::make_mut(
                model
                    .network_object_groups
                    .entry(name.to_string())
                    .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(name))),
            )
            .prefixes
            .push(pfx);
        }
    }

    // Pass 2: security rules
    for res in &resources {
        if res.get("type").and_then(serde_json::Value::as_str) == Some("scm_security_rule")
            && let Some(vals) = res.get("values")
            && let Some(name) = vals.get("name").and_then(serde_json::Value::as_str)
        {
            let act_str = vals
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("deny");
            let action = if act_str.eq_ignore_ascii_case("allow") {
                AclAction::Permit
            } else {
                AclAction::Deny
            };
            let mut rule = ZonePolicyRule::new(name, action);
            rule.src_zones = json_str_list(vals.get("from")).into_iter().collect();
            rule.dst_zones = json_str_list(vals.get("to")).into_iter().collect();
            rule.src_prefixes = resolve_addr_refs(&json_str_list(vals.get("source")), &addresses)
                .into_iter()
                .map(IpPrefix::V4)
                .collect();
            rule.dst_prefixes =
                resolve_addr_refs(&json_str_list(vals.get("destination")), &addresses)
                    .into_iter()
                    .map(IpPrefix::V4)
                    .collect();
            rule.applications = json_str_list(vals.get("application")).into_iter().collect();
            for svc in &json_str_list(vals.get("service")) {
                apply_panos_service(svc, &mut rule);
            }
            model.zone_policies.push(std::sync::Arc::new(rule));
        }
    }

    model
}

fn json_str_list(val: Option<&serde_json::Value>) -> Vec<String> {
    val.and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
}

fn parse_host_or_cidr(raw: &str) -> Option<Ipv4Prefix> {
    if raw.contains('/') {
        raw.parse::<Ipv4Prefix>().ok()
    } else {
        let ip = raw.parse::<Ipv4Addr>().ok()?;
        Ipv4Prefix::new(ip, 32).ok()
    }
}

fn resolve_addr_refs(refs: &[String], addresses: &BTreeMap<String, Ipv4Prefix>) -> Vec<Ipv4Prefix> {
    let mut out = Vec::new();
    for r in refs {
        if r.eq_ignore_ascii_case("any") {
            continue;
        }
        if let Some(&pfx) = addresses.get(r) {
            out.push(pfx);
        } else if let Some(pfx) = parse_host_or_cidr(r) {
            out.push(pfx);
        }
    }
    out
}

fn apply_panos_service(service: &str, rule: &mut ZonePolicyRule) {
    let lower = service.to_ascii_lowercase();
    match lower.as_str() {
        "service-http" => {
            rule.ip_protocols.push(IpProtocol::Tcp);
            if let Ok(r) = PortRange::new(80, 80) {
                rule.dst_ports.push(r);
            }
        }
        "service-https" => {
            rule.ip_protocols.push(IpProtocol::Tcp);
            if let Ok(r) = PortRange::new(443, 443) {
                rule.dst_ports.push(r);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flat_set_panos_firewall_and_emits() {
        let cfg = concat!(
            "set deviceconfig system hostname fw-panos-01\n",
            "set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24\n",
            "set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24\n",
            "set vsys vsys1 zone TRUST network layer3 [ ethernet1/1 ]\n",
            "set vsys vsys1 zone DMZ network layer3 [ ethernet1/2 ]\n",
            "set vsys vsys1 address WEB_VIP ip-netmask 198.51.100.10/32\n",
            "set vsys vsys1 rulebase security rules allow-web from [ TRUST ]\n",
            "set vsys vsys1 rulebase security rules allow-web to [ DMZ ]\n",
            "set vsys vsys1 rulebase security rules allow-web source [ 192.0.2.0/24 ]\n",
            "set vsys vsys1 rulebase security rules allow-web destination [ WEB_VIP ]\n",
            "set vsys vsys1 rulebase security rules allow-web service [ service-https ]\n",
            "set vsys vsys1 rulebase security rules allow-web action allow\n",
            "set network virtual-router default routing-table ip static-route default destination 0.0.0.0/0\n",
            "set network virtual-router default routing-table ip static-route default nexthop ip-address 198.51.100.254\n",
        );

        let model = parse_palo_alto_config(cfg);
        assert_eq!(model.hostname.as_deref(), Some("fw-panos-01"));
        assert_eq!(model.interfaces.len(), 2);
        assert_eq!(model.security_zones.len(), 2);
        assert_eq!(model.zone_policies.len(), 1);
        assert_eq!(model.zone_policies[0].action, AclAction::Permit);
        assert_eq!(model.zone_policies[0].dst_prefixes.len(), 1);
        assert_eq!(model.static_routes.len(), 1);

        let emitted = emit_palo_alto_set(&model);
        assert!(emitted.contains("set deviceconfig system hostname fw-panos-01"));
        assert!(emitted.contains("allow-web action allow"));
    }

    #[test]
    fn parses_scm_terraform_plan_json() {
        let plan = r#"{
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "type": "scm_address_object",
                            "values": { "name": "CORP_NET", "ip_netmask": "192.0.2.0/24" }
                        },
                        {
                            "type": "scm_security_rule",
                            "values": {
                                "name": "allow-https",
                                "from": ["trust"],
                                "to": ["untrust"],
                                "source": ["CORP_NET"],
                                "destination": ["any"],
                                "service": ["service-https"],
                                "action": "allow"
                            }
                        }
                    ]
                }
            }
        }"#;
        let model = parse_palo_alto_config(plan);
        assert_eq!(model.network_object_groups.len(), 1);
        assert_eq!(model.zone_policies.len(), 1);
        assert_eq!(model.zone_policies[0].action, AclAction::Permit);
        assert_eq!(model.zone_policies[0].src_prefixes.len(), 1);
    }
}
