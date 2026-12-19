//! Parsers and canonical emitters for load-balancer VIP / Pool configurations
//! across F5 BIG-IP (`ltm virtual` / `ltm pool`), A10 ACOS (`slb virtual-server`
//! / `slb service-group`), and `HAProxy` (`frontend` / `backend` `server ...`).

use hier_config_ir::{
    AclAction, AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpNeighbor, BgpProcess,
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, LbAlgorithm, LoadBalancerPool, NatDirection, NatKind,
    NatPool, NatRule, NeutralConfig, NeutralInterface, PoolMember, SnatMode, StructureId,
    StructureKind, StructureRef, VirtualServer,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Supported load-balancer configuration syntaxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LbVendor {
    /// F5 BIG-IP TMSH (`ltm virtual` / `ltm pool`).
    F5Bigip,
    /// A10 ACOS (`slb virtual-server` / `slb service-group`).
    A10Acos,
    /// `HAProxy` (`frontend` / `backend`).
    HaProxy,
}

/// Parses load-balancer blocks in `vendor` syntax into `model.lb_pools` and
/// `model.virtual_servers`.
pub fn parse_lb_config(vendor: LbVendor, text: &str, model: &mut NeutralConfig) {
    match vendor {
        LbVendor::F5Bigip => parse_f5_bigip_lb(text, model),
        LbVendor::A10Acos => parse_a10_slb(text, model),
        LbVendor::HaProxy => parse_haproxy_lb(text, model),
    }
}

/// Emits `model.lb_pools` and `model.virtual_servers` in canonical `vendor` syntax.
#[must_use]
pub fn emit_lb_config(vendor: LbVendor, model: &NeutralConfig) -> String {
    match vendor {
        LbVendor::F5Bigip => emit_f5_bigip_lb(model),
        LbVendor::A10Acos => emit_a10_slb(model),
        LbVendor::HaProxy => emit_haproxy_lb(model),
    }
}

/// Returns `true` if `name` (partition-stripped) is a built-in F5 BIG-IP health monitor.
#[must_use]
pub fn is_f5_builtin_monitor(name: &str) -> bool {
    matches!(
        strip_f5_partition(name).to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "http_head_f5"
            | "https_443"
            | "tcp"
            | "tcp_echo"
            | "tcp_half_open"
            | "udp"
            | "icmp"
            | "gateway_icmp"
            | "inband"
            | "real_server"
            | "snmp_dca"
            | "none"
    )
}

/// Returns `true` if `name` (partition-stripped) is a built-in F5 BIG-IP LTM profile.
#[must_use]
pub fn is_f5_builtin_profile(name: &str) -> bool {
    matches!(
        strip_f5_partition(name).to_ascii_lowercase().as_str(),
        "tcp"
            | "udp"
            | "http"
            | "https"
            | "fastl4"
            | "fasthttp"
            | "oneconnect"
            | "clientssl"
            | "serverssl"
            | "tcp-lan-optimized"
            | "tcp-wan-optimized"
            | "websecurity"
            | "analytics"
            | "httpcompression"
            | "webacceleration"
            | "stream"
            | "ftp"
            | "dns"
            | "sip"
    )
}

/// Returns `true` if `name` (partition-stripped) is a built-in F5 BIG-IP persistence profile.
#[must_use]
pub fn is_f5_builtin_persistence(name: &str) -> bool {
    matches!(
        strip_f5_partition(name).to_ascii_lowercase().as_str(),
        "source_addr"
            | "cookie"
            | "dest_addr"
            | "hash"
            | "msrdp"
            | "sip_info"
            | "ssl"
            | "universal"
            | "host"
            | "none"
    )
}

/// Parses F5 BIG-IP `ltm snatpool`, `ltm snat`, `ltm monitor`, `ltm profile`,
/// `ltm persistence`, `ltm rule`, `ltm pool`, and `ltm virtual` blocks into `model`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_f5_bigip_lb(text: &str, model: &mut NeutralConfig) {
    let lines: Vec<&str> = text.lines().collect();
    let mut snatpools: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut monitors: BTreeMap<String, String> = BTreeMap::new();
    let mut irule_pools: BTreeMap<String, String> = BTreeMap::new();

    // Pass 1: collect `ltm snatpool`, `ltm snat`, `ltm monitor`, `ltm profile`,
    // `ltm persistence`, and `ltm rule` definitions so forward/reverse references
    // from `ltm pool` and `ltm virtual` resolve cleanly.
    let mut idx = 0;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("ltm snatpool ") {
            let name = strip_f5_partition(rest.trim_end_matches('{').trim()).to_string();
            let (block, next_idx) = collect_brace_block(&lines, idx);
            let members = parse_f5_snatpool_members(&block);
            if !members.is_empty() {
                let v4_members: Vec<Ipv4Addr> = members
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(*v4),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                if let (Some(&start_ip), Some(&end_ip)) =
                    (v4_members.iter().min(), v4_members.iter().max())
                {
                    model.security_mut().nat_pools.insert(
                        name.clone(),
                        NatPool {
                            name: name.clone(),
                            start_ip,
                            end_ip,
                            prefix_len: 32,
                        },
                    );
                    model
                        .defined_structures_mut()
                        .insert(StructureId::new(StructureKind::NatPool, &name));
                }
                snatpools.insert(name, members);
            }
            idx = next_idx;
        } else if let Some(rest) = trimmed.strip_prefix("ltm snat ") {
            let name = strip_f5_partition(rest.trim_end_matches('{').trim()).to_string();
            let (block, next_idx) = collect_brace_block(&lines, idx);
            parse_f5_standalone_snat(&name, &block, model);
            idx = next_idx;
        } else if let Some(rest) = trimmed.strip_prefix("ltm monitor ") {
            let header = rest.trim_end_matches('{').trim();
            let mut parts = header.split_whitespace();
            if let (Some(kind), Some(raw_name)) = (parts.next(), parts.next()) {
                let mon_name = strip_f5_partition(raw_name).to_string();
                model.defined_structures_mut().insert(StructureId::new(
                    StructureKind::ServiceObjectGroup,
                    format!("f5-monitor:{mon_name}"),
                ));
                monitors.insert(mon_name, kind.to_ascii_lowercase());
            }
            let (_block, next_idx) = if trimmed.contains('{') {
                collect_brace_block(&lines, idx)
            } else {
                (Vec::new(), idx + 1)
            };
            idx = next_idx;
        } else if let Some(rest) = trimmed.strip_prefix("ltm profile ") {
            let header = rest.trim_end_matches('{').trim();
            let mut parts = header.split_whitespace();
            if let (Some(_kind), Some(raw_name)) = (parts.next(), parts.next()) {
                let prof_name = strip_f5_partition(raw_name);
                if !prof_name.is_empty() {
                    model.defined_structures_mut().insert(StructureId::new(
                        StructureKind::ServiceObjectGroup,
                        format!("f5-profile:{prof_name}"),
                    ));
                }
            }
            let (_block, next_idx) = if trimmed.contains('{') {
                collect_brace_block(&lines, idx)
            } else {
                (Vec::new(), idx + 1)
            };
            idx = next_idx;
        } else if let Some(rest) = trimmed.strip_prefix("ltm persistence ") {
            let header = rest.trim_end_matches('{').trim();
            let mut parts = header.split_whitespace();
            if let (Some(_kind), Some(raw_name)) = (parts.next(), parts.next()) {
                let pers_name = strip_f5_partition(raw_name);
                if !pers_name.is_empty() {
                    model.defined_structures_mut().insert(StructureId::new(
                        StructureKind::ServiceObjectGroup,
                        format!("f5-persistence:{pers_name}"),
                    ));
                }
            }
            let (_block, next_idx) = if trimmed.contains('{') {
                collect_brace_block(&lines, idx)
            } else {
                (Vec::new(), idx + 1)
            };
            idx = next_idx;
        } else if let Some(rest) = trimmed.strip_prefix("ltm rule ") {
            let name = strip_f5_partition(rest.trim_end_matches('{').trim()).to_string();
            let (block, next_idx) = collect_brace_block(&lines, idx);
            if let Some(pool_name) = parse_f5_irule_default_pool(&block) {
                irule_pools.insert(name, pool_name);
            }
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    // Pass 2: parse `ltm pool` first, then `ltm virtual` so VIP DNAT rules can
    // see pool members and SNAT pools.
    idx = 0;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("ltm pool ") {
            let name = strip_f5_partition(rest.trim_end_matches('{').trim()).to_string();
            let (block, next_idx) = collect_brace_block(&lines, idx);
            let pool = parse_f5_pool_block(&name, &block, &monitors);
            if let Some(mon) = &pool.health_monitor {
                let mon_id = StructureId::new(
                    StructureKind::ServiceObjectGroup,
                    format!("f5-monitor:{mon}"),
                );
                if is_f5_builtin_monitor(mon) {
                    model.defined_structures_mut().insert(mon_id.clone());
                }
                model.structure_references_mut().push(StructureRef {
                    target: mon_id,
                    context: format!("lb_pool {name} monitor"),
                    line_text: None,
                });
            }
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::LbPool, &name));
            model.services_mut().lb_pools.insert(name, pool);
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    idx = 0;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("ltm virtual ") {
            let name = strip_f5_partition(rest.trim_end_matches('{').trim()).to_string();
            let (block, next_idx) = collect_brace_block(&lines, idx);
            record_f5_virtual_profile_and_persist_refs(&name, &block, model);
            let empty_pools = BTreeMap::new();
            let pools_ref = model.lb_pools().unwrap_or(&empty_pools);
            if let Some((vs, nat_rules)) =
                parse_f5_virtual_block(&name, &block, &snatpools, &irule_pools, pools_ref)
            {
                model.security_mut().nat_rules.extend(nat_rules);
                model
                    .defined_structures_mut()
                    .insert(StructureId::new(StructureKind::VirtualServer, &name));
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::LbPool, &vs.pool_name),
                    context: format!("virtual_server {name} pool"),
                    line_text: None,
                });
                model.services_mut().virtual_servers.insert(name, vs);
            }
            idx = next_idx;
        } else {
            idx += 1;
        }
    }
}

fn record_f5_virtual_profile_and_persist_refs(
    vs_name: &str,
    block: &[&str],
    model: &mut NeutralConfig,
) {
    let mut idx = 0;
    while idx < block.len() {
        let trimmed = block[idx].trim();
        let kind = if trimmed.starts_with("profiles") && trimmed.contains('{') {
            Some("profile")
        } else if trimmed.starts_with("persist") && trimmed.contains('{') {
            Some("persistence")
        } else {
            None
        };
        if let Some(kind) = kind {
            let (sub_block, next_idx) = collect_brace_block(block, idx);
            let mut sub_idx = 0;
            while sub_idx < sub_block.len() {
                let line = sub_block[sub_idx].trim();
                if line.is_empty() || line == "}" {
                    sub_idx += 1;
                    continue;
                }
                let raw_name = line.split_whitespace().next().unwrap_or("");
                let name = strip_f5_partition(raw_name.trim_end_matches('{').trim());
                if !name.is_empty() && name != "{" && name != "}" {
                    let target = StructureId::new(
                        StructureKind::ServiceObjectGroup,
                        format!("f5-{kind}:{name}"),
                    );
                    let is_builtin = if kind == "profile" {
                        is_f5_builtin_profile(name)
                    } else {
                        is_f5_builtin_persistence(name)
                    };
                    if is_builtin {
                        model.defined_structures_mut().insert(target.clone());
                    }
                    model.structure_references_mut().push(StructureRef {
                        target,
                        context: format!("virtual_server {vs_name} {kind}"),
                        line_text: None,
                    });
                }
                if line.contains('{') && !line.contains('}') {
                    let (_nested, after_nested) = collect_brace_block(&sub_block, sub_idx);
                    sub_idx = after_nested;
                } else {
                    sub_idx += 1;
                }
            }
            idx = next_idx;
        } else {
            idx += 1;
        }
    }
}

fn parse_f5_standalone_snat(name: &str, block: &[&str], model: &mut NeutralConfig) {
    let mut translation: Option<Ipv4Addr> = None;
    let mut origins: Vec<Ipv4Prefix> = Vec::new();
    let mut in_origins = false;
    for raw in block {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("translation ") {
            translation = strip_f5_partition(rest.trim()).parse::<Ipv4Addr>().ok();
        } else if trimmed.starts_with("origins") && trimmed.contains('{') {
            in_origins = true;
        } else if in_origins {
            if trimmed == "}" {
                in_origins = false;
            } else if let Some(tok) = trimmed.split_whitespace().next() {
                let cleaned = strip_f5_partition(tok.trim_end_matches('{').trim());
                if let Ok(pfx) = cleaned.parse::<Ipv4Prefix>() {
                    origins.push(pfx);
                } else if let Ok(ip) = cleaned.parse::<Ipv4Addr>()
                    && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
                {
                    origins.push(pfx);
                }
            }
        }
    }
    if let Some(tr_ip) = translation {
        let match_prefix = origins.first().copied().map(IpPrefix::V4);
        model.security_mut().nat_rules.push(NatRule {
            name: format!("f5-snat-{name}"),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix,
            translated_prefix: Ipv4Prefix::new(tr_ip, 32).ok().map(IpPrefix::V4),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        });
    }
}

/// Emits `model.lb_pools` and `model.virtual_servers` in canonical F5 BIG-IP TMSH syntax.
#[must_use]
pub fn emit_f5_bigip_lb(model: &NeutralConfig) -> String {
    let mut out = String::new();

    for pool in model.lb_pools().into_iter().flat_map(BTreeMap::values) {
        let _ = writeln!(out, "ltm pool {} {{", pool.name);
        let _ = writeln!(
            out,
            "    load-balancing-mode {}",
            f5_algorithm_name(pool.algorithm)
        );
        if let Some(monitor) = &pool.health_monitor {
            let _ = writeln!(out, "    monitor {monitor}");
        }
        if !pool.members.is_empty() {
            let _ = writeln!(out, "    members {{");
            for member in &pool.members {
                let endpoint = format_ip_port(member.address, member.port);
                let _ = writeln!(out, "        {endpoint} {{");
                let _ = writeln!(out, "            address {}", member.address);
                if member.weight != 1 {
                    let _ = writeln!(out, "            ratio {}", member.weight);
                }
                if !member.enabled {
                    let _ = writeln!(out, "            session user-disabled");
                }
                if let Some(track_id) = member.track_id {
                    let _ = writeln!(out, "            track {track_id}");
                }
                let _ = writeln!(out, "        }}");
            }
            let _ = writeln!(out, "    }}");
        }
        let _ = writeln!(out, "}}");
    }

    for vs in model
        .virtual_servers()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        let _ = writeln!(out, "ltm virtual {} {{", vs.name);
        if vs.vrf != DEFAULT_VRF {
            let _ = writeln!(out, "    route-domain {}", vs.vrf);
        }
        let port = vs.vip_port.unwrap_or(0);
        let _ = writeln!(out, "    destination {}", format_ip_port(vs.vip, port));
        if let Some(proto) = vs.protocol {
            let _ = writeln!(out, "    ip-protocol {}", format_ip_protocol(proto));
        }
        let _ = writeln!(out, "    pool {}", vs.pool_name);
        match vs.snat {
            SnatMode::None => {}
            SnatMode::Automap => {
                let _ = writeln!(out, "    source-address-translation {{");
                let _ = writeln!(out, "        type automap");
                let _ = writeln!(out, "    }}");
            }
            SnatMode::Pool(addr) => {
                let _ = writeln!(out, "    source-address-translation {{");
                let _ = writeln!(out, "        type snat");
                let _ = writeln!(out, "        pool {addr}");
                let _ = writeln!(out, "    }}");
            }
        }
        if let Some(acl) = &vs.source_filter_acl {
            let _ = writeln!(out, "    source-filter-acl {acl}");
        }
        if !vs.enabled {
            let _ = writeln!(out, "    disabled");
        }
        let _ = writeln!(out, "}}");
    }

    out
}

/// Parses A10 ACOS `slb server`, `slb service-group`, `slb virtual-server`,
/// `interface`, `vrrp-a vrid`, and `router bgp` blocks into `model`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_a10_slb(text: &str, model: &mut NeutralConfig) {
    let lines: Vec<&str> = text.lines().collect();
    let mut servers: BTreeMap<String, IpAddr> = BTreeMap::new();
    let mut floating_ips: Vec<Ipv4Addr> = Vec::new();
    let mut bgp_redistribute_floating = false;

    for line in &lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("slb server ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(ip_str)) = (parts.next(), parts.next())
                && let Ok(ip) = ip_str.parse::<IpAddr>()
            {
                servers.insert(name.to_string(), ip);
            }
        } else if let Some(rest) = trimmed.strip_prefix("ip nat pool ")
            && let Some(nat_pool) = parse_a10_nat_pool(rest)
        {
            model
                .security_mut()
                .nat_pools
                .insert(nat_pool.name.clone(), nat_pool);
        } else if let Some(rest) = trimmed.strip_prefix("ip as-path access-list ") {
            parse_a10_as_path_acl(rest, model);
        } else if let Some(rest) = trimmed.strip_prefix("ip route ") {
            parse_a10_static_route(rest, model);
        }
    }

    let mut idx = 0;
    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        let base_indent = leading_spaces(line);

        if let Some(host) = trimmed.strip_prefix("hostname ") {
            let host = host.trim();
            if !host.is_empty() {
                model.system.hostname = Some(host.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("slb service-group ") {
            let mut parts = rest.split_whitespace();
            if let Some(name) = parts.next() {
                let (children, next_idx) = collect_indented_block(&lines, idx + 1, base_indent);
                let pool = parse_a10_service_group(name, &children, &servers);
                model.services_mut().lb_pools.insert(name.to_string(), pool);
                idx = next_idx;
                continue;
            }
        } else if let Some(rest) = trimmed.strip_prefix("slb virtual-server ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(ip_str)) = (parts.next(), parts.next())
                && let Ok(vip) = ip_str.parse::<IpAddr>()
            {
                let (children, next_idx) = collect_indented_block(&lines, idx + 1, base_indent);
                let empty_nat_pools = BTreeMap::new();
                let nat_pools_ref = model.nat_pools().unwrap_or(&empty_nat_pools);
                let (vservers, snat_rules) =
                    parse_a10_virtual_server(name, vip, &children, nat_pools_ref);
                for vs in vservers {
                    model
                        .services_mut()
                        .virtual_servers
                        .insert(vs.name.clone(), vs);
                }
                model.security_mut().nat_rules.extend(snat_rules);
                idx = next_idx;
                continue;
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface ") {
            let ifname = rest.trim();
            if !ifname.is_empty() {
                let (children, next_idx) = collect_indented_block(&lines, idx + 1, base_indent);
                parse_a10_interface(ifname, &children, model);
                idx = next_idx;
                continue;
            }
        } else if let Some(rest) = trimmed.strip_prefix("vrrp-a vrid ") {
            let vrid = rest.trim();
            if !vrid.is_empty() {
                let (children, next_idx) = collect_indented_block(&lines, idx + 1, base_indent);
                parse_a10_vrrp_vrid(vrid, &children, model, &mut floating_ips);
                idx = next_idx;
                continue;
            }
        } else if let Some(rest) = trimmed.strip_prefix("router bgp ")
            && let Ok(asn) = rest.trim().parse::<u32>()
        {
            let (children, next_idx) = collect_indented_block(&lines, idx + 1, base_indent);
            if parse_a10_bgp(asn, &children, model) {
                bgp_redistribute_floating = true;
            }
            idx = next_idx;
            continue;
        }

        idx += 1;
    }

    if bgp_redistribute_floating && !floating_ips.is_empty() {
        for proc in &mut model.routing.bgp_processes {
            for &ip in &floating_ips {
                if let Ok(pfx) = Ipv4Prefix::new(ip, 32) {
                    let ip_pfx = IpPrefix::V4(pfx);
                    if !proc.networks.contains(&ip_pfx) {
                        proc.networks.push(ip_pfx);
                    }
                }
            }
        }
    }
}

fn parse_a10_static_route(rest: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 2 {
        return;
    }
    let (pfx, nh_idx) = if let Ok(cidr) = toks[0].parse::<Ipv4Prefix>() {
        (cidr, 1usize)
    } else if toks.len() >= 3
        && let Some(p) = parse_a10_ipv4_address(&format!("{} {}", toks[0], toks[1]))
    {
        (p, 2usize)
    } else {
        return;
    };
    let Some(&nh_tok) = toks.get(nh_idx) else {
        return;
    };
    let Ok(nh_ip) = nh_tok.parse::<Ipv4Addr>() else {
        return;
    };
    let ad = toks.get(nh_idx + 1).and_then(|t| t.parse::<u8>().ok());
    model
        .routing
        .static_routes
        .push(hier_config_ir::StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IpPrefix::V4(pfx),
            next_hop: hier_config_ir::StaticRouteNextHop::Ip {
                address: IpAddr::V4(nh_ip),
            },
            admin_distance: ad,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
}

fn parse_a10_ipv4_address(rest: &str) -> Option<Ipv4Prefix> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => cidr.parse::<Ipv4Prefix>().ok(),
        [ip_s, mask_or_slash] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let len = if let Some(len_s) = mask_or_slash.strip_prefix('/') {
                len_s.parse::<u8>().ok()?
            } else {
                let mask = mask_or_slash.parse::<Ipv4Addr>().ok()?;
                let bits = u32::from(mask);
                if (!bits).wrapping_add(1).is_power_of_two() && bits != 0 {
                    u8::try_from(bits.count_ones()).ok()?
                } else if bits == 0 {
                    0
                } else {
                    return None;
                }
            };
            Ipv4Prefix::new(ip, len).ok()
        }
        _ => None,
    }
}

fn parse_a10_interface(name: &str, children: &[&str], model: &mut NeutralConfig) {
    let iface = model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name));
    for child in children {
        let line = child.trim();
        if let Some(rest) = line.strip_prefix("ip address ") {
            if let Some(pfx) = parse_a10_ipv4_address(rest)
                && !iface.ipv4_addresses().contains(&pfx)
            {
                iface.l3_mut().ipv4_addresses.push(pfx);
            }
        } else if let Some(mtu_s) = line.strip_prefix("mtu ") {
            if let Ok(mtu) = mtu_s.trim().parse::<u32>() {
                iface.mtu = Some(mtu);
            }
        } else if line == "enable" {
            iface.enabled = true;
        } else if line == "disable" {
            iface.enabled = false;
        }
    }
}

fn parse_a10_vrrp_vrid(
    vrid: &str,
    children: &[&str],
    model: &mut NeutralConfig,
    floating_ips: &mut Vec<Ipv4Addr>,
) {
    let iface_name = format!("vrrp-a-vrid-{vrid}");
    for child in children {
        let line = child.trim();
        if let Some(ip_s) = line.strip_prefix("floating-ip ")
            && let Some(first_tok) = ip_s.split_whitespace().next()
            && let Ok(ip) = first_tok.parse::<Ipv4Addr>()
            && let Ok(pfx) = Ipv4Prefix::new(ip, 32)
        {
            if !floating_ips.contains(&ip) {
                floating_ips.push(ip);
            }
            let iface = model
                .interfaces
                .entry(iface_name.clone())
                .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
            if !iface.ipv4_addresses().contains(&pfx) {
                iface.l3_mut().ipv4_addresses.push(pfx);
            }
        }
    }
}

fn parse_a10_as_path_acl(rest: &str, model: &mut NeutralConfig) {
    // `ip as-path access-list <name> permit|deny <regex>`
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 {
        return;
    }
    let name = toks[0].to_string();
    let action = match toks[1] {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return,
    };
    let regex = toks[2..].join(" ");
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::AsPathAccessList, &name));
    let acl = model
        .policy_mut()
        .as_path_lists
        .entry(name.clone())
        .or_insert_with(|| AsPathAccessList {
            name,
            entries: Vec::new(),
        });
    acl.entries.push(AsPathAccessListEntry { action, regex });
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_a10_bgp(asn: u32, children: &[&str], model: &mut NeutralConfig) -> bool {
    let mut proc = BgpProcess::new(asn);
    let mut redistribute_floating = false;
    for child in children {
        let line = child.trim();
        if let Some(rid_s) = line.strip_prefix("bgp router-id ") {
            if let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>() {
                proc.router_id = Some(rid);
            }
        } else if line == "bgp bestpath as-path multipath-relax" {
            proc.multipath_relax = true;
        } else if line == "bgp bestpath med missing-as-worst" {
            proc.bestpath_med_missing_as_worst = true;
        } else if let Some(lp_s) = line.strip_prefix("bgp default local-preference ") {
            if let Ok(lp) = lp_s.trim().parse::<u32>() {
                proc.default_local_preference = Some(lp);
            }
        } else if let Some(mp_s) = line.strip_prefix("maximum-paths ") {
            if let Ok(mp) = mp_s.trim().parse::<u32>() {
                proc.maximum_paths = Some(mp);
            }
        } else if let Some(rest) = line.strip_prefix("network ") {
            if let Some(pfx) = parse_a10_ipv4_address(rest) {
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
            } else {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() >= 3
                    && toks[1] == "mask"
                    && let Some(pfx) = parse_a10_ipv4_address(&format!("{} {}", toks[0], toks[2]))
                {
                    let ip_pfx = IpPrefix::V4(pfx);
                    if !proc.networks.contains(&ip_pfx) {
                        proc.networks.push(ip_pfx);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("aggregate-address ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(&first) = toks.first()
                && let Ok(v4) = first.parse::<Ipv4Prefix>()
            {
                proc.aggregates.push(BgpAggregate {
                    prefix: IpPrefix::V4(v4),
                    summary_only: toks.contains(&"summary-only"),
                    aggregator: None,
                    attribute_policy: None,
                });
            }
        } else if let Some(rest) = line.strip_prefix("neighbor ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(Ok(peer_ip)) = toks.first().map(|s| s.parse::<IpAddr>()) {
                let nbr = proc
                    .neighbors
                    .entry(peer_ip)
                    .or_insert_with(|| BgpNeighbor::new(peer_ip));
                match toks.get(1..) {
                    Some(["remote-as", ras_s]) => {
                        if let Ok(ras) = ras_s.parse::<u32>() {
                            nbr.remote_as = Some(ras);
                        }
                    }
                    Some(["update-source", src]) => {
                        if let Ok(src_ip) = src.parse::<IpAddr>() {
                            nbr.local_address = Some(src_ip);
                        } else {
                            nbr.update_source = Some((*src).to_string());
                        }
                    }
                    Some(["filter-list", fl, "in"]) => {
                        nbr.filter_list_in = Some((*fl).to_string());
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::AsPathAccessList, *fl),
                            context: format!("bgp neighbor {peer_ip} filter-list in"),
                            line_text: None,
                        });
                    }
                    Some(["filter-list", fl, "out"]) => {
                        nbr.filter_list_out = Some((*fl).to_string());
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::AsPathAccessList, *fl),
                            context: format!("bgp neighbor {peer_ip} filter-list out"),
                            line_text: None,
                        });
                    }
                    Some(["route-map", rm, "in"]) => {
                        nbr.import_policy = Some((*rm).to_string());
                    }
                    Some(["route-map", rm, "out"]) => {
                        nbr.export_policy = Some((*rm).to_string());
                    }
                    Some(["activate"]) => {
                        nbr.activated = Some(true);
                    }
                    _ => {}
                }
            }
        } else if line == "redistribute floating-ip" {
            redistribute_floating = true;
        } else if line == "redistribute connected" {
            proc.redistribute_connected = true;
        } else if line == "redistribute static" {
            proc.redistribute_static = true;
        }
    }
    model.routing.bgp_processes.push(proc);
    redistribute_floating
}

/// Emits `model.lb_pools` and `model.virtual_servers` in canonical A10 ACOS SLB syntax.
#[must_use]
pub fn emit_a10_slb(model: &NeutralConfig) -> String {
    let mut out = String::new();

    for pool in model.lb_pools().into_iter().flat_map(BTreeMap::values) {
        let _ = writeln!(out, "slb service-group {} tcp", pool.name);
        let _ = writeln!(out, "    method {}", a10_algorithm_name(pool.algorithm));
        if let Some(monitor) = &pool.health_monitor {
            let _ = writeln!(out, "    health-check {monitor}");
        }
        for member in &pool.members {
            let _ = writeln!(out, "    member {} {}", member.address, member.port);
            if member.weight != 1 {
                let _ = writeln!(out, "        weight {}", member.weight);
            }
            if !member.enabled {
                let _ = writeln!(out, "        disable");
            }
            if let Some(track_id) = member.track_id {
                let _ = writeln!(out, "        track {track_id}");
            }
        }
    }

    for vs in model
        .virtual_servers()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        let _ = writeln!(out, "slb virtual-server {} {}", vs.name, vs.vip);
        if vs.vrf != DEFAULT_VRF {
            let _ = writeln!(out, "    vrf {}", vs.vrf);
        }
        if !vs.enabled {
            let _ = writeln!(out, "    disable");
        }
        let port = vs.vip_port.unwrap_or(0);
        let proto = vs
            .protocol
            .map_or_else(|| "tcp".to_string(), format_ip_protocol);
        let _ = writeln!(out, "    port {port} {proto}");
        let _ = writeln!(out, "        service-group {}", vs.pool_name);
        match vs.snat {
            SnatMode::None => {}
            SnatMode::Automap => {
                let _ = writeln!(out, "        source-nat auto");
            }
            SnatMode::Pool(addr) => {
                let _ = writeln!(out, "        source-nat pool {addr}");
            }
        }
        if let Some(acl) = &vs.source_filter_acl {
            let _ = writeln!(out, "        access-list {acl}");
        }
    }

    out
}

/// Parses `HAProxy` `frontend` and `backend` sections into `model`.
pub fn parse_haproxy_lb(text: &str, model: &mut NeutralConfig) {
    let mut current_pool: Option<LoadBalancerPool> = None;
    let mut current_fe: Option<HaProxyFrontendDraft> = None;
    let mut backend_snat: BTreeMap<String, SnatMode> = BTreeMap::new();
    let mut frontends: Vec<HaProxyFrontendDraft> = Vec::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if leading_spaces(raw_line) == 0 {
            flush_haproxy_section(&mut current_pool, &mut current_fe, model, &mut frontends);
            if let Some(name) = trimmed.strip_prefix("frontend ") {
                current_fe = Some(HaProxyFrontendDraft::new(name.trim()));
            } else if let Some(name) = trimmed.strip_prefix("backend ") {
                current_pool = Some(LoadBalancerPool::new(name.trim()));
            }
        } else if let Some(fe) = current_fe.as_mut() {
            apply_haproxy_frontend_line(fe, trimmed);
        } else if let Some(pool) = current_pool.as_mut() {
            apply_haproxy_backend_line(pool, trimmed, &mut backend_snat);
        }
    }

    flush_haproxy_section(&mut current_pool, &mut current_fe, model, &mut frontends);

    for fe in frontends {
        if let Some(mut vs) = fe.into_virtual_server() {
            if vs.snat == SnatMode::None
                && let Some(&snat) = backend_snat.get(&vs.pool_name)
            {
                vs.snat = snat;
                if let SnatMode::Pool(ip) = snat {
                    vs.snat_pool_ips = vec![ip];
                }
            }
            model
                .services_mut()
                .virtual_servers
                .insert(vs.name.clone(), vs);
        }
    }
}

fn flush_haproxy_section(
    current_pool: &mut Option<LoadBalancerPool>,
    current_fe: &mut Option<HaProxyFrontendDraft>,
    model: &mut NeutralConfig,
    frontends: &mut Vec<HaProxyFrontendDraft>,
) {
    if let Some(pool) = current_pool.take() {
        model
            .services_mut()
            .lb_pools
            .insert(pool.name.clone(), pool);
    }
    if let Some(fe) = current_fe.take() {
        frontends.push(fe);
    }
}

/// Emits `model.lb_pools` and `model.virtual_servers` in canonical `HAProxy` syntax.
#[must_use]
pub fn emit_haproxy_lb(model: &NeutralConfig) -> String {
    let mut out = String::new();

    for vs in model
        .virtual_servers()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        let _ = writeln!(out, "frontend {}", vs.name);
        let port = vs.vip_port.unwrap_or(0);
        let _ = writeln!(out, "    bind {}", format_ip_port(vs.vip, port));
        if vs.protocol == Some(6) {
            let _ = writeln!(out, "    mode tcp");
        } else if let Some(proto) = vs.protocol {
            let _ = writeln!(out, "    ip-protocol {proto}");
        }
        if vs.vrf != DEFAULT_VRF {
            let _ = writeln!(out, "    vrf {}", vs.vrf);
        }
        if !vs.enabled {
            let _ = writeln!(out, "    disabled");
        }
        match vs.snat {
            SnatMode::None => {}
            SnatMode::Automap => {
                let _ = writeln!(out, "    option forwardfor");
                let _ = writeln!(out, "    source automap");
            }
            SnatMode::Pool(addr) => {
                let _ = writeln!(out, "    source {addr}");
            }
        }
        if let Some(acl) = &vs.source_filter_acl {
            let _ = writeln!(out, "    acl-filter {acl}");
        }
        let _ = writeln!(out, "    default_backend {}", vs.pool_name);
    }

    for pool in model.lb_pools().into_iter().flat_map(BTreeMap::values) {
        let _ = writeln!(out, "backend {}", pool.name);
        let _ = writeln!(
            out,
            "    balance {}",
            haproxy_algorithm_name(pool.algorithm)
        );
        if let Some(monitor) = &pool.health_monitor {
            let _ = writeln!(out, "    option {monitor}");
        }
        for (idx, member) in pool.members.iter().enumerate() {
            let srv_name = format!("srv{}", idx + 1);
            let _ = write!(
                out,
                "    server {srv_name} {}",
                format_ip_port(member.address, member.port)
            );
            if member.weight != 1 {
                let _ = write!(out, " weight {}", member.weight);
            }
            if !member.enabled {
                let _ = write!(out, " disabled");
            }
            if let Some(track_id) = member.track_id {
                let _ = write!(out, " track {track_id}");
            }
            let _ = writeln!(out);
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

struct HaProxyFrontendDraft {
    name: String,
    vrf: String,
    vip: Option<IpAddr>,
    vip_port: Option<u16>,
    protocol: Option<u8>,
    pool_name: Option<String>,
    snat: SnatMode,
    enabled: bool,
    source_filter_acl: Option<String>,
}

impl HaProxyFrontendDraft {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            vrf: DEFAULT_VRF.to_string(),
            vip: None,
            vip_port: None,
            protocol: None,
            pool_name: None,
            snat: SnatMode::None,
            enabled: true,
            source_filter_acl: None,
        }
    }

    fn into_virtual_server(self) -> Option<VirtualServer> {
        let vip = self.vip?;
        let pool_name = self.pool_name?;
        Some(VirtualServer {
            name: self.name,
            vrf: self.vrf,
            vip,
            vip_port: self.vip_port,
            protocol: self.protocol,
            pool_name,
            snat: self.snat,
            enabled: self.enabled,
            source_filter_acl: self.source_filter_acl,
            deny_self_hairpin: false,
            snat_pool_ips: match self.snat {
                SnatMode::Pool(ip) => vec![ip],
                SnatMode::None | SnatMode::Automap => Vec::new(),
            },
        })
    }
}

fn apply_haproxy_frontend_line(fe: &mut HaProxyFrontendDraft, trimmed: &str) {
    if let Some(rest) = trimmed.strip_prefix("bind ") {
        if let Some(addr_tok) = rest.split_whitespace().next()
            && let Some((ip, port)) = parse_ip_port(addr_tok)
        {
            fe.vip = Some(ip);
            fe.vip_port = port;
        }
    } else if let Some(rest) = trimmed.strip_prefix("default_backend ") {
        fe.pool_name = Some(rest.trim().to_string());
    } else if let Some(rest) = trimmed.strip_prefix("mode ") {
        let mode = rest.trim();
        if mode.eq_ignore_ascii_case("tcp") || mode.eq_ignore_ascii_case("http") {
            fe.protocol = Some(6);
        }
    } else if let Some(rest) = trimmed.strip_prefix("ip-protocol ") {
        fe.protocol = parse_ip_protocol(rest.trim());
    } else if let Some(rest) = trimmed.strip_prefix("vrf ") {
        fe.vrf = rest.trim().to_string();
    } else if trimmed == "disabled" {
        fe.enabled = false;
    } else if let Some(rest) = trimmed.strip_prefix("source ") {
        let tok = rest.split_whitespace().next().unwrap_or("");
        if tok.eq_ignore_ascii_case("automap") {
            fe.snat = SnatMode::Automap;
        } else if let Ok(ip) = tok.parse::<IpAddr>() {
            fe.snat = SnatMode::Pool(ip);
        }
    } else if let Some(rest) = trimmed.strip_prefix("acl-filter ") {
        fe.source_filter_acl = Some(rest.trim().to_string());
    }
}

fn apply_haproxy_backend_line(
    pool: &mut LoadBalancerPool,
    trimmed: &str,
    backend_snat: &mut BTreeMap<String, SnatMode>,
) {
    if let Some(rest) = trimmed.strip_prefix("balance ") {
        pool.algorithm = parse_haproxy_algorithm(rest.trim());
    } else if let Some(rest) = trimmed.strip_prefix("option ") {
        let opt = rest.trim();
        if opt.starts_with("httpchk") || opt.starts_with("tcp-check") {
            pool.health_monitor = Some(opt.to_string());
        }
    } else if let Some(rest) = trimmed.strip_prefix("source ") {
        let tok = rest.split_whitespace().next().unwrap_or("");
        if tok.eq_ignore_ascii_case("automap") {
            backend_snat.insert(pool.name.clone(), SnatMode::Automap);
        } else if let Ok(ip) = tok.parse::<IpAddr>() {
            backend_snat.insert(pool.name.clone(), SnatMode::Pool(ip));
        }
    } else if let Some(rest) = trimmed.strip_prefix("server ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() >= 2
            && let Some((ip, port_opt)) = parse_ip_port(tokens[1])
        {
            let mut member = PoolMember::new(ip, port_opt.unwrap_or(0));
            let mut i = 2;
            while i < tokens.len() {
                match tokens[i] {
                    "weight" => {
                        if let Some(w) = tokens.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                            member.weight = w;
                            i += 2;
                            continue;
                        }
                    }
                    "disabled" => {
                        member.enabled = false;
                    }
                    "track" => {
                        if let Some(tid) = tokens.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                            member.track_id = Some(tid);
                            i += 2;
                            continue;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            pool.members.push(member);
        }
    }
}

fn parse_f5_snatpool_members(block: &[&str]) -> Vec<IpAddr> {
    let mut members = Vec::new();
    let mut in_members = false;
    let mut depth = 0i32;

    for raw in block {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !in_members {
            if let Some(after) = trimmed.strip_prefix("members")
                && after.trim_start().starts_with('{')
            {
                in_members = true;
                let opens = i32::try_from(trimmed.matches('{').count()).unwrap_or(0);
                let closes = i32::try_from(trimmed.matches('}').count()).unwrap_or(0);
                depth = opens - closes;
                // Handle inline `members { /Common/198.51.100.1 198.51.100.2 }`
                if let Some((_, inner)) = trimmed.split_once('{') {
                    let inner = inner.trim_end_matches('}').trim();
                    for tok in inner.split_whitespace() {
                        let cleaned =
                            strip_f5_partition(tok.trim_matches(|c| c == '{' || c == '}'));
                        if let Ok(ip) = cleaned.parse::<IpAddr>()
                            && !members.contains(&ip)
                        {
                            members.push(ip);
                        }
                    }
                }
                if depth <= 0 {
                    in_members = false;
                }
            }
            continue;
        }

        let opens = i32::try_from(trimmed.matches('{').count()).unwrap_or(0);
        let closes = i32::try_from(trimmed.matches('}').count()).unwrap_or(0);
        let next_depth = depth + opens - closes;

        for tok in trimmed.split_whitespace() {
            let cleaned = strip_f5_partition(tok.trim_matches(|c| c == '{' || c == '}'));
            if let Ok(ip) = cleaned.parse::<IpAddr>()
                && !members.contains(&ip)
            {
                members.push(ip);
            }
        }

        depth = next_depth;
        if depth <= 0 {
            in_members = false;
        }
    }

    members
}

fn parse_f5_irule_default_pool(block: &[&str]) -> Option<String> {
    let mut first_pool: Option<String> = None;
    let mut fallback_pool: Option<String> = None;
    let mut in_fallback_branch = false;
    let mut fallback_depth = 0i32;

    for raw in block {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let opens = i32::try_from(trimmed.matches('{').count()).unwrap_or(0);
        let closes = i32::try_from(trimmed.matches('}').count()).unwrap_or(0);

        if trimmed.contains("else") && trimmed.ends_with('{')
            || trimmed.starts_with("default") && trimmed.ends_with('{')
        {
            in_fallback_branch = true;
            fallback_depth = 1;
        } else if in_fallback_branch {
            fallback_depth += opens - closes;
            if fallback_depth <= 0 {
                in_fallback_branch = false;
            }
        }

        // Look for `pool <pool_name>` statements (skipping `[active_members ...]`).
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "pool" {
                let candidate = pair[1].trim_matches(|c: char| {
                    c == '"' || c == ';' || c == '{' || c == '}' || c == ']'
                });
                if !candidate.is_empty()
                    && !candidate.starts_with('$')
                    && !candidate.starts_with('[')
                {
                    let pool_name = strip_f5_partition(candidate).to_string();
                    if first_pool.is_none() {
                        first_pool = Some(pool_name.clone());
                    }
                    if in_fallback_branch {
                        fallback_pool = Some(pool_name);
                    }
                }
            }
        }
    }

    fallback_pool.or(first_pool)
}

fn parse_f5_monitor_ref(raw: &str, monitors: &BTreeMap<String, String>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }

    // Handle `min <n> of { /Common/mon_a /Common/mon_b }` or `/Common/mon_a and /Common/mon_b`.
    let candidates: Vec<&str> = if let Some((_, inner)) = trimmed.split_once('{') {
        inner
            .trim_end_matches('}')
            .split_whitespace()
            .filter(|t| !t.is_empty() && *t != "and")
            .collect()
    } else {
        trimmed
            .split_whitespace()
            .filter(|t| !t.is_empty() && *t != "and" && *t != "min" && *t != "of")
            .collect()
    };

    // Prefer a candidate that matches a declared `ltm monitor` stanza or built-in F5 monitor.
    for cand in &candidates {
        let stripped = strip_f5_partition(cand.trim_matches(|c| c == '{' || c == '}'));
        if monitors.contains_key(stripped) || is_f5_builtin_monitor(stripped) {
            return Some(stripped.to_string());
        }
    }

    candidates
        .first()
        .map(|cand| strip_f5_partition(cand.trim_matches(|c| c == '{' || c == '}')).to_string())
}

fn parse_f5_pool_block(
    name: &str,
    block: &[&str],
    monitors: &BTreeMap<String, String>,
) -> LoadBalancerPool {
    let mut pool = LoadBalancerPool::new(name);
    let mut idx = 0;

    while idx < block.len() {
        let trimmed = block[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("load-balancing-mode ") {
            pool.algorithm = parse_f5_algorithm(rest.trim());
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("monitor ") {
            pool.health_monitor = parse_f5_monitor_ref(rest, monitors);
            idx += 1;
        } else if trimmed.starts_with("members ") && trimmed.ends_with('{') {
            let (members_block, next_idx) = collect_brace_block(block, idx);
            parse_f5_members_block(&members_block, &mut pool.members);
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    pool
}

fn parse_f5_members_block(block: &[&str], out: &mut Vec<PoolMember>) {
    let mut idx = 0;
    while idx < block.len() {
        let trimmed = block[idx].trim();
        if trimmed.is_empty() || trimmed == "}" {
            idx += 1;
            continue;
        }
        if trimmed.ends_with('{') {
            let header = strip_f5_partition(trimmed.trim_end_matches('{').trim());
            let (sub, next_idx) = collect_brace_block(block, idx);
            let parsed_hdr = parse_ip_port(header);
            let mut addr = parsed_hdr.map(|(ip, _)| ip);
            let port = parsed_hdr.and_then(|(_, p)| p).unwrap_or(0);
            let mut weight = 1u32;
            let mut enabled = true;
            let mut track_id = None;

            for sub_line in &sub {
                let s = sub_line.trim();
                if let Some(rest) = s.strip_prefix("address ") {
                    if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                        addr = Some(ip);
                    }
                } else if let Some(rest) = s
                    .strip_prefix("ratio ")
                    .or_else(|| s.strip_prefix("weight "))
                {
                    if let Ok(w) = rest.trim().parse::<u32>() {
                        weight = w;
                    }
                } else if s == "session user-disabled" || s == "state user-down" || s == "disabled"
                {
                    enabled = false;
                } else if let Some(rest) = s.strip_prefix("track ")
                    && let Ok(tid) = rest.trim().parse::<u32>()
                {
                    track_id = Some(tid);
                }
            }

            if let Some(ip) = addr {
                out.push(PoolMember {
                    address: ip,
                    port,
                    weight,
                    enabled,
                    track_id,
                });
            }
            idx = next_idx;
        } else {
            idx += 1;
        }
    }
}

fn build_lb_snat_nat_rule(
    prefix: &str,
    vs_name: &str,
    pool_name: String,
    vip: IpAddr,
    vrf: &str,
    match_acl: Option<String>,
) -> NatRule {
    NatRule {
        name: format!("{prefix}-snat-{vs_name}-{pool_name}"),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl,
        match_prefix: match vip {
            IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
            IpAddr::V6(v6) => hier_config_ir::Ipv6Prefix::new(v6, 128)
                .ok()
                .map(IpPrefix::V6),
        },
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: Some(pool_name),
        interface: None,
        vrf: if vrf == DEFAULT_VRF {
            None
        } else {
            Some(vrf.to_string())
        },
        overload: true,
        match_route_map: None,
        reversible: false,
    }
}

fn collect_f5_rules_tokens(block: &[&str], idx: usize, out: &mut Vec<String>) -> usize {
    let trimmed = block[idx].trim();
    if let Some((_, inner)) = trimmed.split_once('{')
        && trimmed.contains('}')
    {
        for tok in inner.trim_end_matches('}').split_whitespace() {
            let rname = strip_f5_partition(tok).to_string();
            if !rname.is_empty() {
                out.push(rname);
            }
        }
        return idx + 1;
    }
    let (rules_block, next_idx) = collect_brace_block(block, idx);
    for rule_line in rules_block {
        for tok in rule_line.split_whitespace() {
            let cleaned = tok.trim_matches(|c| c == '{' || c == '}');
            if !cleaned.is_empty() && !cleaned.starts_with('#') {
                out.push(strip_f5_partition(cleaned).to_string());
            }
        }
    }
    next_idx
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_f5_virtual_block(
    name: &str,
    block: &[&str],
    snatpools: &BTreeMap<String, Vec<IpAddr>>,
    irule_pools: &BTreeMap<String, String>,
    lb_pools: &BTreeMap<String, LoadBalancerPool>,
) -> Option<(VirtualServer, Vec<NatRule>)> {
    let mut vrf = DEFAULT_VRF.to_string();
    let mut vip: Option<IpAddr> = None;
    let mut vip_port: Option<u16> = None;
    let mut protocol: Option<u8> = None;
    let mut pool_name: Option<String> = None;
    let mut attached_rules: Vec<String> = Vec::new();
    let mut snat = SnatMode::None;
    let mut snat_pool_name: Option<String> = None;
    let mut snat_pool_ips: Vec<IpAddr> = Vec::new();
    let mut enabled = true;
    let mut source_filter_acl: Option<String> = None;

    let mut idx = 0;
    while idx < block.len() {
        let trimmed = block[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("destination ") {
            let dest = strip_f5_partition(rest.trim());
            if let Some((ip, port)) = parse_ip_port(dest) {
                vip = Some(ip);
                vip_port = port;
            }
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("ip-protocol ") {
            protocol = parse_ip_protocol(rest.trim());
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("pool ") {
            pool_name = Some(strip_f5_partition(rest.trim()).to_string());
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("route-domain ") {
            vrf = rest.trim().to_string();
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("source-filter-acl ") {
            source_filter_acl = Some(rest.trim().to_string());
            idx += 1;
        } else if trimmed == "disabled" {
            enabled = false;
            idx += 1;
        } else if trimmed == "snat automap" {
            snat = SnatMode::Automap;
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("snatpool ") {
            let sp = strip_f5_partition(rest.trim());
            if !sp.is_empty() {
                snat_pool_name = Some(sp.to_string());
                if let Some(members) = snatpools.get(sp)
                    && let Some(&first_ip) = members.first()
                {
                    snat = SnatMode::Pool(first_ip);
                    snat_pool_ips.clone_from(members);
                }
            }
            idx += 1;
        } else if trimmed.starts_with("source-address-translation") && trimmed.ends_with('{') {
            let (snat_block, next_idx) = collect_brace_block(block, idx);
            let (parsed_snat, parsed_pool_name, parsed_pool_ips) =
                parse_f5_snat_block(&snat_block, snatpools);
            snat = parsed_snat;
            snat_pool_name = parsed_pool_name;
            snat_pool_ips = parsed_pool_ips;
            idx = next_idx;
        } else if (trimmed.starts_with("profiles") || trimmed.starts_with("persist"))
            && trimmed.contains('{')
        {
            let (_block, next_idx) = collect_brace_block(block, idx);
            idx = next_idx;
        } else if trimmed.starts_with("rules") && trimmed.contains('{') {
            idx = collect_f5_rules_tokens(block, idx, &mut attached_rules);
        } else {
            idx += 1;
        }
    }

    if pool_name.is_none() {
        pool_name = attached_rules
            .iter()
            .find_map(|rule_name| irule_pools.get(rule_name).cloned());
    }

    let vip = vip?;
    let pool_name = pool_name?;
    let _ = lb_pools;
    let mut nat_rules = Vec::new();

    // Emit SNAT rule for SNAT pool or SNAT automap alongside the VIP virtual server.
    if let Some(sp_name) = snat_pool_name {
        nat_rules.push(build_lb_snat_nat_rule(
            "f5",
            name,
            sp_name,
            vip,
            &vrf,
            source_filter_acl.clone(),
        ));
    } else if snat == SnatMode::Automap {
        nat_rules.push(NatRule {
            name: format!("f5-snat-automap-{name}"),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: source_filter_acl.clone(),
            match_prefix: match vip {
                IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
                IpAddr::V6(v6) => hier_config_ir::Ipv6Prefix::new(v6, 128)
                    .ok()
                    .map(IpPrefix::V6),
            },
            translated_prefix: None,
            ip_protocol: protocol,
            match_port: vip_port,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: if vrf == DEFAULT_VRF {
                None
            } else {
                Some(vrf.clone())
            },
            overload: true,
            match_route_map: None,
            reversible: false,
        });
    }

    Some((
        VirtualServer {
            name: name.to_string(),
            vrf,
            vip,
            vip_port,
            protocol,
            pool_name,
            snat,
            enabled,
            source_filter_acl,
            deny_self_hairpin: false,
            snat_pool_ips,
        },
        nat_rules,
    ))
}

fn parse_f5_snat_block(
    block: &[&str],
    snatpools: &BTreeMap<String, Vec<IpAddr>>,
) -> (SnatMode, Option<String>, Vec<IpAddr>) {
    let mut is_automap = false;
    let mut pool_ip: Option<IpAddr> = None;
    let mut pool_name: Option<String> = None;
    let mut pool_ips: Vec<IpAddr> = Vec::new();

    for line in block {
        let trimmed = line.trim();
        if trimmed == "type automap" {
            is_automap = true;
        } else if let Some(rest) = trimmed.strip_prefix("pool ") {
            let ref_str = strip_f5_partition(rest.trim());
            if let Ok(ip) = ref_str.parse::<IpAddr>() {
                pool_ip = Some(ip);
                pool_ips = vec![ip];
            } else if !ref_str.is_empty() {
                pool_name = Some(ref_str.to_string());
                if let Some(members) = snatpools.get(ref_str)
                    && let Some(&first_ip) = members.first()
                {
                    pool_ip = Some(first_ip);
                    pool_ips.clone_from(members);
                }
            }
        }
    }

    if is_automap {
        (SnatMode::Automap, None, Vec::new())
    } else if let Some(ip) = pool_ip {
        (SnatMode::Pool(ip), pool_name, pool_ips)
    } else {
        (SnatMode::None, pool_name, Vec::new())
    }
}

fn parse_a10_nat_pool(rest: &str) -> Option<NatPool> {
    // `ip nat pool <name> <start_ip> <end_ip> netmask <mask_or_slash>`
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 5 {
        return None;
    }
    let name = toks[0].to_string();
    let start_ip = toks[1].parse::<Ipv4Addr>().ok()?;
    let end_ip = toks[2].parse::<Ipv4Addr>().ok()?;
    let mask_idx = toks.iter().position(|&t| t == "netmask")?;
    let mask_tok = *toks.get(mask_idx + 1)?;
    let prefix_len = if let Some(len_s) = mask_tok.strip_prefix('/') {
        len_s.parse::<u8>().ok()?
    } else {
        let mask = mask_tok.parse::<Ipv4Addr>().ok()?;
        let bits = u32::from(mask);
        if bits == 0 {
            0
        } else if (!bits).wrapping_add(1).is_power_of_two() {
            u8::try_from(bits.count_ones()).ok()?
        } else {
            return None;
        }
    };
    if prefix_len > 32 {
        return None;
    }
    Some(NatPool {
        name,
        start_ip,
        end_ip,
        prefix_len,
    })
}

fn parse_a10_service_group(
    name: &str,
    children: &[&str],
    servers: &BTreeMap<String, IpAddr>,
) -> LoadBalancerPool {
    let mut pool = LoadBalancerPool::new(name);
    let mut idx = 0;

    while idx < children.len() {
        let line = children[idx];
        let trimmed = line.trim();
        let indent = leading_spaces(line);

        if let Some(rest) = trimmed.strip_prefix("method ") {
            pool.algorithm = parse_a10_algorithm(rest.trim());
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("health-check ") {
            pool.health_monitor = Some(rest.trim().to_string());
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("member ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            let (target_opt, port, extra_start) = if let Some(&first) = toks.first() {
                if let Some((ip, p_opt)) = parse_ip_port(first)
                    && p_opt.is_some()
                {
                    (Some((Some(ip), first)), p_opt.unwrap_or(0), 1)
                } else if let Some((srv_part, port_part)) = first.rsplit_once(':')
                    && let Ok(p) = port_part.parse::<u16>()
                {
                    (Some((None, srv_part)), p, 1)
                } else {
                    let p = toks.get(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
                    (Some((None, first)), p, 2)
                }
            } else {
                (None, 0, 0)
            };

            let (sub, next_idx) = collect_indented_block(children, idx + 1, indent);

            if let Some((direct_ip, tok)) = target_opt
                && let Some(ip) = direct_ip
                    .or_else(|| tok.parse::<IpAddr>().ok())
                    .or_else(|| servers.get(tok).copied())
            {
                let mut member = PoolMember::new(ip, port);

                // Parse inline `[priority|weight <w>]` tokens on the `member` line.
                let mut k = extra_start;
                while k < toks.len() {
                    if (toks[k] == "weight" || toks[k] == "priority")
                        && let Some(w) = toks.get(k + 1).and_then(|v| v.parse::<u32>().ok())
                    {
                        member.weight = w;
                        k += 2;
                        continue;
                    }
                    k += 1;
                }

                for sub_line in &sub {
                    let s = sub_line.trim();
                    if s == "disable" {
                        member.enabled = false;
                    } else if let Some(w) = s
                        .strip_prefix("weight ")
                        .or_else(|| s.strip_prefix("priority "))
                        .and_then(|v| v.trim().parse().ok())
                    {
                        member.weight = w;
                    } else if let Some(tid) =
                        s.strip_prefix("track ").and_then(|v| v.trim().parse().ok())
                    {
                        member.track_id = Some(tid);
                    }
                }
                pool.members.push(member);
            }
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    pool
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_a10_virtual_server(
    name: &str,
    vip: IpAddr,
    children: &[&str],
    nat_pools: &BTreeMap<String, NatPool>,
) -> (Vec<VirtualServer>, Vec<NatRule>) {
    let mut vrf = DEFAULT_VRF.to_string();
    let mut vs_enabled = true;
    let mut port_blocks: Vec<(Option<u16>, Option<u8>, Vec<&str>)> = Vec::new();

    let mut idx = 0;
    while idx < children.len() {
        let line = children[idx];
        let trimmed = line.trim();
        let indent = leading_spaces(line);

        if let Some(rest) = trimmed.strip_prefix("vrf ") {
            vrf = rest.trim().to_string();
            idx += 1;
        } else if trimmed == "disable" {
            vs_enabled = false;
            idx += 1;
        } else if let Some(rest) = trimmed.strip_prefix("port ") {
            let mut parts = rest.split_whitespace();
            let port = parts
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p != 0);
            let proto = parts.next().and_then(parse_ip_protocol);
            let (sub, next_idx) = collect_indented_block(children, idx + 1, indent);
            port_blocks.push((port, proto, sub));
            idx = next_idx;
        } else {
            idx += 1;
        }
    }

    let multiple = port_blocks.len() > 1;
    let mut out = Vec::new();
    let mut nat_rules = Vec::new();
    for (port, proto, sub) in port_blocks {
        let mut pool_name: Option<String> = None;
        let mut snat = SnatMode::None;
        let mut snat_pool_ref: Option<String> = None;
        let mut enabled = vs_enabled;
        let mut source_filter_acl: Option<String> = None;

        for line in sub {
            let s = line.trim();
            if let Some(rest) = s.strip_prefix("service-group ") {
                pool_name = Some(rest.trim().to_string());
            } else if s == "source-nat auto" {
                snat = SnatMode::Automap;
            } else if let Some(rest) = s.strip_prefix("source-nat pool ") {
                let target = rest.trim();
                if let Ok(ip) = target.parse::<IpAddr>() {
                    snat = SnatMode::Pool(ip);
                } else if !target.is_empty() {
                    snat_pool_ref = Some(target.to_string());
                    if let Some(np) = nat_pools.get(target) {
                        snat = SnatMode::Pool(IpAddr::V4(np.start_ip));
                    }
                }
            } else if s == "disable" {
                enabled = false;
            } else if let Some(rest) = s.strip_prefix("access-list ") {
                source_filter_acl = Some(rest.trim().to_string());
            }
        }

        if let Some(pool) = pool_name {
            let vs_name = if multiple {
                format!("{name}:{}", port.unwrap_or(0))
            } else {
                name.to_string()
            };
            let snat_pool_ips = if let Some(ref np_name) = snat_pool_ref
                && let Some(np) = nat_pools.get(np_name)
            {
                let start = np.start_ip.to_bits();
                let end = np.end_ip.to_bits();
                if end >= start && (end - start) <= 64 {
                    (start..=end)
                        .map(|b| IpAddr::V4(Ipv4Addr::from_bits(b)))
                        .collect()
                } else {
                    vec![IpAddr::V4(np.start_ip)]
                }
            } else if let SnatMode::Pool(ip) = snat {
                vec![ip]
            } else {
                Vec::new()
            };
            if let Some(np_name) = snat_pool_ref {
                nat_rules.push(build_lb_snat_nat_rule(
                    "a10",
                    &vs_name,
                    np_name,
                    vip,
                    &vrf,
                    source_filter_acl.clone(),
                ));
            }
            out.push(VirtualServer {
                name: vs_name,
                vrf: vrf.clone(),
                vip,
                vip_port: port,
                protocol: proto,
                pool_name: pool,
                snat,
                enabled,
                source_filter_acl,
                deny_self_hairpin: false,
                snat_pool_ips,
            });
        }
    }

    (out, nat_rules)
}

fn collect_brace_block<'a>(lines: &[&'a str], start_idx: usize) -> (Vec<&'a str>, usize) {
    let mut depth = 0i32;
    let mut body = Vec::new();
    let mut idx = start_idx;

    while idx < lines.len() {
        let line = lines[idx];
        let opens = i32::try_from(line.matches('{').count()).unwrap_or(0);
        let closes = i32::try_from(line.matches('}').count()).unwrap_or(0);
        if idx > start_idx {
            let next_depth = depth + opens - closes;
            if next_depth <= 0 {
                return (body, idx + 1);
            }
            body.push(line);
            depth = next_depth;
        } else {
            depth += opens - closes;
            if depth <= 0 {
                return (body, idx + 1);
            }
        }
        idx += 1;
    }

    (body, idx)
}

fn collect_indented_block<'a>(
    lines: &[&'a str],
    start_idx: usize,
    parent_indent: usize,
) -> (Vec<&'a str>, usize) {
    let mut out = Vec::new();
    let mut idx = start_idx;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        if leading_spaces(line) <= parent_indent {
            break;
        }
        out.push(line);
        idx += 1;
    }

    (out, idx)
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn strip_f5_partition(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

fn parse_ip_port(raw: &str) -> Option<(IpAddr, Option<u16>)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip_part, after)) = rest.split_once(']')
    {
        let ip = ip_part.parse::<IpAddr>().ok()?;
        let port = after
            .strip_prefix(':')
            .or_else(|| after.strip_prefix('.'))
            .and_then(parse_port_token);
        return Some((ip, port));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some((ip, None));
    }

    if let Some((ip_part, port_part)) = trimmed.rsplit_once(':')
        && let Ok(ip) = ip_part.parse::<IpAddr>()
    {
        return Some((ip, parse_port_token(port_part)));
    }

    if let Some((ip_part, port_part)) = trimmed.rsplit_once('.')
        && ip_part.contains(':')
        && let Ok(ip) = ip_part.parse::<IpAddr>()
    {
        return Some((ip, parse_port_token(port_part)));
    }

    None
}

fn parse_port_token(raw: &str) -> Option<u16> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("any") || t == "*" || t == "0" {
        return None;
    }
    if t.eq_ignore_ascii_case("http") {
        return Some(80);
    }
    if t.eq_ignore_ascii_case("https") {
        return Some(443);
    }
    t.parse::<u16>().ok().filter(|&p| p != 0)
}

fn format_ip_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn parse_ip_protocol(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("tcp")
        || raw.eq_ignore_ascii_case("http")
        || raw.eq_ignore_ascii_case("https")
        || raw.eq_ignore_ascii_case("tcp-proxy")
        || raw.eq_ignore_ascii_case("ssl-proxy")
    {
        Some(6)
    } else if raw.eq_ignore_ascii_case("udp") {
        Some(17)
    } else if raw.eq_ignore_ascii_case("icmp") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("any") || raw.eq_ignore_ascii_case("ip") {
        None
    } else {
        raw.parse::<u8>().ok()
    }
}

fn format_ip_protocol(proto: u8) -> String {
    match proto {
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        1 => "icmp".to_string(),
        other => other.to_string(),
    }
}

fn parse_f5_algorithm(raw: &str) -> LbAlgorithm {
    match raw {
        "ratio-member" | "ratio-node" | "weighted-round-robin" => LbAlgorithm::WeightedRoundRobin,
        "least-connections-member" | "least-connections-node" => LbAlgorithm::LeastConnections,
        "source-address-hash" | "predictive-member" => LbAlgorithm::SourceIpHash,
        _ => LbAlgorithm::RoundRobin,
    }
}

const fn f5_algorithm_name(algo: LbAlgorithm) -> &'static str {
    match algo {
        LbAlgorithm::RoundRobin => "round-robin",
        LbAlgorithm::WeightedRoundRobin => "ratio-member",
        LbAlgorithm::LeastConnections => "least-connections-member",
        LbAlgorithm::SourceIpHash => "source-address-hash",
    }
}

fn parse_a10_algorithm(raw: &str) -> LbAlgorithm {
    match raw {
        "weighted-rr" => LbAlgorithm::WeightedRoundRobin,
        "least-connection" => LbAlgorithm::LeastConnections,
        "src-ip-hash" => LbAlgorithm::SourceIpHash,
        _ => LbAlgorithm::RoundRobin,
    }
}

const fn a10_algorithm_name(algo: LbAlgorithm) -> &'static str {
    match algo {
        LbAlgorithm::RoundRobin => "round-robin",
        LbAlgorithm::WeightedRoundRobin => "weighted-rr",
        LbAlgorithm::LeastConnections => "least-connection",
        LbAlgorithm::SourceIpHash => "src-ip-hash",
    }
}

fn parse_haproxy_algorithm(raw: &str) -> LbAlgorithm {
    match raw {
        "static-rr" => LbAlgorithm::WeightedRoundRobin,
        "leastconn" => LbAlgorithm::LeastConnections,
        "source" => LbAlgorithm::SourceIpHash,
        _ => LbAlgorithm::RoundRobin,
    }
}

const fn haproxy_algorithm_name(algo: LbAlgorithm) -> &'static str {
    match algo {
        LbAlgorithm::RoundRobin => "roundrobin",
        LbAlgorithm::WeightedRoundRobin => "static-rr",
        LbAlgorithm::LeastConnections => "leastconn",
        LbAlgorithm::SourceIpHash => "source",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn f5_bigip_parse_and_emit_round_trip() {
        let cfg = "\
ltm pool /Common/web-pool {
    load-balancing-mode least-connections-member
    monitor /Common/http
    members {
        /Common/198.51.100.11:8080 {
            address 198.51.100.11
            ratio 2
            track 10
        }
        /Common/198.51.100.12:8080 {
            address 198.51.100.12
            session user-disabled
        }
    }
}
ltm virtual /Common/web-vip {
    destination /Common/203.0.113.10:443
    ip-protocol tcp
    pool /Common/web-pool
    source-address-translation {
        type automap
    }
}
";
        let mut model = NeutralConfig::new();
        parse_lb_config(LbVendor::F5Bigip, cfg, &mut model);

        let pool = model
            .lb_pools()
            .and_then(|m| m.get("web-pool"))
            .expect("pool");
        assert_eq!(pool.algorithm, LbAlgorithm::LeastConnections);
        assert_eq!(pool.health_monitor.as_deref(), Some("http"));
        assert_eq!(pool.members.len(), 2);
        assert_eq!(pool.members[0].weight, 2);
        assert_eq!(pool.members[0].track_id, Some(10));
        assert!(!pool.members[1].enabled);

        let vs = model
            .virtual_servers()
            .and_then(|m| m.get("web-vip"))
            .expect("vs");
        assert_eq!(vs.vip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(vs.vip_port, Some(443));
        assert_eq!(vs.protocol, Some(6));
        assert_eq!(vs.snat, SnatMode::Automap);

        let emitted = emit_lb_config(LbVendor::F5Bigip, &model);
        let mut reparsed = NeutralConfig::new();
        parse_f5_bigip_lb(&emitted, &mut reparsed);
        assert_eq!(model.lb_pools(), reparsed.lb_pools());
        assert_eq!(model.virtual_servers(), reparsed.virtual_servers());
    }

    #[test]
    fn a10_acos_parse_and_emit_round_trip() {
        let cfg = "\
slb server srv1 198.51.100.21
slb server srv2 198.51.100.22
slb service-group api-sg tcp
    method weighted-rr
    health-check https-hc
    member srv1 8443
        weight 4
    member srv2 8443
        disable
slb virtual-server api-vs 203.0.113.20
    port 443 tcp
        service-group api-sg
        source-nat pool 192.0.2.99
        access-list API_CLIENTS
";
        let mut model = NeutralConfig::new();
        parse_lb_config(LbVendor::A10Acos, cfg, &mut model);

        let pool = model
            .lb_pools()
            .and_then(|m| m.get("api-sg"))
            .expect("pool");
        assert_eq!(pool.algorithm, LbAlgorithm::WeightedRoundRobin);
        assert_eq!(pool.members.len(), 2);
        assert_eq!(
            pool.members[0].address,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21))
        );
        assert_eq!(pool.members[0].weight, 4);
        assert!(!pool.members[1].enabled);

        let vs = model
            .virtual_servers()
            .and_then(|m| m.get("api-vs"))
            .expect("vs");
        assert_eq!(
            vs.snat,
            SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)))
        );
        assert_eq!(vs.source_filter_acl.as_deref(), Some("API_CLIENTS"));

        let emitted = emit_lb_config(LbVendor::A10Acos, &model);
        let mut reparsed = NeutralConfig::new();
        parse_a10_slb(&emitted, &mut reparsed);
        assert_eq!(model.lb_pools(), reparsed.lb_pools());
        assert_eq!(model.virtual_servers(), reparsed.virtual_servers());
    }

    #[test]
    fn haproxy_parse_and_emit_round_trip() {
        let cfg = "\
frontend app-fe
    bind 203.0.113.30:80
    mode http
    source automap
    default_backend app-be

backend app-be
    balance source
    option httpchk GET /health
    server srv1 198.51.100.31:8080 weight 3 check
    server srv2 198.51.100.32:8080 disabled
";
        let mut model = NeutralConfig::new();
        parse_lb_config(LbVendor::HaProxy, cfg, &mut model);

        let pool = model
            .lb_pools()
            .and_then(|m| m.get("app-be"))
            .expect("pool");
        assert_eq!(pool.algorithm, LbAlgorithm::SourceIpHash);
        assert_eq!(pool.health_monitor.as_deref(), Some("httpchk GET /health"));
        assert_eq!(pool.members.len(), 2);
        assert_eq!(pool.members[0].weight, 3);
        assert!(!pool.members[1].enabled);

        let vs = model
            .virtual_servers()
            .and_then(|m| m.get("app-fe"))
            .expect("vs");
        assert_eq!(vs.vip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30)));
        assert_eq!(vs.vip_port, Some(80));
        assert_eq!(vs.protocol, Some(6));
        assert_eq!(vs.snat, SnatMode::Automap);

        let emitted = emit_lb_config(LbVendor::HaProxy, &model);
        let mut reparsed = NeutralConfig::new();
        parse_haproxy_lb(&emitted, &mut reparsed);
        assert_eq!(model.lb_pools(), reparsed.lb_pools());
        assert_eq!(model.virtual_servers(), reparsed.virtual_servers());
    }

    #[test]
    fn f5_ipv6_vrf_disabled_and_snat_pool_variants() {
        let f5_edge = "\
ltm pool v6-pool {
    load-balancing-mode ratio-member
    members {
        [2001:db8::11]:8443 {
            address 2001:db8::11
            ratio 5
        }
    }
}
ltm virtual v6-vip {
    route-domain prod
    destination [2001:db8::10]:https
    ip-protocol udp
    pool v6-pool
    source-address-translation {
        type snat
        pool 2001:db8::99
    }
    source-filter-acl V6_FILTER
    disabled
}
ltm virtual any-vip {
    destination 203.0.113.55:any
    ip-protocol icmp
    pool v6-pool
}
";
        let mut f5_model = NeutralConfig::new();
        parse_f5_bigip_lb(f5_edge, &mut f5_model);
        let v6_vs = f5_model
            .virtual_servers()
            .and_then(|m| m.get("v6-vip"))
            .expect("v6-vip");
        assert_eq!(v6_vs.vrf, "prod");
        assert_eq!(v6_vs.vip_port, Some(443));
        assert_eq!(v6_vs.protocol, Some(17));
        assert!(!v6_vs.enabled);
        assert_eq!(v6_vs.source_filter_acl.as_deref(), Some("V6_FILTER"));
        let f5_out = emit_f5_bigip_lb(&f5_model);
        let mut f5_re = NeutralConfig::new();
        parse_f5_bigip_lb(&f5_out, &mut f5_re);
        assert_eq!(f5_model.virtual_servers(), f5_re.virtual_servers());
        assert_eq!(f5_model.lb_pools(), f5_re.lb_pools());
    }

    #[test]
    fn a10_multiport_vrf_and_disabled_variants() {
        let a10_edge = "\
slb service-group sg-multi tcp
    method src-ip-hash
    member 198.51.100.41 80
        track 7
slb virtual-server multi-vs 203.0.113.40
    vrf dmz
    disable
    port 80 tcp
        service-group sg-multi
        source-nat auto
    port 443 udp
        service-group sg-multi
        disable
";
        let mut a10_model = NeutralConfig::new();
        parse_a10_slb(a10_edge, &mut a10_model);
        assert!(
            a10_model
                .virtual_servers()
                .is_some_and(|m| m.contains_key("multi-vs:80"))
        );
        assert!(
            a10_model
                .virtual_servers()
                .is_some_and(|m| m.contains_key("multi-vs:443"))
        );
        let a10_out = emit_a10_slb(&a10_model);
        let mut a10_re = NeutralConfig::new();
        parse_a10_slb(&a10_out, &mut a10_re);
        assert_eq!(a10_model.lb_pools(), a10_re.lb_pools());
        assert_eq!(a10_model.virtual_servers(), a10_re.virtual_servers());
    }

    #[test]
    fn haproxy_edge_variants() {
        let hap_edge = "\
frontend edge-fe
    bind 203.0.113.60:8080
    ip-protocol 17
    vrf edge
    disabled
    acl-filter EDGE_ACL
    default_backend edge-be

backend edge-be
    balance leastconn
    source 192.0.2.77
    option tcp-check
    server s1 198.51.100.61:9000 track 3
";
        let mut hap_model = NeutralConfig::new();
        parse_haproxy_lb(hap_edge, &mut hap_model);
        let fe = hap_model
            .virtual_servers()
            .and_then(|m| m.get("edge-fe"))
            .expect("edge-fe");
        assert_eq!(fe.vrf, "edge");
        assert!(!fe.enabled);
        assert_eq!(fe.protocol, Some(17));
        assert_eq!(fe.source_filter_acl.as_deref(), Some("EDGE_ACL"));
        assert_eq!(
            fe.snat,
            SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)))
        );
        let hap_out = emit_haproxy_lb(&hap_model);
        let mut hap_re = NeutralConfig::new();
        parse_haproxy_lb(&hap_out, &mut hap_re);
        assert_eq!(hap_model.lb_pools(), hap_re.lb_pools());
        assert_eq!(hap_model.virtual_servers(), hap_re.virtual_servers());
    }

    #[test]
    fn lb_codec_token_helpers() {
        assert_eq!(parse_port_token("http"), Some(80));
        assert_eq!(parse_port_token("https"), Some(443));
        assert_eq!(parse_port_token("*"), None);
        assert_eq!(parse_ip_protocol("any"), None);
        assert_eq!(parse_ip_protocol("47"), Some(47));
        assert_eq!(format_ip_protocol(47), "47");
        assert_eq!(
            parse_f5_algorithm("source-address-hash"),
            LbAlgorithm::SourceIpHash
        );
        assert_eq!(
            parse_a10_algorithm("least-connection"),
            LbAlgorithm::LeastConnections
        );
        assert_eq!(
            parse_haproxy_algorithm("static-rr"),
            LbAlgorithm::WeightedRoundRobin
        );
    }

    #[test]
    fn a10_acos_interfaces_vrrp_a_floating_ip_and_bgp_redistribute() {
        let cfg = "\
!BATFISH_FORMAT: a10_acos
hostname r1
!
vrrp-a vrid 1
  floating-ip 10.0.1.10
  blade-parameters
    priority 100
!
interface ethernet 1
  mtu 1500
  enable
  ip address 10.0.1.1 /24
!
interface ethernet 2
  mtu 1500
  enable
  ip address 10.0.2.1 /24
!
router bgp 1
  bgp router-id 10.0.1.1
  neighbor 10.0.1.2 remote-as 2
  neighbor 10.0.1.2 activate
  neighbor 10.0.1.2 update-source 10.0.1.1
  redistribute floating-ip
!
";
        let mut model = NeutralConfig::new();
        parse_a10_slb(cfg, &mut model);
        assert_eq!(model.system.hostname.as_deref(), Some("r1"));
        let eth1 = model.interfaces.get("ethernet 1").expect("ethernet 1");
        assert_eq!(
            eth1.ipv4_addresses(),
            vec!["10.0.1.1/24".parse::<Ipv4Prefix>().expect("prefix")]
        );
        assert_eq!(eth1.mtu, Some(1500));
        assert!(eth1.enabled);

        let vrid1 = model
            .interfaces
            .get("vrrp-a-vrid-1")
            .expect("vrrp-a-vrid-1");
        assert_eq!(
            vrid1.ipv4_addresses(),
            vec!["10.0.1.10/32".parse::<Ipv4Prefix>().expect("floating")]
        );

        assert_eq!(model.routing.bgp_processes.len(), 1);
        let bgp = &model.routing.bgp_processes[0];
        assert_eq!(bgp.local_as, 1);
        assert_eq!(bgp.router_id, Some(Ipv4Addr::new(10, 0, 1, 1)));
        assert!(
            bgp.networks
                .contains(&"10.0.1.10/32".parse::<IpPrefix>().expect("pfx"))
        );
        let nbr = bgp
            .neighbors
            .get(&IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)))
            .expect("bgp neighbor");
        assert_eq!(nbr.remote_as, Some(2));
        assert_eq!(
            nbr.local_address,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)))
        );
    }
}
