//! Deeper F5 BIG-IP TMSH structured & embedded IMISH configuration codec.
//!
//! Extends [`crate::lb_codecs::parse_f5_bigip_lb`] to lower full TMSH
//! structured stanzas (`sys global-settings`, `net self`, `net vlan`,
//! `net route`, `net routing bgp`, `ltm pool`, `ltm virtual`, `ltm snatpool`,
//! `ltm monitor`, `ltm rule`) as well as embedded IMISH BGP/static routing
//! blocks into [`NeutralConfig`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::routing::{BgpAggregate, BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVlan, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, SwitchportMode,
};

use crate::lb_codecs::parse_f5_bigip_lb;

/// Parses a structured F5 BIG-IP TMSH (+ optional IMISH) configuration into
/// [`NeutralConfig`].
#[must_use]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_f5_tmsh_config(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    parse_f5_bigip_lb(input, &mut model);

    let mut stack: Vec<String> = Vec::new();
    let mut current_self: Option<String> = None;
    let mut current_vlan: Option<String> = None;
    let mut current_route_net: Option<IpPrefix> = None;
    let mut current_route_gw: Option<IpAddr> = None;
    let mut current_route_blackhole = false;
    let mut in_bgp = false;
    let mut current_bgp_peer: Option<IpAddr> = None;
    let mut in_imish_bgp = false;
    let mut current_route_map: Option<(String, usize)> = None;
    let mut redistribute_kernel = false;
    let mut vlan_name_to_id: BTreeMap<String, u16> = BTreeMap::new();
    let mut self_vlan_refs: Vec<(String, String)> = Vec::new();

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line == "}" {
            let popped = stack.pop();
            if let Some(header) = popped {
                if header.starts_with("net self ") {
                    current_self = None;
                } else if header.starts_with("net vlan ") {
                    current_vlan = None;
                } else if header.starts_with("net route ") {
                    if let Some(prefix) = current_route_net.take() {
                        let next_hop = if let Some(gw) = current_route_gw.take() {
                            Some(StaticRouteNextHop::Ip { address: gw })
                        } else if current_route_blackhole {
                            Some(StaticRouteNextHop::Discard)
                        } else {
                            None
                        };
                        if let Some(next_hop) = next_hop {
                            model.routing.static_routes.push(StaticRoute {
                                vrf: DEFAULT_VRF.to_string(),
                                prefix,
                                next_hop,
                                admin_distance: None,
                                tag: None,
                                track_id: None,
                                as_path: Vec::new(),
                                color: None,
                                color2: None,
                                no_resolve: false,
                            });
                        }
                    }
                    current_route_gw = None;
                    current_route_blackhole = false;
                } else if header.starts_with("net routing bgp ") {
                    in_bgp = false;
                    current_bgp_peer = None;
                } else if current_bgp_peer.is_some() && header.parse::<IpAddr>().is_ok() {
                    current_bgp_peer = None;
                }
            }
            continue;
        }

        if let Some(header) = line.strip_suffix('{').map(str::trim) {
            if let Some(rest) = header.strip_prefix("net self ") {
                let name = strip_partition(rest);
                model
                    .interfaces
                    .entry(name.clone())
                    .or_insert_with(|| NeutralInterface::new(name.clone()));
                current_self = Some(name);
            } else if let Some(rest) = header.strip_prefix("net vlan ") {
                current_vlan = Some(strip_partition(rest));
            } else if header.starts_with("net route ") {
                current_route_net = None;
                current_route_gw = None;
                current_route_blackhole = false;
            } else if header.starts_with("net routing bgp ") {
                in_bgp = true;
                if model.routing.bgp_processes.is_empty() {
                    model.routing.bgp_processes.push(BgpProcess::new(0));
                }
            } else if in_bgp && let Ok(peer_ip) = header.parse::<IpAddr>() {
                if model.routing.bgp_processes.is_empty() {
                    model.routing.bgp_processes.push(BgpProcess::new(0));
                }
                model.routing.bgp_processes[0]
                    .neighbors
                    .entry(peer_ip)
                    .or_insert_with(|| BgpNeighbor::new(peer_ip));
                current_bgp_peer = Some(peer_ip);
            }
            stack.push(header.to_string());
            continue;
        }

        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }

        // `sys global-settings { hostname <name> }`
        if toks[0] == "hostname" && toks.len() >= 2 {
            model.system.hostname = Some(toks[1].trim_matches('"').to_string());
            continue;
        }

        // `net self { address <ip/plen>; vlan <vlan> }`
        if let Some(self_name) = &current_self {
            if toks[0] == "address" && toks.len() >= 2 {
                if let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
                    && let Some(iface) = model.interfaces.get_mut(self_name)
                    && !iface.ipv4_addresses().contains(&pfx)
                {
                    iface.l3_mut().ipv4_addresses.push(pfx);
                } else if let Ok(pfx6) = toks[1].parse::<Ipv6Prefix>()
                    && let Some(iface) = model.interfaces.get_mut(self_name)
                    && !iface.ipv6_addresses().contains(&pfx6)
                {
                    iface.l3_mut().ipv6_addresses.push(pfx6);
                }
                continue;
            }
            if toks[0] == "vlan" && toks.len() >= 2 {
                self_vlan_refs.push((self_name.clone(), strip_partition(toks[1])));
                continue;
            }
        }

        // `net vlan { tag 100 }`
        if let Some(vname) = &current_vlan
            && toks[0] == "tag"
            && toks.len() >= 2
            && let Ok(vid) = toks[1].parse::<u16>()
        {
            let vlan = model
                .switching_mut()
                .vlans
                .entry(vid)
                .or_insert_with(|| NeutralVlan::new(vid));
            vlan.name = Some(vname.clone());
            vlan_name_to_id.insert(vname.clone(), vid);
            continue;
        }

        // `net route { network <cidr>; gw <ip> }` (in any property order)
        if stack.iter().any(|h| h.starts_with("net route ")) {
            if toks[0] == "network" && toks.len() >= 2 {
                current_route_net = if toks[1] == "default" {
                    Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)
                        .ok()
                        .map(IpPrefix::V4)
                } else if let Ok(v4) = toks[1].parse::<Ipv4Prefix>() {
                    Some(IpPrefix::V4(v4))
                } else {
                    toks[1].parse::<Ipv6Prefix>().ok().map(IpPrefix::V6)
                };
            } else if toks[0] == "gw" && toks.len() >= 2 {
                current_route_gw = toks[1].parse::<IpAddr>().ok();
            } else if toks[0] == "blackhole" {
                current_route_blackhole = true;
            }
            continue;
        }

        // `net routing bgp { local-as <asn>; router-id <ip>; neighbor { <ip> { ... } }; ... }`
        if in_bgp {
            if toks[0] == "local-as"
                && toks.len() >= 2
                && let Ok(asn) = toks[1].parse::<u32>()
                && let Some(proc) = model.routing.bgp_processes.first_mut()
            {
                proc.local_as = asn;
            } else if toks[0] == "router-id"
                && toks.len() >= 2
                && let Ok(rid) = toks[1].parse::<Ipv4Addr>()
                && let Some(proc) = model.routing.bgp_processes.first_mut()
            {
                proc.router_id = Some(rid);
            } else if toks[0] == "redistribute" && toks.len() >= 2 {
                apply_f5_bgp_redistribute(&toks[1..], &mut model, &mut redistribute_kernel);
            } else if toks[0] == "aggregate-address"
                && toks.len() >= 2
                && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
                && let Some(proc) = model.routing.bgp_processes.first_mut()
            {
                proc.aggregates.push(BgpAggregate {
                    prefix: IpPrefix::V4(pfx),
                    summary_only: toks.contains(&"summary-only"),
                    aggregator: None,
                    attribute_policy: None,
                });
            } else if toks[0] == "network"
                && toks.len() >= 2
                && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
                && let Some(proc) = model.routing.bgp_processes.first_mut()
            {
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
            } else if let Some(peer_ip) = current_bgp_peer
                && let Some(proc) = model.routing.bgp_processes.first_mut()
                && let Some(nbr) = proc.neighbors.get_mut(&peer_ip)
            {
                apply_f5_tmsh_bgp_peer_toks(&toks, nbr);
            }
            continue;
        }

        // Embedded IMISH (ZebOS/Quagga) BGP / route-map / prefix-list stanzas
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if !indented {
            in_imish_bgp = false;
            current_route_map = None;
            if let Some(rest) = line.strip_prefix("router bgp ")
                && let Some(Ok(asn)) = rest.split_whitespace().next().map(str::parse::<u32>)
            {
                if model.routing.bgp_processes.is_empty() {
                    model.routing.bgp_processes.push(BgpProcess::new(asn));
                } else if model.routing.bgp_processes[0].local_as == 0 {
                    model.routing.bgp_processes[0].local_as = asn;
                }
                in_imish_bgp = true;
            } else if let Some(rest) = line.strip_prefix("route-map ") {
                current_route_map = parse_f5_imish_route_map_header(rest, &mut model);
            } else if let Some(rest) = line.strip_prefix("ip prefix-list ") {
                parse_f5_imish_prefix_list(rest, &mut model);
            }
        } else if in_imish_bgp {
            parse_f5_imish_bgp_line(&toks, &mut model, &mut redistribute_kernel);
        } else if let Some((ref rm_name, stmt_idx)) = current_route_map {
            parse_f5_imish_route_map_line(rm_name, stmt_idx, &toks, &mut model);
        }
    }

    // F5 BIG-IP `redistribute kernel` exports virtual-server (VIP) kernel routes into BGP.
    if redistribute_kernel
        && let Some(virtual_servers) = model.services.as_deref().map(|s| &s.virtual_servers)
        && !virtual_servers.is_empty()
    {
        for proc in &mut model.routing.bgp_processes {
            for vs in virtual_servers.values() {
                if !vs.enabled {
                    continue;
                }
                let pfx_opt = match vs.vip {
                    IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
                    IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
                };
                if let Some(pfx) = pfx_opt
                    && !proc.networks.contains(&pfx)
                {
                    proc.networks.push(pfx);
                }
            }
        }
    }

    for (self_name, vlan_name) in self_vlan_refs {
        if let Some(iface) = model.interfaces.get_mut(&self_name) {
            if let Some(&vid) = vlan_name_to_id.get(&vlan_name) {
                iface.l2_mut().access_vlan = Some(vid);
                iface.l2_mut().mode = Some(SwitchportMode::Access);
            } else if let Ok(vid) = vlan_name.parse::<u16>() {
                iface.l2_mut().access_vlan = Some(vid);
                iface.l2_mut().mode = Some(SwitchportMode::Access);
            } else if iface.description.is_none() {
                iface.set_description(format!("vlan:{vlan_name}"));
            }
        }
    }

    model
}

fn apply_f5_bgp_redistribute(
    rest: &[&str],
    model: &mut NeutralConfig,
    redistribute_kernel: &mut bool,
) {
    let Some(proc) = model.routing.bgp_processes.first_mut() else {
        return;
    };
    let rm = rest
        .iter()
        .position(|&t| t == "route-map")
        .and_then(|pos| rest.get(pos + 1))
        .map(|s| strip_partition(s));
    match rest.first().copied() {
        Some("kernel") => {
            *redistribute_kernel = true;
            proc.redistribute_static = true;
            if rm.is_some() {
                proc.redistribute_static_policy = rm;
            }
        }
        Some("connected") => {
            proc.redistribute_connected = true;
            if rm.is_some() {
                proc.redistribute_connected_policy = rm;
            }
        }
        Some("static") => {
            proc.redistribute_static = true;
            if rm.is_some() {
                proc.redistribute_static_policy = rm;
            }
        }
        Some("ospf") => {
            proc.redistribute_ospf = true;
            if rm.is_some() {
                proc.redistribute_ospf_policy = rm;
            }
        }
        _ => {}
    }
}

fn apply_f5_tmsh_bgp_peer_toks(toks: &[&str], nbr: &mut BgpNeighbor) {
    match toks {
        ["remote-as", ras, ..] => {
            if let Ok(asn) = ras.parse::<u32>() {
                nbr.remote_as = Some(asn);
            }
        }
        ["description", rest @ ..] if !rest.is_empty() => {
            nbr.description = Some(rest.join(" ").trim_matches('"').to_string());
        }
        ["ebgp-multihop", ttl, ..] => {
            nbr.ebgp_multihop = ttl.parse::<u8>().ok();
        }
        ["update-source", src, ..] => {
            nbr.update_source = Some(strip_partition(src));
        }
        ["next-hop-self", ..] => nbr.next_hop_self = true,
        ["route-map", rm, "in", ..] => nbr.import_policy = Some(strip_partition(rm)),
        ["route-map", rm, "out", ..] => nbr.export_policy = Some(strip_partition(rm)),
        ["prefix-list", pl, "in", ..] => nbr.distribute_list_in = Some(strip_partition(pl)),
        ["prefix-list", pl, "out", ..] => nbr.distribute_list_out = Some(strip_partition(pl)),
        _ => {}
    }
}

fn parse_f5_imish_bgp_line(
    toks: &[&str],
    model: &mut NeutralConfig,
    redistribute_kernel: &mut bool,
) {
    if toks.is_empty() {
        return;
    }
    if toks[0] == "redistribute" && toks.len() >= 2 {
        apply_f5_bgp_redistribute(&toks[1..], model, redistribute_kernel);
        return;
    }
    let Some(proc) = model.routing.bgp_processes.first_mut() else {
        return;
    };
    match toks {
        ["bgp", "router-id", rid] => {
            proc.router_id = rid.parse::<Ipv4Addr>().ok();
        }
        ["network", cidr, ..] => {
            if let Ok(v4) = cidr.parse::<Ipv4Prefix>() {
                let ip_pfx = IpPrefix::V4(v4);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
            }
        }
        ["aggregate-address", cidr, rest @ ..] => {
            if let Ok(v4) = cidr.parse::<Ipv4Prefix>() {
                proc.aggregates.push(BgpAggregate {
                    prefix: IpPrefix::V4(v4),
                    summary_only: rest.contains(&"summary-only"),
                    aggregator: None,
                    attribute_policy: None,
                });
            }
        }
        ["neighbor", ip_s, attrs @ ..] => {
            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                let nbr = proc
                    .neighbors
                    .entry(peer_ip)
                    .or_insert_with(|| BgpNeighbor::new(peer_ip));
                apply_f5_tmsh_bgp_peer_toks(attrs, nbr);
            }
        }
        _ => {}
    }
}

fn parse_f5_imish_route_map_header(
    rest: &str,
    model: &mut NeutralConfig,
) -> Option<(String, usize)> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 {
        return None;
    }
    let name = toks[0].to_string();
    let action = match toks[1] {
        "permit" => RoutePolicyAction::Permit,
        "deny" => RoutePolicyAction::Deny,
        _ => return None,
    };
    let seq = toks[2].parse::<u32>().ok()?;
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, &name));
    let policy = model
        .policy_mut()
        .route_policies
        .entry(name.clone())
        .or_insert_with(|| RoutePolicy {
            name: name.clone(),
            statements: Vec::new(),
        });
    let mut stmt = RoutePolicyStatement::new(action);
    stmt.sequence = Some(seq);
    policy.statements.push(stmt);
    Some((name, policy.statements.len() - 1))
}

fn parse_f5_imish_route_map_line(
    rm_name: &str,
    stmt_idx: usize,
    toks: &[&str],
    model: &mut NeutralConfig,
) {
    let Some(policy) = model.policy_mut().route_policies.get_mut(rm_name) else {
        return;
    };
    let Some(stmt) = policy.statements.get_mut(stmt_idx) else {
        return;
    };
    match toks {
        ["match", "ip", "address", "prefix-list", pl] => {
            stmt.match_prefix_lists.push((*pl).to_string());
        }
        ["set", "local-preference", lp] => {
            stmt.set_local_preference = lp.parse::<u32>().ok();
        }
        ["set", "metric", med] => {
            stmt.set_metric = med.parse::<u32>().ok();
        }
        ["set", "community", comm @ ..] if !comm.is_empty() => {
            for &c in comm {
                if c != "additive" {
                    stmt.set_communities.push(c.to_string());
                }
            }
        }
        _ => {}
    }
}

fn parse_f5_imish_prefix_list(rest: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 4 {
        return;
    }
    let name = toks[0].to_string();
    let (seq, idx) = if toks[1] == "seq" && toks.len() >= 6 {
        (toks[2].parse::<u32>().ok(), 3)
    } else {
        (None, 1)
    };
    let action = match toks.get(idx).copied() {
        Some("permit") => AclAction::Permit,
        Some("deny") => AclAction::Deny,
        _ => return,
    };
    let Some(Ok(v4)) = toks.get(idx + 1).map(|s| s.parse::<Ipv4Prefix>()) else {
        return;
    };
    let mut ge = None;
    let mut le = None;
    let mut k = idx + 2;
    while k + 1 < toks.len() {
        if toks[k] == "ge" {
            ge = toks[k + 1].parse::<u8>().ok();
        } else if toks[k] == "le" {
            le = toks[k + 1].parse::<u8>().ok();
        }
        k += 2;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, &name));
    let pl = model
        .policy_mut()
        .prefix_lists
        .entry(name.clone())
        .or_insert_with(|| PrefixList {
            name,
            entries: Vec::new(),
        });
    pl.entries.push(PrefixListEntry {
        sequence: seq,
        action,
        prefix: IpPrefix::V4(v4),
        min_prefix_len: ge,
        max_prefix_len: le,
    });
}

fn strip_partition(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_f5_tmsh_global_self_vlan_route_and_bgp() {
        let cfg = concat!(
            "#TMSH-VERSION: 13.1.1\n",
            "sys global-settings {\n",
            "    hostname f5-edge-01\n",
            "}\n",
            "net vlan /Common/VLAN100 {\n",
            "    tag 100\n",
            "}\n",
            "net self /Common/self_100 {\n",
            "    address 192.0.2.1/24\n",
            "}\n",
            "net route /Common/default_gw {\n",
            "    network default\n",
            "    gw 192.0.2.254\n",
            "}\n",
            "net routing bgp /Common/my_bgp {\n",
            "    local-as 65123\n",
            "    neighbor {\n",
            "        192.0.2.2 {\n",
            "            remote-as 65234\n",
            "        }\n",
            "    }\n",
            "}\n",
        );

        let model = parse_f5_tmsh_config(cfg);
        assert_eq!(model.system.hostname.as_deref(), Some("f5-edge-01"));
        assert!(model.vlans().is_some_and(|v| v.contains_key(&100)));
        assert!(model.interfaces.contains_key("self_100"));
        assert_eq!(model.routing.static_routes.len(), 1);
        assert_eq!(model.routing.bgp_processes[0].local_as, 65_123);
        assert_eq!(model.routing.bgp_processes[0].neighbors.len(), 1);
    }
}
