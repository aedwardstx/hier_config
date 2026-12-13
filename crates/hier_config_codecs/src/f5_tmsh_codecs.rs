//! Deeper F5 BIG-IP TMSH structured & embedded IMISH configuration codec.
//!
//! Extends [`crate::lb_codecs::parse_f5_bigip_lb`] to lower full TMSH
//! structured stanzas (`sys global-settings`, `net self`, `net vlan`,
//! `net route`, `net routing bgp`, `ltm pool`, `ltm virtual`, `ltm snatpool`)
//! as well as embedded IMISH BGP/static routing blocks into [`NeutralConfig`].

use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{
    DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVlan, StaticRoute, StaticRouteNextHop,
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
    let mut current_route_net: Option<Ipv4Prefix> = None;
    let mut in_bgp = false;
    let mut current_bgp_peer: Option<IpAddr> = None;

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
                    current_route_net = None;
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
            } else if header.starts_with("net routing bgp ") {
                in_bgp = true;
                if model.bgp_processes.is_empty() {
                    model.bgp_processes.push(BgpProcess::new(0));
                }
            } else if in_bgp && let Ok(peer_ip) = header.parse::<IpAddr>() {
                if model.bgp_processes.is_empty() {
                    model.bgp_processes.push(BgpProcess::new(0));
                }
                model.bgp_processes[0]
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
            model.hostname = Some(toks[1].trim_matches('"').to_string());
            continue;
        }

        // `net self { address 192.0.2.1/24 }`
        if let Some(self_name) = &current_self
            && toks[0] == "address"
            && toks.len() >= 2
            && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
            && let Some(iface) = model.interfaces.get_mut(self_name)
            && !iface.ipv4_addresses.contains(&pfx)
        {
            iface.ipv4_addresses.push(pfx);
            continue;
        }

        // `net vlan { tag 100 }`
        if let Some(vname) = &current_vlan
            && toks[0] == "tag"
            && toks.len() >= 2
            && let Ok(vid) = toks[1].parse::<u16>()
        {
            let vlan = model
                .vlans
                .entry(vid)
                .or_insert_with(|| NeutralVlan::new(vid));
            vlan.name = Some(vname.clone());
            continue;
        }

        // `net route { network <cidr>; gw <ip> }`
        if stack.iter().any(|h| h.starts_with("net route ")) {
            if toks[0] == "network" && toks.len() >= 2 {
                current_route_net = if toks[1] == "default" {
                    Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).ok()
                } else {
                    toks[1].parse::<Ipv4Prefix>().ok()
                };
            } else if toks[0] == "gw"
                && toks.len() >= 2
                && let (Some(pfx), Ok(gw)) = (current_route_net, toks[1].parse::<Ipv4Addr>())
            {
                model.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(gw),
                    },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                });
            }
            continue;
        }

        // `net routing bgp { local-as <asn>; neighbor { <ip> { remote-as <ras> } } }`
        if in_bgp {
            if toks[0] == "local-as"
                && toks.len() >= 2
                && let Ok(asn) = toks[1].parse::<u32>()
                && let Some(proc) = model.bgp_processes.first_mut()
            {
                proc.local_as = asn;
            } else if let Some(peer_ip) = current_bgp_peer
                && toks[0] == "remote-as"
                && toks.len() >= 2
                && let Ok(ras) = toks[1].parse::<u32>()
                && let Some(proc) = model.bgp_processes.first_mut()
                && let Some(nbr) = proc.neighbors.get_mut(&peer_ip)
            {
                nbr.remote_as = Some(ras);
            }
        }
    }

    model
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
        assert_eq!(model.hostname.as_deref(), Some("f5-edge-01"));
        assert!(model.vlans.contains_key(&100));
        assert!(model.interfaces.contains_key("self_100"));
        assert_eq!(model.static_routes.len(), 1);
        assert_eq!(model.bgp_processes[0].local_as, 65_123);
        assert_eq!(model.bgp_processes[0].neighbors.len(), 1);
    }
}
