//! Nokia SR OS, Broadcom FASTPATH, and MRV `OptiSwitch` configuration codecs.
//!
//! Lowers Nokia SR OS (`configure system`, `configure router interface`,
//! `static-route-entry`, `bgp`, `filter ip-filter`), Broadcom FASTPATH, and
//! MRV configurations into [`NeutralConfig`].

use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralInterface, NeutralVlan,
    StaticRoute, StaticRouteNextHop,
};

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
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

/// Parses a Nokia SR OS (classic or MD-CLI) configuration into [`NeutralConfig`].
#[must_use]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_nokia_sros_config(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut current_iface: Option<String> = None;
    let mut current_static_pfx: Option<Ipv4Prefix> = None;
    let mut current_bgp_peer: Option<Ipv4Addr> = None;
    let mut current_filter: Option<String> = None;

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "exit" || line == "}" {
            if current_bgp_peer.is_some() {
                current_bgp_peer = None;
            } else if current_static_pfx.is_some() {
                current_static_pfx = None;
            } else if current_iface.is_some() {
                current_iface = None;
            } else if current_filter.is_some() {
                current_filter = None;
            }
            continue;
        }

        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }

        // System hostname: `name "sros-pe1"` or `configure system name "sros-pe1"`
        if toks[0] == "name" && toks.len() >= 2 && current_iface.is_none() {
            model.hostname = Some(unquote(toks[1]));
            continue;
        }
        if toks.len() >= 4 && toks[0] == "configure" && toks[1] == "system" && toks[2] == "name" {
            model.hostname = Some(unquote(toks[3]));
            continue;
        }

        // Autonomous system: `autonomous-system 65100`
        if let Some(pos) = toks.iter().position(|&t| t == "autonomous-system")
            && pos + 1 < toks.len()
            && let Ok(asn) = toks[pos + 1].parse::<u32>()
        {
            if model.bgp_processes.is_empty() {
                model.bgp_processes.push(BgpProcess::new(asn));
            } else {
                model.bgp_processes[0].local_as = asn;
            }
            continue;
        }

        // Interface stanza: `interface "to-core"`
        if let Some(pos) = toks.iter().position(|&t| t == "interface")
            && pos + 1 < toks.len()
        {
            let name = unquote(toks[pos + 1]);
            model
                .interfaces
                .entry(name.clone())
                .or_insert_with(|| NeutralInterface::new(name.clone()));
            current_iface = Some(name);
            continue;
        }

        if let Some(ifname) = &current_iface {
            if toks[0] == "address"
                && toks.len() >= 2
                && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
                && let Some(iface) = model.interfaces.get_mut(ifname)
                && !iface.ipv4_addresses.contains(&pfx)
            {
                iface.ipv4_addresses.push(pfx);
                continue;
            }
            if line == "shutdown"
                && let Some(iface) = model.interfaces.get_mut(ifname)
            {
                iface.enabled = false;
                continue;
            }
            if line == "no shutdown"
                && let Some(iface) = model.interfaces.get_mut(ifname)
            {
                iface.enabled = true;
                continue;
            }
        }

        // Static route: `static-route-entry 203.0.113.0/24` + `next-hop 192.0.2.2`
        if let Some(pos) = toks.iter().position(|&t| t == "static-route-entry")
            && pos + 1 < toks.len()
            && let Ok(pfx) = toks[pos + 1].parse::<Ipv4Prefix>()
        {
            current_static_pfx = Some(pfx);
            continue;
        }
        if let Some(pfx) = current_static_pfx
            && toks[0] == "next-hop"
            && toks.len() >= 2
            && let Ok(nh) = toks[1].parse::<Ipv4Addr>()
        {
            model.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(nh),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
            });
            continue;
        }

        // BGP neighbor: `neighbor 192.0.2.2` + `peer-as 65200`
        if toks[0] == "neighbor"
            && toks.len() >= 2
            && let Ok(peer_ip) = toks[1].parse::<Ipv4Addr>()
        {
            if model.bgp_processes.is_empty() {
                model.bgp_processes.push(BgpProcess::new(0));
            }
            model.bgp_processes[0]
                .neighbors
                .entry(IpAddr::V4(peer_ip))
                .or_insert_with(|| BgpNeighbor::new(IpAddr::V4(peer_ip)));
            current_bgp_peer = Some(peer_ip);
            continue;
        }
        if let Some(peer_ip) = current_bgp_peer
            && toks[0] == "peer-as"
            && toks.len() >= 2
            && let Ok(ras) = toks[1].parse::<u32>()
            && let Some(proc) = model.bgp_processes.first_mut()
            && let Some(nbr) = proc.neighbors.get_mut(&IpAddr::V4(peer_ip))
        {
            nbr.remote_as = Some(ras);
            continue;
        }

        // IP filter: `ip-filter <id>` + `action forward|drop`
        if let Some(pos) = toks.iter().position(|&t| t == "ip-filter")
            && pos + 1 < toks.len()
        {
            let fname = unquote(toks[pos + 1]);
            model
                .ipv4_acls
                .entry(fname.clone())
                .or_insert_with(|| IpAccessList {
                    name: fname.clone(),
                    lines: Vec::new(),
                });
            current_filter = Some(fname);
            continue;
        }
        if let Some(fname) = &current_filter
            && toks[0] == "action"
            && toks.len() >= 2
            && let Some(acl) = model.ipv4_acls.get_mut(fname)
        {
            let action = if toks[1].eq_ignore_ascii_case("forward") {
                AclAction::Permit
            } else {
                AclAction::Deny
            };
            acl.lines.push(AclLine {
                name: None,
                sequence: Some(u32::try_from((acl.lines.len() + 1) * 10).unwrap_or(u32::MAX)),
                action,
                protocol: IpProtocol::Any,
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
            });
        }
    }

    model
}

/// Parses a Broadcom FASTPATH switch/router configuration into [`NeutralConfig`].
#[must_use]
#[allow(clippy::cognitive_complexity)]
pub fn parse_fastpath_config(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut current_iface: Option<String> = None;

    for raw in input.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("exit") {
            current_iface = None;
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("hostname ") {
            model.hostname = Some(unquote(rest));
            continue;
        }
        if trimmed.eq_ignore_ascii_case("ip routing") {
            model.ip_forwarding = Some(true);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("vlan ") {
            for tok in rest.split([',', ' ']) {
                if let Ok(vid) = tok.trim().parse::<u16>() {
                    model
                        .vlans
                        .entry(vid)
                        .or_insert_with(|| NeutralVlan::new(vid));
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("interface ") {
            let name = rest.trim().to_string();
            model
                .interfaces
                .entry(name.clone())
                .or_insert_with(|| NeutralInterface::new(name.clone()));
            current_iface = Some(name);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("ip route ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 3
                && let (Ok(ip), Ok(mask), Ok(nh)) = (
                    toks[0].parse::<Ipv4Addr>(),
                    toks[1].parse::<Ipv4Addr>(),
                    toks[2].parse::<Ipv4Addr>(),
                )
                && let Some(plen) = mask_to_prefix_len(mask)
                && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
            {
                model.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(nh),
                    },
                    admin_distance: toks.get(3).and_then(|s| s.parse::<u8>().ok()),
                    tag: None,
                    track_id: None,
                });
            }
            continue;
        }

        if let Some(ifname) = &current_iface
            && let Some(iface) = model.interfaces.get_mut(ifname)
        {
            if let Some(rest) = trimmed.strip_prefix("ip address ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() >= 2
                    && let (Ok(ip), Ok(mask)) =
                        (toks[0].parse::<Ipv4Addr>(), toks[1].parse::<Ipv4Addr>())
                    && let Some(plen) = mask_to_prefix_len(mask)
                    && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
                    && !iface.ipv4_addresses.contains(&pfx)
                {
                    iface.ipv4_addresses.push(pfx);
                }
            } else if trimmed == "shutdown" {
                iface.enabled = false;
            } else if trimmed == "no shutdown" {
                iface.enabled = true;
            }
        }
    }

    model
}

/// Parses an MRV `OptiSwitch` configuration into [`NeutralConfig`].
#[must_use]
pub fn parse_mrv_config(input: &str) -> NeutralConfig {
    // MRV OptiSwitch shares IOS/FASTPATH-style hostname/vlan/interface/ip route clauses.
    parse_fastpath_config(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nokia_sros_interfaces_bgp_routes_and_filters() {
        let cfg = concat!(
            "configure system name \"sros-pe1\"\n",
            "configure router\n",
            "  autonomous-system 65100\n",
            "  interface \"to-core\"\n",
            "    address 192.0.2.1/30\n",
            "    no shutdown\n",
            "  exit\n",
            "  static-route-entry 203.0.113.0/24\n",
            "    next-hop 192.0.2.2\n",
            "  exit\n",
            "  bgp\n",
            "    neighbor 192.0.2.2\n",
            "      peer-as 65200\n",
            "    exit\n",
            "  exit\n",
            "configure filter\n",
            "  ip-filter 10\n",
            "    entry 10\n",
            "      action forward\n",
            "    exit\n",
            "  exit\n",
        );

        let model = parse_nokia_sros_config(cfg);
        assert_eq!(model.hostname.as_deref(), Some("sros-pe1"));
        assert!(model.interfaces.contains_key("to-core"));
        assert_eq!(model.static_routes.len(), 1);
        assert_eq!(model.bgp_processes[0].local_as, 65_100);
        assert_eq!(model.bgp_processes[0].neighbors.len(), 1);
        assert!(model.ipv4_acls.contains_key("10"));
    }

    #[test]
    fn parses_fastpath_and_mrv_configs() {
        let fp = concat!(
            "hostname \"fp-sw1\"\n",
            "ip routing\n",
            "vlan 10,20\n",
            "interface 0/1\n",
            " ip address 192.0.2.1 255.255.255.252\n",
            " no shutdown\n",
            "exit\n",
            "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
        );
        let m = parse_fastpath_config(fp);
        assert_eq!(m.hostname.as_deref(), Some("fp-sw1"));
        assert_eq!(m.vlans.len(), 2);
        assert!(m.interfaces.contains_key("0/1"));
        assert_eq!(m.static_routes.len(), 1);

        let mrv = parse_mrv_config(fp);
        assert_eq!(mrv.hostname.as_deref(), Some("fp-sw1"));
    }
}
