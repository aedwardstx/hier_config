//! FRR, Cumulus Linux (NCLU & concatenated `frr.conf`), and `SONiC`
//! (`config_db.json`) configuration codecs.
//!
//! Lowers all three open-NOS configuration dialects into [`NeutralConfig`]:
//!
//! 1. **Cumulus NCLU** (`net add hostname`, `net add interface ...`,
//!    `net add bond ...`, `net add bgp ...`, `net add routing route ...`).
//! 2. **FRR / Cumulus concatenated** (`hostname`, `interface`, `ip route`,
//!    `router bgp`, `router ospf`).
//! 3. **`SONiC` `config_db.json`** (`DEVICE_METADATA`, `INTERFACE`,
//!    `LOOPBACK_INTERFACE`, `VLAN`, `VLAN_INTERFACE`, `BGP_NEIGHBOR`,
//!    `STATIC_ROUTE`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess, OspfArea, OspfNetwork, OspfProcess};
use hier_config_ir::schema::{
    DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf, StaticRoute,
    StaticRouteNextHop,
};

/// Parses a Cumulus NCLU, FRR (`frr.conf`), or `SONiC` `config_db.json`
/// configuration into a [`NeutralConfig`].
#[must_use]
pub fn parse_frr_cumulus_sonic_config(input: &str) -> NeutralConfig {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return parse_sonic_config_db(&val);
    }
    if trimmed
        .lines()
        .any(|l| l.trim_start().starts_with("net add "))
    {
        return parse_cumulus_nclu(trimmed);
    }
    parse_frr_conf(trimmed)
}

#[allow(clippy::cognitive_complexity)]
fn parse_cumulus_nclu(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();

    for raw in input.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("net add ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }

        match toks[0] {
            "hostname" if toks.len() >= 2 => {
                model.hostname = Some(toks[1].to_string());
            }
            "interface" if toks.len() >= 2 => {
                let ifname = toks[1].to_string();
                let iface = model
                    .interfaces
                    .entry(ifname.clone())
                    .or_insert_with(|| NeutralInterface::new(ifname));
                if toks.len() >= 5 && toks[2] == "ip" && toks[3] == "address" {
                    if let Ok(pfx) = toks[4].parse::<Ipv4Prefix>()
                        && !iface.ipv4_addresses.contains(&pfx)
                    {
                        iface.ipv4_addresses.push(pfx);
                    }
                } else if toks.len() >= 4 && toks[2] == "vrf" {
                    let vrf = toks[3].to_string();
                    model.vrfs.entry(vrf.clone()).or_insert_with(|| NeutralVrf {
                        name: vrf.clone(),
                        ..NeutralVrf::default()
                    });
                    iface.vrf = Some(vrf);
                }
            }
            "loopback"
                if toks.len() >= 5
                    && toks[1] == "lo"
                    && toks[2] == "ip"
                    && toks[3] == "address" =>
            {
                let iface = model
                    .interfaces
                    .entry("lo".to_string())
                    .or_insert_with(|| NeutralInterface::new("lo"));
                if let Ok(pfx) = toks[4].parse::<Ipv4Prefix>()
                    && !iface.ipv4_addresses.contains(&pfx)
                {
                    iface.ipv4_addresses.push(pfx);
                }
            }
            "bond" if toks.len() >= 5 && toks[2] == "bond" && toks[3] == "slaves" => {
                let lag = toks[1].to_string();
                model
                    .interfaces
                    .entry(lag.clone())
                    .or_insert_with(|| NeutralInterface::new(lag.clone()));
                for slave in toks[4].split(',') {
                    let s = slave.trim();
                    if !s.is_empty() {
                        model
                            .interfaces
                            .entry(s.to_string())
                            .or_insert_with(|| NeutralInterface::new(s))
                            .bundle_id = Some(lag.clone());
                    }
                }
            }
            "routing" if toks.len() >= 4 && toks[1] == "route" => {
                if let (Ok(pfx), Ok(nh)) =
                    (toks[2].parse::<Ipv4Prefix>(), toks[3].parse::<Ipv4Addr>())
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
                }
            }
            "bgp" => parse_nclu_bgp(&toks[1..], &mut model),
            _ => {}
        }
    }

    model
}

fn ensure_bgp_vrf<'a>(model: &'a mut NeutralConfig, vrf: &str, asn: u32) -> &'a mut BgpProcess {
    if let Some(pos) = model.bgp_processes.iter().position(|p| p.vrf == vrf) {
        if asn != 0 && model.bgp_processes[pos].local_as == 0 {
            model.bgp_processes[pos].local_as = asn;
        }
        return &mut model.bgp_processes[pos];
    }
    let mut proc = BgpProcess::new(asn);
    proc.vrf = vrf.to_string();
    model.bgp_processes.push(proc);
    let last = model.bgp_processes.len() - 1;
    &mut model.bgp_processes[last]
}

fn parse_nclu_bgp(toks: &[&str], model: &mut NeutralConfig) {
    if toks.is_empty() {
        return;
    }
    let (vrf, rest) = if toks[0] == "vrf" && toks.len() >= 2 {
        let v = toks[1];
        model
            .vrfs
            .entry(v.to_string())
            .or_insert_with(|| NeutralVrf {
                name: v.to_string(),
                ..NeutralVrf::default()
            });
        (v, &toks[2..])
    } else {
        (DEFAULT_VRF, toks)
    };
    if rest.is_empty() {
        return;
    }
    match rest[0] {
        "autonomous-system" if rest.len() >= 2 => {
            if let Ok(asn) = rest[1].parse::<u32>() {
                let proc = ensure_bgp_vrf(model, vrf, asn);
                proc.local_as = asn;
            }
        }
        "router-id" if rest.len() >= 2 => {
            if let Ok(rid) = rest[1].parse::<Ipv4Addr>() {
                let proc = ensure_bgp_vrf(model, vrf, 0);
                proc.router_id = Some(rid);
            }
        }
        "neighbor" if rest.len() >= 4 && rest[2] == "remote-as" => {
            if let (Ok(peer_ip), Ok(remote_as)) =
                (rest[1].parse::<Ipv4Addr>(), rest[3].parse::<u32>())
            {
                let proc = ensure_bgp_vrf(model, vrf, 0);
                let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
                nbr.remote_as = Some(remote_as);
                proc.neighbors.insert(IpAddr::V4(peer_ip), nbr);
            }
        }
        "ipv4" if rest.len() >= 4 && rest[1] == "unicast" && rest[2] == "network" => {
            if let Ok(pfx) = rest[3].parse::<Ipv4Prefix>() {
                let proc = ensure_bgp_vrf(model, vrf, 0);
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_frr_conf(input: &str) -> NeutralConfig {
    enum Section {
        None,
        Interface(String),
        Bgp(usize),
        Ospf(usize),
    }

    let mut model = NeutralConfig::new();
    let mut section = Section::None;

    for raw in input.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') {
            if trimmed == "!" {
                section = Section::None;
            }
            continue;
        }
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if !indented {
            section = Section::None;
            if let Some(rest) = trimmed.strip_prefix("hostname ") {
                model.hostname = Some(rest.trim().to_string());
            } else if let Some(rest) = trimmed.strip_prefix("interface ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if let Some(&ifname) = toks.first() {
                    let iface = model
                        .interfaces
                        .entry(ifname.to_string())
                        .or_insert_with(|| NeutralInterface::new(ifname));
                    if toks.len() >= 3 && toks[1] == "vrf" {
                        iface.vrf = Some(toks[2].to_string());
                    }
                    section = Section::Interface(ifname.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("ip route ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() >= 2
                    && let (Ok(pfx), Ok(nh)) =
                        (toks[0].parse::<Ipv4Prefix>(), toks[1].parse::<Ipv4Addr>())
                {
                    model.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(nh),
                        },
                        admin_distance: toks.get(2).and_then(|s| s.parse::<u8>().ok()),
                        tag: None,
                        track_id: None,
                    });
                }
            } else if let Some(rest) = trimmed.strip_prefix("router bgp ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if let Some(Ok(asn)) = toks.first().map(|s| s.parse::<u32>()) {
                    let vrf = if toks.len() >= 3 && toks[1] == "vrf" {
                        toks[2]
                    } else {
                        DEFAULT_VRF
                    };
                    let _ = ensure_bgp_vrf(&mut model, vrf, asn);
                    if let Some(idx) = model.bgp_processes.iter().position(|p| p.vrf == vrf) {
                        section = Section::Bgp(idx);
                    }
                }
            } else if trimmed.starts_with("router ospf") {
                model.ospf_processes.push(OspfProcess::new("1"));
                section = Section::Ospf(model.ospf_processes.len() - 1);
            }
            continue;
        }

        match &section {
            Section::Interface(ifname) => {
                if let Some(iface) = model.interfaces.get_mut(ifname) {
                    if let Some(rest) = trimmed.strip_prefix("ip address ") {
                        if let Some(Ok(pfx)) =
                            rest.split_whitespace().next().map(str::parse::<Ipv4Prefix>)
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
            Section::Bgp(idx) => {
                if let Some(proc) = model.bgp_processes.get_mut(*idx) {
                    let toks: Vec<&str> = trimmed.split_whitespace().collect();
                    if toks.len() >= 3 && toks[0] == "bgp" && toks[1] == "router-id" {
                        proc.router_id = toks[2].parse::<Ipv4Addr>().ok();
                    } else if toks.len() >= 4 && toks[0] == "neighbor" && toks[2] == "remote-as" {
                        if let (Ok(ip), Ok(ras)) =
                            (toks[1].parse::<Ipv4Addr>(), toks[3].parse::<u32>())
                        {
                            let mut nbr = BgpNeighbor::new(IpAddr::V4(ip));
                            nbr.remote_as = Some(ras);
                            proc.neighbors.insert(IpAddr::V4(ip), nbr);
                        }
                    } else if toks.len() >= 2
                        && toks[0] == "network"
                        && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
                    {
                        let ip_pfx = IpPrefix::V4(pfx);
                        if !proc.networks.contains(&ip_pfx) {
                            proc.networks.push(ip_pfx);
                        }
                    }
                }
            }
            Section::Ospf(idx) => {
                if let Some(proc) = model.ospf_processes.get_mut(*idx) {
                    let toks: Vec<&str> = trimmed.split_whitespace().collect();
                    if toks.len() >= 4
                        && toks[0] == "network"
                        && toks[2] == "area"
                        && let (Ok(pfx), Ok(area)) = (
                            toks[1].parse::<Ipv4Prefix>(),
                            toks[3]
                                .parse::<u32>()
                                .or_else(|_| toks[3].parse::<Ipv4Addr>().map(u32::from)),
                        )
                    {
                        proc.areas.entry(area).or_insert(OspfArea {
                            id: area,
                            stub: false,
                            nssa: false,
                        });
                        proc.networks.push(OspfNetwork { prefix: pfx, area });
                    }
                }
            }
            Section::None => {}
        }
    }

    model
}

#[allow(clippy::cognitive_complexity)]
fn parse_sonic_config_db(root: &serde_json::Value) -> NeutralConfig {
    let mut model = NeutralConfig::new();

    if let Some(meta) = root.pointer("/DEVICE_METADATA/localhost") {
        if let Some(h) = meta.get("hostname").and_then(serde_json::Value::as_str) {
            model.hostname = Some(h.to_string());
        }
        if let Some(asn_str) = meta.get("bgp_asn").and_then(serde_json::Value::as_str)
            && let Ok(asn) = asn_str.parse::<u32>()
        {
            let _ = ensure_bgp_vrf(&mut model, DEFAULT_VRF, asn);
        }
    }

    for section in ["INTERFACE", "LOOPBACK_INTERFACE", "VLAN_INTERFACE"] {
        if let Some(obj) = root.get(section).and_then(serde_json::Value::as_object) {
            for key in obj.keys() {
                if let Some((ifname, cidr)) = key.split_once('|')
                    && let Ok(pfx) = cidr.parse::<Ipv4Prefix>()
                {
                    let iface = model
                        .interfaces
                        .entry(ifname.to_string())
                        .or_insert_with(|| NeutralInterface::new(ifname));
                    if !iface.ipv4_addresses.contains(&pfx) {
                        iface.ipv4_addresses.push(pfx);
                    }
                }
            }
        }
    }

    if let Some(vlans) = root.get("VLAN").and_then(serde_json::Value::as_object) {
        for key in vlans.keys() {
            if let Some(vid_s) = key.strip_prefix("Vlan")
                && let Ok(vid) = vid_s.parse::<u16>()
            {
                model
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
            }
        }
    }

    if let Some(neighbors) = root
        .get("BGP_NEIGHBOR")
        .and_then(serde_json::Value::as_object)
    {
        for (ip_str, vals) in neighbors {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && let Some(asn_s) = vals.get("asn").and_then(serde_json::Value::as_str)
                && let Ok(ras) = asn_s.parse::<u32>()
            {
                let proc = ensure_bgp_vrf(&mut model, DEFAULT_VRF, 0);
                let mut nbr = BgpNeighbor::new(IpAddr::V4(ip));
                nbr.remote_as = Some(ras);
                proc.neighbors.insert(IpAddr::V4(ip), nbr);
            }
        }
    }

    if let Some(routes) = root
        .get("STATIC_ROUTE")
        .and_then(serde_json::Value::as_object)
    {
        for (pfx_str, vals) in routes {
            if let Ok(pfx) = pfx_str.parse::<Ipv4Prefix>()
                && let Some(nh_str) = vals.get("nexthop").and_then(serde_json::Value::as_str)
                && let Ok(nh) = nh_str.parse::<Ipv4Addr>()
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
            }
        }
    }

    model
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cumulus_nclu_bgp_and_interfaces() {
        let cfg = concat!(
            "net add hostname leaf-cumulus-01\n",
            "net add interface swp1 ip address 192.0.2.1/30\n",
            "net add bond bond0 bond slaves swp2,swp3\n",
            "net add bgp autonomous-system 65500\n",
            "net add bgp router-id 192.0.2.1\n",
            "net add bgp neighbor 192.0.2.2 remote-as 65501\n",
            "net add routing route 203.0.113.0/24 192.0.2.2\n",
        );
        let model = parse_frr_cumulus_sonic_config(cfg);
        assert_eq!(model.hostname.as_deref(), Some("leaf-cumulus-01"));
        assert!(model.interfaces.contains_key("swp1"));
        assert_eq!(model.interfaces["swp2"].bundle_id.as_deref(), Some("bond0"));
        assert_eq!(model.bgp_processes.len(), 1);
        assert_eq!(model.bgp_processes[0].local_as, 65500);
        assert_eq!(model.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(model.static_routes.len(), 1);
    }

    #[test]
    fn parses_frr_conf_and_sonic_config_db() {
        let frr = concat!(
            "hostname frr-spine-01\n",
            "interface eth0\n",
            " ip address 192.0.2.1/30\n",
            "!\n",
            "router bgp 65001\n",
            " bgp router-id 192.0.2.1\n",
            " neighbor 192.0.2.2 remote-as 65002\n",
            " network 198.51.100.0/24\n",
            "!\n",
        );
        let frr_model = parse_frr_cumulus_sonic_config(frr);
        assert_eq!(frr_model.hostname.as_deref(), Some("frr-spine-01"));
        assert_eq!(frr_model.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(frr_model.bgp_processes[0].networks.len(), 1);

        let sonic = r#"{
            "DEVICE_METADATA": { "localhost": { "hostname": "sonic-leaf-01", "bgp_asn": "65100" } },
            "INTERFACE": { "Ethernet0|192.0.2.5/30": {} },
            "VLAN": { "Vlan100": {} },
            "BGP_NEIGHBOR": { "192.0.2.6": { "asn": "65200" } },
            "STATIC_ROUTE": { "203.0.113.0/24": { "nexthop": "192.0.2.6" } }
        }"#;
        let sonic_model = parse_frr_cumulus_sonic_config(sonic);
        assert_eq!(sonic_model.hostname.as_deref(), Some("sonic-leaf-01"));
        assert!(sonic_model.interfaces.contains_key("Ethernet0"));
        assert!(sonic_model.vlans.contains_key(&100));
        assert_eq!(sonic_model.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(sonic_model.static_routes.len(), 1);
    }
}
