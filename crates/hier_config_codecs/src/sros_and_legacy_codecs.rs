//! Nokia SR OS, Broadcom FASTPATH, and MRV `OptiSwitch` configuration codecs.
//!
//! Lowers Nokia SR OS (`configure system`, `configure router interface`,
//! `static-route-entry`, `bgp`, `filter ip-filter`), Broadcom FASTPATH, and
//! MRV configurations into [`NeutralConfig`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::evpn::{TunnelConfig, VxlanVniConfig};
use hier_config_ir::ipv6_routing::BgpIpv6UnicastConfig;
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::routing::{
    BgpNeighbor, BgpPeerGroup, BgpProcess, OspfArea, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralInterface, NeutralVlan,
    NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId, StructureKind, StructureRef,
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

#[derive(Debug, Clone)]
enum SrosBlock {
    Generic,
    System,
    Router {
        vrf: String,
    },
    Service,
    Ies,
    Vpls {
        id: u32,
    },
    Vprn {
        id: u32,
        vrf_name: String,
    },
    Interface {
        name: String,
    },
    StaticRoute {
        vrf: String,
        prefix: IpPrefix,
    },
    StaticRouteSub {
        route_idx: usize,
    },
    TunnelNextHop {
        route_idx: usize,
        indirect_ip: IpAddr,
    },
    Bgp {
        bgp_idx: usize,
    },
    BgpGroup {
        bgp_idx: usize,
        group_name: String,
    },
    BgpNeighbor {
        bgp_idx: usize,
        peer_ip: IpAddr,
    },
    Ospf {
        ospf_idx: usize,
    },
    OspfArea {
        ospf_idx: usize,
        area_id: u32,
    },
    OspfAreaInterface {
        ospf_idx: usize,
        ifname: String,
    },
    Ldp,
    AutoBindTunnel {
        vprn_id: u32,
    },
    Filter,
    IpFilter {
        name: String,
    },
    IpFilterEntry {
        filter_name: String,
    },
}

#[derive(Debug, Clone)]
struct SrosVplsMeta {
    id: u32,
    name: Option<String>,
    allow_ip_int_bind: bool,
    enabled: bool,
    sap_vlan: Option<u16>,
}

#[derive(Debug, Clone)]
struct SrosVprnMeta {
    id: u32,
    vrf_name: String,
    auto_bind_disabled: bool,
    router_id: Option<Ipv4Addr>,
}

#[derive(Default)]
struct SrosParseState {
    model: NeutralConfig,
    stack: Vec<SrosBlock>,
    vpls_services: BTreeMap<u32, SrosVplsMeta>,
    vprn_services: BTreeMap<u32, SrosVprnMeta>,
    routed_vpls_bindings: Vec<(String, String)>,
    global_router_id: Option<Ipv4Addr>,
    vpn_ipv6_enabled: bool,
}

impl SrosParseState {
    fn current_vrf(&self) -> String {
        for blk in self.stack.iter().rev() {
            match blk {
                SrosBlock::Vprn { vrf_name, .. } | SrosBlock::Router { vrf: vrf_name } => {
                    return vrf_name.clone();
                }
                SrosBlock::Ies => return DEFAULT_VRF.to_string(),
                _ => {}
            }
        }
        DEFAULT_VRF.to_string()
    }

    fn current_vprn_id(&self) -> Option<u32> {
        for blk in self.stack.iter().rev() {
            if let SrosBlock::Vprn { id, .. } = blk {
                return Some(*id);
            }
        }
        None
    }

    fn ensure_vrf(&mut self, vrf_name: &str) -> &mut NeutralVrf {
        self.model
            .defined_structures
            .insert(StructureId::new(StructureKind::Vrf, vrf_name));
        self.model
            .vrfs
            .entry(vrf_name.to_string())
            .or_insert_with(|| NeutralVrf {
                name: vrf_name.to_string(),
                ..NeutralVrf::default()
            })
    }

    fn ensure_interface(&mut self, name: &str, vrf: Option<&str>) -> &mut NeutralInterface {
        self.model
            .defined_structures
            .insert(StructureId::new(StructureKind::Interface, name));
        let iface = self
            .model
            .interfaces
            .entry(name.to_string())
            .or_insert_with(|| NeutralInterface::new(name));
        if let Some(v) = vrf
            && v != DEFAULT_VRF
        {
            iface.vrf = Some(v.to_string());
        }
        iface
    }

    fn ensure_bgp(&mut self, vrf: &str, asn: u32) -> usize {
        if let Some(pos) = self.model.bgp_processes.iter().position(|p| p.vrf == vrf) {
            if asn != 0 && self.model.bgp_processes[pos].local_as == 0 {
                self.model.bgp_processes[pos].local_as = asn;
            }
            return pos;
        }
        let mut proc = BgpProcess::new(asn);
        proc.vrf = vrf.to_string();
        if vrf == DEFAULT_VRF {
            proc.router_id = self.global_router_id;
        } else if let Some(vid) = self.current_vprn_id()
            && let Some(meta) = self.vprn_services.get(&vid)
        {
            proc.router_id = meta.router_id;
        }
        self.model.bgp_processes.push(proc);
        self.model.bgp_processes.len() - 1
    }

    fn ensure_ospf(&mut self, vrf: &str, instance: &str) -> usize {
        if let Some(pos) = self
            .model
            .ospf_processes
            .iter()
            .position(|p| p.vrf == vrf && p.process_id == instance)
        {
            return pos;
        }
        let mut proc = OspfProcess::new(instance);
        proc.vrf = vrf.to_string();
        if vrf == DEFAULT_VRF {
            proc.router_id = self.global_router_id;
        } else if let Some(vid) = self.current_vprn_id()
            && let Some(meta) = self.vprn_services.get(&vid)
        {
            proc.router_id = meta.router_id;
        }
        self.model.ospf_processes.push(proc);
        self.model.ospf_processes.len() - 1
    }

    fn resolve_system_ip(&self) -> Option<IpAddr> {
        if let Some(sys) = self.model.interfaces.get("system")
            && let Some(pfx) = sys.ipv4_addresses.first()
        {
            return Some(IpAddr::V4(pfx.addr()));
        }
        if let Some(rid) = self.global_router_id {
            return Some(IpAddr::V4(rid));
        }
        for proc in &self.model.bgp_processes {
            if proc.vrf == DEFAULT_VRF
                && let Some(rid) = proc.router_id
            {
                return Some(IpAddr::V4(rid));
            }
        }
        for proc in &self.model.ospf_processes {
            if proc.vrf == DEFAULT_VRF
                && let Some(rid) = proc.router_id
            {
                return Some(IpAddr::V4(rid));
            }
        }
        None
    }

    fn finalize(mut self) -> NeutralConfig {
        for proc in &mut self.model.bgp_processes {
            proc.resolve_peer_group_inheritance();
        }
        self.finalize_vpls_bindings();
        self.finalize_vprn_overlays();
        self.model
    }

    fn finalize_vpls_bindings(&mut self) {
        let mut vpls_by_name: BTreeMap<String, u32> = BTreeMap::new();
        for vpls in self.vpls_services.values() {
            if let Some(vid) = vpls.sap_vlan.or_else(|| u16::try_from(vpls.id).ok())
                && (1..=4094).contains(&vid)
            {
                let vlan = self
                    .model
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
                vlan.active = vpls.enabled;
                if let Some(name) = &vpls.name {
                    vlan.name = Some(name.clone());
                }
                self.model
                    .defined_structures
                    .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
            }
            if let Some(name) = &vpls.name {
                vpls_by_name.insert(name.clone(), vpls.id);
            }
            vpls_by_name.insert(vpls.id.to_string(), vpls.id);
        }

        for (ifname, vpls_ref) in &self.routed_vpls_bindings {
            if let Some(&vpls_id) = vpls_by_name.get(vpls_ref)
                && let Some(vpls) = self.vpls_services.get(&vpls_id)
                && let Some(vlan_id) = vpls.sap_vlan.or_else(|| {
                    u16::try_from(vpls.id)
                        .ok()
                        .filter(|v| (1..=4094).contains(v))
                })
            {
                if let Some(iface) = self.model.interfaces.get_mut(ifname) {
                    iface.access_vlan = Some(vlan_id);
                }
                self.model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vlan_id.to_string()),
                    context: format!("routed-vpls {vpls_ref} interface {ifname}"),
                    line_text: None,
                });
            }
        }
    }

    fn finalize_vprn_overlays(&mut self) {
        let system_ip = self.resolve_system_ip();
        let has_system_iface = self.model.interfaces.contains_key("system");
        for meta in self.vprn_services.values() {
            if meta.auto_bind_disabled {
                continue;
            }
            let Some(vrf) = self.model.vrfs.get(&meta.vrf_name) else {
                continue;
            };
            let has_vpn_attrs = vrf.route_distinguisher.is_some()
                || !vrf.import_route_targets.is_empty()
                || !vrf.export_route_targets.is_empty();
            if !has_vpn_attrs {
                continue;
            }
            let mut l3 = VxlanVniConfig::l3(meta.id, meta.vrf_name.clone());
            if has_system_iface {
                l3.source_interface = Some("system".to_string());
            }
            l3.vtep_ip = system_ip;
            l3.route_distinguisher.clone_from(&vrf.route_distinguisher);
            l3.import_rts.clone_from(&vrf.import_route_targets);
            l3.export_rts.clone_from(&vrf.export_route_targets);
            self.model.vxlan_vnis.insert(meta.id, l3);
        }

        if let Some(src_ip) = system_ip {
            for iface in self.model.interfaces.values_mut() {
                if let Some(tun) = &mut iface.tunnel
                    && tun.source_ip.is_none()
                {
                    tun.source_ip = Some(src_ip);
                }
            }
        }
    }
}

fn parse_ip_prefix(tok: &str) -> Option<IpPrefix> {
    if let Ok(v4) = tok.parse::<Ipv4Prefix>() {
        return Some(IpPrefix::V4(v4));
    }
    if let Ok(v6) = tok.parse::<Ipv6Prefix>() {
        return Some(IpPrefix::V6(v6));
    }
    None
}

fn strip_rt_prefix(tok: &str) -> String {
    let clean = unquote(tok);
    clean.strip_prefix("target:").unwrap_or(&clean).to_string()
}

fn parse_sap_port_and_vlan(sap: &str) -> (String, Option<u16>) {
    let clean = unquote(sap);
    if let Some((port, tag_part)) = clean.split_once(':') {
        let outer = tag_part.split('.').next().unwrap_or("");
        let vlan = outer.parse::<u16>().ok().filter(|v| (1..=4094).contains(v));
        return (port.to_string(), vlan);
    }
    (clean, None)
}

fn line_indent(raw: &str) -> usize {
    raw.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn next_significant_line<'a>(lines: &[&'a str], idx: usize) -> Option<(usize, &'a str)> {
    for raw in lines.iter().skip(idx + 1) {
        let t = raw.trim();
        if !t.is_empty() && !t.starts_with('#') {
            return Some((line_indent(raw), t));
        }
    }
    None
}

fn parse_sros_vrf_target(toks: &[&str], vrf: &mut NeutralVrf) {
    // Forms:
    //   vrf-target target:65100:100
    //   vrf-target import target:65100:100
    //   vrf-target export target:65100:200
    //   vrf-target import target:65100:100 export target:65100:200
    let mut i = 1;
    let mut saw_dir = false;
    while i < toks.len() {
        match toks[i] {
            "import" => {
                saw_dir = true;
                if let Some(&rt) = toks.get(i + 1) {
                    vrf.import_route_targets.insert(strip_rt_prefix(rt));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "export" => {
                saw_dir = true;
                if let Some(&rt) = toks.get(i + 1) {
                    vrf.export_route_targets.insert(strip_rt_prefix(rt));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            tok if !saw_dir => {
                let rt = strip_rt_prefix(tok);
                vrf.import_route_targets.insert(rt.clone());
                vrf.export_route_targets.insert(rt);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
}

fn parse_sros_service_header(toks: &[&str]) -> Option<(u32, Option<String>)> {
    if toks.len() < 2 {
        return None;
    }
    let id = toks[1].parse::<u32>().ok()?;
    let name = toks
        .windows(2)
        .find(|w| w[0] == "name")
        .map(|w| unquote(w[1]));
    Some((id, name))
}

fn handle_sros_interface_line(state: &mut SrosParseState, ifname: &str, toks: &[&str], line: &str) {
    match toks[0] {
        "address" if toks.len() >= 2 => {
            if let Ok(pfx) = toks[1].parse::<Ipv4Prefix>() {
                let iface = state.ensure_interface(ifname, None);
                if !iface.ipv4_addresses.contains(&pfx) {
                    iface.ipv4_addresses.push(pfx);
                }
            } else if let Ok(pfx6) = toks[1].parse::<Ipv6Prefix>() {
                let iface = state.ensure_interface(ifname, None);
                if !iface.ipv6_addresses.contains(&pfx6) {
                    iface.ipv6_addresses.push(pfx6);
                }
            }
        }
        "description" if toks.len() >= 2 => {
            let desc = unquote(&toks[1..].join(" "));
            state.ensure_interface(ifname, None).description = Some(desc);
        }
        "ip-mtu" | "mtu" if toks.len() >= 2 => {
            if let Ok(mtu) = toks[1].parse::<u32>() {
                state.ensure_interface(ifname, None).mtu = Some(mtu);
            }
        }
        "sap" if toks.len() >= 2 => {
            let (port, vlan) = parse_sap_port_and_vlan(toks[1]);
            if let Some(vid) = vlan {
                state
                    .model
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
                state.ensure_interface(ifname, None).access_vlan = Some(vid);
            }
            state.model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::Interface, port),
                context: format!("sros sap {} on interface {ifname}", unquote(toks[1])),
                line_text: None,
            });
        }
        "vpls" if toks.len() >= 2 => {
            let vpls_name = unquote(toks[1]);
            state
                .routed_vpls_bindings
                .push((ifname.to_string(), vpls_name));
        }
        "shutdown" if line == "shutdown" => {
            state.ensure_interface(ifname, None).enabled = false;
        }
        "no" if line == "no shutdown" => {
            state.ensure_interface(ifname, None).enabled = true;
        }
        _ => {}
    }
}

fn handle_sros_bgp_line(
    state: &mut SrosParseState,
    bgp_idx: usize,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>()
                && let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx)
            {
                proc.router_id = Some(rid);
            }
        }
        "autonomous-system" | "local-as" if toks.len() >= 2 => {
            if let Ok(asn) = toks[1].parse::<u32>()
                && let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx)
            {
                proc.local_as = asn;
            }
        }
        "family" => {
            apply_sros_bgp_family(state, bgp_idx, &toks[1..]);
        }
        "group" if toks.len() >= 2 => {
            let gname = unquote(toks[1]);
            if let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx) {
                proc.peer_groups
                    .entry(gname.clone())
                    .or_insert_with(|| BgpPeerGroup::new(&gname));
            }
            if opens_block {
                state.stack.push(SrosBlock::BgpGroup {
                    bgp_idx,
                    group_name: gname,
                });
            }
        }
        "neighbor" if toks.len() >= 2 => {
            if let Ok(peer_ip) = toks[1].parse::<IpAddr>() {
                if let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx) {
                    proc.neighbors
                        .entry(peer_ip)
                        .or_insert_with(|| BgpNeighbor::new(peer_ip));
                }
                if opens_block {
                    state
                        .stack
                        .push(SrosBlock::BgpNeighbor { bgp_idx, peer_ip });
                }
            }
        }
        _ => {}
    }
}

fn apply_sros_bgp_family(state: &mut SrosParseState, bgp_idx: usize, families: &[&str]) {
    let has_v6 = families.iter().any(|f| matches!(*f, "ipv6" | "vpn-ipv6"));
    if families.contains(&"vpn-ipv6") {
        state.vpn_ipv6_enabled = true;
    }
    if has_v6
        && let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx)
        && proc.ipv6_unicast.is_none()
    {
        proc.ipv6_unicast = Some(BgpIpv6UnicastConfig::default());
    }
}

fn handle_sros_bgp_group_line(
    state: &mut SrosParseState,
    bgp_idx: usize,
    group_name: &str,
    toks: &[&str],
    opens_block: bool,
) {
    if toks[0] == "family" {
        apply_sros_bgp_family(state, bgp_idx, &toks[1..]);
        return;
    }
    if toks[0] == "neighbor"
        && toks.len() >= 2
        && let Ok(peer_ip) = toks[1].parse::<IpAddr>()
    {
        if let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx) {
            let nbr = proc
                .neighbors
                .entry(peer_ip)
                .or_insert_with(|| BgpNeighbor::new(peer_ip));
            nbr.peer_group = Some(group_name.to_string());
        }
        if opens_block {
            state
                .stack
                .push(SrosBlock::BgpNeighbor { bgp_idx, peer_ip });
        }
        return;
    }
    let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx) else {
        return;
    };
    let local_as = proc.local_as;
    let Some(pg) = proc.peer_groups.get_mut(group_name) else {
        return;
    };
    match toks[0] {
        "type" if toks.len() >= 2 && toks[1] == "internal" => {
            if local_as != 0 && pg.remote_as.is_none() {
                pg.remote_as = Some(local_as);
            }
        }
        "peer-as" if toks.len() >= 2 => {
            if let Ok(ras) = toks[1].parse::<u32>() {
                pg.remote_as = Some(ras);
            }
        }
        "local-address" if toks.len() >= 2 => {
            if let Ok(ip) = toks[1].parse::<IpAddr>() {
                pg.local_address = Some(ip);
            }
        }
        "next-hop-self" => pg.next_hop_self = true,
        "import" if toks.len() >= 2 => pg.import_policy = Some(unquote(toks[1])),
        "export" if toks.len() >= 2 => pg.export_policy = Some(unquote(toks[1])),
        _ => {}
    }
}

fn handle_sros_bgp_neighbor_line(
    state: &mut SrosParseState,
    bgp_idx: usize,
    peer_ip: IpAddr,
    toks: &[&str],
    line: &str,
) {
    let Some(proc) = state.model.bgp_processes.get_mut(bgp_idx) else {
        return;
    };
    let Some(nbr) = proc.neighbors.get_mut(&peer_ip) else {
        return;
    };
    match toks[0] {
        "peer-as" if toks.len() >= 2 => {
            if let Ok(ras) = toks[1].parse::<u32>() {
                nbr.remote_as = Some(ras);
            }
        }
        "local-address" if toks.len() >= 2 => {
            if let Ok(ip) = toks[1].parse::<IpAddr>() {
                nbr.local_address = Some(ip);
            }
        }
        "next-hop-self" => nbr.next_hop_self = true,
        "import" if toks.len() >= 2 => nbr.import_policy = Some(unquote(toks[1])),
        "export" if toks.len() >= 2 => nbr.export_policy = Some(unquote(toks[1])),
        "shutdown" if line == "shutdown" => nbr.enabled = false,
        "no" if line == "no shutdown" => nbr.enabled = true,
        _ => {}
    }
}

fn handle_sros_static_route_line(
    state: &mut SrosParseState,
    vrf: &str,
    prefix: IpPrefix,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "next-hop" if toks.len() >= 2 => {
            if let Ok(nh) = toks[1].parse::<IpAddr>() {
                let ad = toks
                    .windows(2)
                    .find(|w| w[0] == "preference")
                    .and_then(|w| w[1].parse::<u8>().ok());
                let tag = toks
                    .windows(2)
                    .find(|w| w[0] == "tag")
                    .and_then(|w| w[1].parse::<u32>().ok());
                let route_idx = state.model.static_routes.len();
                state.model.static_routes.push(StaticRoute {
                    vrf: vrf.to_string(),
                    prefix,
                    next_hop: StaticRouteNextHop::Ip { address: nh },
                    admin_distance: ad,
                    tag,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                });
                if opens_block {
                    state.stack.push(SrosBlock::StaticRouteSub { route_idx });
                }
            }
        }
        "indirect" if toks.len() >= 2 => {
            if let Ok(nh) = toks[1].parse::<IpAddr>() {
                let route_idx = state.model.static_routes.len();
                state.model.static_routes.push(StaticRoute {
                    vrf: vrf.to_string(),
                    prefix,
                    next_hop: StaticRouteNextHop::Ip { address: nh },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                });
                if opens_block {
                    state.stack.push(SrosBlock::StaticRouteSub { route_idx });
                }
            }
        }
        "black-hole" => {
            let route_idx = state.model.static_routes.len();
            state.model.static_routes.push(StaticRoute {
                vrf: vrf.to_string(),
                prefix,
                next_hop: StaticRouteNextHop::Discard,
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
            });
            if opens_block {
                state.stack.push(SrosBlock::StaticRouteSub { route_idx });
            }
        }
        _ => {}
    }
}

fn attach_lsp_to_static_route(
    state: &mut SrosParseState,
    route_idx: usize,
    lsp_name: &str,
    indirect_ip: Option<IpAddr>,
) {
    let tun_iface_name = format!("lsp:{lsp_name}");
    let dest_ip = indirect_ip.or_else(|| {
        state
            .model
            .static_routes
            .get(route_idx)
            .and_then(|r| match r.next_hop {
                StaticRouteNextHop::Ip { address }
                | StaticRouteNextHop::InterfaceAndIp { address, .. } => Some(address),
                _ => None,
            })
    });
    let iface = state.ensure_interface(&tun_iface_name, None);
    iface.tunnel = Some(TunnelConfig {
        source_ip: None,
        destination_ip: dest_ip,
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    });
    if let Some(route) = state.model.static_routes.get_mut(route_idx) {
        route.next_hop = match dest_ip {
            Some(address) => StaticRouteNextHop::InterfaceAndIp {
                interface: tun_iface_name,
                address,
            },
            None => StaticRouteNextHop::Interface {
                interface: tun_iface_name,
            },
        };
    }
}

fn handle_sros_ospf_line(
    state: &mut SrosParseState,
    ospf_idx: usize,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>()
                && let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx)
            {
                proc.router_id = Some(rid);
            }
        }
        "area" if toks.len() >= 2 => {
            if let Some(area_id) = parse_ospf_area(toks[1]) {
                if let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx) {
                    proc.areas.entry(area_id).or_insert(OspfArea {
                        id: area_id,
                        stub: false,
                        nssa: false,
                    });
                }
                if opens_block {
                    state.stack.push(SrosBlock::OspfArea { ospf_idx, area_id });
                }
            }
        }
        _ => {}
    }
}

fn handle_sros_ospf_area_line(
    state: &mut SrosParseState,
    ospf_idx: usize,
    area_id: u32,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "stub" => {
            if let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx)
                && let Some(area) = proc.areas.get_mut(&area_id)
            {
                area.stub = true;
            }
        }
        "nssa" => {
            if let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx)
                && let Some(area) = proc.areas.get_mut(&area_id)
            {
                area.nssa = true;
            }
        }
        "interface" if toks.len() >= 2 => {
            let ifname = unquote(toks[1]);
            let vrf = state.current_vrf();
            let vrf_opt = (vrf != DEFAULT_VRF).then_some(vrf.as_str());
            state.ensure_interface(&ifname, vrf_opt);
            if let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx) {
                proc.interface_areas.insert(ifname.clone(), area_id);
            }
            if opens_block {
                state
                    .stack
                    .push(SrosBlock::OspfAreaInterface { ospf_idx, ifname });
            }
        }
        _ => {}
    }
}

#[allow(clippy::cognitive_complexity)]
fn handle_sros_vprn_line(
    state: &mut SrosParseState,
    vprn_id: u32,
    vrf_name: &str,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "description" | "service-name" if toks.len() >= 2 => {
            let desc = unquote(&toks[1..].join(" "));
            state.ensure_vrf(vrf_name).description = Some(desc);
        }
        "route-distinguisher" if toks.len() >= 2 => {
            let rd = unquote(toks[1]);
            state.ensure_vrf(vrf_name).route_distinguisher = Some(rd);
        }
        "vrf-target" if toks.len() >= 2 => {
            let vrf = state.ensure_vrf(vrf_name);
            parse_sros_vrf_target(toks, vrf);
        }
        "auto-bind-tunnel" => {
            if opens_block {
                state.stack.push(SrosBlock::AutoBindTunnel { vprn_id });
            }
        }
        "autonomous-system" if toks.len() >= 2 => {
            if let Ok(asn) = toks[1].parse::<u32>() {
                let idx = state.ensure_bgp(vrf_name, asn);
                state.model.bgp_processes[idx].local_as = asn;
            }
        }
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>() {
                if let Some(meta) = state.vprn_services.get_mut(&vprn_id) {
                    meta.router_id = Some(rid);
                }
                for proc in &mut state.model.bgp_processes {
                    if proc.vrf == vrf_name && proc.router_id.is_none() {
                        proc.router_id = Some(rid);
                    }
                }
            }
        }
        "interface" if toks.len() >= 2 => {
            let ifname = unquote(toks[1]);
            state.ensure_interface(&ifname, Some(vrf_name));
            if opens_block {
                state.stack.push(SrosBlock::Interface { name: ifname });
            }
        }
        "static-route-entry" if toks.len() >= 2 => {
            if let Some(prefix) = parse_ip_prefix(toks[1])
                && opens_block
            {
                state.stack.push(SrosBlock::StaticRoute {
                    vrf: vrf_name.to_string(),
                    prefix,
                });
            }
        }
        "bgp" => {
            let bgp_idx = state.ensure_bgp(vrf_name, 0);
            if opens_block {
                state.stack.push(SrosBlock::Bgp { bgp_idx });
            }
        }
        "ospf" => {
            let inst = toks
                .get(1)
                .filter(|t| t.chars().all(|c| c.is_ascii_digit()))
                .copied()
                .unwrap_or("0");
            let ospf_idx = state.ensure_ospf(vrf_name, inst);
            if opens_block {
                state.stack.push(SrosBlock::Ospf { ospf_idx });
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

#[allow(clippy::cognitive_complexity)]
fn handle_sros_router_line(
    state: &mut SrosParseState,
    vrf: &str,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "autonomous-system" if toks.len() >= 2 => {
            if let Ok(asn) = toks[1].parse::<u32>() {
                let idx = state.ensure_bgp(vrf, asn);
                state.model.bgp_processes[idx].local_as = asn;
            }
        }
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>() {
                if vrf == DEFAULT_VRF {
                    state.global_router_id = Some(rid);
                }
                for proc in &mut state.model.bgp_processes {
                    if proc.vrf == vrf && proc.router_id.is_none() {
                        proc.router_id = Some(rid);
                    }
                }
            }
        }
        "interface" if toks.len() >= 2 => {
            let ifname = unquote(toks[1]);
            let vrf_opt = (vrf != DEFAULT_VRF).then_some(vrf);
            state.ensure_interface(&ifname, vrf_opt);
            if opens_block {
                state.stack.push(SrosBlock::Interface { name: ifname });
            }
        }
        "static-route-entry" if toks.len() >= 2 => {
            if let Some(prefix) = parse_ip_prefix(toks[1])
                && opens_block
            {
                state.stack.push(SrosBlock::StaticRoute {
                    vrf: vrf.to_string(),
                    prefix,
                });
            }
        }
        "bgp" => {
            let bgp_idx = state.ensure_bgp(vrf, 0);
            if opens_block {
                state.stack.push(SrosBlock::Bgp { bgp_idx });
            }
        }
        "ospf" => {
            let inst = toks
                .get(1)
                .filter(|t| t.chars().all(|c| c.is_ascii_digit()))
                .copied()
                .unwrap_or("0");
            let ospf_idx = state.ensure_ospf(vrf, inst);
            if opens_block {
                state.stack.push(SrosBlock::Ospf { ospf_idx });
            }
        }
        "ldp" => {
            if opens_block {
                state.stack.push(SrosBlock::Ldp);
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn handle_sros_service_line(state: &mut SrosParseState, toks: &[&str], opens_block: bool) {
    match toks[0] {
        "ies" => {
            if parse_sros_service_header(toks).is_some() && opens_block {
                state.stack.push(SrosBlock::Ies);
            }
        }
        "vpls" => {
            if let Some((id, name)) = parse_sros_service_header(toks) {
                state.vpls_services.entry(id).or_insert(SrosVplsMeta {
                    id,
                    name,
                    allow_ip_int_bind: false,
                    enabled: true,
                    sap_vlan: None,
                });
                if opens_block {
                    state.stack.push(SrosBlock::Vpls { id });
                }
            }
        }
        "vprn" => {
            if let Some((id, name)) = parse_sros_service_header(toks) {
                let vrf_name = format!("vprn-{id}");
                let vrf = state.ensure_vrf(&vrf_name);
                if let Some(n) = name {
                    vrf.description = Some(n);
                }
                state
                    .vprn_services
                    .entry(id)
                    .or_insert_with(|| SrosVprnMeta {
                        id,
                        vrf_name: vrf_name.clone(),
                        auto_bind_disabled: false,
                        router_id: None,
                    });
                if opens_block {
                    state.stack.push(SrosBlock::Vprn { id, vrf_name });
                }
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn handle_sros_configure_root(state: &mut SrosParseState, toks: &[&str], opens_block: bool) {
    state.stack.clear();
    if toks.len() < 2 {
        return;
    }
    match toks[1] {
        "system" => {
            if toks.len() >= 4 && toks[2] == "name" {
                state.model.hostname = Some(unquote(toks[3]));
            } else if opens_block {
                state.stack.push(SrosBlock::System);
            }
        }
        "router" => {
            if opens_block {
                state.stack.push(SrosBlock::Router {
                    vrf: DEFAULT_VRF.to_string(),
                });
            }
        }
        "service" => {
            if toks.len() >= 3 {
                if opens_block {
                    state.stack.push(SrosBlock::Service);
                }
                handle_sros_service_line(state, &toks[2..], opens_block);
            } else if opens_block {
                state.stack.push(SrosBlock::Service);
            }
        }
        "filter" => {
            if opens_block {
                state.stack.push(SrosBlock::Filter);
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

/// Parses a Nokia SR OS (classic or MD-CLI) configuration into [`NeutralConfig`].
#[must_use]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn parse_nokia_sros_config(input: &str) -> NeutralConfig {
    let lines: Vec<&str> = input.lines().collect();
    let mut state = SrosParseState::default();

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "exit all" {
            state.stack.clear();
            continue;
        }
        if trimmed == "exit" || trimmed == "}" {
            state.stack.pop();
            continue;
        }

        let has_brace = trimmed.ends_with('{');
        let cleaned = trimmed.trim_end_matches('{').trim();
        let toks: Vec<&str> = cleaned.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }

        let cur_indent = line_indent(raw);
        let next_sig = next_significant_line(&lines, idx);
        let opens_block = has_brace
            || next_sig
                .is_some_and(|(ni, nt)| ni > cur_indent || (ni == cur_indent && nt == "exit"));

        if toks[0] == "configure" {
            handle_sros_configure_root(&mut state, &toks, opens_block);
            continue;
        }

        // Top-level blocks without explicit `configure` prefix (e.g. MD-CLI or snippet).
        if state.stack.is_empty() {
            match toks[0] {
                "system" if opens_block => {
                    state.stack.push(SrosBlock::System);
                    continue;
                }
                "router" if opens_block => {
                    state.stack.push(SrosBlock::Router {
                        vrf: DEFAULT_VRF.to_string(),
                    });
                    continue;
                }
                "service" => {
                    if toks.len() >= 2 {
                        handle_sros_service_line(&mut state, &toks[1..], opens_block);
                    } else if opens_block {
                        state.stack.push(SrosBlock::Service);
                    }
                    continue;
                }
                "filter" if opens_block => {
                    state.stack.push(SrosBlock::Filter);
                    continue;
                }
                "name" if toks.len() >= 2 => {
                    state.model.hostname = Some(unquote(toks[1]));
                    continue;
                }
                _ => {}
            }
        }

        let top = state.stack.last().cloned();
        match top {
            Some(SrosBlock::System) => {
                if toks[0] == "name" && toks.len() >= 2 {
                    state.model.hostname = Some(unquote(toks[1]));
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Router { vrf }) => {
                handle_sros_router_line(&mut state, &vrf, &toks, opens_block);
            }
            Some(SrosBlock::Service) => {
                handle_sros_service_line(&mut state, &toks, opens_block);
            }
            Some(SrosBlock::Ies) => {
                if toks[0] == "interface" && toks.len() >= 2 {
                    let ifname = unquote(toks[1]);
                    state.ensure_interface(&ifname, None);
                    if opens_block {
                        state.stack.push(SrosBlock::Interface { name: ifname });
                    }
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Vpls { id }) => {
                if let Some(vpls) = state.vpls_services.get_mut(&id) {
                    match toks[0] {
                        "service-name" | "name" if toks.len() >= 2 => {
                            vpls.name = Some(unquote(toks[1]));
                        }
                        "allow-ip-int-bind" => vpls.allow_ip_int_bind = true,
                        "shutdown" if cleaned == "shutdown" => vpls.enabled = false,
                        "no" if cleaned == "no shutdown" => vpls.enabled = true,
                        "sap" if toks.len() >= 2 => {
                            let (port, vlan) = parse_sap_port_and_vlan(toks[1]);
                            if let Some(vid) = vlan {
                                vpls.sap_vlan = Some(vid);
                                state
                                    .model
                                    .vlans
                                    .entry(vid)
                                    .or_insert_with(|| NeutralVlan::new(vid));
                                let iface = state.ensure_interface(&port, None);
                                iface.allowed_vlans.insert(vid);
                            } else {
                                state.ensure_interface(&port, None);
                            }
                            if opens_block {
                                state.stack.push(SrosBlock::Generic);
                            }
                        }
                        _ => {
                            if opens_block {
                                state.stack.push(SrosBlock::Generic);
                            }
                        }
                    }
                }
            }
            Some(SrosBlock::Vprn { id, vrf_name }) => {
                handle_sros_vprn_line(&mut state, id, &vrf_name, &toks, opens_block);
            }
            Some(SrosBlock::AutoBindTunnel { vprn_id }) => {
                if toks[0] == "resolution" && toks.len() >= 2 && toks[1] == "disabled" {
                    if let Some(meta) = state.vprn_services.get_mut(&vprn_id) {
                        meta.auto_bind_disabled = true;
                    }
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Interface { name }) => {
                if toks[0] == "ipv6" && opens_block {
                    // Stay in the same interface context so nested IPv6 `address` lines apply.
                    state.stack.push(SrosBlock::Interface { name });
                } else {
                    handle_sros_interface_line(&mut state, &name, &toks, cleaned);
                    if opens_block && toks[0] != "ipv6" {
                        state.stack.push(SrosBlock::Generic);
                    }
                }
            }
            Some(SrosBlock::StaticRoute { vrf, prefix }) => {
                handle_sros_static_route_line(&mut state, &vrf, prefix, &toks, opens_block);
            }
            Some(SrosBlock::StaticRouteSub { route_idx }) => {
                match toks[0] {
                    "preference" if toks.len() >= 2 => {
                        if let Ok(ad) = toks[1].parse::<u8>()
                            && let Some(r) = state.model.static_routes.get_mut(route_idx)
                        {
                            r.admin_distance = Some(ad);
                        }
                    }
                    "tag" if toks.len() >= 2 => {
                        if let Ok(tag) = toks[1].parse::<u32>()
                            && let Some(r) = state.model.static_routes.get_mut(route_idx)
                        {
                            r.tag = Some(tag);
                        }
                    }
                    "lsp" if toks.len() >= 2 => {
                        let lsp_name = unquote(toks[1]);
                        attach_lsp_to_static_route(&mut state, route_idx, &lsp_name, None);
                    }
                    "tunnel-next-hop" => {
                        let indirect_ip = state.model.static_routes.get(route_idx).and_then(|r| {
                            match r.next_hop {
                                StaticRouteNextHop::Ip { address } => Some(address),
                                _ => None,
                            }
                        });
                        if opens_block && let Some(ip) = indirect_ip {
                            state.stack.push(SrosBlock::TunnelNextHop {
                                route_idx,
                                indirect_ip: ip,
                            });
                        } else if opens_block {
                            state.stack.push(SrosBlock::Generic);
                        }
                    }
                    _ => {
                        if opens_block {
                            state.stack.push(SrosBlock::Generic);
                        }
                    }
                }
            }
            Some(SrosBlock::TunnelNextHop {
                route_idx,
                indirect_ip,
            }) => {
                if toks[0] == "lsp" && toks.len() >= 2 {
                    let lsp_name = unquote(toks[1]);
                    attach_lsp_to_static_route(&mut state, route_idx, &lsp_name, Some(indirect_ip));
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Bgp { bgp_idx }) => {
                handle_sros_bgp_line(&mut state, bgp_idx, &toks, opens_block);
            }
            Some(SrosBlock::BgpGroup {
                bgp_idx,
                group_name,
            }) => {
                handle_sros_bgp_group_line(&mut state, bgp_idx, &group_name, &toks, opens_block);
            }
            Some(SrosBlock::BgpNeighbor { bgp_idx, peer_ip }) => {
                handle_sros_bgp_neighbor_line(&mut state, bgp_idx, peer_ip, &toks, cleaned);
            }
            Some(SrosBlock::Ospf { ospf_idx }) => {
                handle_sros_ospf_line(&mut state, ospf_idx, &toks, opens_block);
            }
            Some(SrosBlock::OspfArea { ospf_idx, area_id }) => {
                handle_sros_ospf_area_line(&mut state, ospf_idx, area_id, &toks, opens_block);
            }
            Some(SrosBlock::OspfAreaInterface { ospf_idx, ifname }) => {
                if toks[0] == "passive" {
                    if let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx) {
                        proc.passive_interfaces.insert(ifname);
                    }
                } else if toks[0] == "metric"
                    && toks.len() >= 2
                    && let Ok(cost) = toks[1].parse::<u32>()
                    && let Some(proc) = state.model.ospf_processes.get_mut(ospf_idx)
                {
                    proc.interface_costs.insert(ifname, cost);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Ldp) => {
                if toks[0] == "interface" && toks.len() >= 2 {
                    let ifname = unquote(toks[1]);
                    state.ensure_interface(&ifname, None);
                    state.model.structure_references.push(StructureRef {
                        target: StructureId::new(StructureKind::Interface, ifname),
                        context: "sros ldp interface".to_string(),
                        line_text: None,
                    });
                    if opens_block {
                        state.stack.push(SrosBlock::Generic);
                    }
                } else if toks[0] == "interface-parameters" && opens_block {
                    // Stay in LDP context for nested `interface` stanzas.
                    state.stack.push(SrosBlock::Ldp);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Filter) => {
                if toks[0] == "ip-filter" && toks.len() >= 2 {
                    let fname = unquote(toks[1]);
                    state
                        .model
                        .ipv4_acls
                        .entry(fname.clone())
                        .or_insert_with(|| IpAccessList {
                            name: fname.clone(),
                            lines: Vec::new(),
                        });
                    if opens_block {
                        state.stack.push(SrosBlock::IpFilter { name: fname });
                    }
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::IpFilter { name }) => {
                if toks[0] == "entry" && opens_block {
                    state
                        .stack
                        .push(SrosBlock::IpFilterEntry { filter_name: name });
                } else if toks[0] == "action" && toks.len() >= 2 {
                    push_sros_filter_action(&mut state.model, &name, toks[1]);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::IpFilterEntry { filter_name }) => {
                if toks[0] == "action" && toks.len() >= 2 {
                    push_sros_filter_action(&mut state.model, &filter_name, toks[1]);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Generic) | None => {
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
        }
    }

    state.finalize()
}

fn push_sros_filter_action(model: &mut NeutralConfig, fname: &str, action_tok: &str) {
    let Some(acl) = model.ipv4_acls.get_mut(fname) else {
        return;
    };
    let action = if action_tok.eq_ignore_ascii_case("forward") {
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
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });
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
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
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
