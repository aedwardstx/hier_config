//! Nokia SR OS, Broadcom FASTPATH, and MRV `OptiSwitch` configuration codecs.
//!
//! Lowers Nokia SR OS (`configure system`, `configure router interface`,
//! `static-route-entry`, `bgp`, `filter ip-filter`), Broadcom FASTPATH, and
//! MRV configurations into [`NeutralConfig`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::evpn::{TunnelConfig, VxlanVniConfig};
use hier_config_ir::ipv6_routing::BgpIpv6UnicastConfig;
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::routing::{
    BgpNeighbor, BgpPeerGroup, BgpProcess, OspfArea, OspfProcess, RouteSourceProtocol,
    parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralInterface, NeutralVlan,
    NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    StaticRoute, StaticRouteNextHop, StructureId, StructureKind, StructureRef,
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
    Configure,
    Generic,
    System,
    Lag {
        lag_name: String,
    },
    Router {
        vrf: String,
    },
    StaticRoutes {
        vrf: String,
    },
    Aggregates {
        vrf: String,
    },
    AggregateEntry {
        vrf: String,
        prefix: IpPrefix,
    },
    Isis {
        isis_idx: usize,
        vrf: String,
    },
    IsisInterface {
        isis_idx: usize,
        ifname: String,
    },
    BgpPolicyDir {
        bgp_idx: usize,
        group_name: Option<String>,
        peer_ip: Option<IpAddr>,
        is_export: bool,
    },
    BgpFamily {
        bgp_idx: usize,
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
    PolicyOptions,
    PrefixList {
        name: String,
    },
    PrefixEntry {
        name: String,
    },
    PolicyStatement {
        name: String,
    },
    PolicyStatementEntry {
        policy_name: String,
        stmt_idx: usize,
    },
    PolicyStatementFrom {
        policy_name: String,
        stmt_idx: usize,
    },
    PolicyStatementDefaultAction {
        policy_name: String,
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
    neutral: NeutralConfig,
    stack: Vec<SrosBlock>,
    vpls_services: BTreeMap<u32, SrosVplsMeta>,
    vprn_services: BTreeMap<u32, SrosVprnMeta>,
    vprn_ids_by_name: BTreeMap<String, u32>,
    next_synthetic_vprn_id: u32,
    iface_first_vrf: BTreeMap<String, String>,
    collided_iface_names: BTreeSet<String>,
    pending_ipv4_addr: BTreeMap<String, Ipv4Addr>,
    pending_ipv4_plen: BTreeMap<String, u8>,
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
        self.neutral
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Vrf, vrf_name));
        self.neutral
            .vrfs
            .entry(vrf_name.to_string())
            .or_insert_with(|| NeutralVrf {
                name: vrf_name.to_string(),
                max_ecmp_paths: Some(1),
                ..NeutralVrf::default()
            })
    }

    fn rekey_vrf_interface(&mut self, prev_vrf: &str, raw_name: &str) {
        let new_key = format!("{prev_vrf}/{raw_name}");
        if self.neutral.interfaces.contains_key(&new_key) {
            return;
        }
        if let Some(mut iface) = self.neutral.interfaces.remove(raw_name) {
            iface.name.clone_from(&new_key);
            self.neutral.interfaces.insert(new_key.clone(), iface);
        }
        self.neutral
            .defined_structures_mut()
            .remove(&StructureId::new(StructureKind::Interface, raw_name));
        self.neutral
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, &new_key));
        if let Some(ip) = self.pending_ipv4_addr.remove(raw_name) {
            self.pending_ipv4_addr.insert(new_key.clone(), ip);
        }
        if let Some(plen) = self.pending_ipv4_plen.remove(raw_name) {
            self.pending_ipv4_plen.insert(new_key.clone(), plen);
        }
        for (ifname, _) in &mut self.routed_vpls_bindings {
            if ifname == raw_name {
                ifname.clone_from(&new_key);
            }
        }
        for proc in &mut self.neutral.routing.ospf_processes {
            if proc.vrf == prev_vrf {
                if let Some(area) = proc.interface_areas.remove(raw_name) {
                    proc.interface_areas.insert(new_key.clone(), area);
                }
                if proc.passive_interfaces.remove(raw_name) {
                    proc.passive_interfaces.insert(new_key.clone());
                }
                if let Some(cost) = proc.interface_costs.remove(raw_name) {
                    proc.interface_costs.insert(new_key.clone(), cost);
                }
            }
        }
    }

    fn resolve_interface_key(&mut self, raw_name: &str, vrf: Option<&str>) -> String {
        if raw_name.contains('/') {
            return raw_name.to_string();
        }
        let eff_vrf = vrf.unwrap_or(DEFAULT_VRF);
        if self.collided_iface_names.contains(raw_name) {
            return if eff_vrf == DEFAULT_VRF {
                raw_name.to_string()
            } else {
                format!("{eff_vrf}/{raw_name}")
            };
        }
        if let Some(prev_vrf) = self.iface_first_vrf.get(raw_name).cloned() {
            if prev_vrf != eff_vrf {
                self.collided_iface_names.insert(raw_name.to_string());
                if prev_vrf != DEFAULT_VRF {
                    self.rekey_vrf_interface(&prev_vrf, raw_name);
                }
                return if eff_vrf == DEFAULT_VRF {
                    raw_name.to_string()
                } else {
                    format!("{eff_vrf}/{raw_name}")
                };
            }
            return raw_name.to_string();
        }
        self.iface_first_vrf
            .insert(raw_name.to_string(), eff_vrf.to_string());
        raw_name.to_string()
    }

    fn ensure_interface(&mut self, name: &str, vrf: Option<&str>) -> &mut NeutralInterface {
        let key = self.resolve_interface_key(name, vrf);
        self.neutral
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, &key));
        let iface = self
            .neutral
            .interfaces
            .entry(key.clone())
            .or_insert_with(|| NeutralInterface::new(&key));
        if let Some(v) = vrf
            && v != DEFAULT_VRF
        {
            iface.l3_mut().vrf = Some(v.to_string());
        }
        iface
    }

    fn record_split_ipv4_addr(&mut self, key: &str, addr: Ipv4Addr) {
        self.pending_ipv4_addr.insert(key.to_string(), addr);
        self.try_commit_split_ipv4(key);
    }

    fn record_split_ipv4_plen(&mut self, key: &str, plen: u8) {
        self.pending_ipv4_plen.insert(key.to_string(), plen);
        self.try_commit_split_ipv4(key);
    }

    fn try_commit_split_ipv4(&mut self, key: &str) {
        if let (Some(&addr), Some(&plen)) = (
            self.pending_ipv4_addr.get(key),
            self.pending_ipv4_plen.get(key),
        ) && let Ok(pfx) = Ipv4Prefix::new(addr, plen)
            && let Some(iface) = self.neutral.interfaces.get_mut(key)
            && !iface.ipv4_addresses().contains(&pfx)
        {
            iface.l3_mut().ipv4_addresses.push(pfx);
        }
    }

    fn resolve_or_alloc_vprn(
        &mut self,
        id_or_name: &str,
        explicit_name: Option<String>,
    ) -> (u32, String) {
        if let Ok(id) = id_or_name.parse::<u32>() {
            let vrf_name = format!("vprn-{id}");
            let vrf = self.ensure_vrf(&vrf_name);
            if let Some(n) = explicit_name {
                vrf.description = Some(n);
            }
            self.vprn_services
                .entry(id)
                .or_insert_with(|| SrosVprnMeta {
                    id,
                    vrf_name: vrf_name.clone(),
                    auto_bind_disabled: false,
                    router_id: None,
                });
            (id, vrf_name)
        } else {
            let vrf_name = unquote(id_or_name);
            let id = if let Some(&existing) = self.vprn_ids_by_name.get(&vrf_name) {
                existing
            } else {
                self.next_synthetic_vprn_id = self.next_synthetic_vprn_id.max(10_000) + 1;
                let alloc = self.next_synthetic_vprn_id;
                self.vprn_ids_by_name.insert(vrf_name.clone(), alloc);
                alloc
            };
            let vrf = self.ensure_vrf(&vrf_name);
            if let Some(n) = explicit_name {
                vrf.description = Some(n);
            }
            self.vprn_services
                .entry(id)
                .or_insert_with(|| SrosVprnMeta {
                    id,
                    vrf_name: vrf_name.clone(),
                    auto_bind_disabled: false,
                    router_id: None,
                });
            (id, vrf_name)
        }
    }

    fn ensure_bgp(&mut self, vrf: &str, asn: u32) -> usize {
        if let Some(pos) = self
            .neutral
            .routing
            .bgp_processes
            .iter()
            .position(|p| p.vrf == vrf)
        {
            if asn != 0 && self.neutral.routing.bgp_processes[pos].local_as == 0 {
                self.neutral.routing.bgp_processes[pos].local_as = asn;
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
        self.neutral.routing.bgp_processes.push(proc);
        self.neutral.routing.bgp_processes.len() - 1
    }

    fn ensure_ospf(&mut self, vrf: &str, instance: &str) -> usize {
        if let Some(pos) = self
            .neutral
            .routing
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
        self.neutral.routing.ospf_processes.push(proc);
        self.neutral.routing.ospf_processes.len() - 1
    }

    fn resolve_system_ip(&self) -> Option<IpAddr> {
        if let Some(sys) = self.neutral.interfaces.get("system")
            && let Some(pfx) = sys.ipv4_addresses().first()
        {
            return Some(IpAddr::V4(pfx.addr()));
        }
        if let Some(rid) = self.global_router_id {
            return Some(IpAddr::V4(rid));
        }
        for proc in &self.neutral.routing.bgp_processes {
            if proc.vrf == DEFAULT_VRF
                && let Some(rid) = proc.router_id
            {
                return Some(IpAddr::V4(rid));
            }
        }
        for proc in &self.neutral.routing.ospf_processes {
            if proc.vrf == DEFAULT_VRF
                && let Some(rid) = proc.router_id
            {
                return Some(IpAddr::V4(rid));
            }
        }
        None
    }

    fn finalize(mut self) -> NeutralConfig {
        self.neutral
            .vrfs
            .entry(DEFAULT_VRF.to_string())
            .or_insert_with(|| NeutralVrf {
                name: DEFAULT_VRF.to_string(),
                max_ecmp_paths: Some(1),
                ..NeutralVrf::default()
            });
        for proc in &mut self.neutral.routing.bgp_processes {
            proc.resolve_peer_group_inheritance();
            let has_export = proc
                .neighbors
                .values()
                .any(|n| n.export_policy.is_some() || !n.export_policy_chain.is_empty())
                || proc
                    .peer_groups
                    .values()
                    .any(|pg| pg.export_policy.is_some() || !pg.export_policy_chain.is_empty());
            if has_export {
                proc.export_active_rib_routes = true;
            }
        }
        self.finalize_vpls_bindings();
        self.finalize_vprn_overlays();
        self.neutral
    }

    fn finalize_vpls_bindings(&mut self) {
        let mut vpls_by_name: BTreeMap<String, u32> = BTreeMap::new();
        for vpls in self.vpls_services.values() {
            if let Some(vid) = vpls.sap_vlan.or_else(|| u16::try_from(vpls.id).ok())
                && (1..=4094).contains(&vid)
            {
                let vlan = self
                    .neutral
                    .switching_mut()
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
                vlan.active = vpls.enabled;
                if let Some(name) = &vpls.name {
                    vlan.name = Some(name.clone());
                }
                self.neutral
                    .defined_structures_mut()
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
                if let Some(iface) = self.neutral.interfaces.get_mut(ifname) {
                    iface.l2_mut().access_vlan = Some(vlan_id);
                }
                self.neutral.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vlan_id.to_string()),
                    context: format!("routed-vpls {vpls_ref} interface {ifname}"),
                    line_text: None,
                });
            }
        }
    }

    fn finalize_vprn_overlays(&mut self) {
        let system_ip = self.resolve_system_ip();
        let has_system_iface = self.neutral.interfaces.contains_key("system");
        for meta in self.vprn_services.values() {
            if meta.auto_bind_disabled {
                continue;
            }
            let Some(vrf) = self.neutral.vrfs.get(&meta.vrf_name) else {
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
            self.neutral.overlays_mut().vxlan_vnis.insert(meta.id, l3);
        }

        if let Some(src_ip) = system_ip {
            for iface in self.neutral.interfaces.values_mut() {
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
    //   vrf-target community target:65100:100
    //   vrf-target import target:65100:100
    //   vrf-target export target:65100:200
    //   vrf-target import target:65100:100 export target:65100:200
    let mut i = 1;
    let mut saw_dir = false;
    while i < toks.len() {
        match toks[i] {
            "community" => {
                i += 1;
            }
            "import" | "import-community" => {
                saw_dir = true;
                if let Some(&rt) = toks.get(i + 1) {
                    vrf.import_route_targets.insert(strip_rt_prefix(rt));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "export" | "export-community" => {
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
    let vrf = state.current_vrf();
    let vrf_opt = (vrf != DEFAULT_VRF).then_some(vrf.as_str());
    match toks[0] {
        "ipv4" | "primary" => {
            if toks.len() >= 2 {
                handle_sros_interface_line(state, ifname, &toks[1..], line);
            }
        }
        "address" if toks.len() >= 2 => {
            handle_sros_interface_address(state, ifname, vrf_opt, toks);
        }
        "prefix-length" if toks.len() >= 2 => {
            if let Ok(plen) = toks[1].parse::<u8>() {
                let key = state.ensure_interface(ifname, vrf_opt).name.clone();
                state.record_split_ipv4_plen(&key, plen);
            }
        }
        "description" if toks.len() >= 2 => {
            let desc = unquote(&toks[1..].join(" "));
            state
                .ensure_interface(ifname, vrf_opt)
                .set_description(desc);
        }
        "ip-mtu" | "mtu" if toks.len() >= 2 => {
            if let Ok(mtu) = toks[1].parse::<u32>() {
                state.ensure_interface(ifname, vrf_opt).mtu = Some(mtu);
            }
        }
        "sap" | "port" if toks.len() >= 2 => {
            handle_sros_interface_sap(state, ifname, vrf_opt, toks[1]);
        }
        "vpls" if toks.len() >= 2 => {
            let vpls_name = unquote(toks[1]);
            let key = state.ensure_interface(ifname, vrf_opt).name.clone();
            state.routed_vpls_bindings.push((key, vpls_name));
        }
        "admin-state" if toks.len() >= 2 => {
            let enabled = unquote(toks[1]).eq_ignore_ascii_case("enable");
            state.ensure_interface(ifname, vrf_opt).enabled = enabled;
        }
        "shutdown" if line == "shutdown" => {
            state.ensure_interface(ifname, vrf_opt).enabled = false;
        }
        "no" if line == "no shutdown" => {
            state.ensure_interface(ifname, vrf_opt).enabled = true;
        }
        _ => {}
    }
}

fn handle_sros_interface_address(
    state: &mut SrosParseState,
    ifname: &str,
    vrf_opt: Option<&str>,
    toks: &[&str],
) {
    let addr_tok = unquote(toks[1]);
    if let Ok(pfx) = addr_tok.parse::<Ipv4Prefix>() {
        let iface = state.ensure_interface(ifname, vrf_opt);
        if !iface.ipv4_addresses().contains(&pfx) {
            iface.l3_mut().ipv4_addresses.push(pfx);
        }
    } else if let Ok(pfx6) = addr_tok.parse::<Ipv6Prefix>() {
        let iface = state.ensure_interface(ifname, vrf_opt);
        if !iface.ipv6_addresses().contains(&pfx6) {
            iface.l3_mut().ipv6_addresses.push(pfx6);
        }
    } else if let Ok(ip4) = addr_tok.parse::<Ipv4Addr>() {
        let key = state.ensure_interface(ifname, vrf_opt).name.clone();
        if let Some(plen) = toks
            .windows(2)
            .find(|w| w[0] == "prefix-length")
            .and_then(|w| w[1].parse::<u8>().ok())
        {
            state.record_split_ipv4_plen(&key, plen);
        }
        state.record_split_ipv4_addr(&key, ip4);
    }
}

fn handle_sros_interface_sap(
    state: &mut SrosParseState,
    ifname: &str,
    vrf_opt: Option<&str>,
    sap_tok: &str,
) {
    let (port, vlan) = parse_sap_port_and_vlan(sap_tok);
    let key = state.ensure_interface(ifname, vrf_opt).name.clone();
    if let Some(vid) = vlan {
        state
            .neutral
            .switching_mut()
            .vlans
            .entry(vid)
            .or_insert_with(|| NeutralVlan::new(vid));
        if let Some(iface) = state.neutral.interfaces.get_mut(&key) {
            iface.l2_mut().access_vlan = Some(vid);
        }
        let phys = state.ensure_interface(&port, None);
        phys.l2_mut().allowed_vlans.insert(vid);
    } else if port != key {
        let phys = state.ensure_interface(&port, None);
        phys.set_bundle_id(key.clone());
    }
    state.neutral.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Interface, port),
        context: format!("sros sap {} on interface {key}", unquote(sap_tok)),
        line_text: None,
    });
}

fn clean_sros_policy_tokens(toks: &[&str]) -> Vec<String> {
    toks.iter()
        .map(|t| {
            unquote(
                t.trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_matches(','),
            )
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn apply_sros_bgp_dir_policies(
    state: &mut SrosParseState,
    bgp_idx: usize,
    group_name: Option<&str>,
    peer_ip: Option<IpAddr>,
    is_export: bool,
    policies: Vec<String>,
) {
    if policies.is_empty() {
        return;
    }
    let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) else {
        return;
    };
    if is_export {
        proc.export_active_rib_routes = true;
    }
    let first = policies.first().cloned();
    let chain = if policies.len() > 1 {
        policies
    } else {
        Vec::new()
    };
    if let Some(ip) = peer_ip {
        if let Some(nbr) = proc.neighbors.get_mut(&ip) {
            if is_export {
                nbr.export_policy = first;
                nbr.export_policy_chain = chain;
            } else {
                nbr.import_policy = first;
                nbr.import_policy_chain = chain;
            }
        }
    } else if let Some(gname) = group_name {
        if let Some(pg) = proc.peer_groups.get_mut(gname) {
            if is_export {
                pg.export_policy = first;
                pg.export_policy_chain = chain;
            } else {
                pg.import_policy = first;
                pg.import_policy_chain = chain;
            }
        }
    } else if is_export && let Some(f) = first {
        for nbr in proc.neighbors.values_mut() {
            if nbr.export_policy.is_none() {
                nbr.export_policy = Some(f.clone());
            }
        }
    }
}

fn handle_sros_isis_line(
    state: &mut SrosParseState,
    isis_idx: usize,
    vrf: &str,
    toks: &[&str],
    opens_block: bool,
) {
    use hier_config_ir::isis::{IsisInterfaceConfig, IsisLevel, IsisNetAddress};

    match toks[0] {
        "level-capability" if toks.len() >= 2 => {
            if let Some(proc) = state.neutral.routing.isis_processes.get_mut(isis_idx) {
                proc.level = match toks[1] {
                    "1" | "level-1" => IsisLevel::Level1,
                    "2" | "level-2" => IsisLevel::Level2,
                    _ => IsisLevel::Level1_2,
                };
            }
        }
        "area-address" if toks.len() >= 2 => {
            let area = unquote(toks[1].trim_start_matches('[').trim_end_matches(']'));
            if let Some(proc) = state.neutral.routing.isis_processes.get_mut(isis_idx) {
                let sys = proc
                    .net_address
                    .as_ref()
                    .map_or_else(|| "0000.0000.0001".to_string(), |n| n.system_id.clone());
                proc.net_address = IsisNetAddress::parse(&format!("{area}.{sys}.00"));
            }
        }
        "system-id" if toks.len() >= 2 => {
            let sys = unquote(toks[1]);
            if let Some(proc) = state.neutral.routing.isis_processes.get_mut(isis_idx) {
                let area = proc
                    .net_address
                    .as_ref()
                    .map_or_else(|| "49.0001".to_string(), |n| n.area_id.clone());
                proc.net_address = IsisNetAddress::parse(&format!("{area}.{sys}.00"));
            }
        }
        "interface" if toks.len() >= 2 => {
            let raw_if = unquote(toks[1]);
            let vrf_opt = (vrf != DEFAULT_VRF).then_some(vrf);
            let key = state.ensure_interface(&raw_if, vrf_opt).name.clone();
            let tag = state
                .neutral
                .routing
                .isis_processes
                .get(isis_idx)
                .map(|p| p.tag.clone());
            if let Some(iface) = state.neutral.interfaces.get_mut(&key) {
                iface
                    .protocols_mut()
                    .isis
                    .get_or_insert_with(|| IsisInterfaceConfig::new(tag));
            }
            if opens_block {
                state.stack.push(SrosBlock::IsisInterface {
                    isis_idx,
                    ifname: key,
                });
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn handle_sros_isis_iface_line(
    state: &mut SrosParseState,
    isis_idx: usize,
    ifname: &str,
    toks: &[&str],
    opens_block: bool,
) {
    use hier_config_ir::isis::IsisNetworkType;

    if let Some(iface) = state.neutral.interfaces.get_mut(ifname)
        && let Some(isis_cfg) = iface.protocols.as_deref_mut().and_then(|p| p.isis.as_mut())
    {
        match toks[0] {
            "passive" => {
                isis_cfg.passive = toks.get(1).is_none_or(|v| *v != "false");
            }
            "interface-type" if toks.len() >= 2 && toks[1] == "point-to-point" => {
                isis_cfg.network_type = Some(IsisNetworkType::PointToPoint);
            }
            "metric" if toks.len() >= 2 => {
                if let Ok(m) = toks[1].parse::<u32>() {
                    isis_cfg.metric_l1 = Some(m);
                    isis_cfg.metric_l2 = Some(m);
                }
            }
            _ => {}
        }
    }
    if opens_block {
        state.stack.push(SrosBlock::IsisInterface {
            isis_idx,
            ifname: ifname.to_string(),
        });
    }
}

fn handle_sros_bgp_export(state: &mut SrosParseState, bgp_idx: usize, toks: &[&str]) {
    if let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) {
        let policies = clean_sros_policy_tokens(toks);
        proc.export_active_rib_routes = true;
        if let Some(first) = policies.first() {
            for nbr in proc.neighbors.values_mut() {
                if nbr.export_policy.is_none() {
                    nbr.export_policy = Some(first.clone());
                }
            }
        }
    }
}

#[allow(clippy::cognitive_complexity)]
fn handle_sros_bgp_line(
    state: &mut SrosParseState,
    bgp_idx: usize,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>()
                && let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx)
            {
                proc.router_id = Some(rid);
            }
        }
        "autonomous-system" | "local-as" if toks.len() >= 2 => {
            if let Ok(asn) = toks[1].parse::<u32>()
                && let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx)
            {
                proc.local_as = asn;
            }
        }
        "family" => {
            apply_sros_bgp_family(state, bgp_idx, &toks[1..]);
            if opens_block {
                state.stack.push(SrosBlock::BgpFamily { bgp_idx });
            }
        }
        "import" => {
            if opens_block {
                state.stack.push(SrosBlock::BgpPolicyDir {
                    bgp_idx,
                    group_name: None,
                    peer_ip: None,
                    is_export: false,
                });
            }
        }
        "export" => {
            if toks.len() >= 2 {
                handle_sros_bgp_export(state, bgp_idx, &toks[1..]);
            }
            if opens_block {
                state.stack.push(SrosBlock::BgpPolicyDir {
                    bgp_idx,
                    group_name: None,
                    peer_ip: None,
                    is_export: true,
                });
            }
        }
        "group" if toks.len() >= 2 => {
            let gname = unquote(toks[1]);
            if let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) {
                proc.peer_groups
                    .entry(gname.clone())
                    .or_insert_with(|| BgpPeerGroup::new(&gname));
            }
            if opens_block {
                state.stack.push(SrosBlock::BgpGroup {
                    bgp_idx,
                    group_name: gname,
                });
            } else if toks.len() >= 3 {
                handle_sros_bgp_group_line(state, bgp_idx, &gname, &toks[2..], false);
            }
        }
        "neighbor" if toks.len() >= 2 => {
            handle_sros_bgp_neighbor_entry(state, bgp_idx, toks, opens_block);
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn handle_sros_bgp_neighbor_entry(
    state: &mut SrosParseState,
    bgp_idx: usize,
    toks: &[&str],
    opens_block: bool,
) {
    let clean_ip = unquote(toks[1]);
    let Ok(peer_ip) = clean_ip.parse::<IpAddr>() else {
        return;
    };
    if let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) {
        proc.neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip));
    }
    if opens_block {
        state
            .stack
            .push(SrosBlock::BgpNeighbor { bgp_idx, peer_ip });
    } else if toks.len() >= 3 {
        handle_sros_bgp_neighbor_line(state, bgp_idx, peer_ip, &toks[2..], &toks[2..].join(" "));
    }
}

fn apply_sros_bgp_family(state: &mut SrosParseState, bgp_idx: usize, families: &[&str]) {
    let has_v6 = families.iter().any(|f| matches!(*f, "ipv6" | "vpn-ipv6"));
    if families.contains(&"vpn-ipv6") {
        state.vpn_ipv6_enabled = true;
    }
    if has_v6
        && let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx)
        && proc.ipv6_unicast.is_none()
    {
        proc.ipv6_unicast = Some(BgpIpv6UnicastConfig::default());
    }
}

#[allow(clippy::cognitive_complexity)]
fn handle_sros_bgp_group_line(
    state: &mut SrosParseState,
    bgp_idx: usize,
    group_name: &str,
    toks: &[&str],
    opens_block: bool,
) {
    if toks[0] == "family" {
        apply_sros_bgp_family(state, bgp_idx, &toks[1..]);
        if opens_block {
            state.stack.push(SrosBlock::BgpFamily { bgp_idx });
        }
        return;
    }
    if matches!(toks[0], "import" | "export") && opens_block {
        state.stack.push(SrosBlock::BgpPolicyDir {
            bgp_idx,
            group_name: Some(group_name.to_string()),
            peer_ip: None,
            is_export: toks[0] == "export",
        });
        return;
    }
    if toks[0] == "neighbor"
        && toks.len() >= 2
        && let Ok(peer_ip) = unquote(toks[1]).parse::<IpAddr>()
    {
        if let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) {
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
    let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) else {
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
        "next-hop-self" => {
            pg.next_hop_self = toks.get(1).is_none_or(|v| *v != "false");
        }
        "cluster" => {
            pg.route_reflector_client = true;
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
        "import" if toks.len() >= 2 => {
            let policies: Vec<String> = toks[1..].iter().map(|t| unquote(t)).collect();
            pg.import_policy = policies.first().cloned();
            if policies.len() > 1 {
                pg.import_policy_chain = policies;
            }
        }
        "export" if toks.len() >= 2 => {
            let policies: Vec<String> = toks[1..].iter().map(|t| unquote(t)).collect();
            pg.export_policy = policies.first().cloned();
            if policies.len() > 1 {
                pg.export_policy_chain = policies;
            }
            proc.export_active_rib_routes = true;
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn handle_sros_bgp_neighbor_line(
    state: &mut SrosParseState,
    bgp_idx: usize,
    peer_ip: IpAddr,
    toks: &[&str],
    line: &str,
) {
    let Some(proc) = state.neutral.routing.bgp_processes.get_mut(bgp_idx) else {
        return;
    };
    let Some(nbr) = proc.neighbors.get_mut(&peer_ip) else {
        return;
    };
    match toks[0] {
        "group" if toks.len() >= 2 => {
            nbr.peer_group = Some(unquote(toks[1]));
        }
        "peer-as" if toks.len() >= 2 => {
            if let Ok(ras) = toks[1].parse::<u32>() {
                nbr.remote_as = Some(ras);
            }
        }
        "local-address" if toks.len() >= 2 => {
            if let Ok(ip) = unquote(toks[1]).parse::<IpAddr>() {
                nbr.local_address = Some(ip);
            }
        }
        "next-hop-self" => nbr.next_hop_self = true,
        "import" => {
            let policies = clean_sros_policy_tokens(&toks[1..]);
            if !policies.is_empty() {
                nbr.import_policy = policies.first().cloned();
                if policies.len() > 1 {
                    nbr.import_policy_chain = policies;
                }
            }
        }
        "export" => {
            let policies = clean_sros_policy_tokens(&toks[1..]);
            if !policies.is_empty() {
                nbr.export_policy = policies.first().cloned();
                if policies.len() > 1 {
                    nbr.export_policy_chain = policies;
                }
                proc.export_active_rib_routes = true;
            }
        }
        "admin-state" if toks.len() >= 2 => {
            nbr.enabled = unquote(toks[1]).eq_ignore_ascii_case("enable");
        }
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
            if let Ok(nh) = unquote(toks[1]).parse::<IpAddr>() {
                let ad = toks
                    .windows(2)
                    .find(|w| w[0] == "preference")
                    .and_then(|w| w[1].parse::<u8>().ok());
                let tag = toks
                    .windows(2)
                    .find(|w| w[0] == "tag")
                    .and_then(|w| w[1].parse::<u32>().ok());
                let route_idx = state.neutral.routing.static_routes.len();
                state.neutral.routing.static_routes.push(StaticRoute {
                    vrf: vrf.to_string(),
                    prefix,
                    next_hop: StaticRouteNextHop::Ip { address: nh },
                    admin_distance: ad,
                    tag,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
                if opens_block {
                    state.stack.push(SrosBlock::StaticRouteSub { route_idx });
                }
            }
        }
        "indirect" if toks.len() >= 2 => {
            if let Ok(nh) = unquote(toks[1]).parse::<IpAddr>() {
                let route_idx = state.neutral.routing.static_routes.len();
                state.neutral.routing.static_routes.push(StaticRoute {
                    vrf: vrf.to_string(),
                    prefix,
                    next_hop: StaticRouteNextHop::Ip { address: nh },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
                if opens_block {
                    state.stack.push(SrosBlock::StaticRouteSub { route_idx });
                }
            }
        }
        "black-hole" | "blackhole" => {
            let route_idx = state.neutral.routing.static_routes.len();
            state.neutral.routing.static_routes.push(StaticRoute {
                vrf: vrf.to_string(),
                prefix,
                next_hop: StaticRouteNextHop::Discard,
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
            if opens_block {
                state.stack.push(SrosBlock::StaticRouteSub { route_idx });
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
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
            .neutral
            .routing
            .static_routes
            .get(route_idx)
            .and_then(|r| match r.next_hop {
                StaticRouteNextHop::Ip { address }
                | StaticRouteNextHop::InterfaceAndIp { address, .. } => Some(address),
                _ => None,
            })
    });
    let iface = state.ensure_interface(&tun_iface_name, None);
    iface.tunnel = Some(Box::new(TunnelConfig {
        source_ip: None,
        destination_ip: dest_ip,
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    if let Some(route) = state.neutral.routing.static_routes.get_mut(route_idx) {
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
                && let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx)
            {
                proc.router_id = Some(rid);
            }
        }
        "area" if toks.len() >= 2 => {
            if let Some(area_id) = parse_ospf_area(toks[1]) {
                if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx) {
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
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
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
            if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx)
                && let Some(area) = proc.areas.get_mut(&area_id)
            {
                area.stub = true;
            }
        }
        "nssa" => {
            if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx)
                && let Some(area) = proc.areas.get_mut(&area_id)
            {
                area.nssa = true;
            }
        }
        "interface" if toks.len() >= 2 => {
            let raw_ifname = unquote(toks[1]);
            let vrf = state.current_vrf();
            let vrf_opt = (vrf != DEFAULT_VRF).then_some(vrf.as_str());
            let key = state.ensure_interface(&raw_ifname, vrf_opt).name.clone();
            if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx) {
                proc.interface_areas.insert(key.clone(), area_id);
            }
            if opens_block {
                state.stack.push(SrosBlock::OspfAreaInterface {
                    ospf_idx,
                    ifname: key,
                });
            } else if toks.len() >= 3 {
                if toks[2] == "passive" {
                    if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx) {
                        proc.passive_interfaces.insert(key);
                    }
                } else if toks[2] == "metric"
                    && toks.len() >= 4
                    && let Ok(cost) = toks[3].parse::<u32>()
                    && let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx)
                {
                    proc.interface_costs.insert(key, cost);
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

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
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
        "vrf-target" => {
            if toks.len() >= 2 {
                let vrf = state.ensure_vrf(vrf_name);
                parse_sros_vrf_target(toks, vrf);
            }
            if opens_block {
                state.stack.push(SrosBlock::Vprn {
                    id: vprn_id,
                    vrf_name: vrf_name.to_string(),
                });
            }
        }
        "community" if toks.len() >= 2 => {
            let vrf = state.ensure_vrf(vrf_name);
            let rt = strip_rt_prefix(toks[1]);
            vrf.import_route_targets.insert(rt.clone());
            vrf.export_route_targets.insert(rt);
        }
        "bgp-ipvpn" | "mpls" => {
            if opens_block {
                state.stack.push(SrosBlock::Vprn {
                    id: vprn_id,
                    vrf_name: vrf_name.to_string(),
                });
            }
        }
        "static-routes" => {
            if opens_block {
                state.stack.push(SrosBlock::StaticRoutes {
                    vrf: vrf_name.to_string(),
                });
            }
        }
        "auto-bind-tunnel" => {
            if opens_block {
                state.stack.push(SrosBlock::AutoBindTunnel { vprn_id });
            }
        }
        "autonomous-system" if toks.len() >= 2 => {
            if let Ok(asn) = toks[1].parse::<u32>() {
                let idx = state.ensure_bgp(vrf_name, asn);
                state.neutral.routing.bgp_processes[idx].local_as = asn;
            }
        }
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>() {
                if let Some(meta) = state.vprn_services.get_mut(&vprn_id) {
                    meta.router_id = Some(rid);
                }
                for proc in &mut state.neutral.routing.bgp_processes {
                    if proc.vrf == vrf_name && proc.router_id.is_none() {
                        proc.router_id = Some(rid);
                    }
                }
            }
        }
        "ecmp" if toks.len() >= 2 => {
            if let Ok(n) = toks[1].parse::<u32>() {
                state.ensure_vrf(vrf_name).max_ecmp_paths = Some(n);
            }
        }
        "interface" if toks.len() >= 2 => {
            let raw_ifname = unquote(toks[1]);
            let key = state
                .ensure_interface(&raw_ifname, Some(vrf_name))
                .name
                .clone();
            if opens_block {
                state.stack.push(SrosBlock::Interface { name: key });
            } else if toks.len() >= 3 && toks[2] != "create" {
                let saved = state.stack.len();
                state.stack.push(SrosBlock::Vprn {
                    id: vprn_id,
                    vrf_name: vrf_name.to_string(),
                });
                handle_sros_interface_line(state, &key, &toks[2..], &toks[2..].join(" "));
                state.stack.truncate(saved);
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

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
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
                state.neutral.routing.bgp_processes[idx].local_as = asn;
            }
        }
        "router-id" if toks.len() >= 2 => {
            if let Ok(rid) = toks[1].parse::<Ipv4Addr>() {
                if vrf == DEFAULT_VRF {
                    state.global_router_id = Some(rid);
                }
                for proc in &mut state.neutral.routing.bgp_processes {
                    if proc.vrf == vrf && proc.router_id.is_none() {
                        proc.router_id = Some(rid);
                    }
                }
            }
        }
        "ecmp" if toks.len() >= 2 => {
            if let Ok(n) = toks[1].parse::<u32>() {
                state.ensure_vrf(vrf).max_ecmp_paths = Some(n);
            }
        }
        "policy-options" => {
            if opens_block {
                state.stack.push(SrosBlock::PolicyOptions);
            } else if toks.len() >= 2 {
                handle_sros_policy_options_line(state, &toks[1..], false);
            }
        }
        "interface" if toks.len() >= 2 => {
            let raw_ifname = unquote(toks[1]);
            let vrf_opt = (vrf != DEFAULT_VRF).then_some(vrf);
            let key = state.ensure_interface(&raw_ifname, vrf_opt).name.clone();
            if opens_block {
                state.stack.push(SrosBlock::Interface { name: key });
            } else if toks.len() >= 3 && toks[2] != "create" {
                handle_sros_interface_line(state, &key, &toks[2..], &toks[2..].join(" "));
            }
        }
        "static-route-entry" if toks.len() >= 2 => {
            if let Some(prefix) = parse_ip_prefix(&unquote(toks[1]))
                && opens_block
            {
                state.stack.push(SrosBlock::StaticRoute {
                    vrf: vrf.to_string(),
                    prefix,
                });
            }
        }
        "static-routes" => {
            if opens_block {
                state.stack.push(SrosBlock::StaticRoutes {
                    vrf: vrf.to_string(),
                });
            }
        }
        "aggregates" => {
            if opens_block {
                state.stack.push(SrosBlock::Aggregates {
                    vrf: vrf.to_string(),
                });
            }
        }
        "isis" => {
            let tag = toks.get(1).copied().unwrap_or("0").to_string();
            let isis_idx = state
                .neutral
                .routing
                .isis_processes
                .iter()
                .position(|p| p.tag == tag && p.vrf == vrf)
                .unwrap_or_else(|| {
                    let mut p = hier_config_ir::isis::IsisProcess::new(tag);
                    p.vrf = vrf.to_string();
                    state.neutral.routing.isis_processes.push(p);
                    state.neutral.routing.isis_processes.len() - 1
                });
            if opens_block {
                state.stack.push(SrosBlock::Isis {
                    isis_idx,
                    vrf: vrf.to_string(),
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
        "vprn" if toks.len() >= 2 => {
            let explicit_name = toks
                .windows(2)
                .find(|w| w[0] == "name")
                .map(|w| unquote(w[1]));
            let (id, vrf_name) = state.resolve_or_alloc_vprn(toks[1], explicit_name);
            if opens_block {
                state.stack.push(SrosBlock::Vprn { id, vrf_name });
            } else if toks.len() >= 3 {
                // Skip optional `customer <id>` / `name <n>` / `create` tokens in flat `/configure service vprn ...` lines
                let mut sub = 2usize;
                while sub < toks.len() {
                    match toks[sub] {
                        "customer" | "name" if sub + 1 < toks.len() => sub += 2,
                        "create" => sub += 1,
                        _ => break,
                    }
                }
                if sub < toks.len() {
                    handle_sros_flat_vprn_tail(state, id, &vrf_name, &toks[sub..]);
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

fn is_sros_router_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "autonomous-system"
            | "router-id"
            | "ecmp"
            | "policy-options"
            | "interface"
            | "static-route-entry"
            | "static-routes"
            | "aggregates"
            | "isis"
            | "bgp"
            | "ospf"
            | "ospf3"
            | "ldp"
            | "mpls"
            | "rsvp"
            | "pim"
            | "igmp"
            | "rip"
            | "bfd"
    )
}

fn handle_sros_configure_root(state: &mut SrosParseState, toks: &[&str], opens_block: bool) {
    state.stack.clear();
    if toks.len() < 2 {
        if opens_block {
            state.stack.push(SrosBlock::Configure);
        }
        return;
    }
    handle_sros_configure_child(state, &toks[1..], opens_block);
}

#[allow(clippy::cognitive_complexity)]
fn handle_sros_configure_child(state: &mut SrosParseState, toks: &[&str], opens_block: bool) {
    if toks.is_empty() {
        return;
    }
    match toks[0] {
        "system" => {
            if toks.len() >= 3 && toks[1] == "name" {
                state.neutral.system.hostname = Some(unquote(toks[2]));
            } else if opens_block {
                state.stack.push(SrosBlock::System);
            }
        }
        "lag" if toks.len() >= 2 => {
            let raw_id = unquote(toks[1]);
            let lag_name = if raw_id.starts_with("lag-") {
                raw_id
            } else {
                format!("lag-{raw_id}")
            };
            state.ensure_interface(&lag_name, None);
            if opens_block {
                state.stack.push(SrosBlock::Lag { lag_name });
            }
        }
        "port" if toks.len() >= 2 => {
            let pname = unquote(toks[1]);
            state.ensure_interface(&pname, None);
            if opens_block {
                state.stack.push(SrosBlock::Interface { name: pname });
            }
        }
        "router" => {
            let named = toks
                .get(1)
                .map(|t| unquote(t))
                .filter(|s| !is_sros_router_keyword(s));
            let vrf = match named.as_deref() {
                None | Some("Base" | "base") => DEFAULT_VRF.to_string(),
                Some(other) => {
                    state.ensure_vrf(other);
                    other.to_string()
                }
            };
            let tail_idx = usize::from(named.is_some()) + 1;
            if tail_idx < toks.len() {
                if opens_block {
                    state.stack.push(SrosBlock::Router { vrf: vrf.clone() });
                    handle_sros_router_line(state, &vrf, &toks[tail_idx..], true);
                } else {
                    handle_sros_flat_router_tail(state, &vrf, &toks[tail_idx..]);
                }
            } else if opens_block {
                state.stack.push(SrosBlock::Router { vrf });
            }
        }
        "policy-options" => {
            if toks.len() >= 2 {
                if opens_block {
                    state.stack.push(SrosBlock::PolicyOptions);
                    handle_sros_policy_options_line(state, &toks[1..], true);
                } else {
                    handle_sros_flat_policy_options_tail(state, &toks[1..]);
                }
            } else if opens_block {
                state.stack.push(SrosBlock::PolicyOptions);
            }
        }
        "service" => {
            if toks.len() >= 2 {
                if opens_block {
                    state.stack.push(SrosBlock::Service);
                }
                handle_sros_service_line(state, &toks[1..], opens_block);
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

        let inline_empty_block = trimmed.contains('{') && trimmed.ends_with('}');
        let has_brace = trimmed.ends_with('{');
        let cleaned = if inline_empty_block {
            trimmed
                .split_once('{')
                .map_or(trimmed, |(head, _)| head.trim())
        } else {
            trimmed.trim_end_matches('{').trim()
        };
        let toks: Vec<&str> = cleaned.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }

        let cur_indent = line_indent(raw);
        let next_sig = next_significant_line(&lines, idx);
        let opens_block = !inline_empty_block
            && (has_brace
                || next_sig
                    .is_some_and(|(ni, nt)| ni > cur_indent || (ni == cur_indent && nt == "exit")));

        if toks[0] == "configure" || toks[0] == "/configure" {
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
                "policy-options" => {
                    if toks.len() >= 2 && !opens_block {
                        handle_sros_flat_policy_options_tail(&mut state, &toks[1..]);
                    } else if opens_block {
                        state.stack.push(SrosBlock::PolicyOptions);
                    }
                    continue;
                }
                "name" if toks.len() >= 2 => {
                    state.neutral.system.hostname = Some(unquote(toks[1]));
                    continue;
                }
                _ => {}
            }
        }

        let top = state.stack.last().cloned();
        match top {
            Some(SrosBlock::Configure) => {
                handle_sros_configure_child(&mut state, &toks, opens_block);
            }
            Some(SrosBlock::Lag { lag_name }) => {
                if toks[0] == "port" && toks.len() >= 2 {
                    let member = unquote(toks[1]);
                    state
                        .ensure_interface(&member, None)
                        .set_bundle_id(lag_name);
                }
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::StaticRoutes { vrf }) => {
                if toks[0] == "route"
                    && toks.len() >= 2
                    && let Some(prefix) = parse_ip_prefix(&unquote(toks[1]))
                {
                    if opens_block {
                        state.stack.push(SrosBlock::StaticRoute { vrf, prefix });
                    }
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Aggregates { vrf }) => {
                if toks[0] == "aggregate"
                    && toks.len() >= 2
                    && let Some(prefix) = parse_ip_prefix(&unquote(toks[1]))
                {
                    let bgp_idx = state.ensure_bgp(&vrf, 0);
                    let summary_only = toks.contains(&"summary-only");
                    state.neutral.routing.bgp_processes[bgp_idx]
                        .aggregates
                        .push(hier_config_ir::BgpAggregate {
                            prefix,
                            summary_only,
                            aggregator: None,
                            attribute_policy: None,
                        });
                    if opens_block {
                        state.stack.push(SrosBlock::AggregateEntry { vrf, prefix });
                    }
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::AggregateEntry { vrf, prefix }) => {
                if toks[0] == "summary-only" {
                    let enabled = toks.get(1).is_none_or(|v| *v != "false");
                    let bgp_idx = state.ensure_bgp(&vrf, 0);
                    if let Some(agg) = state.neutral.routing.bgp_processes[bgp_idx]
                        .aggregates
                        .iter_mut()
                        .find(|a| a.prefix == prefix)
                    {
                        agg.summary_only = enabled;
                    }
                }
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Isis { isis_idx, vrf }) => {
                handle_sros_isis_line(&mut state, isis_idx, &vrf, &toks, opens_block);
            }
            Some(SrosBlock::IsisInterface { isis_idx, ifname }) => {
                handle_sros_isis_iface_line(&mut state, isis_idx, &ifname, &toks, opens_block);
            }
            Some(SrosBlock::BgpFamily { bgp_idx }) => {
                if toks.get(1).is_none_or(|v| *v != "false") {
                    apply_sros_bgp_family(&mut state, bgp_idx, &toks[..1]);
                }
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::BgpPolicyDir {
                bgp_idx,
                group_name,
                peer_ip,
                is_export,
            }) => {
                if toks[0] == "policy" && toks.len() >= 2 {
                    let policies = clean_sros_policy_tokens(&toks[1..]);
                    apply_sros_bgp_dir_policies(
                        &mut state,
                        bgp_idx,
                        group_name.as_deref(),
                        peer_ip,
                        is_export,
                        policies,
                    );
                }
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::System) => {
                if toks[0] == "name" && toks.len() >= 2 {
                    state.neutral.system.hostname = Some(unquote(toks[1]));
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
                                    .neutral
                                    .switching_mut()
                                    .vlans
                                    .entry(vid)
                                    .or_insert_with(|| NeutralVlan::new(vid));
                                let iface = state.ensure_interface(&port, None);
                                iface.l2_mut().allowed_vlans.insert(vid);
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
                if matches!(toks[0], "ipv6" | "ipv4" | "primary") && opens_block {
                    // Stay in the same interface context so nested IPv4/IPv6 `address` / `prefix-length` lines apply.
                    state.stack.push(SrosBlock::Interface { name });
                } else {
                    handle_sros_interface_line(&mut state, &name, &toks, cleaned);
                    if opens_block && !matches!(toks[0], "ipv6" | "ipv4" | "primary") {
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
                            && let Some(r) = state.neutral.routing.static_routes.get_mut(route_idx)
                        {
                            r.admin_distance = Some(ad);
                        }
                    }
                    "tag" if toks.len() >= 2 => {
                        if let Ok(tag) = toks[1].parse::<u32>()
                            && let Some(r) = state.neutral.routing.static_routes.get_mut(route_idx)
                        {
                            r.tag = Some(tag);
                        }
                    }
                    "lsp" if toks.len() >= 2 => {
                        let lsp_name = unquote(toks[1]);
                        attach_lsp_to_static_route(&mut state, route_idx, &lsp_name, None);
                    }
                    "tunnel-next-hop" => {
                        let indirect_ip =
                            state.neutral.routing.static_routes.get(route_idx).and_then(
                                |r| match r.next_hop {
                                    StaticRouteNextHop::Ip { address } => Some(address),
                                    _ => None,
                                },
                            );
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
                if matches!(toks[0], "import" | "export") && opens_block {
                    state.stack.push(SrosBlock::BgpPolicyDir {
                        bgp_idx,
                        group_name: None,
                        peer_ip: Some(peer_ip),
                        is_export: toks[0] == "export",
                    });
                } else if toks[0] == "family" && opens_block {
                    state.stack.push(SrosBlock::BgpFamily { bgp_idx });
                } else {
                    handle_sros_bgp_neighbor_line(&mut state, bgp_idx, peer_ip, &toks, cleaned);
                    if opens_block {
                        state.stack.push(SrosBlock::Generic);
                    }
                }
            }
            Some(SrosBlock::Ospf { ospf_idx }) => {
                handle_sros_ospf_line(&mut state, ospf_idx, &toks, opens_block);
            }
            Some(SrosBlock::OspfArea { ospf_idx, area_id }) => {
                handle_sros_ospf_area_line(&mut state, ospf_idx, area_id, &toks, opens_block);
            }
            Some(SrosBlock::OspfAreaInterface { ospf_idx, ifname }) => {
                if toks[0] == "passive" {
                    if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx) {
                        proc.passive_interfaces.insert(ifname);
                    }
                } else if toks[0] == "metric"
                    && toks.len() >= 2
                    && let Ok(cost) = toks[1].parse::<u32>()
                    && let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx)
                {
                    proc.interface_costs.insert(ifname, cost);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::Ldp) => {
                let ldp = state
                    .neutral
                    .mpls_mut()
                    .ldp
                    .get_or_insert_with(hier_config_ir::LdpConfig::default);
                ldp.enabled = true;
                if toks[0] == "interface" && toks.len() >= 2 {
                    let ifname = unquote(toks[1]);
                    ldp.interfaces.insert(ifname.clone());
                    let iface = state.ensure_interface(&ifname, None);
                    let m = iface.mpls_mut();
                    m.mpls_enabled = true;
                    m.ldp_enabled = Some(true);
                    state.neutral.structure_references_mut().push(StructureRef {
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
                        .neutral
                        .security_mut()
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
                    push_sros_filter_action(&mut state.neutral, &name, toks[1]);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::IpFilterEntry { filter_name }) => {
                if toks[0] == "action" && toks.len() >= 2 {
                    push_sros_filter_action(&mut state.neutral, &filter_name, toks[1]);
                } else if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::PolicyOptions) => {
                handle_sros_policy_options_line(&mut state, &toks, opens_block);
            }
            Some(SrosBlock::PrefixList { name }) => {
                handle_sros_prefix_list_line(&mut state, &name, &toks, opens_block);
            }
            Some(SrosBlock::PrefixEntry { name }) => {
                if toks[0] == "to-prefix"
                    && toks.len() >= 2
                    && let Some(tpfx) = parse_ip_prefix(&unquote(toks[1]))
                {
                    let pl = ensure_sros_prefix_list(&mut state.neutral, &name);
                    let seq = u32::try_from((pl.entries.len() + 1) * 10).unwrap_or(u32::MAX);
                    let tlen = tpfx.prefix_len();
                    pl.entries.push(PrefixListEntry {
                        sequence: Some(seq),
                        action: AclAction::Permit,
                        prefix: tpfx,
                        min_prefix_len: Some(tlen),
                        max_prefix_len: Some(tlen),
                    });
                }
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
            Some(SrosBlock::PolicyStatement { name }) => {
                handle_sros_policy_statement_line(&mut state, &name, &toks, opens_block);
            }
            Some(SrosBlock::PolicyStatementEntry {
                policy_name,
                stmt_idx,
            }) => {
                handle_sros_policy_entry_line(
                    &mut state,
                    &policy_name,
                    stmt_idx,
                    &toks,
                    opens_block,
                );
            }
            Some(SrosBlock::PolicyStatementFrom {
                policy_name,
                stmt_idx,
            }) => {
                handle_sros_policy_from_line(
                    &mut state,
                    &policy_name,
                    stmt_idx,
                    &toks,
                    opens_block,
                );
            }
            Some(SrosBlock::PolicyStatementDefaultAction { policy_name }) => {
                handle_sros_policy_default_action_line(
                    &mut state,
                    &policy_name,
                    &toks,
                    opens_block,
                );
            }
            Some(SrosBlock::Generic) | None => {
                if opens_block {
                    state.stack.push(SrosBlock::Generic);
                }
            }
        }
    }

    let mut model = state.finalize();
    crate::srv6_codecs::lower_sros_srv6_lines(&lines, &mut model);
    crate::multicast_codecs::lower_sros_multicast_lines(input, &mut model);
    model
}

fn push_sros_filter_action(model: &mut NeutralConfig, fname: &str, action_tok: &str) {
    let Some(acl) = model.security_mut().ipv4_acls.get_mut(fname) else {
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
            model.system.hostname = Some(unquote(rest));
            continue;
        }
        if trimmed.eq_ignore_ascii_case("ip routing") {
            model.system.ip_forwarding = Some(true);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("vlan ") {
            for tok in rest.split([',', ' ']) {
                if let Ok(vid) = tok.trim().parse::<u16>() {
                    model
                        .switching_mut()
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
                model.routing.static_routes.push(StaticRoute {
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
                    no_resolve: false,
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
                    && !iface.ipv4_addresses().contains(&pfx)
                {
                    iface.l3_mut().ipv4_addresses.push(pfx);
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

fn ensure_sros_prefix_list<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut PrefixList {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, name));
    model
        .policy_mut()
        .prefix_lists
        .entry(name.to_string())
        .or_insert_with(|| PrefixList {
            name: name.to_string(),
            entries: Vec::new(),
        })
}

fn ensure_sros_route_policy<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut RoutePolicy {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, name));
    model
        .policy_mut()
        .route_policies
        .entry(name.to_string())
        .or_insert_with(|| RoutePolicy {
            name: name.to_string(),
            statements: Vec::new(),
        })
}

fn parse_sros_source_protocol(tok: &str) -> Option<RouteSourceProtocol> {
    match unquote(tok).to_ascii_lowercase().as_str() {
        "direct" | "connected" | "local" => Some(RouteSourceProtocol::Connected),
        "static" => Some(RouteSourceProtocol::Static),
        "bgp" | "bgp-vpn" | "aggregate" => Some(RouteSourceProtocol::Bgp),
        "ospf" | "ospf3" => Some(RouteSourceProtocol::Ospf),
        "isis" => Some(RouteSourceProtocol::Isis),
        "rip" => Some(RouteSourceProtocol::Rip),
        _ => None,
    }
}

fn parse_sros_policy_action_tok(tok: &str) -> Option<RoutePolicyAction> {
    match unquote(tok).to_ascii_lowercase().as_str() {
        "accept" | "next-policy" => Some(RoutePolicyAction::Permit),
        "reject" | "drop" => Some(RoutePolicyAction::Deny),
        _ => None,
    }
}

fn handle_sros_policy_options_line(state: &mut SrosParseState, toks: &[&str], opens_block: bool) {
    match toks[0] {
        "prefix-list" if toks.len() >= 2 => {
            let name = unquote(toks[1]);
            ensure_sros_prefix_list(&mut state.neutral, &name);
            if opens_block {
                state.stack.push(SrosBlock::PrefixList { name });
            } else if toks.len() >= 3 {
                handle_sros_prefix_list_line(state, &name, &toks[2..], false);
            }
        }
        "policy-statement" if toks.len() >= 2 => {
            let name = unquote(toks[1]);
            ensure_sros_route_policy(&mut state.neutral, &name);
            if opens_block {
                state.stack.push(SrosBlock::PolicyStatement { name });
            } else if toks.len() >= 3 {
                handle_sros_flat_policy_statement_tail(state, &name, &toks[2..]);
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn handle_sros_prefix_list_line(
    state: &mut SrosParseState,
    pl_name: &str,
    toks: &[&str],
    opens_block: bool,
) {
    if toks[0] == "prefix" && toks.len() >= 2 {
        let pfx_tok = unquote(toks[1]);
        if let Some(prefix) = parse_ip_prefix(&pfx_tok) {
            let max_bits: u8 = match prefix {
                IpPrefix::V4(_) => 32,
                IpPrefix::V6(_) => 128,
            };
            let base_len = prefix.prefix_len();
            let mut min_len = Some(base_len);
            let mut max_len = Some(base_len);
            let mut idx = 2usize;
            if toks.get(idx) == Some(&"type") {
                idx += 1;
            }
            match toks.get(idx).copied() {
                Some("longer") => {
                    min_len = Some(base_len.saturating_add(1).min(max_bits));
                    max_len = Some(max_bits);
                }
                Some("orlonger" | "or-longer") => {
                    min_len = Some(base_len);
                    max_len = Some(max_bits);
                }
                Some("through") => {
                    let hi = toks
                        .get(idx + 1)
                        .and_then(|s| s.parse::<u8>().ok())
                        .or_else(|| {
                            toks.windows(2)
                                .find(|w| w[0] == "through-length")
                                .and_then(|w| w[1].parse::<u8>().ok())
                        })
                        .unwrap_or(max_bits);
                    min_len = Some(base_len);
                    max_len = Some(hi);
                }
                Some("prefix-length-range" | "range") => {
                    if let Some(range_tok) = toks.get(idx + 1)
                        && let Some((lo_s, hi_s)) = range_tok.split_once('-')
                        && let (Ok(lo), Ok(hi)) = (lo_s.parse::<u8>(), hi_s.parse::<u8>())
                    {
                        min_len = Some(lo);
                        max_len = Some(hi);
                    } else {
                        let lo = toks
                            .windows(2)
                            .find(|w| w[0] == "start-length")
                            .and_then(|w| w[1].parse::<u8>().ok())
                            .unwrap_or(base_len);
                        let hi = toks
                            .windows(2)
                            .find(|w| w[0] == "end-length")
                            .and_then(|w| w[1].parse::<u8>().ok())
                            .unwrap_or(max_bits);
                        min_len = Some(lo);
                        max_len = Some(hi);
                    }
                }
                _ => {}
            }
            let pl = ensure_sros_prefix_list(&mut state.neutral, pl_name);
            let seq = u32::try_from((pl.entries.len() + 1) * 10).unwrap_or(u32::MAX);
            pl.entries.push(PrefixListEntry {
                sequence: Some(seq),
                action: AclAction::Permit,
                prefix,
                min_prefix_len: min_len,
                max_prefix_len: max_len,
            });
            if opens_block {
                state.stack.push(SrosBlock::PrefixEntry {
                    name: pl_name.to_string(),
                });
            }
            return;
        }
    }
    if opens_block {
        state.stack.push(SrosBlock::Generic);
    }
}

fn ensure_sros_policy_entry(
    model: &mut NeutralConfig,
    policy_name: &str,
    entry_tok: &str,
) -> usize {
    let pol = ensure_sros_route_policy(model, policy_name);
    let clean = unquote(entry_tok);
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    if let Ok(seq) = clean.parse::<u32>() {
        if let Some(idx) = pol.statements.iter().position(|s| s.sequence == Some(seq)) {
            return idx;
        }
        stmt.sequence = Some(seq);
    } else {
        if let Some(idx) = pol
            .statements
            .iter()
            .position(|s| s.name.as_deref() == Some(clean.as_str()))
        {
            return idx;
        }
        stmt.name = Some(clean);
    }
    pol.statements.push(stmt);
    pol.statements.len() - 1
}

fn handle_sros_policy_statement_line(
    state: &mut SrosParseState,
    policy_name: &str,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "entry" | "named-entry" if toks.len() >= 2 => {
            let stmt_idx = ensure_sros_policy_entry(&mut state.neutral, policy_name, toks[1]);
            if opens_block {
                state.stack.push(SrosBlock::PolicyStatementEntry {
                    policy_name: policy_name.to_string(),
                    stmt_idx,
                });
            } else if toks.len() >= 3 {
                handle_sros_policy_entry_line(state, policy_name, stmt_idx, &toks[2..], false);
            }
        }
        "default-action" => {
            if toks.len() >= 2
                && let Some(act) = parse_sros_policy_action_tok(toks[1])
            {
                set_sros_policy_default_action(&mut state.neutral, policy_name, act);
            } else if toks.len() >= 3
                && toks[1] == "action-type"
                && let Some(act) = parse_sros_policy_action_tok(toks[2])
            {
                set_sros_policy_default_action(&mut state.neutral, policy_name, act);
            }
            if opens_block {
                state.stack.push(SrosBlock::PolicyStatementDefaultAction {
                    policy_name: policy_name.to_string(),
                });
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn set_sros_policy_default_action(
    model: &mut NeutralConfig,
    policy_name: &str,
    action: RoutePolicyAction,
) {
    let pol = ensure_sros_route_policy(model, policy_name);
    if let Some(existing) = pol
        .statements
        .iter_mut()
        .find(|s| s.name.as_deref() == Some("__default__"))
    {
        existing.action = action;
    } else {
        let mut stmt = RoutePolicyStatement::new(action);
        stmt.name = Some("__default__".to_string());
        stmt.sequence = Some(u32::MAX);
        pol.statements.push(stmt);
    }
}

fn handle_sros_policy_default_action_line(
    state: &mut SrosParseState,
    policy_name: &str,
    toks: &[&str],
    opens_block: bool,
) {
    if toks[0] == "action-type"
        && toks.len() >= 2
        && let Some(act) = parse_sros_policy_action_tok(toks[1])
    {
        set_sros_policy_default_action(&mut state.neutral, policy_name, act);
    } else if let Some(act) = parse_sros_policy_action_tok(toks[0]) {
        set_sros_policy_default_action(&mut state.neutral, policy_name, act);
    }
    if opens_block {
        state.stack.push(SrosBlock::Generic);
    }
}

fn handle_sros_policy_entry_line(
    state: &mut SrosParseState,
    policy_name: &str,
    stmt_idx: usize,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "from" => {
            if opens_block {
                state.stack.push(SrosBlock::PolicyStatementFrom {
                    policy_name: policy_name.to_string(),
                    stmt_idx,
                });
            }
            if toks.len() >= 2 {
                handle_sros_policy_from_line(state, policy_name, stmt_idx, &toks[1..], false);
            }
        }
        "action" => {
            apply_sros_entry_action(&mut state.neutral, policy_name, stmt_idx, &toks[1..]);
            if opens_block {
                state.stack.push(SrosBlock::PolicyStatementEntry {
                    policy_name: policy_name.to_string(),
                    stmt_idx,
                });
            }
        }
        "action-type" if toks.len() >= 2 => {
            apply_sros_entry_action(&mut state.neutral, policy_name, stmt_idx, &toks[1..]);
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
        "local-preference" if toks.len() >= 2 => {
            if let Ok(lp) = toks[1].parse::<u32>()
                && let Some(pol) = state
                    .neutral
                    .policy_mut()
                    .route_policies
                    .get_mut(policy_name)
                && let Some(stmt) = pol.statements.get_mut(stmt_idx)
            {
                stmt.set_local_preference = Some(lp);
            }
        }
        "metric" if toks.len() >= 3 && toks[1] == "set" => {
            if let Ok(med) = toks[2].parse::<u32>()
                && let Some(pol) = state
                    .neutral
                    .policy_mut()
                    .route_policies
                    .get_mut(policy_name)
                && let Some(stmt) = pol.statements.get_mut(stmt_idx)
            {
                stmt.set_metric = Some(med);
            }
        }
        _ => {
            if opens_block {
                state.stack.push(SrosBlock::Generic);
            }
        }
    }
}

fn apply_sros_entry_action(
    model: &mut NeutralConfig,
    policy_name: &str,
    stmt_idx: usize,
    toks: &[&str],
) {
    let Some(&act_tok) = toks.first() else {
        return;
    };
    let resolved = if act_tok == "action-type" {
        toks.get(1).and_then(|t| parse_sros_policy_action_tok(t))
    } else {
        parse_sros_policy_action_tok(act_tok)
    };
    if let Some(act) = resolved
        && let Some(pol) = model.policy_mut().route_policies.get_mut(policy_name)
        && let Some(stmt) = pol.statements.get_mut(stmt_idx)
    {
        stmt.action = act;
    }
}

fn handle_sros_policy_from_prefix_list(
    state: &mut SrosParseState,
    policy_name: &str,
    stmt_idx: usize,
    toks: &[&str],
) {
    let names: Vec<String> = toks
        .iter()
        .map(|t| {
            unquote(
                t.trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_matches(','),
            )
        })
        .filter(|s| !s.is_empty())
        .collect();
    for pl_name in &names {
        state.neutral.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::PrefixList, pl_name),
            context: format!("policy-statement {policy_name} from prefix-list"),
            line_text: None,
        });
    }
    if let Some(pol) = state
        .neutral
        .policy_mut()
        .route_policies
        .get_mut(policy_name)
        && let Some(stmt) = pol.statements.get_mut(stmt_idx)
    {
        for pl_name in names {
            if !stmt.match_prefix_lists.contains(&pl_name) {
                stmt.match_prefix_lists.push(pl_name);
            }
        }
    }
}

fn handle_sros_policy_from_line(
    state: &mut SrosParseState,
    policy_name: &str,
    stmt_idx: usize,
    toks: &[&str],
    opens_block: bool,
) {
    match toks[0] {
        "prefix-list" if toks.len() >= 2 => {
            handle_sros_policy_from_prefix_list(state, policy_name, stmt_idx, &toks[1..]);
        }
        "protocol" if toks.len() >= 2 => {
            let start = if toks[1] == "name" { 2 } else { 1 };
            if let Some(pol) = state
                .neutral
                .policy_mut()
                .route_policies
                .get_mut(policy_name)
                && let Some(stmt) = pol.statements.get_mut(stmt_idx)
            {
                for &ptok in &toks[start..] {
                    let clean = ptok
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .trim_matches(',');
                    if let Some(sp) = parse_sros_source_protocol(clean)
                        && !stmt.match_source_protocols.contains(&sp)
                    {
                        stmt.match_source_protocols.push(sp);
                    }
                }
            }
        }
        "name" if toks.len() >= 2 => {
            if let Some(pol) = state
                .neutral
                .policy_mut()
                .route_policies
                .get_mut(policy_name)
                && let Some(stmt) = pol.statements.get_mut(stmt_idx)
            {
                for &ptok in &toks[1..] {
                    let clean = unquote(
                        ptok.trim_start_matches('[')
                            .trim_end_matches(']')
                            .trim_matches(','),
                    );
                    if let Some(sp) = parse_sros_source_protocol(&clean)
                        && !stmt.match_source_protocols.contains(&sp)
                    {
                        stmt.match_source_protocols.push(sp);
                    }
                }
            }
        }
        _ => {}
    }
    if opens_block {
        // Stay in `from` block (e.g. `protocol { name direct }`).
        state.stack.push(SrosBlock::PolicyStatementFrom {
            policy_name: policy_name.to_string(),
            stmt_idx,
        });
    }
}

fn handle_sros_flat_policy_statement_tail(
    state: &mut SrosParseState,
    policy_name: &str,
    toks: &[&str],
) {
    handle_sros_policy_statement_line(state, policy_name, toks, false);
}

fn handle_sros_flat_policy_options_tail(state: &mut SrosParseState, toks: &[&str]) {
    handle_sros_policy_options_line(state, toks, false);
}

fn handle_sros_flat_ospf_tail(state: &mut SrosParseState, vrf: &str, toks: &[&str]) {
    let (inst, rest) = if let Some(&first) = toks.first()
        && first.chars().all(|c| c.is_ascii_digit())
    {
        (first, &toks[1..])
    } else {
        ("0", toks)
    };
    let ospf_idx = state.ensure_ospf(vrf, inst);
    if rest.is_empty() {
        return;
    }
    match rest[0] {
        "router-id" if rest.len() >= 2 => {
            if let Ok(rid) = rest[1].parse::<Ipv4Addr>()
                && let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx)
            {
                proc.router_id = Some(rid);
            }
        }
        "area" if rest.len() >= 2 => {
            if let Some(area_id) = parse_ospf_area(&unquote(rest[1])) {
                if let Some(proc) = state.neutral.routing.ospf_processes.get_mut(ospf_idx) {
                    proc.areas.entry(area_id).or_insert(OspfArea {
                        id: area_id,
                        stub: false,
                        nssa: false,
                    });
                }
                if rest.len() >= 3 {
                    let saved = state.stack.len();
                    state.stack.push(SrosBlock::Router {
                        vrf: vrf.to_string(),
                    });
                    handle_sros_ospf_area_line(state, ospf_idx, area_id, &rest[2..], false);
                    state.stack.truncate(saved);
                }
            }
        }
        _ => {}
    }
}

fn handle_sros_flat_router_tail(state: &mut SrosParseState, vrf: &str, toks: &[&str]) {
    if toks.is_empty() {
        return;
    }
    let saved = state.stack.len();
    state.stack.push(SrosBlock::Router {
        vrf: vrf.to_string(),
    });
    match toks[0] {
        "policy-options" if toks.len() >= 2 => {
            handle_sros_flat_policy_options_tail(state, &toks[1..]);
        }
        "bgp" => {
            let bgp_idx = state.ensure_bgp(vrf, 0);
            if toks.len() >= 2 {
                handle_sros_bgp_line(state, bgp_idx, &toks[1..], false);
            }
        }
        "ospf" => {
            handle_sros_flat_ospf_tail(state, vrf, &toks[1..]);
        }
        "static-routes" if toks.len() >= 3 && toks[1] == "route" => {
            if let Some(prefix) = parse_ip_prefix(&unquote(toks[2]))
                && toks.len() >= 4
            {
                let start = if matches!(toks[3], "route-type") && toks.len() >= 5 {
                    5
                } else {
                    3
                };
                if start < toks.len() {
                    handle_sros_static_route_line(state, vrf, prefix, &toks[start..], false);
                }
            }
        }
        "static-route-entry" if toks.len() >= 3 => {
            if let Some(prefix) = parse_ip_prefix(&unquote(toks[1])) {
                handle_sros_static_route_line(state, vrf, prefix, &toks[2..], false);
            }
        }
        _ => {
            handle_sros_router_line(state, vrf, toks, false);
        }
    }
    state.stack.truncate(saved);
}

fn handle_sros_flat_vprn_tail(
    state: &mut SrosParseState,
    vprn_id: u32,
    vrf_name: &str,
    toks: &[&str],
) {
    if toks.is_empty() {
        return;
    }
    let saved = state.stack.len();
    state.stack.push(SrosBlock::Vprn {
        id: vprn_id,
        vrf_name: vrf_name.to_string(),
    });
    match toks[0] {
        "bgp" => {
            let bgp_idx = state.ensure_bgp(vrf_name, 0);
            if toks.len() >= 2 {
                handle_sros_bgp_line(state, bgp_idx, &toks[1..], false);
            }
        }
        "ospf" => {
            handle_sros_flat_ospf_tail(state, vrf_name, &toks[1..]);
        }
        "auto-bind-tunnel" if toks.len() >= 3 && toks[1] == "resolution" => {
            if toks[2] == "disabled"
                && let Some(meta) = state.vprn_services.get_mut(&vprn_id)
            {
                meta.auto_bind_disabled = true;
            }
        }
        "static-routes" if toks.len() >= 3 && toks[1] == "route" => {
            if let Some(prefix) = parse_ip_prefix(&unquote(toks[2]))
                && toks.len() >= 4
            {
                let start = if matches!(toks[3], "route-type") && toks.len() >= 5 {
                    5
                } else {
                    3
                };
                if start < toks.len() {
                    handle_sros_static_route_line(state, vrf_name, prefix, &toks[start..], false);
                }
            }
        }
        "static-route-entry" if toks.len() >= 3 => {
            if let Some(prefix) = parse_ip_prefix(&unquote(toks[1])) {
                handle_sros_static_route_line(state, vrf_name, prefix, &toks[2..], false);
            }
        }
        _ => {
            handle_sros_vprn_line(state, vprn_id, vrf_name, toks, false);
        }
    }
    state.stack.truncate(saved);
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
        assert_eq!(model.system.hostname.as_deref(), Some("sros-pe1"));
        assert!(model.interfaces.contains_key("to-core"));
        assert_eq!(model.routing.static_routes.len(), 1);
        assert_eq!(model.routing.bgp_processes[0].local_as, 65_100);
        assert_eq!(model.routing.bgp_processes[0].neighbors.len(), 1);
        assert!(model.ipv4_acls().is_some_and(|m| m.contains_key("10")));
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
        assert_eq!(m.system.hostname.as_deref(), Some("fp-sw1"));
        assert_eq!(m.vlans().map_or(0, BTreeMap::len), 2);
        assert!(m.interfaces.contains_key("0/1"));
        assert_eq!(m.routing.static_routes.len(), 1);

        let mrv = parse_mrv_config(fp);
        assert_eq!(mrv.system.hostname.as_deref(), Some("fp-sw1"));
    }
}
