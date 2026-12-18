//! Check Point Gaia gateway CLI and Management API JSON codec.
//!
//! Lowers Check Point Gaia gateway configurations (`set hostname`,
//! `set interface <name> ipv4-address <ip> mask-length <len>`,
//! `set static-route <pfx> nexthop gateway address <ip>`,
//! `set bgp`, `set ospf`, `set route-redistribution`, `set inbound-route-filter`,
//! `set routemap`) and Check Point Management package JSON
//! (`objects`, `access-rules`) into [`NeutralConfig`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::ZonePolicyRule;
use hier_config_ir::policy_fwd::NetworkObjectGroup;
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::routing::{BgpNeighbor, BgpProcess, OspfArea, OspfProcess, parse_ospf_area};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, PrefixList, PrefixListEntry,
    RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
    StructureId, StructureKind, StructureRef,
};

/// Parses a Check Point Gaia CLI or Management JSON package into [`NeutralConfig`].
#[must_use]
pub fn parse_checkpoint_config(input: &str) -> NeutralConfig {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return parse_checkpoint_management_json(&val);
    }
    parse_checkpoint_gaia_cli(trimmed)
}

#[derive(Default)]
struct GaiaParseState {
    neutral: NeutralConfig,
    global_router_id: Option<Ipv4Addr>,
    ibgp_peers: Vec<IpAddr>,
    remote_as_import_policy: BTreeMap<u32, String>,
    remote_as_export_policy: BTreeMap<u32, String>,
    internal_import_policy: Option<String>,
    internal_export_policy: Option<String>,
}

impl GaiaParseState {
    fn ensure_interface(&mut self, ifname: &str) -> &mut NeutralInterface {
        self.neutral
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, ifname));
        self.neutral
            .interfaces
            .entry(ifname.to_string())
            .or_insert_with(|| NeutralInterface::new(ifname))
    }

    fn ensure_bgp(&mut self) -> &mut BgpProcess {
        if self.neutral.routing.bgp_processes.is_empty() {
            let mut proc = BgpProcess::new(0);
            proc.router_id = self.global_router_id;
            self.neutral.routing.bgp_processes.push(proc);
        }
        &mut self.neutral.routing.bgp_processes[0]
    }

    fn ensure_ospf(&mut self, instance_id: &str) -> &mut OspfProcess {
        if let Some(pos) = self
            .neutral
            .routing
            .ospf_processes
            .iter()
            .position(|p| p.process_id == instance_id)
        {
            return &mut self.neutral.routing.ospf_processes[pos];
        }
        let mut proc = OspfProcess::new(instance_id);
        proc.router_id = self.global_router_id;
        self.neutral.routing.ospf_processes.push(proc);
        let last = self.neutral.routing.ospf_processes.len() - 1;
        &mut self.neutral.routing.ospf_processes[last]
    }

    fn ensure_route_policy_stmt(&mut self, name: &str, seq: u32) -> &mut RoutePolicyStatement {
        self.neutral
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::RoutePolicy, name));
        let pol = self
            .neutral
            .policy_mut()
            .route_policies
            .entry(name.to_string())
            .or_insert_with(|| RoutePolicy {
                name: name.to_string(),
                statements: Vec::new(),
            });
        if let Some(pos) = pol.statements.iter().position(|s| s.sequence == Some(seq)) {
            return &mut pol.statements[pos];
        }
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(seq);
        pol.statements.push(stmt);
        let last = pol.statements.len() - 1;
        &mut pol.statements[last]
    }

    fn apply_global_router_id(&mut self) {
        let Some(rid) = self.global_router_id else {
            return;
        };
        for proc in &mut self.neutral.routing.bgp_processes {
            if proc.router_id.is_none() {
                proc.router_id = Some(rid);
            }
        }
        for proc in &mut self.neutral.routing.ospf_processes {
            if proc.router_id.is_none() {
                proc.router_id = Some(rid);
            }
        }
    }

    fn finalize(mut self) -> NeutralConfig {
        self.apply_global_router_id();
        if let Some(proc) = self.neutral.routing.bgp_processes.first_mut() {
            let local_as = proc.local_as;
            for peer_ip in &self.ibgp_peers {
                if let Some(nbr) = proc.neighbors.get_mut(peer_ip)
                    && nbr.remote_as.is_none()
                    && local_as != 0
                {
                    nbr.remote_as = Some(local_as);
                }
            }
            for nbr in proc.neighbors.values_mut() {
                if let Some(ras) = nbr.remote_as {
                    if ras == local_as {
                        if nbr.import_policy.is_none() {
                            nbr.import_policy.clone_from(&self.internal_import_policy);
                        }
                        if nbr.export_policy.is_none() {
                            nbr.export_policy.clone_from(&self.internal_export_policy);
                        }
                    } else {
                        if nbr.import_policy.is_none()
                            && let Some(pol) = self.remote_as_import_policy.get(&ras)
                        {
                            nbr.import_policy = Some(pol.clone());
                        }
                        if nbr.export_policy.is_none()
                            && let Some(pol) = self.remote_as_export_policy.get(&ras)
                        {
                            nbr.export_policy = Some(pol.clone());
                        }
                    }
                }
            }
            if proc.neighbors.values().any(|n| n.export_policy.is_some()) {
                proc.export_active_rib_routes = true;
            }
        }
        for pol in self.neutral.policy_mut().route_policies.values_mut() {
            pol.statements
                .sort_by_key(|s| s.sequence.unwrap_or(u32::MAX));
        }
        self.neutral
    }
}

fn unquote_gaia(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_gaia_prefix(tok: &str) -> Option<IpPrefix> {
    if let Ok(v4) = tok.parse::<Ipv4Prefix>() {
        return Some(IpPrefix::V4(v4));
    }
    if let Ok(v6) = tok.parse::<Ipv6Prefix>() {
        return Some(IpPrefix::V6(v6));
    }
    None
}

fn parse_gaia_prefix_bounds(prefix: IpPrefix, rest: &[&str]) -> (Option<u8>, Option<u8>) {
    let max_len = match prefix {
        IpPrefix::V4(_) => 32,
        IpPrefix::V6(_) => 128,
    };
    let plen = match prefix {
        IpPrefix::V4(v4) => v4.prefix_len(),
        IpPrefix::V6(v6) => v6.prefix_len(),
    };
    match rest {
        ["all", ..] => (Some(plen), Some(max_len)),
        ["between", lo, "and", hi, ..] | ["between", lo, hi, ..] => {
            (lo.parse::<u8>().ok(), hi.parse::<u8>().ok())
        }
        ["refines", ..] => (Some(plen.saturating_add(1).min(max_len)), Some(max_len)),
        _ => (None, None),
    }
}

fn parse_gaia_interface(state: &mut GaiaParseState, toks: &[&str]) {
    if toks.len() < 3 {
        return;
    }
    let ifname = toks[1];
    match toks[2] {
        "ipv4-address" if toks.len() >= 6 && toks[4] == "mask-length" => {
            if let (Ok(ip), Ok(plen)) = (toks[3].parse::<Ipv4Addr>(), toks[5].parse::<u8>())
                && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
            {
                let iface = state.ensure_interface(ifname);
                if !iface.ipv4_addresses().contains(&pfx) {
                    iface.l3_mut().ipv4_addresses.push(pfx);
                }
            }
        }
        "state" if toks.len() >= 4 => {
            let iface = state.ensure_interface(ifname);
            if toks[3] == "off" {
                iface.enabled = false;
            } else if toks[3] == "on" {
                iface.enabled = true;
            }
        }
        "mtu" if toks.len() >= 4 => {
            if let Ok(mtu) = toks[3].parse::<u32>() {
                state.ensure_interface(ifname).mtu = Some(mtu);
            }
        }
        "comments" if toks.len() >= 4 => {
            let desc = unquote_gaia(&toks[3..].join(" "));
            state.ensure_interface(ifname).set_description(desc);
        }
        _ => {}
    }
}

fn parse_gaia_static_route(state: &mut GaiaParseState, toks: &[&str]) {
    if toks.len() < 4 || toks[2] != "nexthop" {
        return;
    }
    let Some(prefix) = parse_gaia_prefix(toks[1]) else {
        return;
    };
    if toks[3] == "blackhole" {
        state.neutral.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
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
        return;
    }
    if toks.len() >= 6
        && toks[3] == "gateway"
        && toks[4] == "address"
        && let Ok(nh) = toks[5].parse::<IpAddr>()
    {
        let ad = toks
            .windows(2)
            .find(|w| matches!(w[0], "priority" | "rank"))
            .and_then(|w| w[1].parse::<u8>().ok());
        state.neutral.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix,
            next_hop: StaticRouteNextHop::Ip { address: nh },
            admin_distance: ad,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }
}

fn parse_gaia_bgp(state: &mut GaiaParseState, toks: &[&str]) {
    if toks.len() < 2 {
        return;
    }
    match toks[1] {
        "external" if toks.len() >= 4 && toks[2] == "remote-as" => {
            let Ok(ras) = toks[3].parse::<u32>() else {
                return;
            };
            let rest = &toks[4..];
            parse_gaia_bgp_remote_as(state, ras, rest);
        }
        "internal" if toks.len() >= 4 && toks[2] == "peer" => {
            if let Ok(peer_ip) = toks[3].parse::<IpAddr>() {
                if !state.ibgp_peers.contains(&peer_ip) {
                    state.ibgp_peers.push(peer_ip);
                }
                apply_gaia_bgp_peer_attrs(state, peer_ip, None, &toks[4..]);
            }
        }
        "internal" if toks.len() >= 4 && toks[2] == "import-routemap" => {
            let name = unquote_gaia(toks[3]);
            state.internal_import_policy = Some(name);
        }
        "internal" if toks.len() >= 4 && toks[2] == "export-routemap" => {
            let name = unquote_gaia(toks[3]);
            state.internal_export_policy = Some(name);
        }
        _ => {}
    }
}

fn parse_gaia_bgp_remote_as(state: &mut GaiaParseState, ras: u32, rest: &[&str]) {
    match rest {
        ["peer", ip_s, attrs @ ..] => {
            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                apply_gaia_bgp_peer_attrs(state, peer_ip, Some(ras), attrs);
            }
        }
        ["import-routemap", rm, ..] => {
            let name = unquote_gaia(rm);
            state.remote_as_import_policy.insert(ras, name.clone());
            state.neutral.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, name),
                context: format!("checkpoint bgp remote-as {ras} import-routemap"),
                line_text: None,
            });
        }
        ["export-routemap", rm, ..] => {
            let name = unquote_gaia(rm);
            state.remote_as_export_policy.insert(ras, name.clone());
            state.neutral.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, name),
                context: format!("checkpoint bgp remote-as {ras} export-routemap"),
                line_text: None,
            });
        }
        _ => {
            let _ = state.ensure_bgp();
        }
    }
}

fn apply_gaia_bgp_peer_attrs(
    state: &mut GaiaParseState,
    peer_ip: IpAddr,
    remote_as: Option<u32>,
    attrs: &[&str],
) {
    let mut ref_policy: Option<(String, &str)> = None;
    {
        let proc = state.ensure_bgp();
        let nbr = proc
            .neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip));
        if let Some(ras) = remote_as {
            nbr.remote_as = Some(ras);
        }
        match attrs {
            ["on"] => nbr.enabled = true,
            ["off"] => nbr.enabled = false,
            ["description", desc @ ..] if !desc.is_empty() => {
                nbr.description = Some(unquote_gaia(&desc.join(" ")));
            }
            ["local-address", ip_s, ..] => {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    nbr.local_address = Some(ip);
                }
            }
            ["multihop", "on", ..] => {
                if nbr.ebgp_multihop.is_none() {
                    nbr.ebgp_multihop = Some(255);
                }
            }
            ["ttl", ttl_s, ..] => {
                if let Ok(ttl) = ttl_s.parse::<u8>() {
                    nbr.ebgp_multihop = Some(ttl);
                }
            }
            ["next-hop-self", "on", ..] => nbr.next_hop_self = true,
            ["route-reflector-client", "on", ..] => nbr.route_reflector_client = true,
            ["import-routemap", rm, ..] => {
                let name = unquote_gaia(rm);
                nbr.import_policy = Some(name.clone());
                ref_policy = Some((name, "import-routemap"));
            }
            ["export-routemap", rm, ..] => {
                let name = unquote_gaia(rm);
                nbr.export_policy = Some(name.clone());
                ref_policy = Some((name, "export-routemap"));
            }
            _ => {}
        }
    }
    if let Some((name, dir)) = ref_policy {
        state.neutral.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::RoutePolicy, name),
            context: format!("checkpoint bgp peer {peer_ip} {dir}"),
            line_text: None,
        });
    }
}

fn parse_gaia_ospf(state: &mut GaiaParseState, toks: &[&str]) {
    if toks.len() < 3 {
        return;
    }
    let (instance_id, rest) = if toks[1] == "instance" && toks.len() >= 4 {
        (toks[2], &toks[3..])
    } else {
        ("default", &toks[1..])
    };
    if rest.is_empty() {
        return;
    }
    match rest {
        ["router-id", ip_s, ..] => {
            if let Ok(rid) = ip_s.parse::<Ipv4Addr>() {
                state.ensure_ospf(instance_id).router_id = Some(rid);
            }
        }
        ["area", area_s, tail @ ..] => {
            let area_id = if area_s.eq_ignore_ascii_case("backbone") {
                Some(0)
            } else {
                parse_ospf_area(area_s)
            };
            let Some(area_id) = area_id else {
                return;
            };
            {
                let proc = state.ensure_ospf(instance_id);
                proc.areas.entry(area_id).or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                });
            }
            parse_gaia_ospf_area_tail(state, instance_id, area_id, tail);
        }
        ["interface", ifname, "area", area_s, ..] => {
            let area_id = if area_s.eq_ignore_ascii_case("backbone") {
                Some(0)
            } else {
                parse_ospf_area(area_s)
            };
            if let Some(area_id) = area_id {
                state.ensure_interface(ifname);
                let proc = state.ensure_ospf(instance_id);
                proc.areas.entry(area_id).or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                });
                proc.interface_areas.insert((*ifname).to_string(), area_id);
            }
        }
        _ => {}
    }
}

fn parse_gaia_ospf_area_tail(
    state: &mut GaiaParseState,
    instance_id: &str,
    area_id: u32,
    tail: &[&str],
) {
    match tail {
        ["stub", "on", ..] => {
            if let Some(area) = state.ensure_ospf(instance_id).areas.get_mut(&area_id) {
                area.stub = true;
            }
        }
        ["nssa", "on", ..] => {
            if let Some(area) = state.ensure_ospf(instance_id).areas.get_mut(&area_id) {
                area.nssa = true;
            }
        }
        ["interface", ifname, attrs @ ..] => {
            state.ensure_interface(ifname);
            let proc = state.ensure_ospf(instance_id);
            proc.interface_areas.insert((*ifname).to_string(), area_id);
            match attrs {
                ["cost", cost_s, ..] => {
                    if let Ok(cost) = cost_s.parse::<u32>() {
                        proc.interface_costs.insert((*ifname).to_string(), cost);
                    }
                }
                ["passive", "on", ..] => {
                    proc.passive_interfaces.insert((*ifname).to_string());
                }
                ["off"] => {
                    proc.interface_areas.remove(*ifname);
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn parse_gaia_route_redistribution(state: &mut GaiaParseState, toks: &[&str]) {
    // Forms:
    //   set route-redistribution to bgp-as <asn> from interface|static-route|ospf2|rip ... [routemap <name>] on
    //   set route-redistribution to ospf2 [instance <id>] from interface|static-route ... on
    if toks.last().copied() == Some("off") {
        return;
    }
    let Some(from_pos) = toks.iter().position(|&t| t == "from") else {
        return;
    };
    let Some(&src_proto) = toks.get(from_pos + 1) else {
        return;
    };
    let rm = toks
        .windows(2)
        .find(|w| w[0] == "routemap")
        .map(|w| unquote_gaia(w[1]));

    if toks.len() >= 4 && toks[1] == "to" && toks[2] == "bgp-as" {
        let proc = state.ensure_bgp();
        match src_proto {
            "interface" | "direct" | "connected" | "kernel" => {
                proc.redistribute_connected = true;
                if rm.is_some() {
                    proc.redistribute_connected_policy = rm;
                }
            }
            "static-route" | "static" => {
                proc.redistribute_static = true;
                if rm.is_some() {
                    proc.redistribute_static_policy = rm;
                }
            }
            "ospf2" | "ospf2ase" | "ospf" => {
                proc.redistribute_ospf = true;
                if rm.is_some() {
                    proc.redistribute_ospf_policy = rm;
                }
            }
            "rip" => {
                proc.redistribute_rip = true;
                if rm.is_some() {
                    proc.redistribute_rip_policy = rm;
                }
            }
            _ => {}
        }
    } else if toks.len() >= 3 && toks[1] == "to" && matches!(toks[2], "ospf2" | "ospf") {
        let inst = if toks.len() >= 5 && toks[3] == "instance" {
            toks[4]
        } else {
            "default"
        };
        let proc = state.ensure_ospf(inst);
        match src_proto {
            "interface" | "direct" | "connected" | "kernel" => {
                proc.redistribute_connected = true;
            }
            "static-route" | "static" => {
                proc.redistribute_static = true;
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_lines)]
fn parse_gaia_routemap(state: &mut GaiaParseState, toks: &[&str]) {
    if toks.len() < 5 || toks[2] != "id" {
        return;
    }
    let name = unquote_gaia(toks[1]);
    let Ok(seq) = toks[3].parse::<u32>() else {
        return;
    };
    let tail = &toks[4..];
    match tail {
        ["allow", ..] => {
            state.ensure_route_policy_stmt(&name, seq).action = RoutePolicyAction::Permit;
        }
        ["restrict", ..] => {
            state.ensure_route_policy_stmt(&name, seq).action = RoutePolicyAction::Deny;
        }
        ["on"] => {
            let _ = state.ensure_route_policy_stmt(&name, seq);
        }
        ["match", "network", pfx_s, rest @ ..] => {
            if let Some(prefix) = parse_gaia_prefix(pfx_s) {
                let (min_len, max_len) = parse_gaia_prefix_bounds(prefix, rest);
                let pl_name = format!("cp_rm_{name}_{seq}");
                state
                    .neutral
                    .defined_structures_mut()
                    .insert(StructureId::new(StructureKind::PrefixList, &pl_name));
                let pl = state
                    .neutral
                    .policy_mut()
                    .prefix_lists
                    .entry(pl_name.clone())
                    .or_insert_with(|| PrefixList {
                        name: pl_name.clone(),
                        entries: Vec::new(),
                    });
                let entry_seq = u32::try_from((pl.entries.len() + 1) * 10).unwrap_or(u32::MAX);
                pl.entries.push(PrefixListEntry {
                    sequence: Some(entry_seq),
                    action: AclAction::Permit,
                    prefix,
                    min_prefix_len: min_len,
                    max_prefix_len: max_len,
                });
                let stmt = state.ensure_route_policy_stmt(&name, seq);
                if !stmt.match_prefix_lists.contains(&pl_name) {
                    stmt.match_prefix_lists.push(pl_name);
                }
            }
        }
        ["match", "community", comm, ..] => {
            let stmt = state.ensure_route_policy_stmt(&name, seq);
            stmt.match_communities.push(unquote_gaia(comm));
        }
        ["match", "aspath-regex", regex, ..] => {
            let stmt = state.ensure_route_policy_stmt(&name, seq);
            stmt.match_as_path_regex = Some(unquote_gaia(regex));
        }
        ["match", "interface", ifname, ..] => {
            let stmt = state.ensure_route_policy_stmt(&name, seq);
            stmt.match_interfaces.push(unquote_gaia(ifname));
        }
        ["match", "protocol", proto, ..] => {
            let sp = match unquote_gaia(proto).to_ascii_lowercase().as_str() {
                "direct" | "connected" | "interface" | "local" => Some("connected"),
                "static" | "static-route" => Some("static"),
                "ospf2" | "ospf2ase" | "ospf" => Some("ospf"),
                "bgp" => Some("bgp"),
                "rip" => Some("rip"),
                _ => None,
            };
            if let Some(p) = sp {
                let stmt = state.ensure_route_policy_stmt(&name, seq);
                if !stmt.match_protocols.iter().any(|x| x == p) {
                    stmt.match_protocols.push(p.to_string());
                }
            }
        }
        ["action", "localpref", val, ..] => {
            if let Ok(lp) = val.parse::<u32>() {
                state
                    .ensure_route_policy_stmt(&name, seq)
                    .set_local_preference = Some(lp);
            }
        }
        ["action", "metric", val, ..] => {
            if let Ok(m) = val.parse::<u32>() {
                state.ensure_route_policy_stmt(&name, seq).set_metric = Some(m);
            }
        }
        ["action", "nexthop", "ip", ip_s, ..] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                state.ensure_route_policy_stmt(&name, seq).set_next_hop = Some(ip);
            }
        }
        ["action", "community", comm, ..] => {
            state
                .ensure_route_policy_stmt(&name, seq)
                .add_communities
                .push(unquote_gaia(comm));
        }
        _ => {}
    }
}

fn parse_gaia_inbound_route_filter(state: &mut GaiaParseState, toks: &[&str]) {
    // Forms:
    //   set inbound-route-filter bgp-policy <asn> prefix <pfx> [exact|all|between <ge> and <le>] accept|restrict [on]
    //   set inbound-route-filter bgp-policy <asn> accept-all-ipv4|restrict-all-ipv4
    //   set inbound-route-filter bgp-policy <asn> routemap <name> [preference <n>] [on]
    if toks.len() < 4 || !matches!(toks[1], "bgp-policy" | "bgp-as") {
        return;
    }
    let Ok(asn) = toks[2].parse::<u32>() else {
        return;
    };
    let tail = &toks[3..];
    if let ["routemap", rm, ..] = tail {
        let name = unquote_gaia(rm);
        state.remote_as_import_policy.insert(asn, name.clone());
        state.neutral.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::RoutePolicy, name),
            context: format!("checkpoint inbound-route-filter bgp-policy {asn}"),
            line_text: None,
        });
        return;
    }

    let pol_name = format!("cp_inbound_bgp_{asn}");
    state.remote_as_import_policy.insert(asn, pol_name.clone());
    state
        .neutral
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, &pol_name));

    match tail {
        ["prefix", pfx_s, rest @ ..] => {
            let Some(prefix) = parse_gaia_prefix(pfx_s) else {
                return;
            };
            let is_deny = rest.contains(&"restrict") || rest.contains(&"deny");
            let (min_len, max_len) = parse_gaia_prefix_bounds(prefix, rest);
            let prefix_list_name = format!("cp_inbound_bgp_{asn}_pfx");
            state
                .neutral
                .defined_structures_mut()
                .insert(StructureId::new(
                    StructureKind::PrefixList,
                    &prefix_list_name,
                ));
            let pl = state
                .neutral
                .policy_mut()
                .prefix_lists
                .entry(prefix_list_name.clone())
                .or_insert_with(|| PrefixList {
                    name: prefix_list_name.clone(),
                    entries: Vec::new(),
                });
            let entry_seq = u32::try_from((pl.entries.len() + 1) * 10).unwrap_or(u32::MAX);
            pl.entries.push(PrefixListEntry {
                sequence: Some(entry_seq),
                action: if is_deny {
                    AclAction::Deny
                } else {
                    AclAction::Permit
                },
                prefix,
                min_prefix_len: min_len,
                max_prefix_len: max_len,
            });
            let stmt = state.ensure_route_policy_stmt(&pol_name, 10);
            stmt.action = RoutePolicyAction::Permit;
            if !stmt.match_prefix_lists.contains(&prefix_list_name) {
                stmt.match_prefix_lists.push(prefix_list_name);
            }
        }
        ["accept-all-ipv4", ..] => {
            state.ensure_route_policy_stmt(&pol_name, 1000).action = RoutePolicyAction::Permit;
        }
        ["restrict-all-ipv4", ..] => {
            state.ensure_route_policy_stmt(&pol_name, 1000).action = RoutePolicyAction::Deny;
        }
        _ => {}
    }
}

fn parse_checkpoint_gaia_cli(input: &str) -> NeutralConfig {
    let mut state = GaiaParseState::default();

    for raw in input.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("set ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        match toks[0] {
            "hostname" if toks.len() >= 2 => {
                state.neutral.system.hostname = Some(toks[1].to_string());
            }
            "as" if toks.len() >= 2 => {
                if let Ok(asn) = toks[1].parse::<u32>() {
                    state.ensure_bgp().local_as = asn;
                }
            }
            "router-id" if toks.len() >= 2 => {
                if let Ok(rid) = toks[1].parse::<Ipv4Addr>() {
                    state.global_router_id = Some(rid);
                }
            }
            "interface" => parse_gaia_interface(&mut state, &toks),
            "static-route" => parse_gaia_static_route(&mut state, &toks),
            "bgp" => parse_gaia_bgp(&mut state, &toks),
            "ospf" => parse_gaia_ospf(&mut state, &toks),
            "route-redistribution" => parse_gaia_route_redistribution(&mut state, &toks),
            "routemap" => parse_gaia_routemap(&mut state, &toks),
            "inbound-route-filter" => parse_gaia_inbound_route_filter(&mut state, &toks),
            _ => {}
        }
    }

    state.finalize()
}

#[allow(clippy::cognitive_complexity)]
fn parse_checkpoint_management_json(root: &serde_json::Value) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut obj_prefixes: BTreeMap<String, Ipv4Prefix> = BTreeMap::new();

    if let Some(name) = root.get("name").and_then(serde_json::Value::as_str) {
        model.system.hostname = Some(name.to_string());
    }

    // Index host and network objects by UID or name.
    if let Some(objects) = root.get("objects").and_then(serde_json::Value::as_array) {
        for obj in objects {
            let name = obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let uid = obj
                .get("uid")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(name);
            let pfx =
                if let Some(ip_str) = obj.get("ipv4-address").and_then(serde_json::Value::as_str) {
                    ip_str
                        .parse::<Ipv4Addr>()
                        .ok()
                        .and_then(|ip| Ipv4Prefix::new(ip, 32).ok())
                } else if let (Some(sub), Some(plen)) = (
                    obj.get("subnet4").and_then(serde_json::Value::as_str),
                    obj.get("mask-length4").and_then(serde_json::Value::as_u64),
                ) {
                    sub.parse::<Ipv4Addr>().ok().and_then(|ip| {
                        u8::try_from(plen)
                            .ok()
                            .and_then(|l| Ipv4Prefix::new(ip, l).ok())
                    })
                } else {
                    None
                };
            if let Some(prefix) = pfx {
                if !uid.is_empty() {
                    obj_prefixes.insert(uid.to_string(), prefix);
                }
                if !name.is_empty() {
                    obj_prefixes.insert(name.to_string(), prefix);
                    std::sync::Arc::make_mut(
                        model
                            .security_mut()
                            .network_object_groups
                            .entry(name.to_string())
                            .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(name))),
                    )
                    .prefixes
                    .push(prefix);
                }
            }
        }
    }

    // Lower access rules into ZonePolicyRule entries.
    if let Some(rules) = root
        .get("access-rules")
        .and_then(serde_json::Value::as_array)
    {
        for (idx, rule) in rules.iter().enumerate() {
            let name = rule
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| format!("cp-rule-{}", idx + 1), ToOwned::to_owned);
            let act_str = rule
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("drop");
            let action = if act_str.eq_ignore_ascii_case("accept") {
                AclAction::Permit
            } else {
                AclAction::Deny
            };
            let mut zp = ZonePolicyRule::new(name, action);
            if let Some(srcs) = rule.get("source").and_then(serde_json::Value::as_array) {
                for s in srcs.iter().filter_map(serde_json::Value::as_str) {
                    if let Some(&pfx) = obj_prefixes.get(s) {
                        zp.src_prefixes.push(IpPrefix::V4(pfx));
                    }
                }
            }
            if let Some(dsts) = rule
                .get("destination")
                .and_then(serde_json::Value::as_array)
            {
                for d in dsts.iter().filter_map(serde_json::Value::as_str) {
                    if let Some(&pfx) = obj_prefixes.get(d) {
                        zp.dst_prefixes.push(IpPrefix::V4(pfx));
                    }
                }
            }
            model
                .security_mut()
                .zone_policies
                .push(std::sync::Arc::new(zp));
        }
    }

    model
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_checkpoint_gaia_and_management_json() {
        let gaia = concat!(
            "set hostname cp-gw-01\n",
            "set interface eth0 ipv4-address 192.0.2.1 mask-length 24\n",
            "set static-route 0.0.0.0/0 nexthop gateway address 192.0.2.254 on\n",
        );
        let m1 = parse_checkpoint_config(gaia);
        assert_eq!(m1.system.hostname.as_deref(), Some("cp-gw-01"));
        assert!(m1.interfaces.contains_key("eth0"));
        assert_eq!(m1.routing.static_routes.len(), 1);

        let mgmt = r#"{
            "name": "cp-gw-01",
            "objects": [
                { "uid": "u1", "name": "CORP", "subnet4": "192.0.2.0", "mask-length4": 24 },
                { "uid": "u2", "name": "APP", "ipv4-address": "198.51.100.10" }
            ],
            "access-rules": [
                { "name": "allow-app", "source": ["u1"], "destination": ["u2"], "action": "accept" }
            ]
        }"#;
        let m2 = parse_checkpoint_config(mgmt);
        assert_eq!(
            m2.security
                .as_ref()
                .map_or(0, |s| s.network_object_groups.len()),
            2
        );
        assert_eq!(m2.zone_policies().len(), 1);
        assert_eq!(m2.zone_policies()[0].action, AclAction::Permit);
        assert_eq!(m2.zone_policies()[0].src_prefixes.len(), 1);
        assert_eq!(m2.zone_policies()[0].dst_prefixes.len(), 1);
    }
}
