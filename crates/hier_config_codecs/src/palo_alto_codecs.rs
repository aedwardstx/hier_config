//! Palo Alto Networks PAN-OS / Panorama / Strata Cloud Manager (SCM) codec.
//!
//! Parses three widely used Palo Alto formats into [`NeutralConfig`]:
//!
//! 1. **Flat `set` CLI format** (`set deviceconfig system hostname ...`,
//!    `set network interface ethernet ...`, `set vsys vsys1 zone ...`,
//!    `set vsys vsys1 rulebase security rules ...`, `set vsys vsys1 rulebase nat rules ...`).
//! 2. **Nested curly-brace format** (`config { devices { ... } }`, including
//!    PAN-OS 9+ `uuid` rule headers and `show config merged` / `pushed-shared-policy`
//!    outputs), flattened into canonical `set`-equivalent paths.
//! 3. **Strata Cloud Manager (SCM) Terraform Plan JSON** (`planned_values` /
//!    `scm_security_rule`, `scm_address_object`, `scm_nat_rule`), enabling
//!    rate-limit-free pre-apply CI verification.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::evpn::TunnelConfig;
use hier_config_ir::firewall::{ApplicationGroup, SecurityZone, ZonePolicyRule};
use hier_config_ir::nfv_sdwan::TransparentBridgeChain;
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule, NetworkObjectGroup};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::routing::{
    BgpNeighbor, BgpPeerGroup, BgpProcess, OspfArea, OspfNetwork, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVrf, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, SwitchportMode,
};
use hier_config_ir::secret::SecretValue;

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
    if let Some(hostname) = &model.system.hostname {
        lines.push(format!("set deviceconfig system hostname {hostname}"));
    }
    emit_panos_interfaces_and_zones(model, &mut lines);
    emit_panos_routes_and_apps(model, &mut lines);
    emit_panos_policies(model, &mut lines);
    lines.join("\n")
}

fn emit_panos_interfaces_and_zones(model: &NeutralConfig, lines: &mut Vec<String>) {
    for iface in model.interfaces.values() {
        let is_ae = iface.name.starts_with("ae");
        let is_tunnel = iface.name.starts_with("tunnel.");
        if let Some(bundle) = &iface.bundle_id
            && !is_tunnel
        {
            lines.push(format!(
                "set network interface ethernet {} aggregate-group {bundle}",
                iface.name
            ));
        }
        for pfx in iface.ipv4_addresses() {
            if is_ae {
                lines.push(format!(
                    "set network interface aggregate-ethernet {} layer3 ip {pfx}",
                    iface.name
                ));
            } else if is_tunnel {
                lines.push(format!(
                    "set network interface tunnel units {} ip {pfx}",
                    iface.name
                ));
            } else {
                lines.push(format!(
                    "set network interface ethernet {} layer3 ip {pfx}",
                    iface.name
                ));
            }
        }
    }
    for vw in model
        .switching
        .as_deref()
        .into_iter()
        .flat_map(|s| &s.transparent_bridges)
    {
        lines.push(format!(
            "set network virtual-wire {} interface1 {}",
            vw.name, vw.ingress_iface
        ));
        lines.push(format!(
            "set network virtual-wire {} interface2 {}",
            vw.name, vw.egress_iface
        ));
    }
    for zone in model
        .security_zones()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        for iface in &zone.interfaces {
            lines.push(format!(
                "set vsys vsys1 zone {} network layer3 {iface}",
                zone.name
            ));
        }
    }
}

fn emit_panos_routes_and_apps(model: &NeutralConfig, lines: &mut Vec<String>) {
    for route in &model.routing.static_routes {
        if let IpPrefix::V4(v4) = route.prefix {
            let rname = format!(
                "r_{}_{}",
                v4.addr().to_string().replace('.', "_"),
                v4.prefix_len()
            );
            let vr = if route.vrf.is_empty() {
                DEFAULT_VRF
            } else {
                route.vrf.as_str()
            };
            lines.push(format!(
                "set network virtual-router {vr} routing-table ip static-route {rname} destination {v4}"
            ));
            match &route.next_hop {
                StaticRouteNextHop::Ip { address } => {
                    lines.push(format!(
                        "set network virtual-router {vr} routing-table ip static-route {rname} nexthop ip-address {address}"
                    ));
                }
                StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                    lines.push(format!(
                        "set network virtual-router {vr} routing-table ip static-route {rname} nexthop ip-address {address}"
                    ));
                    lines.push(format!(
                        "set network virtual-router {vr} routing-table ip static-route {rname} interface {interface}"
                    ));
                }
                StaticRouteNextHop::Interface { interface } => {
                    lines.push(format!(
                        "set network virtual-router {vr} routing-table ip static-route {rname} interface {interface}"
                    ));
                }
                StaticRouteNextHop::Discard => {
                    lines.push(format!(
                        "set network virtual-router {vr} routing-table ip static-route {rname} nexthop discard"
                    ));
                }
                StaticRouteNextHop::NextVrf { .. } => {}
            }
            if let Some(metric) = route.admin_distance {
                lines.push(format!(
                    "set network virtual-router {vr} routing-table ip static-route {rname} metric {metric}"
                ));
            }
        }
    }
    for group in model
        .security
        .as_deref()
        .into_iter()
        .flat_map(|s| s.application_groups.values())
    {
        if !group.members.is_empty() {
            lines.push(format!(
                "set vsys vsys1 application-group {} members [ {} ]",
                group.name,
                group.members.join(" ")
            ));
        }
    }
}

fn emit_panos_policies(model: &NeutralConfig, lines: &mut Vec<String>) {
    for rule in model.zone_policies() {
        let base = format!("set vsys vsys1 rulebase security rules {}", rule.name);
        if !rule.src_zones.is_empty() {
            let zs: Vec<&str> = rule.src_zones.iter().collect();
            lines.push(format!("{base} from [ {} ]", zs.join(" ")));
        }
        if !rule.dst_zones.is_empty() {
            let zs: Vec<&str> = rule.dst_zones.iter().collect();
            lines.push(format!("{base} to [ {} ]", zs.join(" ")));
        }
        if !rule.src_prefixes.is_empty() {
            let srcs: Vec<String> = rule.src_prefixes.iter().map(ToString::to_string).collect();
            lines.push(format!("{base} source [ {} ]", srcs.join(" ")));
        }
        if !rule.dst_prefixes.is_empty() {
            let dsts: Vec<String> = rule.dst_prefixes.iter().map(ToString::to_string).collect();
            lines.push(format!("{base} destination [ {} ]", dsts.join(" ")));
        }
        if !rule.applications.is_empty() {
            let apps: Vec<&str> = rule.applications.iter().collect();
            lines.push(format!("{base} application [ {} ]", apps.join(" ")));
        }
        let act = match rule.action {
            AclAction::Permit => "allow",
            AclAction::Deny => "deny",
        };
        lines.push(format!("{base} action {act}"));
    }
    emit_panos_nat_and_bgp(model, lines);
}

fn emit_panos_nat_and_bgp(model: &NeutralConfig, lines: &mut Vec<String>) {
    emit_panos_nat_rules(model, lines);
    for proc in &model.routing.bgp_processes {
        emit_panos_bgp_process(proc, model, lines);
    }
}

fn emit_panos_nat_rules(model: &NeutralConfig, lines: &mut Vec<String>) {
    for nat in model.nat_rules() {
        let base = format!("set vsys vsys1 rulebase nat rules {}", nat.name);
        if let Some(src) = nat.match_prefix
            && nat.direction == NatDirection::Source
        {
            lines.push(format!("{base} source [ {src} ]"));
        }
        if let Some(dst) = nat.match_prefix
            && nat.direction == NatDirection::Destination
        {
            lines.push(format!("{base} destination [ {dst} ]"));
        }
        if let Some(tpfx) = nat.translated_prefix {
            match nat.direction {
                NatDirection::Source => {
                    lines.push(format!(
                        "{base} source-translation static-ip translated-address {}",
                        tpfx.addr()
                    ));
                }
                NatDirection::Destination => {
                    lines.push(format!(
                        "{base} destination-translation translated-address {}",
                        tpfx.addr()
                    ));
                    if let Some(tport) = nat.translated_port {
                        lines.push(format!(
                            "{base} destination-translation translated-port {tport}"
                        ));
                    }
                }
            }
        }
    }
}

fn emit_panos_bgp_process(proc: &BgpProcess, model: &NeutralConfig, lines: &mut Vec<String>) {
    let vr = if proc.vrf.is_empty() {
        DEFAULT_VRF
    } else {
        proc.vrf.as_str()
    };
    let base = if vr != DEFAULT_VRF
        && model.vrfs.contains_key(vr)
        && !model.routing.ospf_processes.is_empty()
    {
        format!("set network logical-router {vr} vrf {vr} bgp")
    } else {
        format!("set network virtual-router {vr} protocol bgp")
    };
    if proc.local_as != 0 {
        lines.push(format!("{base} local-as {}", proc.local_as));
    }
    if let Some(rid) = proc.router_id {
        lines.push(format!("{base} router-id {rid}"));
    }
    for net in &proc.networks {
        lines.push(format!("{base} redist-rules {net} enable yes"));
    }
    let mut emitted_policies = BTreeSet::new();
    for pg in proc.peer_groups.values() {
        for (dir, pol_opt) in [("import", &pg.import_policy), ("export", &pg.export_policy)] {
            if let Some(pol_name) = pol_opt
                && emitted_policies.insert((dir, pol_name.clone()))
                && let Some(pol) = model.policy.route_policies.get(pol_name)
            {
                emit_panos_bgp_policy_rules(&base, dir, pol, model, lines);
            }
        }
    }
    for nbr in proc.neighbors.values() {
        let pg = nbr.peer_group.as_deref().unwrap_or("default-pg");
        let peer_name = format!("peer_{}", nbr.peer_ip.to_string().replace(['.', ':'], "_"));
        lines.push(format!(
            "{base} peer-group {pg} peer {peer_name} peer-address ip {}",
            nbr.peer_ip
        ));
        if let Some(ras) = nbr.remote_as {
            lines.push(format!(
                "{base} peer-group {pg} peer {peer_name} peer-as {ras}"
            ));
        }
    }
}

fn emit_panos_bgp_policy_rules(
    bgp_base: &str,
    direction: &str,
    pol: &RoutePolicy,
    model: &NeutralConfig,
    lines: &mut Vec<String>,
) {
    for (idx, stmt) in pol.statements.iter().enumerate() {
        let rname = stmt
            .name
            .clone()
            .unwrap_or_else(|| format!("rule_{}", idx + 1));
        let rbase = format!("{bgp_base} policy {direction} rules {rname}");
        lines.push(format!("{rbase} enable yes"));
        for pl_name in &stmt.match_prefix_lists {
            if let Some(pl) = model.policy.prefix_lists.get(pl_name) {
                for entry in &pl.entries {
                    let exact = if entry.min_prefix_len.is_none() && entry.max_prefix_len.is_none()
                    {
                        "yes"
                    } else {
                        "no"
                    };
                    lines.push(format!(
                        "{rbase} match address-prefix {} exact {exact}",
                        entry.prefix
                    ));
                }
            }
        }
        let act = match stmt.action {
            RoutePolicyAction::Permit => "allow",
            RoutePolicyAction::Deny => "deny",
        };
        if let Some(lp) = stmt.set_local_preference
            && stmt.action == RoutePolicyAction::Permit
        {
            lines.push(format!("{rbase} action {act} update local-preference {lp}"));
        } else {
            lines.push(format!("{rbase} action {act}"));
        }
    }
}

fn looks_nested_braces(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('!') && !t.starts_with('#') && (t.ends_with('{') || t == "}")
    })
}

/// Strips a trailing PAN-OS 9+ `uuid <token>` clause from a brace-block header
/// (e.g. `allow-web uuid 12345678-1234-...` -> `allow-web`).
fn strip_trailing_uuid(header: &str) -> String {
    let tokens = tokenize_panos_line(header);
    if tokens.len() >= 3 && tokens[tokens.len() - 2].eq_ignore_ascii_case("uuid") {
        return tokens[..tokens.len() - 2]
            .iter()
            .map(|t| format_token_for_flat_line(t))
            .collect::<Vec<_>>()
            .join(" ");
    }
    header.to_string()
}

fn format_token_for_flat_line(tok: &str) -> String {
    if tok.contains(char::is_whitespace) {
        format!("\"{tok}\"")
    } else {
        tok.to_string()
    }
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
            let header = strip_trailing_uuid(prefix.trim());
            if !header.is_empty() {
                stack.push(header);
            }
            continue;
        }
        // Handle single-line empty block `foo { }`
        if let Some((prefix, rest)) = line.split_once('{')
            && rest.trim().trim_end_matches(';').trim() == "}"
        {
            let header = strip_trailing_uuid(prefix.trim());
            if !header.is_empty() {
                if stack.is_empty() {
                    out.push(header);
                } else {
                    out.push(format!("{} {header}", stack.join(" ")));
                }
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

/// Tokenizes a PAN-OS `set` / flattened line, preserving double-quoted strings
/// as single tokens and splitting `[` and `]` into standalone delimiter tokens
/// so adjacent lists like `[a b][c d]` or `from [trust] to [untrust]` parse cleanly.
fn tokenize_panos_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in line.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                if !in_quotes && !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            '[' | ']' if !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Parses one or more adjacent `[ ... ]` list values (or a single scalar token)
/// starting at `tokens[0]`, returning `(values, tokens_consumed)`.
fn parse_bracket_list_slice(tokens: &[String]) -> (Vec<String>, usize) {
    if tokens.is_empty() {
        return (Vec::new(), 0);
    }
    if tokens[0] != "[" {
        return (vec![tokens[0].clone()], 1);
    }
    let mut values = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() && tokens[idx] == "[" {
        idx += 1;
        while idx < tokens.len() && tokens[idx] != "]" {
            values.push(tokens[idx].clone());
            idx += 1;
        }
        if idx < tokens.len() && tokens[idx] == "]" {
            idx += 1;
        }
    }
    (values, idx)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RulebaseTier {
    Pre,
    Local,
    Post,
}

#[derive(Default)]
struct PendingRule {
    vsys: Option<String>,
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
struct OrderedMap<V> {
    order: Vec<String>,
    map: BTreeMap<String, V>,
}

impl<V: Default> OrderedMap<V> {
    fn entry_mut(&mut self, key: String) -> &mut V {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.map.entry(key).or_default()
    }

    fn into_ordered_vec(mut self) -> Vec<(String, V)> {
        let mut out = Vec::with_capacity(self.order.len());
        for key in self.order {
            if let Some(val) = self.map.remove(&key) {
                out.push((key, val));
            }
        }
        out
    }
}

#[derive(Default)]
struct PendingStaticRoute {
    vrf: String,
    destination: Option<Ipv4Prefix>,
    next_hop: Option<Ipv4Addr>,
    discard: bool,
    interface: Option<String>,
    metric: Option<u8>,
}

#[derive(Default)]
struct PendingNatRule {
    vsys: Option<String>,
    disabled: bool,
    src_zones: Vec<String>,
    dst_zones: Vec<String>,
    to_interface: Option<String>,
    src_addrs: Vec<String>,
    dst_addrs: Vec<String>,
    translated_src: Option<Ipv4Addr>,
    translated_src_ref: Option<String>,
    src_nat_kind: Option<NatKind>,
    src_nat_overload: bool,
    src_nat_interface: Option<String>,
    translated_dst: Option<Ipv4Addr>,
    translated_dst_ref: Option<String>,
    translated_dst_port: Option<u16>,
}

struct PendingRedistProfile {
    action_redist: bool,
    filter_types: BTreeSet<String>,
    destinations: Vec<Ipv4Prefix>,
    interfaces: Vec<String>,
}

impl Default for PendingRedistProfile {
    fn default() -> Self {
        Self {
            action_redist: true,
            filter_types: BTreeSet::new(),
            destinations: Vec::new(),
            interfaces: Vec::new(),
        }
    }
}

struct PendingBgpRedistRule {
    enabled: bool,
}

impl Default for PendingBgpRedistRule {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Default)]
struct PendingOspfVr {
    disabled: bool,
    router_id: Option<Ipv4Addr>,
    areas: BTreeMap<u32, OspfArea>,
    interface_areas: BTreeMap<String, u32>,
    passive_interfaces: BTreeSet<String>,
    interface_costs: BTreeMap<String, u32>,
    networks: Vec<OspfNetwork>,
    redistribute_connected: bool,
    redistribute_static: bool,
}

#[derive(Default)]
struct PendingIkeGateway {
    local_interface: Option<String>,
    local_ip: Option<IpAddr>,
    peer_ip: Option<IpAddr>,
    psk: Option<String>,
    ike_profile: Option<String>,
}

#[derive(Default)]
struct PendingIpsecTunnel {
    tunnel_interface: Option<String>,
    ike_gateway: Option<String>,
    ipsec_profile: Option<String>,
}

#[derive(Default)]
struct PendingVirtualWire {
    interface1: Option<String>,
    interface2: Option<String>,
    tag_allowed: BTreeSet<u16>,
}

struct PendingBgpRule {
    enabled: bool,
    action: RoutePolicyAction,
    used_by: Vec<String>,
    match_prefixes: Vec<(Ipv4Prefix, bool)>,
    set_local_pref: Option<u32>,
    set_med: Option<u32>,
    set_next_hop: Option<IpAddr>,
    set_as_path_prepend: Vec<u32>,
    set_communities: Vec<String>,
    add_communities: Vec<String>,
}

impl Default for PendingBgpRule {
    fn default() -> Self {
        Self {
            enabled: true,
            action: RoutePolicyAction::Permit,
            used_by: Vec::new(),
            match_prefixes: Vec::new(),
            set_local_pref: None,
            set_med: None,
            set_next_hop: None,
            set_as_path_prepend: Vec::new(),
            set_communities: Vec::new(),
            add_communities: Vec::new(),
        }
    }
}

#[derive(Default)]
struct PendingBgpPeer {
    peer_ip: Option<IpAddr>,
    remote_as: Option<u32>,
    peer_group: String,
}

#[derive(Default)]
struct PendingBgpVr {
    disabled: bool,
    local_as: Option<u32>,
    router_id: Option<Ipv4Addr>,
    deterministic_med: bool,
    always_compare_med: bool,
    default_local_pref: Option<u32>,
    peer_groups: BTreeSet<String>,
    peer_group_remove_private_as: BTreeMap<String, bool>,
    peers: BTreeMap<String, PendingBgpPeer>,
    import_rules: OrderedMap<PendingBgpRule>,
    export_rules: OrderedMap<PendingBgpRule>,
    redist_rules: OrderedMap<PendingBgpRedistRule>,
    are_redist_profiles: BTreeMap<String, String>,
}

#[derive(Default)]
struct ScopedAddressBook {
    shared_addrs: BTreeMap<String, IpPrefix>,
    vsys_addrs: BTreeMap<String, BTreeMap<String, IpPrefix>>,
    shared_groups: BTreeMap<String, Vec<String>>,
    vsys_groups: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

fn parse_ip_host_or_cidr(raw: &str) -> Option<IpPrefix> {
    if let Some(v4) = parse_host_or_cidr(raw) {
        return Some(IpPrefix::V4(v4));
    }
    let trimmed = raw.trim().trim_matches('"');
    if let Ok(v6_pfx) = trimmed.parse::<hier_config_ir::Ipv6Prefix>() {
        return Some(IpPrefix::V6(v6_pfx));
    }
    if let Ok(v6_ip) = trimmed.parse::<std::net::Ipv6Addr>() {
        return hier_config_ir::Ipv6Prefix::new(v6_ip, 128)
            .ok()
            .map(IpPrefix::V6);
    }
    None
}

impl ScopedAddressBook {
    fn insert_address(&mut self, vsys: Option<&str>, name: String, pfx: IpPrefix) {
        if let Some(v) = vsys {
            self.vsys_addrs
                .entry(v.to_string())
                .or_default()
                .insert(name, pfx);
        } else {
            self.shared_addrs.insert(name, pfx);
        }
    }

    fn insert_group_members(&mut self, vsys: Option<&str>, name: String, members: Vec<String>) {
        let target = if let Some(v) = vsys {
            self.vsys_groups
                .entry(v.to_string())
                .or_default()
                .entry(name)
                .or_default()
        } else {
            self.shared_groups.entry(name).or_default()
        };
        for m in members {
            if !target.contains(&m) {
                target.push(m);
            }
        }
    }

    fn resolve_single_ip(
        &self,
        vsys: Option<&str>,
        name: &str,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<IpPrefix>,
    ) {
        if name.eq_ignore_ascii_case("any") || !visited.insert(name.to_string()) {
            return;
        }
        // 1. Check vsys-local address object first (overrides shared).
        if let Some(v) = vsys
            && let Some(local_map) = self.vsys_addrs.get(v)
            && let Some(&pfx) = local_map.get(name)
        {
            if !out.contains(&pfx) {
                out.push(pfx);
            }
            return;
        }
        // 2. Check vsys-local address-group (may reference both vsys-local and shared objects).
        if let Some(v) = vsys
            && let Some(local_grps) = self.vsys_groups.get(v)
            && let Some(members) = local_grps.get(name)
        {
            for member in members {
                self.resolve_single_ip(vsys, member, visited, out);
            }
            return;
        }
        // 3. Fall back to shared / Panorama-inherited address object.
        if let Some(&pfx) = self.shared_addrs.get(name) {
            if !out.contains(&pfx) {
                out.push(pfx);
            }
            return;
        }
        // 4. Fall back to shared / Panorama-inherited address-group.
        if let Some(members) = self.shared_groups.get(name) {
            for member in members {
                self.resolve_single_ip(vsys, member, visited, out);
            }
            return;
        }
        // 5. Inline IPv4 / IPv6 literal.
        if let Some(pfx) = parse_ip_host_or_cidr(name)
            && !out.contains(&pfx)
        {
            out.push(pfx);
        }
    }

    fn resolve_ip_refs(&self, vsys: Option<&str>, refs: &[String]) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        for r in refs {
            let mut visited = BTreeSet::new();
            self.resolve_single_ip(vsys, r, &mut visited, &mut out);
        }
        out
    }

    fn resolve_refs(&self, vsys: Option<&str>, refs: &[String]) -> Vec<Ipv4Prefix> {
        self.resolve_ip_refs(vsys, refs)
            .into_iter()
            .filter_map(|p| match p {
                IpPrefix::V4(v4) => Some(v4),
                IpPrefix::V6(_) => None,
            })
            .collect()
    }

    fn populate_model_groups(&self, model: &mut NeutralConfig) {
        for (name, &pfx) in &self.shared_addrs {
            insert_model_net_group(model, name, &[pfx]);
        }
        for local_map in self.vsys_addrs.values() {
            for (name, &pfx) in local_map {
                insert_model_net_group(model, name, &[pfx]);
            }
        }
        for name in self.shared_groups.keys() {
            let prefixes = self.resolve_ip_refs(None, std::slice::from_ref(name));
            insert_model_net_group(model, name, &prefixes);
        }
        for (vsys, local_grps) in &self.vsys_groups {
            for name in local_grps.keys() {
                let prefixes = self.resolve_ip_refs(Some(vsys), std::slice::from_ref(name));
                insert_model_net_group(model, name, &prefixes);
            }
        }
    }
}

fn insert_model_net_group(model: &mut NeutralConfig, name: &str, prefixes: &[IpPrefix]) {
    let grp = Arc::make_mut(
        model
            .security_mut()
            .network_object_groups
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(NetworkObjectGroup::new(name))),
    );
    for &pfx in prefixes {
        match pfx {
            IpPrefix::V4(v4) => {
                if !grp.prefixes.contains(&v4) {
                    grp.prefixes.push(v4);
                }
            }
            IpPrefix::V6(v6) => {
                if !grp.ipv6_prefixes.contains(&v6) {
                    grp.ipv6_prefixes.push(v6);
                }
            }
        }
    }
}

fn extract_vsys(tokens: &[String]) -> Option<String> {
    if let Some(pos) = tokens.iter().position(|t| t == "vsys")
        && pos + 1 < tokens.len()
    {
        return Some(tokens[pos + 1].clone());
    }
    None
}

fn extract_router_vrf(tokens: &[String]) -> String {
    if let Some(lr_pos) = tokens.iter().position(|t| t == "logical-router")
        && lr_pos + 1 < tokens.len()
    {
        let after_lr = &tokens[lr_pos + 2..];
        if let Some(vrf_pos) = after_lr.iter().position(|t| t == "vrf")
            && vrf_pos + 1 < after_lr.len()
        {
            return after_lr[vrf_pos + 1].clone();
        }
        return tokens[lr_pos + 1].clone();
    }
    if let Some(pos) = tokens.iter().position(|t| t == "virtual-router")
        && pos + 1 < tokens.len()
    {
        return tokens[pos + 1].clone();
    }
    DEFAULT_VRF.to_string()
}

fn ensure_vrf(model: &mut NeutralConfig, vr: &str) {
    if vr != DEFAULT_VRF {
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Vrf, vr));
        model
            .vrfs
            .entry(vr.to_string())
            .or_insert_with(|| NeutralVrf {
                name: vr.to_string(),
                ..NeutralVrf::default()
            });
    }
}

fn find_router_protocol_rest<'a>(tokens: &'a [String], proto: &str) -> Option<&'a [String]> {
    if let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "protocol" && w[1] == proto)
    {
        return Some(&tokens[pos + 2..]);
    }
    let lr_pos = tokens.iter().position(|t| t == "logical-router")?;
    let after_lr = &tokens[lr_pos + 1..];
    if let Some(vrf_pos) = after_lr.iter().position(|t| t == "vrf")
        && vrf_pos + 2 < after_lr.len()
        && after_lr[vrf_pos + 2] == proto
    {
        return Some(&after_lr[vrf_pos + 3..]);
    }
    if after_lr.len() >= 2 && after_lr[1] == proto {
        return Some(&after_lr[2..]);
    }
    None
}

fn detect_rulebase_tier(tokens: &[String]) -> RulebaseTier {
    if tokens.iter().any(|t| t == "pre-rulebase") {
        RulebaseTier::Pre
    } else if tokens.iter().any(|t| t == "post-rulebase") {
        RulebaseTier::Post
    } else {
        RulebaseTier::Local
    }
}

struct PanosParseState {
    neutral: NeutralConfig,
    addr_book: ScopedAddressBook,
    pre_rules: OrderedMap<PendingRule>,
    local_rules: OrderedMap<PendingRule>,
    post_rules: OrderedMap<PendingRule>,
    static_routes: OrderedMap<PendingStaticRoute>,
    nat_rules: OrderedMap<PendingNatRule>,
    virtual_wires: OrderedMap<PendingVirtualWire>,
    bgp_vrs: BTreeMap<String, PendingBgpVr>,
    ospf_vrs: BTreeMap<String, PendingOspfVr>,
    redist_profiles: BTreeMap<(String, String), PendingRedistProfile>,
    ike_gateways: BTreeMap<String, PendingIkeGateway>,
    ipsec_tunnels: OrderedMap<PendingIpsecTunnel>,
}

impl PanosParseState {
    fn new() -> Self {
        Self {
            neutral: NeutralConfig::new(),
            addr_book: ScopedAddressBook::default(),
            pre_rules: OrderedMap::default(),
            local_rules: OrderedMap::default(),
            post_rules: OrderedMap::default(),
            static_routes: OrderedMap::default(),
            nat_rules: OrderedMap::default(),
            virtual_wires: OrderedMap::default(),
            bgp_vrs: BTreeMap::new(),
            ospf_vrs: BTreeMap::new(),
            redist_profiles: BTreeMap::new(),
            ike_gateways: BTreeMap::new(),
            ipsec_tunnels: OrderedMap::default(),
        }
    }
}

fn parse_flat_set_lines(lines: &[String]) -> NeutralConfig {
    let mut state = PanosParseState::new();

    for raw in lines {
        let line = raw.strip_prefix("set ").unwrap_or(raw.as_str()).trim();
        let tokens = tokenize_panos_line(line);
        if tokens.is_empty() {
            continue;
        }
        process_panos_tokens(&tokens, &mut state);
    }

    finalize_panos_model(state)
}

fn process_panos_tokens(tokens: &[String], state: &mut PanosParseState) {
    let vsys = extract_vsys(tokens);

    if handle_hostname(tokens, &mut state.neutral)
        || handle_application_group(tokens, &mut state.neutral)
        || handle_address_group(tokens, vsys.as_deref(), &mut state.addr_book)
        || handle_address_object(tokens, vsys.as_deref(), &mut state.addr_book)
    {
        return;
    }
    if handle_virtual_wire(tokens, &mut state.virtual_wires)
        || handle_router_vrf_interface(tokens, &mut state.neutral)
        || handle_ike_and_ipsec(tokens, &mut state.ike_gateways, &mut state.ipsec_tunnels)
        || handle_interface(tokens, &mut state.neutral)
    {
        return;
    }
    if handle_zone(tokens, &mut state.neutral)
        || handle_static_route(tokens, &mut state.static_routes, &mut state.neutral)
        || handle_redist_profile(tokens, &mut state.redist_profiles)
        || handle_ospf(tokens, &mut state.ospf_vrs)
    {
        return;
    }
    if handle_bgp(tokens, &mut state.bgp_vrs)
        || handle_security_rule(tokens, vsys.as_deref(), state)
    {
        return;
    }
    handle_nat_rule(tokens, vsys.as_deref(), &mut state.nat_rules);
}

fn handle_hostname(tokens: &[String], model: &mut NeutralConfig) -> bool {
    if let Some(pos) = tokens.iter().position(|t| t == "hostname")
        && pos + 1 < tokens.len()
    {
        model.system.hostname = Some(tokens[pos + 1].clone());
        return true;
    }
    false
}

fn handle_application_group(tokens: &[String], model: &mut NeutralConfig) -> bool {
    if let Some(pos) = tokens.iter().position(|t| t == "application-group")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "members"
    {
        let gname = tokens[pos + 1].clone();
        let (members, _) = parse_bracket_list_slice(&tokens[pos + 3..]);
        let grp = model
            .security_mut()
            .application_groups
            .entry(gname.clone())
            .or_insert_with(|| ApplicationGroup::new(gname));
        for member in members {
            if !grp.members.contains(&member) {
                grp.members.push(member);
            }
        }
        return true;
    }
    false
}

fn handle_address_group(
    tokens: &[String],
    vsys: Option<&str>,
    addr_book: &mut ScopedAddressBook,
) -> bool {
    if let Some(pos) = tokens.iter().position(|t| t == "address-group")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "static"
    {
        let gname = tokens[pos + 1].clone();
        let (members, _) = parse_bracket_list_slice(&tokens[pos + 3..]);
        addr_book.insert_group_members(vsys, gname, members);
        return true;
    }
    false
}

fn handle_address_object(
    tokens: &[String],
    vsys: Option<&str>,
    addr_book: &mut ScopedAddressBook,
) -> bool {
    if let Some(pos) = tokens.iter().position(|t| t == "address")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "ip-netmask"
    {
        let name = tokens[pos + 1].clone();
        if let Some(pfx) = parse_ip_host_or_cidr(&tokens[pos + 3]) {
            addr_book.insert_address(vsys, name, pfx);
        }
        return true;
    }
    false
}

fn handle_virtual_wire(
    tokens: &[String],
    virtual_wires: &mut OrderedMap<PendingVirtualWire>,
) -> bool {
    if tokens.iter().any(|t| t == "zone") {
        return false;
    }
    let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "network" && w[1] == "virtual-wire")
    else {
        return false;
    };
    if pos + 3 >= tokens.len() {
        return false;
    }
    let vw_name = tokens[pos + 2].clone();
    let entry = virtual_wires.entry_mut(vw_name);
    let mut i = pos + 3;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "interface1" if i + 1 < tokens.len() => {
                entry.interface1 = Some(tokens[i + 1].clone());
                i += 2;
            }
            "interface2" if i + 1 < tokens.len() => {
                entry.interface2 = Some(tokens[i + 1].clone());
                i += 2;
            }
            "tag-allowed" if i + 1 < tokens.len() => {
                let (specs, consumed) = parse_bracket_list_slice(&tokens[i + 1..]);
                for spec in specs {
                    parse_vlan_range_into(&spec, &mut entry.tag_allowed);
                }
                i += 1 + consumed.max(1);
            }
            _ => i += 1,
        }
    }
    true
}

fn parse_vlan_range_into(spec: &str, out: &mut BTreeSet<u16>) {
    for part in spec.split(',') {
        let trimmed = part.trim();
        if let Some((start_s, end_s)) = trimmed.split_once('-') {
            if let (Ok(s), Ok(e)) = (start_s.parse::<u16>(), end_s.parse::<u16>()) {
                for vid in s..=e.min(4094) {
                    if vid >= 1 {
                        out.insert(vid);
                    }
                }
            }
        } else if let Ok(vid) = trimmed.parse::<u16>()
            && (1..=4094).contains(&vid)
        {
            out.insert(vid);
        }
    }
}

fn handle_router_vrf_interface(tokens: &[String], model: &mut NeutralConfig) -> bool {
    let iface_kw_pos = if let Some(lr_pos) = tokens.iter().position(|t| t == "logical-router")
        && lr_pos + 2 < tokens.len()
    {
        if tokens.get(lr_pos + 2).map(String::as_str) == Some("vrf") && lr_pos + 4 < tokens.len() {
            lr_pos + 4
        } else {
            lr_pos + 2
        }
    } else if let Some(vr_pos) = tokens.iter().position(|t| t == "virtual-router")
        && vr_pos + 2 < tokens.len()
    {
        vr_pos + 2
    } else {
        return false;
    };

    if tokens.get(iface_kw_pos).map(String::as_str) != Some("interface")
        || iface_kw_pos + 1 >= tokens.len()
    {
        return false;
    }

    let vr = extract_router_vrf(tokens);
    ensure_vrf(model, &vr);
    let (ifaces, _) = parse_bracket_list_slice(&tokens[iface_kw_pos + 1..]);
    for ifname in ifaces {
        let iface = model
            .interfaces
            .entry(ifname.clone())
            .or_insert_with(|| NeutralInterface::new(ifname));
        if vr != DEFAULT_VRF {
            iface.l3_mut().vrf = Some(vr.clone());
        }
    }
    true
}

fn handle_ike_and_ipsec(
    tokens: &[String],
    ike_gateways: &mut BTreeMap<String, PendingIkeGateway>,
    ipsec_tunnels: &mut OrderedMap<PendingIpsecTunnel>,
) -> bool {
    if let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "ike" && w[1] == "gateway")
        && pos + 2 < tokens.len()
    {
        let gw_name = tokens[pos + 2].clone();
        let gw = ike_gateways.entry(gw_name).or_default();
        parse_ike_gateway_attrs(&tokens[pos + 3..], gw);
        return true;
    }
    if tokens
        .windows(2)
        .any(|w| w[0] == "ike" && w[1] == "crypto-profiles")
    {
        return true;
    }
    if let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "tunnel" && w[1] == "ipsec")
        && pos + 2 < tokens.len()
    {
        let tun_name = tokens[pos + 2].clone();
        let tun = ipsec_tunnels.entry_mut(tun_name);
        parse_ipsec_tunnel_attrs(&tokens[pos + 3..], tun);
        return true;
    }
    false
}

fn parse_ike_gateway_attrs(attrs: &[String], gw: &mut PendingIkeGateway) {
    let mut i = 0;
    while i < attrs.len() {
        match attrs[i].as_str() {
            "local-address" if i + 2 < attrs.len() => {
                if attrs[i + 1] == "interface" {
                    gw.local_interface = Some(attrs[i + 2].clone());
                    i += 3;
                } else if attrs[i + 1] == "ip" {
                    gw.local_ip = parse_host_or_cidr(&attrs[i + 2]).map(|p| IpAddr::V4(p.addr()));
                    i += 3;
                } else {
                    i += 1;
                }
            }
            "peer-address" if i + 2 < attrs.len() && attrs[i + 1] == "ip" => {
                gw.peer_ip = parse_host_or_cidr(&attrs[i + 2]).map(|p| IpAddr::V4(p.addr()));
                i += 3;
            }
            "pre-shared-key" if i + 2 < attrs.len() && attrs[i + 1] == "key" => {
                gw.psk = Some(attrs[i + 2].clone());
                i += 3;
            }
            "ike-crypto-profile" if i + 1 < attrs.len() => {
                gw.ike_profile = Some(attrs[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
}

fn parse_ipsec_tunnel_attrs(attrs: &[String], tun: &mut PendingIpsecTunnel) {
    let mut i = 0;
    while i < attrs.len() {
        match attrs[i].as_str() {
            "tunnel-interface" if i + 1 < attrs.len() => {
                tun.tunnel_interface = Some(attrs[i + 1].clone());
                i += 2;
            }
            "ike-gateway" if i + 1 < attrs.len() => {
                if attrs[i + 1] == "name" && i + 2 < attrs.len() {
                    tun.ike_gateway = Some(attrs[i + 2].clone());
                    i += 3;
                } else {
                    tun.ike_gateway = Some(attrs[i + 1].clone());
                    i += 2;
                }
            }
            "ipsec-crypto-profile" if i + 1 < attrs.len() => {
                tun.ipsec_profile = Some(attrs[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
}

fn handle_interface(tokens: &[String], model: &mut NeutralConfig) -> bool {
    let Some(if_pos) = tokens.iter().position(|t| t == "interface") else {
        return false;
    };
    let rest = &tokens[if_pos + 1..];
    if rest.len() < 2 {
        return false;
    }
    let (base_name, attrs) = match rest[0].as_str() {
        "ethernet" | "aggregate-ethernet" => (rest[1].clone(), &rest[2..]),
        "tunnel" | "loopback" if rest[1] == "units" && rest.len() >= 3 => {
            (rest[2].clone(), &rest[3..])
        }
        _ => return false,
    };

    // Subinterface `units <sub_name>` overrides the target interface name.
    let (iface_name, attr_slice) = if let Some(u_pos) = attrs.iter().position(|t| t == "units")
        && u_pos + 1 < attrs.len()
    {
        (attrs[u_pos + 1].clone(), &attrs[u_pos + 2..])
    } else {
        (base_name, attrs)
    };

    let mut aggregate_target: Option<String> = None;
    {
        let iface = model
            .interfaces
            .entry(iface_name.clone())
            .or_insert_with(|| NeutralInterface::new(iface_name));
        apply_panos_interface_attrs(attr_slice, iface, &mut aggregate_target);
    }
    if let Some(lag) = aggregate_target {
        model
            .interfaces
            .entry(lag.clone())
            .or_insert_with(|| NeutralInterface::new(lag));
    }
    true
}

fn apply_panos_interface_attrs(
    attr_slice: &[String],
    iface: &mut NeutralInterface,
    aggregate_target: &mut Option<String>,
) {
    if attr_slice
        .iter()
        .any(|t| t == "virtual-wire" || t == "layer2")
    {
        iface.l2_mut().mode = Some(SwitchportMode::Trunk);
    }
    let mut i = 0;
    while i < attr_slice.len() {
        match attr_slice[i].as_str() {
            "aggregate-group" if i + 1 < attr_slice.len() => {
                let lag = attr_slice[i + 1].clone();
                iface.set_bundle_id(lag.clone());
                *aggregate_target = Some(lag);
                i += 2;
            }
            "ip" if i + 1 < attr_slice.len() => {
                let (ips, consumed) = parse_bracket_list_slice(&attr_slice[i + 1..]);
                for raw_ip in ips {
                    if let Some(pfx) = parse_host_or_cidr(&raw_ip)
                        && !iface.ipv4_addresses().contains(&pfx)
                    {
                        iface.l3_mut().ipv4_addresses.push(pfx);
                    }
                }
                i += 1 + consumed.max(1);
            }
            "mtu" if i + 1 < attr_slice.len() => {
                if let Ok(mtu) = attr_slice[i + 1].parse::<u32>() {
                    iface.mtu = Some(mtu);
                }
                i += 2;
            }
            "comment" if i + 1 < attr_slice.len() => {
                iface.set_description(attr_slice[i + 1].clone());
                i += 2;
            }
            "link-state" if i + 1 < attr_slice.len() => {
                iface.enabled = !attr_slice[i + 1].eq_ignore_ascii_case("down");
                i += 2;
            }
            _ => i += 1,
        }
    }
}

fn handle_zone(tokens: &[String], model: &mut NeutralConfig) -> bool {
    if let Some(pos) = tokens.iter().position(|t| t == "zone")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "network"
    {
        let zname = tokens[pos + 1].clone();
        let zone = model
            .security_mut()
            .security_zones
            .entry(zname.clone())
            .or_insert_with(|| SecurityZone::new(zname));
        if pos + 4 < tokens.len() {
            let (iface_list, _) = parse_bracket_list_slice(&tokens[pos + 4..]);
            for ifname in iface_list {
                zone.interfaces.insert(ifname);
            }
        }
        return true;
    }
    false
}

fn handle_static_route(
    tokens: &[String],
    static_routes: &mut OrderedMap<PendingStaticRoute>,
    model: &mut NeutralConfig,
) -> bool {
    let Some(pos) = tokens.iter().position(|t| t == "static-route") else {
        return false;
    };
    if pos + 3 > tokens.len() {
        return false;
    }
    let vr = extract_router_vrf(tokens);
    ensure_vrf(model, &vr);
    let rname = format!("{vr}::{}", tokens[pos + 1]);
    let entry = static_routes.entry_mut(rname);
    if entry.vrf.is_empty() {
        entry.vrf = vr;
    }
    let mut i = pos + 2;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "destination" if i + 1 < tokens.len() => {
                entry.destination = parse_host_or_cidr(&tokens[i + 1]);
                i += 2;
            }
            "nexthop" if i + 2 < tokens.len() && tokens[i + 1] == "ip-address" => {
                entry.next_hop = parse_host_or_cidr(&tokens[i + 2]).map(Ipv4Prefix::addr);
                i += 3;
            }
            "nexthop" if i + 1 < tokens.len() && tokens[i + 1] == "discard" => {
                entry.discard = true;
                i += 2;
            }
            "interface" if i + 1 < tokens.len() => {
                entry.interface = Some(tokens[i + 1].clone());
                i += 2;
            }
            "admin-dist" | "metric" if i + 1 < tokens.len() => {
                entry.metric = tokens[i + 1].parse::<u8>().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    true
}

fn handle_redist_profile(
    tokens: &[String],
    redist_profiles: &mut BTreeMap<(String, String), PendingRedistProfile>,
) -> bool {
    let (prof_name, attrs) = if let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "redist-profile" && w[1] == "ipv4")
        && pos + 2 < tokens.len()
    {
        (tokens[pos + 2].clone(), &tokens[pos + 3..])
    } else if let Some(pos) = tokens.iter().position(|t| t == "redistribution-profile")
        && pos + 1 < tokens.len()
    {
        // Skip BGP-level `bgp redistribution-profile ipv4 unicast <proto> <prof>` (handled in handle_bgp).
        if tokens[..pos].iter().any(|t| t == "bgp") {
            return false;
        }
        if tokens[pos + 1] == "ipv4" && pos + 2 < tokens.len() {
            (tokens[pos + 2].clone(), &tokens[pos + 3..])
        } else {
            (tokens[pos + 1].clone(), &tokens[pos + 2..])
        }
    } else {
        return false;
    };

    let vr = extract_router_vrf(tokens);
    let prof = redist_profiles.entry((vr, prof_name)).or_default();
    let mut i = 0;
    while i < attrs.len() {
        match attrs[i].as_str() {
            "action" if i + 1 < attrs.len() => {
                prof.action_redist = !attrs[i + 1].eq_ignore_ascii_case("no-redist");
                i += 2;
            }
            "type" if i + 1 < attrs.len() => {
                let (vals, c) = parse_bracket_list_slice(&attrs[i + 1..]);
                for v in vals {
                    prof.filter_types.insert(v.to_ascii_lowercase());
                }
                i += 1 + c.max(1);
            }
            "destination" if i + 1 < attrs.len() => {
                let (vals, c) = parse_bracket_list_slice(&attrs[i + 1..]);
                for v in vals {
                    if let Some(pfx) = parse_host_or_cidr(&v)
                        && !prof.destinations.contains(&pfx)
                    {
                        prof.destinations.push(pfx);
                    }
                }
                i += 1 + c.max(1);
            }
            "interface" if i + 1 < attrs.len() => {
                let (vals, c) = parse_bracket_list_slice(&attrs[i + 1..]);
                for v in vals {
                    if !prof.interfaces.contains(&v) {
                        prof.interfaces.push(v);
                    }
                }
                i += 1 + c.max(1);
            }
            _ => i += 1,
        }
    }
    true
}

fn handle_ospf(tokens: &[String], ospf_vrs: &mut BTreeMap<String, PendingOspfVr>) -> bool {
    let Some(rest) = find_router_protocol_rest(tokens, "ospf") else {
        return false;
    };
    let vr = extract_router_vrf(tokens);
    let ospf = ospf_vrs.entry(vr).or_default();
    if rest.is_empty() {
        return true;
    }
    match rest[0].as_str() {
        "enable" if rest.len() >= 2 => {
            ospf.disabled = rest[1].eq_ignore_ascii_case("no");
        }
        "router-id" if rest.len() >= 2 => {
            ospf.router_id = rest[1].parse::<Ipv4Addr>().ok();
        }
        "area" if rest.len() >= 2 => {
            handle_ospf_area(&rest[1..], ospf);
        }
        "export-rules" if rest.len() >= 2 => {
            let r = rest[1].to_ascii_lowercase();
            if r.contains("static") {
                ospf.redistribute_static = true;
            }
            if r.contains("connect") {
                ospf.redistribute_connected = true;
            }
        }
        _ => {}
    }
    true
}

fn handle_ospf_area(rest: &[String], ospf: &mut PendingOspfVr) {
    let Some(area_id) = parse_ospf_area(&rest[0]) else {
        return;
    };
    let area = ospf.areas.entry(area_id).or_insert(OspfArea {
        id: area_id,
        stub: false,
        nssa: false,
    });
    let attrs = &rest[1..];
    if attrs.len() >= 2 && attrs[0] == "type" {
        if attrs[1].eq_ignore_ascii_case("stub") {
            area.stub = true;
        } else if attrs[1].eq_ignore_ascii_case("nssa") {
            area.nssa = true;
        }
    }
    if let Some(if_pos) = attrs.iter().position(|t| t == "interface")
        && if_pos + 1 < attrs.len()
    {
        let ifname = attrs[if_pos + 1].clone();
        ospf.interface_areas.insert(ifname.clone(), area_id);
        let if_attrs = &attrs[if_pos + 2..];
        let mut i = 0;
        while i < if_attrs.len() {
            match if_attrs[i].as_str() {
                "passive"
                    if i + 1 < if_attrs.len() && if_attrs[i + 1].eq_ignore_ascii_case("yes") =>
                {
                    ospf.passive_interfaces.insert(ifname.clone());
                    i += 2;
                }
                "metric" if i + 1 < if_attrs.len() => {
                    if let Ok(cost) = if_attrs[i + 1].parse::<u32>() {
                        ospf.interface_costs.insert(ifname.clone(), cost);
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
    }
    if let Some(r_pos) = attrs.iter().position(|t| t == "range" || t == "network")
        && r_pos + 1 < attrs.len()
        && let Some(pfx) = parse_host_or_cidr(&attrs[r_pos + 1])
    {
        let net = OspfNetwork {
            prefix: pfx,
            area: area_id,
        };
        if !ospf.networks.contains(&net) {
            ospf.networks.push(net);
        }
    }
}

fn handle_bgp(tokens: &[String], bgp_vrs: &mut BTreeMap<String, PendingBgpVr>) -> bool {
    let Some(rest) = find_router_protocol_rest(tokens, "bgp") else {
        return false;
    };
    let vr = extract_router_vrf(tokens);
    let bgp = bgp_vrs.entry(vr).or_default();
    if rest.is_empty() {
        return true;
    }
    match rest[0].as_str() {
        "enable" if rest.len() >= 2 => {
            bgp.disabled = rest[1].eq_ignore_ascii_case("no");
        }
        "local-as" if rest.len() >= 2 => {
            bgp.local_as = rest[1].parse::<u32>().ok();
        }
        "router-id" if rest.len() >= 2 => {
            bgp.router_id = rest[1].parse::<Ipv4Addr>().ok();
        }
        "peer-group" if rest.len() >= 2 => {
            handle_bgp_peer_group(&rest[1..], bgp);
        }
        "policy" if rest.len() >= 4 => {
            handle_bgp_policy(&rest[1..], bgp);
        }
        "routing-options" if rest.len() >= 2 => {
            handle_bgp_routing_options(&rest[1..], bgp);
        }
        "redist-rules" if rest.len() >= 2 => {
            handle_bgp_redist_rule(&rest[1..], bgp);
        }
        "redistribution-profile" if rest.len() >= 2 => {
            handle_bgp_are_redist_profile(&rest[1..], bgp);
        }
        _ => {}
    }
    true
}

fn handle_bgp_routing_options(rest: &[String], bgp: &mut PendingBgpVr) {
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "deterministic-med-comparison" if i + 1 < rest.len() => {
                bgp.deterministic_med = rest[i + 1].eq_ignore_ascii_case("yes");
                i += 2;
            }
            "always-compare-med" if i + 1 < rest.len() => {
                bgp.always_compare_med = rest[i + 1].eq_ignore_ascii_case("yes");
                i += 2;
            }
            "default-local-preference" if i + 1 < rest.len() => {
                bgp.default_local_pref = rest[i + 1].parse::<u32>().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
}

fn handle_bgp_redist_rule(rest: &[String], bgp: &mut PendingBgpVr) {
    let rule_name = rest[0].clone();
    let rule = bgp.redist_rules.entry_mut(rule_name);
    let attrs = &rest[1..];
    let mut i = 0;
    while i < attrs.len() {
        if attrs[i] == "enable" && i + 1 < attrs.len() {
            rule.enabled = !attrs[i + 1].eq_ignore_ascii_case("no");
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn handle_bgp_are_redist_profile(rest: &[String], bgp: &mut PendingBgpVr) {
    // e.g. `ipv4 unicast static <prof>` or `static <prof>`
    let mut i = 0;
    while i + 1 < rest.len() {
        let lower = rest[i].to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "static" | "connected" | "connect" | "ospf" | "rip"
        ) {
            bgp.are_redist_profiles.insert(lower, rest[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn handle_bgp_peer_group(rest: &[String], bgp: &mut PendingBgpVr) {
    let pg_name = rest[0].clone();
    bgp.peer_groups.insert(pg_name.clone());
    if let Some(eo_pos) = rest.iter().position(|t| t == "export-options") {
        let eo_tail = &rest[eo_pos + 1..];
        if eo_tail.len() >= 2 && eo_tail[0] == "remove-private-as" {
            bgp.peer_group_remove_private_as
                .insert(pg_name.clone(), !eo_tail[1].eq_ignore_ascii_case("no"));
        }
    }
    if let Some(peer_pos) = rest.iter().position(|t| t == "peer")
        && peer_pos + 2 < rest.len()
    {
        let peer_key = format!("{pg_name}::{}", rest[peer_pos + 1]);
        let peer = bgp.peers.entry(peer_key).or_insert_with(|| PendingBgpPeer {
            peer_group: pg_name,
            ..PendingBgpPeer::default()
        });
        let attrs = &rest[peer_pos + 2..];
        if attrs.len() >= 3 && attrs[0] == "peer-address" && attrs[1] == "ip" {
            peer.peer_ip = attrs[2].parse::<IpAddr>().ok();
        } else if attrs.len() >= 2 && attrs[0] == "peer-as" {
            peer.remote_as = attrs[1].parse::<u32>().ok();
        }
    }
}

fn handle_bgp_policy(rest: &[String], bgp: &mut PendingBgpVr) {
    // rest: [ "import"|"export", "rules", "<rule_name>", ... ]
    if rest.len() < 4 || rest[1] != "rules" {
        return;
    }
    let is_import = match rest[0].as_str() {
        "import" => true,
        "export" => false,
        _ => return,
    };
    let rule_name = rest[2].clone();
    let rule = if is_import {
        bgp.import_rules.entry_mut(rule_name)
    } else {
        bgp.export_rules.entry_mut(rule_name)
    };
    parse_bgp_rule_attrs(&rest[3..], rule);
}

fn parse_bgp_rule_attrs(attrs: &[String], rule: &mut PendingBgpRule) {
    let mut i = 0;
    while i < attrs.len() {
        let step = parse_bgp_rule_match_or_action(&attrs[i..], rule)
            .or_else(|| parse_bgp_rule_update_attr(&attrs[i..], rule))
            .unwrap_or(1);
        i += step;
    }
}

fn parse_bgp_rule_match_or_action(slice: &[String], rule: &mut PendingBgpRule) -> Option<usize> {
    match slice[0].as_str() {
        "enable" if slice.len() >= 2 => {
            rule.enabled = !slice[1].eq_ignore_ascii_case("no");
            Some(2)
        }
        "used-by" if slice.len() >= 2 => {
            let (vals, consumed) = parse_bracket_list_slice(&slice[1..]);
            for v in vals {
                if !rule.used_by.contains(&v) {
                    rule.used_by.push(v);
                }
            }
            Some(1 + consumed.max(1))
        }
        "match" if slice.len() >= 3 && slice[1] == "address-prefix" => {
            let (step, exact) = if slice.len() >= 5 && slice[3] == "exact" {
                (5, slice[4].eq_ignore_ascii_case("yes"))
            } else {
                (3, false)
            };
            if let Some(pfx) = parse_host_or_cidr(&slice[2])
                && !rule.match_prefixes.iter().any(|(p, _)| *p == pfx)
            {
                rule.match_prefixes.push((pfx, exact));
            }
            Some(step)
        }
        "action" if slice.len() >= 2 => {
            rule.action = if slice[1].eq_ignore_ascii_case("allow") {
                RoutePolicyAction::Permit
            } else {
                RoutePolicyAction::Deny
            };
            Some(2)
        }
        _ => None,
    }
}

fn parse_bgp_rule_update_attr(slice: &[String], rule: &mut PendingBgpRule) -> Option<usize> {
    match slice[0].as_str() {
        "local-preference" if slice.len() >= 2 => {
            rule.set_local_pref = slice[1].parse::<u32>().ok();
            Some(2)
        }
        "med" if slice.len() >= 2 => {
            rule.set_med = slice[1].parse::<u32>().ok();
            Some(2)
        }
        "nexthop" if slice.len() >= 2 => {
            rule.set_next_hop = slice[1].parse::<IpAddr>().ok();
            Some(2)
        }
        "prepend" if slice.len() >= 2 => {
            let (vals, consumed) = parse_bracket_list_slice(&slice[1..]);
            for v in vals {
                if let Ok(asn) = v.parse::<u32>() {
                    rule.set_as_path_prepend.push(asn);
                }
            }
            Some(1 + consumed.max(1))
        }
        "append" if slice.len() >= 2 => {
            let (vals, consumed) = parse_bracket_list_slice(&slice[1..]);
            rule.add_communities.extend(vals);
            Some(1 + consumed.max(1))
        }
        "overwrite" if slice.len() >= 2 => {
            let (vals, consumed) = parse_bracket_list_slice(&slice[1..]);
            rule.set_communities.extend(vals);
            Some(1 + consumed.max(1))
        }
        _ => None,
    }
}

fn handle_security_rule(
    tokens: &[String],
    vsys: Option<&str>,
    state: &mut PanosParseState,
) -> bool {
    let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "security" && w[1] == "rules")
    else {
        return false;
    };
    if pos + 3 >= tokens.len() {
        return false;
    }
    let rname = tokens[pos + 2].clone();
    let tier = detect_rulebase_tier(tokens);
    let rule = match tier {
        RulebaseTier::Pre => state.pre_rules.entry_mut(rname),
        RulebaseTier::Local => state.local_rules.entry_mut(rname),
        RulebaseTier::Post => state.post_rules.entry_mut(rname),
    };
    if rule.vsys.is_none() {
        rule.vsys = vsys.map(str::to_string);
    }

    let mut i = pos + 3;
    // Skip inline PAN-OS 9+ `uuid <val>` token if present on flat set lines.
    if i + 1 < tokens.len() && tokens[i].eq_ignore_ascii_case("uuid") {
        i += 2;
    }
    while i < tokens.len() {
        let field = tokens[i].as_str();
        let rest = &tokens[i + 1..];
        if rest.is_empty() {
            break;
        }
        match field {
            "from" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.src_zones.extend(vals);
                i += 1 + c.max(1);
            }
            "to" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.dst_zones.extend(vals);
                i += 1 + c.max(1);
            }
            "source" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.src_addrs.extend(vals);
                i += 1 + c.max(1);
            }
            "destination" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.dst_addrs.extend(vals);
                i += 1 + c.max(1);
            }
            "application" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.applications.extend(vals);
                i += 1 + c.max(1);
            }
            "service" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.services.extend(vals);
                i += 1 + c.max(1);
            }
            "action" => {
                let act = rest[0].to_ascii_lowercase();
                rule.action = Some(if act == "allow" {
                    AclAction::Permit
                } else {
                    AclAction::Deny
                });
                i += 2;
            }
            "disabled" => {
                rule.disabled = rest[0].eq_ignore_ascii_case("yes");
                i += 2;
            }
            _ => i += 1,
        }
    }
    true
}

fn handle_nat_rule(
    tokens: &[String],
    vsys: Option<&str>,
    nat_rules: &mut OrderedMap<PendingNatRule>,
) {
    let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "nat" && w[1] == "rules")
    else {
        return;
    };
    if pos + 3 >= tokens.len() {
        return;
    }
    let rname = tokens[pos + 2].clone();
    let nat = nat_rules.entry_mut(rname);
    if nat.vsys.is_none() {
        nat.vsys = vsys.map(str::to_string);
    }

    let mut i = pos + 3;
    if i + 1 < tokens.len() && tokens[i].eq_ignore_ascii_case("uuid") {
        i += 2;
    }
    while i < tokens.len() {
        let field = tokens[i].as_str();
        let rest = &tokens[i + 1..];
        if rest.is_empty() {
            break;
        }
        match field {
            "from" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                nat.src_zones.extend(vals);
                i += 1 + c.max(1);
            }
            "to" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                nat.dst_zones.extend(vals);
                i += 1 + c.max(1);
            }
            "source" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                nat.src_addrs.extend(vals);
                i += 1 + c.max(1);
            }
            "destination" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                nat.dst_addrs.extend(vals);
                i += 1 + c.max(1);
            }
            "to-interface" => {
                nat.to_interface = Some(rest[0].clone());
                i += 2;
            }
            "disabled" => {
                nat.disabled = rest[0].eq_ignore_ascii_case("yes");
                i += 2;
            }
            "source-translation" => {
                let consumed = parse_panos_src_translation(rest, nat);
                i += 1 + consumed.max(1);
            }
            "destination-translation" | "dynamic-destination-translation" => {
                let consumed = parse_panos_dst_translation(rest, nat);
                i += 1 + consumed.max(1);
            }
            _ => i += 1,
        }
    }
}

fn is_nat_rule_top_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "from"
            | "to"
            | "to-interface"
            | "source"
            | "destination"
            | "service"
            | "disabled"
            | "source-translation"
            | "destination-translation"
            | "dynamic-destination-translation"
    )
}

fn parse_panos_src_translation(rest: &[String], nat: &mut PendingNatRule) -> usize {
    let mut j = 0;
    while j < rest.len() {
        if is_nat_rule_top_keyword(rest[j].as_str()) {
            break;
        }
        match rest[j].as_str() {
            "dynamic-ip-and-port" => {
                nat.src_nat_kind = Some(NatKind::DynamicPool);
                nat.src_nat_overload = true;
                j += 1;
            }
            "dynamic-ip" => {
                nat.src_nat_kind = Some(NatKind::DynamicPool);
                nat.src_nat_overload = false;
                j += 1;
            }
            "static-ip" => {
                nat.src_nat_kind = Some(NatKind::Static);
                nat.src_nat_overload = false;
                j += 1;
            }
            "interface" if j + 1 < rest.len() => {
                nat.src_nat_interface = Some(rest[j + 1].clone());
                j += 2;
            }
            "translated-address" if j + 1 < rest.len() => {
                let (vals, c) = parse_bracket_list_slice(&rest[j + 1..]);
                if let Some(first) = vals.first() {
                    if let Some(pfx) = parse_host_or_cidr(first) {
                        nat.translated_src = Some(pfx.addr());
                    } else {
                        nat.translated_src_ref = Some(first.clone());
                    }
                }
                j += 1 + c.max(1);
            }
            "ip" if j + 1 < rest.len() => {
                if let Some(pfx) = parse_host_or_cidr(&rest[j + 1]) {
                    nat.translated_src = Some(pfx.addr());
                }
                j += 2;
            }
            other => {
                if nat.translated_src.is_none()
                    && let Some(pfx) = parse_host_or_cidr(other)
                {
                    nat.translated_src = Some(pfx.addr());
                }
                j += 1;
            }
        }
    }
    j
}

fn parse_panos_dst_translation(rest: &[String], nat: &mut PendingNatRule) -> usize {
    let mut j = 0;
    while j < rest.len() {
        if is_nat_rule_top_keyword(rest[j].as_str()) {
            break;
        }
        match rest[j].as_str() {
            "translated-address" if j + 1 < rest.len() => {
                if let Some(pfx) = parse_host_or_cidr(&rest[j + 1]) {
                    nat.translated_dst = Some(pfx.addr());
                } else {
                    nat.translated_dst_ref = Some(rest[j + 1].clone());
                }
                j += 2;
            }
            "translated-port" if j + 1 < rest.len() => {
                nat.translated_dst_port = rest[j + 1].parse::<u16>().ok();
                j += 2;
            }
            other => {
                if nat.translated_dst.is_none()
                    && let Some(pfx) = parse_host_or_cidr(other)
                {
                    nat.translated_dst = Some(pfx.addr());
                }
                j += 1;
            }
        }
    }
    j
}

fn finalize_panos_model(mut state: PanosParseState) -> NeutralConfig {
    state
        .neutral
        .security_mut()
        .firewall_sessions
        .pre_nat_zone_policy = true;
    state.addr_book.populate_model_groups(&mut state.neutral);
    finalize_panos_virtual_wires(state.virtual_wires, &mut state.neutral);
    finalize_panos_ipsec(&state.ike_gateways, state.ipsec_tunnels, &mut state.neutral);
    finalize_panos_static_routes(state.static_routes, &mut state.neutral);
    finalize_panos_ospf(state.ospf_vrs, &mut state.neutral);
    finalize_panos_bgp(state.bgp_vrs, &state.redist_profiles, &mut state.neutral);
    finalize_panos_security_rules(
        state.pre_rules,
        state.local_rules,
        state.post_rules,
        &state.addr_book,
        &mut state.neutral,
    );
    finalize_panos_nat_rules(state.nat_rules, &state.addr_book, &mut state.neutral);
    state.neutral
}

fn finalize_panos_ipsec(
    ike_gateways: &BTreeMap<String, PendingIkeGateway>,
    ipsec_tunnels: OrderedMap<PendingIpsecTunnel>,
    model: &mut NeutralConfig,
) {
    for (tun_name, tun) in ipsec_tunnels.into_ordered_vec() {
        let iface_name = tun.tunnel_interface.unwrap_or(tun_name);
        let gw = tun.ike_gateway.as_deref().and_then(|g| ike_gateways.get(g));
        let local_iface = gw.and_then(|g| g.local_interface.clone());
        let source_ip = gw.and_then(|g| g.local_ip).or_else(|| {
            local_iface
                .as_deref()
                .and_then(|li| model.interfaces.get(li))
                .and_then(|i| i.ipv4_addresses().first())
                .map(|p| IpAddr::V4(p.addr()))
        });
        let destination_ip = gw.and_then(|g| g.peer_ip);
        let ipsec_profile = tun
            .ipsec_profile
            .or_else(|| gw.and_then(|g| g.ike_profile.clone()));
        let pre_shared_key = gw
            .and_then(|g| g.psk.as_ref())
            .map(|s| SecretValue::from(s.as_str()));

        let iface = model
            .interfaces
            .entry(iface_name.clone())
            .or_insert_with(|| NeutralInterface::new(iface_name));
        if iface.bundle_id.is_none()
            && let Some(li) = local_iface
        {
            iface.set_bundle_id(li);
        }
        iface.tunnel = Some(Box::new(TunnelConfig {
            source_ip,
            destination_ip,
            tunnel_key: None,
            ipsec_profile,
            pre_shared_key,
        }));
    }
}

fn finalize_panos_ospf(ospf_vrs: BTreeMap<String, PendingOspfVr>, model: &mut NeutralConfig) {
    for (vr, pending) in ospf_vrs {
        if pending.disabled {
            continue;
        }
        ensure_vrf(model, &vr);
        let mut proc = OspfProcess::new(&vr);
        proc.vrf = vr;
        proc.router_id = pending.router_id;
        proc.areas = pending.areas;
        proc.interface_areas = pending.interface_areas;
        proc.passive_interfaces = pending.passive_interfaces;
        proc.interface_costs = pending.interface_costs;
        proc.networks = pending.networks;
        proc.redistribute_connected = pending.redistribute_connected;
        proc.redistribute_static = pending.redistribute_static;
        let has_content = proc.router_id.is_some()
            || !proc.areas.is_empty()
            || !proc.interface_areas.is_empty()
            || !proc.networks.is_empty();
        if has_content {
            model.routing.ospf_processes.push(proc);
        }
    }
}

fn finalize_panos_virtual_wires(
    virtual_wires: OrderedMap<PendingVirtualWire>,
    model: &mut NeutralConfig,
) {
    for (name, vw) in virtual_wires.into_ordered_vec() {
        if let (Some(i1), Some(i2)) = (vw.interface1, vw.interface2) {
            let mut chain = TransparentBridgeChain::new(name, i1, i2);
            if !vw.tag_allowed.is_empty() {
                chain = chain.with_vlan_filter(vw.tag_allowed);
            }
            model.switching_mut().transparent_bridges.push(chain);
        }
    }
}

fn finalize_panos_static_routes(
    static_routes: OrderedMap<PendingStaticRoute>,
    model: &mut NeutralConfig,
) {
    for (_, pending) in static_routes.into_ordered_vec() {
        let Some(dest) = pending.destination else {
            continue;
        };
        let next_hop = if pending.discard {
            StaticRouteNextHop::Discard
        } else {
            match (pending.next_hop, pending.interface) {
                (Some(ip), Some(iface)) => StaticRouteNextHop::InterfaceAndIp {
                    interface: iface,
                    address: IpAddr::V4(ip),
                },
                (Some(ip), None) => StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                },
                (None, Some(iface)) => StaticRouteNextHop::Interface { interface: iface },
                (None, None) => continue,
            }
        };
        model.routing.static_routes.push(StaticRoute {
            vrf: if pending.vrf.is_empty() {
                DEFAULT_VRF.to_string()
            } else {
                pending.vrf
            },
            prefix: IpPrefix::V4(dest),
            next_hop,
            admin_distance: pending.metric,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }
}

fn finalize_panos_security_rules(
    pre_rules: OrderedMap<PendingRule>,
    local_rules: OrderedMap<PendingRule>,
    post_rules: OrderedMap<PendingRule>,
    addr_book: &ScopedAddressBook,
    model: &mut NeutralConfig,
) {
    let all_rules = pre_rules
        .into_ordered_vec()
        .into_iter()
        .chain(local_rules.into_ordered_vec())
        .chain(post_rules.into_ordered_vec());

    for (name, pending) in all_rules {
        if pending.disabled {
            continue;
        }
        let vsys_ref = pending.vsys.as_deref();
        let mut policy = ZonePolicyRule::new(name, pending.action.unwrap_or(AclAction::Deny));
        policy.src_zones = pending.src_zones.into_iter().collect();
        policy.dst_zones = pending.dst_zones.into_iter().collect();
        policy.src_prefixes = addr_book.resolve_ip_refs(vsys_ref, &pending.src_addrs);
        policy.dst_prefixes = addr_book.resolve_ip_refs(vsys_ref, &pending.dst_addrs);
        policy.applications = pending.applications.into_iter().collect();
        for svc in &pending.services {
            apply_panos_service(svc, &mut policy);
        }
        model.security_mut().zone_policies.push(Arc::new(policy));
    }
}

fn finalize_panos_nat_rules(
    nat_rules: OrderedMap<PendingNatRule>,
    addr_book: &ScopedAddressBook,
    model: &mut NeutralConfig,
) {
    for (name, pending) in nat_rules.into_ordered_vec() {
        if pending.disabled {
            continue;
        }
        let vsys_ref = pending.vsys.as_deref();
        let src_prefix = addr_book
            .resolve_refs(vsys_ref, &pending.src_addrs)
            .into_iter()
            .next();
        let dst_prefix = addr_book
            .resolve_refs(vsys_ref, &pending.dst_addrs)
            .into_iter()
            .next();
        let resolved_t_src = pending
            .translated_src
            .and_then(|ip| Ipv4Prefix::new(ip, 32).ok())
            .or_else(|| {
                pending.translated_src_ref.as_ref().and_then(|r| {
                    addr_book
                        .resolve_refs(vsys_ref, std::slice::from_ref(r))
                        .into_iter()
                        .next()
                })
            });
        let has_src_nat = resolved_t_src.is_some()
            || pending.src_nat_interface.is_some()
            || pending.src_nat_kind.is_some();
        if has_src_nat {
            let iface = pending
                .src_nat_interface
                .or_else(|| pending.to_interface.clone())
                .or_else(|| {
                    pending
                        .dst_zones
                        .first()
                        .filter(|z| !z.eq_ignore_ascii_case("any"))
                        .cloned()
                });
            let kind = pending.src_nat_kind.unwrap_or(NatKind::DynamicPool);
            let overload = if pending.src_nat_kind.is_some() {
                pending.src_nat_overload
            } else {
                true
            };
            model.security_mut().nat_rules.push(NatRule {
                name: name.clone(),
                direction: NatDirection::Source,
                kind,
                match_acl: None,
                match_prefix: src_prefix.map(IpPrefix::V4),
                translated_prefix: resolved_t_src.map(IpPrefix::V4),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: iface,
                vrf: None,
                overload,
                match_route_map: None,
                reversible: false,
            });
        }
        let resolved_t_dst = pending
            .translated_dst
            .and_then(|ip| Ipv4Prefix::new(ip, 32).ok())
            .or_else(|| {
                pending.translated_dst_ref.as_ref().and_then(|r| {
                    addr_book
                        .resolve_refs(vsys_ref, std::slice::from_ref(r))
                        .into_iter()
                        .next()
                })
            });
        if let Some(t_pfx) = resolved_t_dst {
            model.security_mut().nat_rules.push(NatRule {
                name,
                direction: NatDirection::Destination,
                kind: NatKind::Static,
                match_acl: None,
                match_prefix: dst_prefix.map(IpPrefix::V4),
                translated_prefix: Some(IpPrefix::V4(t_pfx)),
                ip_protocol: None,
                match_port: None,
                translated_port: pending.translated_dst_port,
                pool_name: None,
                interface: pending
                    .src_zones
                    .first()
                    .filter(|z| !z.eq_ignore_ascii_case("any"))
                    .cloned(),
                vrf: None,
                overload: false,
                match_route_map: None,
                reversible: false,
            });
        }
    }
}

fn finalize_panos_bgp(
    bgp_vrs: BTreeMap<String, PendingBgpVr>,
    redist_profiles: &BTreeMap<(String, String), PendingRedistProfile>,
    model: &mut NeutralConfig,
) {
    for (vr, pending) in bgp_vrs {
        if pending.disabled {
            continue;
        }
        ensure_vrf(model, &vr);
        let mut proc = BgpProcess::new(pending.local_as.unwrap_or(0));
        proc.vrf.clone_from(&vr);
        proc.router_id = pending.router_id;
        proc.deterministic_med = pending.deterministic_med;
        proc.always_compare_med = pending.always_compare_med;
        proc.default_local_preference = pending.default_local_pref;

        apply_panos_bgp_redistribution(
            &vr,
            pending.redist_rules,
            &pending.are_redist_profiles,
            redist_profiles,
            model,
            &mut proc,
        );

        let import_policy_name = build_panos_bgp_policy(&vr, "import", pending.import_rules, model);
        let export_policy_name = build_panos_bgp_policy(&vr, "export", pending.export_rules, model);

        for pg_name in pending.peer_groups {
            let mut pg = BgpPeerGroup::new(&pg_name);
            // LV#50: PAN-OS removes private ASNs by default unless `export-options remove-private-as no`.
            pg.remove_private_as = pending
                .peer_group_remove_private_as
                .get(&pg_name)
                .copied()
                .unwrap_or(true);
            pg.import_policy.clone_from(&import_policy_name);
            pg.export_policy.clone_from(&export_policy_name);
            proc.peer_groups.insert(pg_name, pg);
        }

        for peer in pending.peers.into_values() {
            let Some(ip) = peer.peer_ip else {
                continue;
            };
            let mut nbr = BgpNeighbor::new(ip);
            nbr.remote_as = peer.remote_as;
            nbr.remove_private_as = pending
                .peer_group_remove_private_as
                .get(&peer.peer_group)
                .copied()
                .unwrap_or(true);
            if !peer.peer_group.is_empty() {
                nbr.peer_group = Some(peer.peer_group);
            }
            nbr.import_policy.clone_from(&import_policy_name);
            nbr.export_policy.clone_from(&export_policy_name);
            proc.neighbors.insert(ip, nbr);
        }

        let has_content = proc.local_as > 0
            || proc.router_id.is_some()
            || !proc.neighbors.is_empty()
            || !proc.peer_groups.is_empty();
        if has_content {
            model.routing.bgp_processes.push(proc);
        }
    }
}

fn resolve_panos_redist_prefix(
    vr: &str,
    pfx: Ipv4Prefix,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> IpPrefix {
    if pfx.prefix_len() == 32 {
        let host_ip = pfx.network();
        for iface in interfaces.values() {
            let iface_vr = iface.vrf().unwrap_or(DEFAULT_VRF);
            if iface.enabled
                && iface_vr == vr
                && let Some(owned) = iface.ipv4_addresses().iter().find(|a| a.addr() == host_ip)
            {
                // LV#47: PAN-OS redist-rules specifying an interface's host IP advertise its connected subnet.
                return IpPrefix::V4(owned.canonical());
            }
        }
    }
    IpPrefix::V4(pfx.canonical())
}

fn apply_panos_redist_profile(
    vr: &str,
    rule_name: &str,
    profile: &PendingRedistProfile,
    model: &mut NeutralConfig,
    bgp_proc: &mut BgpProcess,
) {
    if !profile.action_redist {
        return;
    }
    let mut resolved_prefixes: Vec<IpPrefix> = Vec::new();
    for &pfx in &profile.destinations {
        let ip_pfx = resolve_panos_redist_prefix(vr, pfx, &model.interfaces);
        if !bgp_proc.networks.contains(&ip_pfx) {
            bgp_proc.networks.push(ip_pfx);
        }
        if !resolved_prefixes.contains(&ip_pfx) {
            resolved_prefixes.push(ip_pfx);
        }
    }
    for ifname in &profile.interfaces {
        if let Some(iface) = model.interfaces.get(ifname)
            && iface.enabled
            && iface.vrf().unwrap_or(DEFAULT_VRF) == vr
        {
            for addr in iface.ipv4_addresses() {
                let ip_pfx = IpPrefix::V4(addr.canonical());
                if !bgp_proc.networks.contains(&ip_pfx) {
                    bgp_proc.networks.push(ip_pfx);
                }
                if !resolved_prefixes.contains(&ip_pfx) {
                    resolved_prefixes.push(ip_pfx);
                }
            }
        }
    }
    if !resolved_prefixes.is_empty() && !model.policy.route_policies.contains_key(rule_name) {
        let pl_name = format!("__panos_redist_{vr}_{rule_name}");
        let entries = resolved_prefixes
            .iter()
            .enumerate()
            .map(|(idx, &prefix)| PrefixListEntry {
                sequence: Some(u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX)),
                action: AclAction::Permit,
                prefix,
                min_prefix_len: None,
                max_prefix_len: None,
            })
            .collect();
        model.policy_mut().prefix_lists.insert(
            pl_name.clone(),
            PrefixList {
                name: pl_name.clone(),
                entries,
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_prefix_lists.push(pl_name);
        model.policy_mut().route_policies.insert(
            rule_name.to_string(),
            RoutePolicy {
                name: rule_name.to_string(),
                statements: vec![stmt],
            },
        );
    }
    for ft in &profile.filter_types {
        set_bgp_redist_proto(bgp_proc, ft, Some(rule_name));
    }
}

fn apply_panos_bgp_redistribution(
    vr: &str,
    redist_rules: OrderedMap<PendingBgpRedistRule>,
    are_redist_profiles: &BTreeMap<String, String>,
    redist_profiles: &BTreeMap<(String, String), PendingRedistProfile>,
    model: &mut NeutralConfig,
    proc: &mut BgpProcess,
) {
    for (rule_name, rule) in redist_rules.into_ordered_vec() {
        if !rule.enabled {
            continue;
        }
        if let Some(prof) = redist_profiles.get(&(vr.to_string(), rule_name.clone())) {
            apply_panos_redist_profile(vr, &rule_name, prof, model, proc);
        } else if let Some(pfx) = parse_host_or_cidr(&rule_name) {
            let ip_pfx = resolve_panos_redist_prefix(vr, pfx, &model.interfaces);
            if !proc.networks.contains(&ip_pfx) {
                proc.networks.push(ip_pfx);
            }
        } else if let Some(iface) = model.interfaces.get(&rule_name) {
            if iface.enabled && iface.vrf().unwrap_or(DEFAULT_VRF) == vr {
                for addr in iface.ipv4_addresses() {
                    let ip_pfx = IpPrefix::V4(addr.canonical());
                    if !proc.networks.contains(&ip_pfx) {
                        proc.networks.push(ip_pfx);
                    }
                }
            }
        } else {
            set_bgp_redist_proto(proc, &rule_name.to_ascii_lowercase(), None);
        }
    }
    for (proto, prof_name) in are_redist_profiles {
        set_bgp_redist_proto(proc, proto, Some(prof_name));
    }
}

fn set_bgp_redist_proto(proc: &mut BgpProcess, proto: &str, policy: Option<&str>) {
    match proto {
        "static" => {
            proc.redistribute_static = true;
            if let Some(p) = policy {
                proc.redistribute_static_policy = Some(p.to_string());
            }
        }
        "connect" | "connected" => {
            proc.redistribute_connected = true;
            if let Some(p) = policy {
                proc.redistribute_connected_policy = Some(p.to_string());
            }
        }
        "ospf" => {
            proc.redistribute_ospf = true;
            if let Some(p) = policy {
                proc.redistribute_ospf_policy = Some(p.to_string());
            }
        }
        "rip" => {
            proc.redistribute_rip = true;
            if let Some(p) = policy {
                proc.redistribute_rip_policy = Some(p.to_string());
            }
        }
        _ => {}
    }
}

fn build_panos_bgp_policy(
    vr: &str,
    direction: &str,
    rules: OrderedMap<PendingBgpRule>,
    model: &mut NeutralConfig,
) -> Option<String> {
    let ordered = rules.into_ordered_vec();
    if ordered.is_empty() {
        return None;
    }
    let policy_name = format!("{vr}-bgp-{direction}");
    let mut policy = RoutePolicy {
        name: policy_name.clone(),
        statements: Vec::new(),
    };
    let mut seq: u32 = 10;

    for (rule_name, rule) in ordered {
        // #10592: PAN-OS BGP import/export rules with `enable no` MUST be ignored.
        if !rule.enabled {
            continue;
        }
        // #10591: preserve exact top-to-bottom first-match order via sequential numbering.
        let mut stmt = RoutePolicyStatement::new(rule.action);
        stmt.name = Some(rule_name.clone());
        stmt.sequence = Some(seq);
        seq = seq.saturating_add(10);

        if !rule.match_prefixes.is_empty() {
            let pl_name = format!("{policy_name}::{rule_name}");
            let mut pl = PrefixList {
                name: pl_name.clone(),
                entries: Vec::new(),
            };
            for (idx, (pfx, exact)) in rule.match_prefixes.into_iter().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                let entry_seq = (idx + 1) as u32;
                pl.entries.push(PrefixListEntry {
                    sequence: Some(entry_seq),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V4(pfx),
                    min_prefix_len: None,
                    max_prefix_len: if exact { None } else { Some(32) },
                });
            }
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::PrefixList, &pl_name));
            model.policy_mut().prefix_lists.insert(pl_name.clone(), pl);
            stmt.match_prefix_lists.push(pl_name);
        }

        stmt.set_local_preference = rule.set_local_pref;
        stmt.set_metric = rule.set_med;
        stmt.set_next_hop = rule.set_next_hop;
        stmt.set_as_path_prepend = rule.set_as_path_prepend;
        stmt.set_communities = rule.set_communities;
        stmt.add_communities = rule.add_communities;
        policy.statements.push(stmt);
    }

    if policy.statements.is_empty() {
        return None;
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, &policy_name));
    model
        .policy_mut()
        .route_policies
        .insert(policy_name.clone(), policy);
    Some(policy_name)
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
            Arc::make_mut(
                model
                    .security_mut()
                    .network_object_groups
                    .entry(name.to_string())
                    .or_insert_with(|| Arc::new(NetworkObjectGroup::new(name))),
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
            model.security_mut().zone_policies.push(Arc::new(rule));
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
        assert_eq!(model.system.hostname.as_deref(), Some("fw-panos-01"));
        assert_eq!(model.interfaces.len(), 2);
        assert_eq!(model.security_zones().map_or(0, BTreeMap::len), 2);
        assert_eq!(model.zone_policies().len(), 1);
        assert_eq!(model.zone_policies()[0].action, AclAction::Permit);
        assert_eq!(model.zone_policies()[0].dst_prefixes.len(), 1);
        assert_eq!(model.routing.static_routes.len(), 1);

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
        assert_eq!(
            model
                .security
                .as_ref()
                .map_or(0, |s| s.network_object_groups.len()),
            1
        );
        assert_eq!(model.zone_policies().len(), 1);
        assert_eq!(model.zone_policies()[0].action, AclAction::Permit);
        assert_eq!(model.zone_policies()[0].src_prefixes.len(), 1);
    }
}
