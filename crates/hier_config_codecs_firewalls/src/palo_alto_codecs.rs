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
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::codec_util::parse_ip_prefix;
use crate::codec_util::{make_static_route, parse_host_or_cidr, push_unique};
use crate::firewall_codecs::{
    OrderedMap, ensure_app_group, ensure_vrf as ensure_named_vrf, ensure_zone, new_nat_rule,
    set_bgp_redist_proto,
};
use crate::mpls_codecs::ensure_iface;
use hier_config_ir::evpn::TunnelConfig;
use hier_config_ir::firewall::ZonePolicyRule;
use hier_config_ir::nfv_sdwan::TransparentBridgeChain;
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NetworkObjectGroup, PbrEntry, PbrPolicy};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::routing::{
    BgpNeighbor, BgpPeerGroup, BgpProcess, OspfArea, OspfNetwork, OspfProcess, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, PrefixList, PrefixListEntry,
    RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRouteNextHop, SwitchportMode,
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

const fn effective_vrf(vrf: &str) -> &str {
    if vrf.is_empty() { DEFAULT_VRF } else { vrf }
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
            let kind = if is_ae {
                "aggregate-ethernet"
            } else if is_tunnel {
                "tunnel units"
            } else {
                "ethernet"
            };
            let mid = if is_tunnel { "" } else { " layer3" };
            lines.push(format!(
                "set network interface {kind} {}{mid} ip {pfx}",
                iface.name
            ));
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

fn emit_panos_list<I, S>(lines: &mut Vec<String>, base: &str, key: &str, items: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let joined: Vec<String> = items.into_iter().map(|s| s.as_ref().to_string()).collect();
    if !joined.is_empty() {
        lines.push(format!("{base} {key} [ {} ]", joined.join(" ")));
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
            let vr = effective_vrf(&route.vrf);
            let rbase =
                format!("set network virtual-router {vr} routing-table ip static-route {rname}");
            lines.push(format!("{rbase} destination {v4}"));
            match &route.next_hop {
                StaticRouteNextHop::Ip { address } => {
                    lines.push(format!("{rbase} nexthop ip-address {address}"));
                }
                StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                    lines.push(format!("{rbase} nexthop ip-address {address}"));
                    lines.push(format!("{rbase} interface {interface}"));
                }
                StaticRouteNextHop::Interface { interface } => {
                    lines.push(format!("{rbase} interface {interface}"));
                }
                StaticRouteNextHop::Discard => {
                    lines.push(format!("{rbase} nexthop discard"));
                }
                StaticRouteNextHop::NextVrf { .. } => {}
            }
            if let Some(metric) = route.admin_distance {
                lines.push(format!("{rbase} metric {metric}"));
            }
        }
    }
    for group in model
        .security
        .as_deref()
        .into_iter()
        .flat_map(|s| s.application_groups.values())
    {
        emit_panos_list(
            lines,
            &format!("set vsys vsys1 application-group {}", group.name),
            "members",
            &group.members,
        );
    }
}

fn emit_panos_policies(model: &NeutralConfig, lines: &mut Vec<String>) {
    for rule in model.zone_policies() {
        let base = format!("set vsys vsys1 rulebase security rules {}", rule.name);
        emit_panos_list(lines, &base, "from", rule.src_zones.iter());
        emit_panos_list(lines, &base, "to", rule.dst_zones.iter());
        emit_panos_list(
            lines,
            &base,
            "source",
            rule.src_prefixes().iter().map(ToString::to_string),
        );
        emit_panos_list(
            lines,
            &base,
            "destination",
            rule.dst_prefixes().iter().map(ToString::to_string),
        );
        emit_panos_list(lines, &base, "application", rule.applications.iter());
        let act = if rule.action == AclAction::Permit {
            "allow"
        } else {
            "deny"
        };
        lines.push(format!("{base} action {act}"));
    }
    emit_panos_nat_rules(model, lines);
    emit_panos_pbf_rules(model, lines);
    for proc in &model.routing.bgp_processes {
        emit_panos_bgp_process(proc, model, lines);
    }
}

fn emit_panos_nat_rules(model: &NeutralConfig, lines: &mut Vec<String>) {
    for nat in model.nat_rules() {
        let base = format!("set vsys vsys1 rulebase nat rules {}", nat.name);
        if let Some(mp) = nat.match_prefix {
            let dir_kw = if nat.direction == NatDirection::Source {
                "source"
            } else {
                "destination"
            };
            lines.push(format!("{base} {dir_kw} [ {mp} ]"));
        }
        if let Some(tpfx) = nat.translated_prefix {
            let (kind_kw, is_dst) = match nat.direction {
                NatDirection::Source => ("source-translation static-ip", false),
                NatDirection::Destination => ("destination-translation", true),
            };
            lines.push(format!(
                "{base} {kind_kw} translated-address {}",
                tpfx.addr()
            ));
            if is_dst && let Some(tport) = nat.translated_port {
                lines.push(format!(
                    "{base} destination-translation translated-port {tport}"
                ));
            }
        }
    }
}

fn emit_panos_bgp_process(proc: &BgpProcess, model: &NeutralConfig, lines: &mut Vec<String>) {
    let vr = effective_vrf(&proc.vrf);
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

#[derive(Default)]
struct PendingRedistProfile {
    no_redist: bool,
    filter_types: BTreeSet<String>,
    destinations: Vec<Ipv4Prefix>,
    interfaces: Vec<String>,
}

#[derive(Default)]
struct PendingBgpRedistRule {
    disabled: bool,
}

struct PendingOspfVr {
    disabled: bool,
    proc: OspfProcess,
}

impl Default for PendingOspfVr {
    fn default() -> Self {
        Self {
            disabled: false,
            proc: OspfProcess::new(DEFAULT_VRF),
        }
    }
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
    disabled: bool,
    action: Option<RoutePolicyAction>,
    used_by: Vec<String>,
    match_prefixes: Vec<(Ipv4Prefix, bool)>,
    stmt: RoutePolicyStatement,
}

impl Default for PendingBgpRule {
    fn default() -> Self {
        Self {
            disabled: false,
            action: None,
            used_by: Vec::new(),
            match_prefixes: Vec::new(),
            stmt: RoutePolicyStatement::new(RoutePolicyAction::Permit),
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
    import_rules: OrderedMap<String, PendingBgpRule>,
    export_rules: OrderedMap<String, PendingBgpRule>,
    redist_rules: OrderedMap<String, PendingBgpRedistRule>,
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
    parse_ip_prefix(raw.trim().trim_matches('"'))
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
            push_unique(target, m);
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
        if let Some(v) = vsys {
            if let Some(&pfx) = self.vsys_addrs.get(v).and_then(|m| m.get(name)) {
                push_unique(out, pfx);
                return;
            }
            if let Some(members) = self.vsys_groups.get(v).and_then(|m| m.get(name)) {
                for member in members {
                    self.resolve_single_ip(vsys, member, visited, out);
                }
                return;
            }
        }
        if let Some(&pfx) = self.shared_addrs.get(name) {
            push_unique(out, pfx);
        } else if let Some(members) = self.shared_groups.get(name) {
            for member in members {
                self.resolve_single_ip(vsys, member, visited, out);
            }
        } else if let Some(pfx) = parse_ip_host_or_cidr(name) {
            push_unique(out, pfx);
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
        for (name, &pfx) in self
            .shared_addrs
            .iter()
            .chain(self.vsys_addrs.values().flatten())
        {
            insert_model_net_group(model, name, &[pfx]);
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
            IpPrefix::V4(v4) => grp.push_prefix_unique(v4),
            IpPrefix::V6(v6) => push_unique(&mut grp.extra_mut().ipv6_prefixes, v6),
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
        ensure_named_vrf(model, vr);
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

#[derive(Default)]
struct PanosParseState {
    neutral: NeutralConfig,
    addr_book: ScopedAddressBook,
    pre_rules: OrderedMap<String, PendingRule>,
    local_rules: OrderedMap<String, PendingRule>,
    post_rules: OrderedMap<String, PendingRule>,
    static_routes: OrderedMap<String, PendingStaticRoute>,
    nat_rules: OrderedMap<String, PendingNatRule>,
    pbf_rules: OrderedMap<String, PendingPbfRule>,
    virtual_wires: OrderedMap<String, PendingVirtualWire>,
    bgp_vrs: BTreeMap<String, PendingBgpVr>,
    ospf_vrs: BTreeMap<String, PendingOspfVr>,
    redist_profiles: BTreeMap<(String, String), PendingRedistProfile>,
    ike_gateways: BTreeMap<String, PendingIkeGateway>,
    ipsec_tunnels: OrderedMap<String, PendingIpsecTunnel>,
}

fn parse_flat_set_lines(lines: &[String]) -> NeutralConfig {
    let mut state = PanosParseState::default();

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
    let vsys_ref = vsys.as_deref();

    if let Some(pos) = tokens.iter().position(|t| t == "hostname")
        && pos + 1 < tokens.len()
    {
        state.neutral.system.hostname = Some(tokens[pos + 1].clone());
        return;
    }
    if let Some(pos) = tokens.iter().position(|t| t == "application-group")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "members"
    {
        let (members, _) = parse_bracket_list_slice(&tokens[pos + 3..]);
        let grp = ensure_app_group(&mut state.neutral, &tokens[pos + 1]);
        for member in members {
            push_unique(&mut grp.members, member);
        }
        return;
    }
    if let Some(pos) = tokens.iter().position(|t| t == "address-group")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "static"
    {
        let (members, _) = parse_bracket_list_slice(&tokens[pos + 3..]);
        state
            .addr_book
            .insert_group_members(vsys_ref, tokens[pos + 1].clone(), members);
        return;
    }
    if let Some(pos) = tokens.iter().position(|t| t == "address")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "ip-netmask"
    {
        if let Some(pfx) = parse_ip_host_or_cidr(&tokens[pos + 3]) {
            state
                .addr_book
                .insert_address(vsys_ref, tokens[pos + 1].clone(), pfx);
        }
        return;
    }
    if handle_virtual_wire(tokens, state)
        || handle_router_vrf_interface(tokens, state)
        || handle_ike_and_ipsec(tokens, state)
        || handle_interface(tokens, state)
        || handle_zone(tokens, state)
        || handle_static_route(tokens, state)
        || handle_redist_profile(tokens, state)
        || handle_ospf(tokens, state)
        || handle_bgp(tokens, state)
        || handle_security_rule(tokens, vsys_ref, state)
        || handle_pbf_rule(tokens, vsys_ref, state)
    {
        return;
    }
    handle_nat_rule(tokens, vsys_ref, state);
}

fn handle_virtual_wire(tokens: &[String], state: &mut PanosParseState) -> bool {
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
    let entry = state.virtual_wires.entry_mut(tokens[pos + 2].clone());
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

fn handle_router_vrf_interface(tokens: &[String], state: &mut PanosParseState) -> bool {
    let model = &mut state.neutral;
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
        let iface = ensure_iface(model, &ifname);
        if vr != DEFAULT_VRF {
            iface.l3_mut().vrf = Some(vr.clone());
        }
    }
    true
}

fn handle_ike_and_ipsec(tokens: &[String], state: &mut PanosParseState) -> bool {
    if let Some(pos) = tokens
        .windows(2)
        .position(|w| w[0] == "ike" && w[1] == "gateway")
        && pos + 2 < tokens.len()
    {
        let gw = state
            .ike_gateways
            .entry(tokens[pos + 2].clone())
            .or_default();
        let attrs = &tokens[pos + 3..];
        let mut i = 0;
        while i + 1 < attrs.len() {
            i += match attrs[i].as_str() {
                "local-address" if i + 2 < attrs.len() && attrs[i + 1] == "interface" => {
                    gw.local_interface = Some(attrs[i + 2].clone());
                    3
                }
                "local-address" if i + 2 < attrs.len() && attrs[i + 1] == "ip" => {
                    gw.local_ip = parse_host_or_cidr(&attrs[i + 2]).map(|p| IpAddr::V4(p.addr()));
                    3
                }
                "peer-address" if i + 2 < attrs.len() && attrs[i + 1] == "ip" => {
                    gw.peer_ip = parse_host_or_cidr(&attrs[i + 2]).map(|p| IpAddr::V4(p.addr()));
                    3
                }
                "pre-shared-key" if i + 2 < attrs.len() && attrs[i + 1] == "key" => {
                    gw.psk = Some(attrs[i + 2].clone());
                    3
                }
                "ike-crypto-profile" => {
                    gw.ike_profile = Some(attrs[i + 1].clone());
                    2
                }
                _ => 1,
            };
        }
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
        let tun = state.ipsec_tunnels.entry_mut(tokens[pos + 2].clone());
        let attrs = &tokens[pos + 3..];
        let mut i = 0;
        while i + 1 < attrs.len() {
            i += match attrs[i].as_str() {
                "tunnel-interface" => {
                    tun.tunnel_interface = Some(attrs[i + 1].clone());
                    2
                }
                "ike-gateway" if attrs[i + 1] == "name" && i + 2 < attrs.len() => {
                    tun.ike_gateway = Some(attrs[i + 2].clone());
                    3
                }
                "ike-gateway" => {
                    tun.ike_gateway = Some(attrs[i + 1].clone());
                    2
                }
                "ipsec-crypto-profile" => {
                    tun.ipsec_profile = Some(attrs[i + 1].clone());
                    2
                }
                _ => 1,
            };
        }
        return true;
    }
    false
}

fn handle_interface(tokens: &[String], state: &mut PanosParseState) -> bool {
    let model = &mut state.neutral;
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
    apply_panos_interface_attrs(
        attr_slice,
        ensure_iface(model, &iface_name),
        &mut aggregate_target,
    );
    if let Some(lag) = aggregate_target {
        ensure_iface(model, &lag);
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
                for pfx in ips.iter().filter_map(|raw| parse_host_or_cidr(raw)) {
                    push_unique(&mut iface.l3_mut().ipv4_addresses, pfx);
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
                iface.enabled = Some(!attr_slice[i + 1].eq_ignore_ascii_case("down"));
                i += 2;
            }
            _ => i += 1,
        }
    }
}

fn handle_zone(tokens: &[String], state: &mut PanosParseState) -> bool {
    if let Some(pos) = tokens.iter().position(|t| t == "zone")
        && pos + 3 < tokens.len()
        && tokens[pos + 2] == "network"
    {
        let zone = ensure_zone(&mut state.neutral, &tokens[pos + 1]);
        if pos + 4 < tokens.len() {
            let (iface_list, _) = parse_bracket_list_slice(&tokens[pos + 4..]);
            zone.interfaces.extend(iface_list);
        }
        return true;
    }
    false
}

fn handle_static_route(tokens: &[String], state: &mut PanosParseState) -> bool {
    let Some(pos) = tokens.iter().position(|t| t == "static-route") else {
        return false;
    };
    if pos + 3 > tokens.len() {
        return false;
    }
    let vr = extract_router_vrf(tokens);
    ensure_vrf(&mut state.neutral, &vr);
    let rname = format!("{vr}::{}", tokens[pos + 1]);
    let entry = state.static_routes.entry_mut(rname);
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

fn handle_redist_profile(tokens: &[String], state: &mut PanosParseState) -> bool {
    let redist_profiles = &mut state.redist_profiles;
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
                prof.no_redist = attrs[i + 1].eq_ignore_ascii_case("no-redist");
                i += 2;
            }
            "type" if i + 1 < attrs.len() => {
                let (vals, c) = parse_bracket_list_slice(&attrs[i + 1..]);
                prof.filter_types
                    .extend(vals.into_iter().map(|v| v.to_ascii_lowercase()));
                i += 1 + c.max(1);
            }
            "destination" if i + 1 < attrs.len() => {
                let (vals, c) = parse_bracket_list_slice(&attrs[i + 1..]);
                for pfx in vals.iter().filter_map(|v| parse_host_or_cidr(v)) {
                    push_unique(&mut prof.destinations, pfx);
                }
                i += 1 + c.max(1);
            }
            "interface" if i + 1 < attrs.len() => {
                i += extend_bracket_unique(&attrs[i + 1..], &mut prof.interfaces);
            }
            _ => i += 1,
        }
    }
    true
}

fn handle_ospf(tokens: &[String], state: &mut PanosParseState) -> bool {
    let Some(rest) = find_router_protocol_rest(tokens, "ospf") else {
        return false;
    };
    let ospf = state
        .ospf_vrs
        .entry(extract_router_vrf(tokens))
        .or_default();
    if rest.is_empty() {
        return true;
    }
    match rest[0].as_str() {
        "enable" if rest.len() >= 2 => {
            ospf.disabled = rest[1].eq_ignore_ascii_case("no");
        }
        "router-id" if rest.len() >= 2 => {
            ospf.proc.router_id = rest[1].parse::<Ipv4Addr>().ok();
        }
        "area" if rest.len() >= 2 => {
            handle_ospf_area(&rest[1..], &mut ospf.proc);
        }
        "export-rules" if rest.len() >= 2 => {
            let r = rest[1].to_ascii_lowercase();
            if r.contains("static") {
                ospf.proc.redistribute_static = true;
            }
            if r.contains("connect") {
                ospf.proc.redistribute_connected = true;
            }
        }
        _ => {}
    }
    true
}

fn handle_ospf_area(rest: &[String], ospf: &mut OspfProcess) {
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
        push_unique(
            &mut ospf.networks,
            OspfNetwork {
                prefix: pfx,
                area: area_id,
            },
        );
    }
}

fn handle_bgp(tokens: &[String], state: &mut PanosParseState) -> bool {
    let Some(rest) = find_router_protocol_rest(tokens, "bgp") else {
        return false;
    };
    let bgp = state.bgp_vrs.entry(extract_router_vrf(tokens)).or_default();
    if rest.len() < 2 {
        return true;
    }
    match rest[0].as_str() {
        "enable" => bgp.disabled = rest[1].eq_ignore_ascii_case("no"),
        "local-as" => bgp.local_as = rest[1].parse().ok(),
        "router-id" => bgp.router_id = rest[1].parse().ok(),
        "peer-group" => handle_bgp_peer_group(&rest[1..], bgp),
        "policy" if rest.len() >= 5 && rest[2] == "rules" => {
            let rule = match rest[1].as_str() {
                "import" => bgp.import_rules.entry_mut(rest[3].clone()),
                "export" => bgp.export_rules.entry_mut(rest[3].clone()),
                _ => return true,
            };
            parse_bgp_rule_attrs(&rest[4..], rule);
        }
        "routing-options" => {
            for pair in rest[1..].windows(2) {
                match pair[0].as_str() {
                    "deterministic-med-comparison" => {
                        bgp.deterministic_med = pair[1].eq_ignore_ascii_case("yes");
                    }
                    "always-compare-med" => {
                        bgp.always_compare_med = pair[1].eq_ignore_ascii_case("yes");
                    }
                    "default-local-preference" => bgp.default_local_pref = pair[1].parse().ok(),
                    _ => {}
                }
            }
        }
        "redist-rules" => {
            let rule = bgp.redist_rules.entry_mut(rest[1].clone());
            for pair in rest[2..].windows(2) {
                if pair[0] == "enable" {
                    rule.disabled = pair[1].eq_ignore_ascii_case("no");
                }
            }
        }
        "redistribution-profile" => {
            for pair in rest[1..].windows(2) {
                let lower = pair[0].to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "static" | "connected" | "connect" | "ospf" | "rip"
                ) {
                    bgp.are_redist_profiles.insert(lower, pair[1].clone());
                }
            }
        }
        _ => {}
    }
    true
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

fn parse_bgp_rule_attrs(attrs: &[String], rule: &mut PendingBgpRule) {
    let mut i = 0;
    while i + 1 < attrs.len() {
        let rest = &attrs[i + 1..];
        i += match attrs[i].as_str() {
            "enable" => {
                rule.disabled = rest[0].eq_ignore_ascii_case("no");
                2
            }
            "used-by" => extend_bracket_unique(rest, &mut rule.used_by),
            "match" if rest.len() >= 2 && rest[0] == "address-prefix" => {
                let (step, exact) = if rest.len() >= 4 && rest[2] == "exact" {
                    (5, rest[3].eq_ignore_ascii_case("yes"))
                } else {
                    (3, false)
                };
                if let Some(pfx) = parse_host_or_cidr(&rest[1])
                    && !rule.match_prefixes.iter().any(|(p, _)| *p == pfx)
                {
                    rule.match_prefixes.push((pfx, exact));
                }
                step
            }
            "action" => {
                rule.action = Some(if rest[0].eq_ignore_ascii_case("allow") {
                    RoutePolicyAction::Permit
                } else {
                    RoutePolicyAction::Deny
                });
                2
            }
            "local-preference" => {
                rule.stmt.set_local_preference = rest[0].parse().ok();
                2
            }
            "med" => {
                rule.stmt.set_metric = rest[0].parse().ok();
                2
            }
            "nexthop" => {
                rule.stmt.set_next_hop = rest[0].parse().ok();
                2
            }
            "prepend" => {
                let (vals, c) = parse_bracket_list_slice(rest);
                rule.stmt
                    .set_as_path_prepend
                    .extend(vals.iter().filter_map(|v| v.parse::<u32>().ok()));
                1 + c.max(1)
            }
            "append" => extend_bracket_list(rest, &mut rule.stmt.add_communities),
            "overwrite" => extend_bracket_list(rest, &mut rule.stmt.set_communities),
            _ => 1,
        };
    }
}

fn find_rule_header<'a>(tokens: &'a [String], kind: &str) -> Option<(&'a str, usize)> {
    let pos = tokens
        .windows(2)
        .position(|w| w[0] == kind && w[1] == "rules")?;
    if pos + 3 >= tokens.len() {
        return None;
    }
    let mut start = pos + 3;
    // Skip inline PAN-OS 9+ `uuid <val>` token if present on flat set lines.
    if start + 1 < tokens.len() && tokens[start].eq_ignore_ascii_case("uuid") {
        start += 2;
    }
    Some((tokens[pos + 2].as_str(), start))
}

fn extend_bracket_list(rest: &[String], target: &mut Vec<String>) -> usize {
    let (vals, c) = parse_bracket_list_slice(rest);
    target.extend(vals);
    1 + c.max(1)
}

fn extend_bracket_unique(rest: &[String], target: &mut Vec<String>) -> usize {
    let (vals, c) = parse_bracket_list_slice(rest);
    for v in vals {
        push_unique(target, v);
    }
    1 + c.max(1)
}

fn handle_security_rule(
    tokens: &[String],
    vsys: Option<&str>,
    state: &mut PanosParseState,
) -> bool {
    let Some((rname, mut i)) = find_rule_header(tokens, "security") else {
        return false;
    };
    let rule = match detect_rulebase_tier(tokens) {
        RulebaseTier::Pre => state.pre_rules.entry_mut(rname.to_string()),
        RulebaseTier::Local => state.local_rules.entry_mut(rname.to_string()),
        RulebaseTier::Post => state.post_rules.entry_mut(rname.to_string()),
    };
    if rule.vsys.is_none() {
        rule.vsys = vsys.map(str::to_string);
    }

    while i + 1 < tokens.len() {
        let rest = &tokens[i + 1..];
        i += match tokens[i].as_str() {
            "from" => extend_bracket_list(rest, &mut rule.src_zones),
            "to" => extend_bracket_list(rest, &mut rule.dst_zones),
            "source" => extend_bracket_list(rest, &mut rule.src_addrs),
            "destination" => extend_bracket_list(rest, &mut rule.dst_addrs),
            "application" => extend_bracket_list(rest, &mut rule.applications),
            "service" => extend_bracket_list(rest, &mut rule.services),
            "action" => {
                rule.action = Some(if rest[0].eq_ignore_ascii_case("allow") {
                    AclAction::Permit
                } else {
                    AclAction::Deny
                });
                2
            }
            "disabled" => {
                rule.disabled = rest[0].eq_ignore_ascii_case("yes");
                2
            }
            _ => 1,
        };
    }
    true
}

fn handle_nat_rule(tokens: &[String], vsys: Option<&str>, state: &mut PanosParseState) {
    let Some((rname, mut i)) = find_rule_header(tokens, "nat") else {
        return;
    };
    let nat = state.nat_rules.entry_mut(rname.to_string());
    if nat.vsys.is_none() {
        nat.vsys = vsys.map(str::to_string);
    }

    while i + 1 < tokens.len() {
        let rest = &tokens[i + 1..];
        i += match tokens[i].as_str() {
            "from" => extend_bracket_list(rest, &mut nat.src_zones),
            "to" => extend_bracket_list(rest, &mut nat.dst_zones),
            "source" => extend_bracket_list(rest, &mut nat.src_addrs),
            "destination" => extend_bracket_list(rest, &mut nat.dst_addrs),
            "to-interface" => {
                nat.to_interface = Some(rest[0].clone());
                2
            }
            "disabled" => {
                nat.disabled = rest[0].eq_ignore_ascii_case("yes");
                2
            }
            "source-translation" => 1 + parse_panos_nat_translation(rest, nat, true).max(1),
            "destination-translation" | "dynamic-destination-translation" => {
                1 + parse_panos_nat_translation(rest, nat, false).max(1)
            }
            _ => 1,
        };
    }
}

#[allow(clippy::cognitive_complexity)]
fn parse_panos_nat_translation(rest: &[String], nat: &mut PendingNatRule, is_src: bool) -> usize {
    let mut j = 0;
    while j < rest.len() {
        if matches!(
            rest[j].as_str(),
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
        ) {
            break;
        }
        j += match rest[j].as_str() {
            "dynamic-ip-and-port" if is_src => {
                nat.src_nat_kind = Some(NatKind::DynamicPool);
                nat.src_nat_overload = true;
                1
            }
            "dynamic-ip" if is_src => {
                nat.src_nat_kind = Some(NatKind::DynamicPool);
                nat.src_nat_overload = false;
                1
            }
            "static-ip" if is_src => {
                nat.src_nat_kind = Some(NatKind::Static);
                nat.src_nat_overload = false;
                1
            }
            "interface" if is_src && j + 1 < rest.len() => {
                nat.src_nat_interface = Some(rest[j + 1].clone());
                2
            }
            "translated-address" if j + 1 < rest.len() => {
                let (vals, c) = parse_bracket_list_slice(&rest[j + 1..]);
                if let Some(first) = vals.first() {
                    let (ip_slot, ref_slot) = if is_src {
                        (&mut nat.translated_src, &mut nat.translated_src_ref)
                    } else {
                        (&mut nat.translated_dst, &mut nat.translated_dst_ref)
                    };
                    if let Some(pfx) = parse_host_or_cidr(first) {
                        *ip_slot = Some(pfx.addr());
                    } else {
                        *ref_slot = Some(first.clone());
                    }
                }
                1 + c.max(1)
            }
            "translated-port" if !is_src && j + 1 < rest.len() => {
                nat.translated_dst_port = rest[j + 1].parse().ok();
                2
            }
            "ip" if is_src && j + 1 < rest.len() => {
                if let Some(pfx) = parse_host_or_cidr(&rest[j + 1]) {
                    nat.translated_src = Some(pfx.addr());
                }
                2
            }
            other => {
                let slot = if is_src {
                    &mut nat.translated_src
                } else {
                    &mut nat.translated_dst
                };
                if slot.is_none()
                    && let Some(pfx) = parse_host_or_cidr(other)
                {
                    *slot = Some(pfx.addr());
                }
                1
            }
        };
    }
    j
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn finalize_panos_model(mut state: PanosParseState) -> NeutralConfig {
    state
        .neutral
        .security_mut()
        .firewall_sessions
        .pre_nat_zone_policy = true;
    state.addr_book.populate_model_groups(&mut state.neutral);
    for (name, vw) in state.virtual_wires.into_ordered_vec() {
        if let (Some(i1), Some(i2)) = (vw.interface1, vw.interface2) {
            let mut chain = TransparentBridgeChain::new(name, i1, i2);
            if !vw.tag_allowed.is_empty() {
                chain = chain.with_vlan_filter(vw.tag_allowed);
            }
            state
                .neutral
                .switching_mut()
                .transparent_bridges
                .push(chain);
        }
    }
    for (tun_name, tun) in state.ipsec_tunnels.into_ordered_vec() {
        let iface_name = tun.tunnel_interface.unwrap_or(tun_name);
        let gw = tun
            .ike_gateway
            .as_deref()
            .and_then(|g| state.ike_gateways.get(g));
        let local_iface = gw.and_then(|g| g.local_interface.clone());
        let source_ip = gw.and_then(|g| g.local_ip).or_else(|| {
            local_iface
                .as_deref()
                .and_then(|li| state.neutral.interfaces.get(li))
                .and_then(|i| i.ipv4_addresses().first())
                .map(|p| IpAddr::V4(p.addr()))
        });
        let iface = ensure_iface(&mut state.neutral, &iface_name);
        if iface.bundle_id.is_none()
            && let Some(li) = local_iface
        {
            iface.set_bundle_id(li);
        }
        iface.tunnel = Some(Box::new(TunnelConfig {
            source_ip,
            destination_ip: gw.and_then(|g| g.peer_ip),
            mode: None,
            tunnel_key: None,
            ipsec_profile: tun
                .ipsec_profile
                .or_else(|| gw.and_then(|g| g.ike_profile.clone())),
            pre_shared_key: gw
                .and_then(|g| g.psk.as_ref())
                .map(|s| SecretValue::from(s.as_str())),
        }));
    }
    for (_, pending) in state.static_routes.into_ordered_vec() {
        let Some(dest) = pending.destination else {
            continue;
        };
        let next_hop = if pending.discard {
            StaticRouteNextHop::Discard
        } else {
            match (pending.next_hop, pending.interface) {
                (Some(ip), Some(interface)) => StaticRouteNextHop::InterfaceAndIp {
                    interface,
                    address: IpAddr::V4(ip),
                },
                (Some(ip), None) => StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip),
                },
                (None, Some(interface)) => StaticRouteNextHop::Interface { interface },
                (None, None) => continue,
            }
        };
        state
            .neutral
            .routing_mut()
            .static_routes
            .push(make_static_route(
                effective_vrf(&pending.vrf).to_string(),
                IpPrefix::V4(dest),
                next_hop,
                pending.metric,
            ));
    }
    for (vr, mut pending) in state.ospf_vrs {
        if pending.disabled {
            continue;
        }
        ensure_vrf(&mut state.neutral, &vr);
        pending.proc.process_id.clone_from(&vr);
        pending.proc.vrf = vr;
        let proc = pending.proc;
        if proc.router_id.is_some()
            || !proc.areas.is_empty()
            || !proc.interface_areas.is_empty()
            || !proc.networks.is_empty()
        {
            state.neutral.routing_mut().ospf_processes.push(proc);
        }
    }
    finalize_panos_bgp(state.bgp_vrs, &state.redist_profiles, &mut state.neutral);
    for (name, pending) in state
        .pre_rules
        .into_ordered_vec()
        .into_iter()
        .chain(state.local_rules.into_ordered_vec())
        .chain(state.post_rules.into_ordered_vec())
        .filter(|(_, p)| !p.disabled)
    {
        let vsys_ref = pending.vsys.as_deref();
        let mut policy = ZonePolicyRule::new(name, pending.action.unwrap_or(AclAction::Deny));
        policy.src_zones = pending.src_zones.into_iter().collect();
        policy.dst_zones = pending.dst_zones.into_iter().collect();
        let src_pfxs = state
            .addr_book
            .resolve_ip_refs(vsys_ref, &pending.src_addrs);
        if !src_pfxs.is_empty() {
            policy.extras_mut().src_prefixes = src_pfxs;
        }
        let dst_pfxs = state
            .addr_book
            .resolve_ip_refs(vsys_ref, &pending.dst_addrs);
        if !dst_pfxs.is_empty() {
            policy.extras_mut().dst_prefixes = dst_pfxs;
        }
        policy.applications = pending.applications.into_iter().collect();
        for svc in &pending.services {
            apply_panos_service(svc, &mut policy);
        }
        state
            .neutral
            .security_mut()
            .zone_policies
            .push(Arc::new(policy));
    }
    finalize_panos_nat_rules(state.nat_rules, &state.addr_book, &mut state.neutral);
    finalize_panos_pbf_rules(state.pbf_rules, &state.addr_book, &mut state.neutral);
    state.neutral
}

fn resolve_nat_translated_prefix(
    ip: Option<Ipv4Addr>,
    ref_name: Option<&String>,
    vsys_ref: Option<&str>,
    addr_book: &ScopedAddressBook,
) -> Option<Ipv4Prefix> {
    ip.and_then(|a| Ipv4Prefix::new(a, 32).ok()).or_else(|| {
        ref_name.and_then(|r| {
            addr_book
                .resolve_refs(vsys_ref, std::slice::from_ref(r))
                .into_iter()
                .next()
        })
    })
}

fn first_non_any_zone(zones: &[String]) -> Option<String> {
    zones
        .first()
        .filter(|z| !z.eq_ignore_ascii_case("any"))
        .cloned()
}

fn finalize_panos_nat_rules(
    nat_rules: OrderedMap<String, PendingNatRule>,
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
        let resolved_t_src = resolve_nat_translated_prefix(
            pending.translated_src,
            pending.translated_src_ref.as_ref(),
            vsys_ref,
            addr_book,
        );
        if resolved_t_src.is_some()
            || pending.src_nat_interface.is_some()
            || pending.src_nat_kind.is_some()
        {
            let mut rule = new_nat_rule(
                name.clone(),
                NatDirection::Source,
                pending.src_nat_kind.unwrap_or(NatKind::DynamicPool),
                None,
            );
            rule.match_prefix = src_prefix.map(IpPrefix::V4);
            rule.translated_prefix = resolved_t_src.map(IpPrefix::V4);
            rule.interface = pending
                .src_nat_interface
                .or_else(|| pending.to_interface.clone())
                .or_else(|| first_non_any_zone(&pending.dst_zones));
            rule.overload = pending.src_nat_kind.is_none() || pending.src_nat_overload;
            model.security_mut().nat_rules.push(rule);
        }
        if let Some(t_pfx) = resolve_nat_translated_prefix(
            pending.translated_dst,
            pending.translated_dst_ref.as_ref(),
            vsys_ref,
            addr_book,
        ) {
            let mut rule = new_nat_rule(name, NatDirection::Destination, NatKind::Static, None);
            rule.match_prefix = dst_prefix.map(IpPrefix::V4);
            rule.translated_prefix = Some(IpPrefix::V4(t_pfx));
            rule.translated_port = pending.translated_dst_port;
            rule.interface = first_non_any_zone(&pending.src_zones);
            model.security_mut().nat_rules.push(rule);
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
            model.routing_mut().bgp_processes.push(proc);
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
            if iface.is_enabled()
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
    if profile.no_redist {
        return;
    }
    let mut resolved_prefixes: Vec<IpPrefix> = Vec::new();
    for &pfx in &profile.destinations {
        let ip_pfx = resolve_panos_redist_prefix(vr, pfx, &model.interfaces);
        push_unique(&mut bgp_proc.networks, ip_pfx);
        push_unique(&mut resolved_prefixes, ip_pfx);
    }
    for ifname in &profile.interfaces {
        if let Some(iface) = model.interfaces.get(ifname)
            && iface.is_enabled()
            && iface.vrf().unwrap_or(DEFAULT_VRF) == vr
        {
            for addr in iface.ipv4_addresses() {
                let ip_pfx = IpPrefix::V4(addr.canonical());
                push_unique(&mut bgp_proc.networks, ip_pfx);
                push_unique(&mut resolved_prefixes, ip_pfx);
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
        set_bgp_redist_proto(bgp_proc, ft, Some(rule_name.to_string()));
    }
}

fn apply_panos_bgp_redistribution(
    vr: &str,
    redist_rules: OrderedMap<String, PendingBgpRedistRule>,
    are_redist_profiles: &BTreeMap<String, String>,
    redist_profiles: &BTreeMap<(String, String), PendingRedistProfile>,
    model: &mut NeutralConfig,
    proc: &mut BgpProcess,
) {
    for (rule_name, rule) in redist_rules.into_ordered_vec() {
        if rule.disabled {
            continue;
        }
        if let Some(prof) = redist_profiles.get(&(vr.to_string(), rule_name.clone())) {
            apply_panos_redist_profile(vr, &rule_name, prof, model, proc);
        } else if let Some(pfx) = parse_host_or_cidr(&rule_name) {
            let ip_pfx = resolve_panos_redist_prefix(vr, pfx, &model.interfaces);
            push_unique(&mut proc.networks, ip_pfx);
        } else if let Some(iface) = model.interfaces.get(&rule_name) {
            if iface.is_enabled() && iface.vrf().unwrap_or(DEFAULT_VRF) == vr {
                for addr in iface.ipv4_addresses() {
                    push_unique(&mut proc.networks, IpPrefix::V4(addr.canonical()));
                }
            }
        } else {
            set_bgp_redist_proto(proc, &rule_name.to_ascii_lowercase(), None);
        }
    }
    for (proto, prof_name) in are_redist_profiles {
        set_bgp_redist_proto(proc, proto, Some(prof_name.clone()));
    }
}

fn build_panos_bgp_policy(
    vr: &str,
    direction: &str,
    rules: OrderedMap<String, PendingBgpRule>,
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
        if rule.disabled {
            continue;
        }
        // #10591: preserve exact top-to-bottom first-match order via sequential numbering.
        let mut stmt = rule.stmt;
        stmt.action = rule.action.unwrap_or(RoutePolicyAction::Permit);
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
            model.policy_mut().prefix_lists.insert(pl_name.clone(), pl);
            stmt.match_prefix_lists.push(pl_name);
        }

        policy.statements.push(stmt);
    }

    if policy.statements.is_empty() {
        return None;
    }
    model
        .policy_mut()
        .route_policies
        .insert(policy_name.clone(), policy);
    Some(policy_name)
}

fn parse_scm_terraform_plan_json(root: &serde_json::Value) -> NeutralConfig {
    fn jstr<'a>(v: &'a serde_json::Value, k: &str) -> Option<&'a str> {
        v.get(k).and_then(serde_json::Value::as_str)
    }
    let mut model = NeutralConfig::new();
    let mut addresses: BTreeMap<String, Ipv4Prefix> = BTreeMap::new();
    let resources: Vec<&serde_json::Value> =
        ["/planned_values/root_module/resources", "/resources"]
            .into_iter()
            .filter_map(|p| root.pointer(p).and_then(serde_json::Value::as_array))
            .flatten()
            .collect();

    // Pass 1: address objects
    for res in &resources {
        if jstr(res, "type") == Some("scm_address_object")
            && let Some(vals) = res.get("values")
            && let (Some(name), Some(cidr)) = (jstr(vals, "name"), jstr(vals, "ip_netmask"))
            && let Some(pfx) = parse_host_or_cidr(cidr)
        {
            addresses.insert(name.to_string(), pfx);
            insert_model_net_group(&mut model, name, &[IpPrefix::V4(pfx)]);
        }
    }

    // Pass 2: security rules
    for res in &resources {
        if jstr(res, "type") == Some("scm_security_rule")
            && let Some(vals) = res.get("values")
            && let Some(name) = jstr(vals, "name")
        {
            let action = if jstr(vals, "action").is_some_and(|a| a.eq_ignore_ascii_case("allow")) {
                AclAction::Permit
            } else {
                AclAction::Deny
            };
            let mut rule = ZonePolicyRule::new(name, action);
            rule.src_zones = json_str_list(vals.get("from")).into_iter().collect();
            rule.dst_zones = json_str_list(vals.get("to")).into_iter().collect();
            let resolve = |k: &str| {
                resolve_addr_refs(&json_str_list(vals.get(k)), &addresses)
                    .into_iter()
                    .map(IpPrefix::V4)
                    .collect()
            };
            let src_pfxs: Vec<IpPrefix> = resolve("source");
            if !src_pfxs.is_empty() {
                rule.extras_mut().src_prefixes = src_pfxs;
            }
            let dst_pfxs: Vec<IpPrefix> = resolve("destination");
            if !dst_pfxs.is_empty() {
                rule.extras_mut().dst_prefixes = dst_pfxs;
            }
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

fn resolve_addr_refs(refs: &[String], addresses: &BTreeMap<String, Ipv4Prefix>) -> Vec<Ipv4Prefix> {
    refs.iter()
        .filter(|r| !r.eq_ignore_ascii_case("any"))
        .filter_map(|r| addresses.get(r).copied().or_else(|| parse_host_or_cidr(r)))
        .collect()
}

fn apply_panos_service(service: &str, rule: &mut ZonePolicyRule) {
    let port = match service.to_ascii_lowercase().as_str() {
        "service-http" => 80,
        "service-https" => 443,
        _ => return,
    };
    rule.extras_mut().ip_protocols.push(IpProtocol::Tcp);
    if let Ok(r) = PortRange::new(port, port) {
        rule.extras_mut().dst_ports.push(r);
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum PendingPbfAction {
    #[default]
    Forward,
    NoPbf,
    Discard,
}

#[derive(Default)]
struct PendingPbfRule {
    vsys: Option<String>,
    disabled: bool,
    from_zones: Vec<String>,
    from_ifaces: Vec<String>,
    src_addrs: Vec<String>,
    dst_addrs: Vec<String>,
    services: Vec<String>,
    action: PendingPbfAction,
    egress_iface: Option<String>,
    nexthop_ip: Option<IpAddr>,
}

fn handle_pbf_rule(tokens: &[String], vsys: Option<&str>, state: &mut PanosParseState) -> bool {
    let Some((rname, mut i)) = find_rule_header(tokens, "pbf")
        .or_else(|| find_rule_header(tokens, "policy-based-forwarding"))
    else {
        return false;
    };
    let pbf = state.pbf_rules.entry_mut(rname.to_string());
    if pbf.vsys.is_none() {
        pbf.vsys = vsys.map(str::to_string);
    }

    while i + 1 < tokens.len() {
        let rest = &tokens[i + 1..];
        i += match tokens[i].as_str() {
            "from" if rest[0] == "zone" && rest.len() >= 2 => {
                1 + extend_bracket_unique(&rest[1..], &mut pbf.from_zones)
            }
            "from" if rest[0] == "interface" && rest.len() >= 2 => {
                1 + extend_bracket_unique(&rest[1..], &mut pbf.from_ifaces)
            }
            "from" => extend_bracket_unique(rest, &mut pbf.from_zones),
            "source" => extend_bracket_unique(rest, &mut pbf.src_addrs),
            "destination" => extend_bracket_unique(rest, &mut pbf.dst_addrs),
            "service" => extend_bracket_unique(rest, &mut pbf.services),
            "disabled" => {
                pbf.disabled = rest[0].eq_ignore_ascii_case("yes");
                2
            }
            "action" | "forwarding" => 1 + parse_panos_pbf_action(rest, pbf).max(1),
            "egress-interface" => {
                pbf.egress_iface = Some(rest[0].clone());
                2
            }
            "nexthop"
                if rest.len() >= 2 && matches!(rest[0].as_str(), "ip-address" | "ipv6-address") =>
            {
                pbf.nexthop_ip = parse_ip_host_or_cidr(&rest[1]).map(IpPrefix::addr);
                3
            }
            _ => 1,
        };
    }
    true
}

fn parse_panos_pbf_action(rest: &[String], pbf: &mut PendingPbfRule) -> usize {
    if rest.is_empty() {
        return 0;
    }
    let mut j = 0;
    match rest[0].to_ascii_lowercase().as_str() {
        "no-pbf" => {
            pbf.action = PendingPbfAction::NoPbf;
            return 1;
        }
        "discard" => {
            pbf.action = PendingPbfAction::Discard;
            return 1;
        }
        "forward" => {
            pbf.action = PendingPbfAction::Forward;
            j = 1;
        }
        _ => {}
    }
    while j < rest.len() {
        match rest[j].as_str() {
            "egress-interface" if j + 1 < rest.len() => {
                pbf.egress_iface = Some(rest[j + 1].clone());
                j += 2;
            }
            "nexthop"
                if j + 2 < rest.len()
                    && matches!(rest[j + 1].as_str(), "ip-address" | "ipv6-address") =>
            {
                pbf.nexthop_ip = parse_ip_host_or_cidr(&rest[j + 2]).map(IpPrefix::addr);
                j += 3;
            }
            "monitor" => break,
            _ => j += 1,
        }
    }
    j
}

fn apply_panos_pbf_services(services: &[String], entry: &mut PbrEntry) {
    for svc in services {
        let lower = svc.to_ascii_lowercase();
        if lower == "any" || lower == "application-default" {
            continue;
        }
        match lower.as_str() {
            "service-http" => {
                entry.protocol.get_or_insert(IpProtocol::Tcp);
                push_unique(&mut entry.dst_ports, PortRange::single(80));
            }
            "service-https" => {
                entry.protocol.get_or_insert(IpProtocol::Tcp);
                push_unique(&mut entry.dst_ports, PortRange::single(443));
            }
            _ => {
                if let Some((proto_s, port_s)) = lower.split_once('/')
                    && let Ok(port) = port_s.parse::<u16>()
                {
                    let proto = match proto_s {
                        "tcp" => Some(IpProtocol::Tcp),
                        "udp" => Some(IpProtocol::Udp),
                        _ => None,
                    };
                    if let Some(p) = proto {
                        entry.protocol.get_or_insert(p);
                        push_unique(&mut entry.dst_ports, PortRange::single(port));
                    }
                }
            }
        }
    }
}

type PbfScopeGroup = (Vec<String>, Vec<String>, Vec<PbrEntry>);

fn non_any(items: &[String]) -> Vec<String> {
    items
        .iter()
        .filter(|s| !s.eq_ignore_ascii_case("any"))
        .cloned()
        .collect()
}

fn push_pbf_entry(slot: &mut PbfScopeGroup, mut entry: PbrEntry) {
    entry.sequence = Some(u32::try_from((slot.2.len() + 1) * 10).unwrap_or(u32::MAX));
    slot.2.push(entry);
}

fn finalize_panos_pbf_rules(
    pbf_rules: OrderedMap<String, PendingPbfRule>,
    addr_book: &ScopedAddressBook,
    model: &mut NeutralConfig,
) {
    let mut grouped: OrderedMap<String, PbfScopeGroup> = OrderedMap::default();

    for (rule_name, pending) in pbf_rules.into_ordered_vec() {
        if pending.disabled {
            continue;
        }
        let vsys_ref = pending.vsys.as_deref();
        let mut proto_entry = PbrEntry {
            name: Some(rule_name),
            src_prefixes: addr_book.resolve_ip_refs(vsys_ref, &non_any(&pending.src_addrs)),
            dst_prefixes: addr_book.resolve_ip_refs(vsys_ref, &non_any(&pending.dst_addrs)),
            ..PbrEntry::default()
        };
        apply_panos_pbf_services(&pending.services, &mut proto_entry);
        match pending.action {
            PendingPbfAction::NoPbf => proto_entry.bypass = true,
            PendingPbfAction::Discard => proto_entry.drop = true,
            PendingPbfAction::Forward => {
                proto_entry.set_next_hop = pending.nexthop_ip;
                proto_entry.set_interface = pending.egress_iface;
            }
        }

        let zones = non_any(&pending.from_zones);
        let ifaces = non_any(&pending.from_ifaces);

        if !zones.is_empty() {
            for z in zones {
                let slot = grouped.entry_mut(format!("panos_pbf_{z}"));
                push_unique(&mut slot.0, z);
                push_pbf_entry(slot, proto_entry.clone());
            }
        } else if !ifaces.is_empty() {
            for ifname in ifaces {
                let slot = grouped.entry_mut(format!("panos_pbf_{ifname}"));
                push_unique(&mut slot.1, ifname);
                push_pbf_entry(slot, proto_entry.clone());
            }
        } else {
            push_pbf_entry(grouped.entry_mut("panos_pbf_any".to_string()), proto_entry);
        }
    }

    for (pol_name, (zones, ifaces, entries)) in grouped.into_ordered_vec() {
        if entries.is_empty() {
            continue;
        }
        let zone_member_ifaces: Vec<String> = zones
            .iter()
            .filter_map(|z| model.security_zones().and_then(|zs| zs.get(z)))
            .flat_map(|zcfg| zcfg.interfaces.iter().cloned())
            .collect();
        for ifname in zone_member_ifaces.into_iter().chain(ifaces) {
            ensure_iface(model, &ifname).security_mut().pbr_policy = Some(pol_name.clone());
        }
        model.overlays_mut().pbr_policies.insert(
            pol_name.clone(),
            PbrPolicy {
                name: pol_name,
                entries,
            },
        );
    }
}

fn emit_panos_pbf_rules(model: &NeutralConfig, lines: &mut Vec<String>) {
    let Some(pols) = model.pbr_policies() else {
        return;
    };
    for (pol_name, pol) in pols {
        let stripped = pol_name.strip_prefix("panos_pbf_");
        let is_zone =
            stripped.is_some_and(|s| model.security_zones().is_some_and(|zs| zs.contains_key(s)));
        let bound_ifaces: Vec<String> = model
            .interfaces
            .values()
            .filter(|i| i.pbr_policy() == Some(pol_name.as_str()))
            .map(|i| i.name.to_string())
            .collect();

        for (idx, entry) in pol.entries.iter().enumerate() {
            let rname = entry
                .name
                .clone()
                .unwrap_or_else(|| format!("{pol_name}_{}", idx + 1));
            let base = format!("set vsys vsys1 rulebase pbf rules {rname}");
            if is_zone && let Some(z) = stripped {
                lines.push(format!("{base} from zone [ {z} ]"));
            } else if !bound_ifaces.is_empty() {
                emit_panos_list(lines, &base, "from interface", &bound_ifaces);
            }
            emit_panos_list(
                lines,
                &base,
                "source",
                entry.src_prefixes.iter().map(ToString::to_string),
            );
            emit_panos_list(
                lines,
                &base,
                "destination",
                entry.dst_prefixes.iter().map(ToString::to_string),
            );
            let mut svcs = Vec::new();
            for r in &entry.dst_ports {
                if r.start() == r.end() {
                    match (entry.protocol, r.start()) {
                        (Some(IpProtocol::Tcp), 80) => svcs.push("service-http".to_string()),
                        (Some(IpProtocol::Tcp), 443) => svcs.push("service-https".to_string()),
                        (Some(IpProtocol::Tcp), p) => svcs.push(format!("tcp/{p}")),
                        (Some(IpProtocol::Udp), p) => svcs.push(format!("udp/{p}")),
                        _ => {}
                    }
                }
            }
            emit_panos_list(lines, &base, "service", &svcs);
            if entry.bypass {
                lines.push(format!("{base} action no-pbf"));
            } else if entry.drop {
                lines.push(format!("{base} action discard"));
            } else {
                let mut act = format!("{base} action forward");
                if let Some(iface) = &entry.set_interface {
                    let _ = write!(act, " egress-interface {iface}");
                }
                if let Some(nh) = entry
                    .set_next_hop
                    .or_else(|| entry.next_hops.first().map(|n| n.address))
                {
                    let kw = if nh.is_ipv6() {
                        "ipv6-address"
                    } else {
                        "ip-address"
                    };
                    let _ = write!(act, " nexthop {kw} {nh}");
                }
                lines.push(act);
            }
        }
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
        assert_eq!(model.zone_policies()[0].dst_prefixes().len(), 1);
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
        assert_eq!(model.zone_policies()[0].src_prefixes().len(), 1);
    }
}
