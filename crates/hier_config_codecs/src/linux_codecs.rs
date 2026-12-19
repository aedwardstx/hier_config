//! Parser and canonical emitter for Linux host/router networking snippets:
//!
//! - `ip addr` / `ip link` / `ip netns`
//! - `ip route ... [table <t>]` (mapped to per-VRF static routes)
//! - `ip rule add pref <p> [from ...] [to ...] [fwmark ...] [iif ...] lookup <t>|blackhole|unreachable`
//! - `iptables-save` (`*mangle` `-j MARK --set-mark` / `--set-dscp`, `*nat` `PREROUTING`/`POSTROUTING`, `*filter`)
//! - basic `nftables` rules (`nft add rule ...` and `table ... { chain ... { ... } }`)
//! - `tc qdisc`, `tc class`, and `tc filter` (`htb`, `tbf`, `fq_codel`, `prio`, `netem`,
//!   `clsact`, `ingress`, `sfq`, `flower`/`u32`/`fw` -> `drop`, `mirred egress redirect dev`,
//!   `nat`, `skbedit mark`, `police`, `flowid`/`classid`).

use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, DeviceConfig, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
    Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, LinuxMangleRule, LinuxPolicyRule, LinuxRuleAction,
    NatDirection, NatKind, NatRule, NetworkObjectGroup, NeutralConfig, NeutralInterface,
    NeutralVrf, PlatformExtensionData, PortRange, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, TcAction, TcClass, TcDirection, TcFilter, TcMatch, TcQdisc,
    TcQdiscKind, TcpFlags, VendorExtension,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

/// Error returned when parsing a Linux network configuration snippet fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxParseError {
    /// 1-based line number where the error occurred.
    pub line: usize,
    /// Human-readable error detail.
    pub message: String,
}

fn err(line: usize, message: impl Into<String>) -> LinuxParseError {
    LinuxParseError {
        line,
        message: message.into(),
    }
}

impl fmt::Display for LinuxParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl Error for LinuxParseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IptablesFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConntrackState {
    New,
    Established,
    Related,
    Invalid,
    Untracked,
    Snat,
    Dnat,
}

impl ConntrackState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::New => "NEW",
            Self::Established => "ESTABLISHED",
            Self::Related => "RELATED",
            Self::Invalid => "INVALID",
            Self::Untracked => "UNTRACKED",
            Self::Snat => "SNAT",
            Self::Dnat => "DNAT",
        }
    }
}

struct LinuxCtx<'a> {
    model: &'a mut NeutralConfig,
    vendor_ext: &'a mut Option<Box<VendorExtension>>,
    nat_seq: usize,
}

impl<'a> LinuxCtx<'a> {
    fn new(model: &'a mut NeutralConfig, vendor_ext: &'a mut Option<Box<VendorExtension>>) -> Self {
        let nat_seq = model.nat_rules().len();
        Self {
            model,
            vendor_ext,
            nat_seq,
        }
    }

    fn ext_mut(&mut self) -> &mut PlatformExtensionData {
        self.vendor_ext
            .get_or_insert_with(|| {
                Box::new(VendorExtension::Linux(PlatformExtensionData::default()))
            })
            .data_mut()
    }

    fn ensure_vrf(&mut self, name: &str) {
        ensure_vrf(self.model, name);
    }

    fn push_mangle(&mut self, rule: ParsedFirewallRule) {
        self.ext_mut().linux_mangle_rules.push(LinuxMangleRule {
            interface: rule.in_iface,
            matcher: rule.matcher,
            set_mark: rule.set_mark,
            set_dscp: rule.set_dscp,
        });
    }

    fn push_nat(
        &mut self,
        prefix: &str,
        kind_tag: &str,
        rule: &ParsedFirewallRule,
        translated: Option<IpAddr>,
    ) {
        self.nat_seq += 1;
        let name = format!("{prefix}_{kind_tag}_{}", self.nat_seq);
        let is_dnat = kind_tag == "dnat";
        let is_masq = kind_tag == "masq";
        let (direction, kind, match_prefix, match_port, translated_port, interface) = if is_dnat {
            (
                NatDirection::Destination,
                NatKind::Static,
                rule.matcher.dst_prefix,
                rule.matcher.dst_port.map(PortRange::start),
                rule.to_dest_port,
                rule.in_iface.clone(),
            )
        } else {
            (
                NatDirection::Source,
                if is_masq {
                    NatKind::DynamicPool
                } else {
                    NatKind::Static
                },
                rule.matcher.src_prefix,
                (!is_masq)
                    .then(|| rule.matcher.src_port.map(PortRange::start))
                    .flatten(),
                if is_masq { None } else { rule.to_src_port },
                rule.out_iface.clone(),
            )
        };
        let ip_protocol = (!is_masq)
            .then_some(rule.matcher.protocol)
            .flatten()
            .and_then(|p| match p {
                IpProtocol::Tcp => Some(6),
                IpProtocol::Udp => Some(17),
                IpProtocol::Icmp => Some(1),
                IpProtocol::Icmpv6 => Some(58),
                IpProtocol::Number(n) => Some(n),
                _ => None,
            });
        let translated_prefix = translated.and_then(|ip| match ip {
            IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
            IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
        });
        self.model.security_mut().nat_rules.push(NatRule {
            name,
            direction,
            kind,
            match_acl: None,
            match_prefix,
            translated_prefix,
            ip_protocol,
            match_port,
            translated_port,
            pool_name: None,
            interface,
            vrf: None,
            overload: is_masq,
            match_route_map: None,
            reversible: false,
        });
    }
}

struct TokenCursor<'a> {
    tokens: &'a [&'a str],
    pos: usize,
}

impl<'a> TokenCursor<'a> {
    const fn new(tokens: &'a [&'a str]) -> Self {
        Self { tokens, pos: 0 }
    }
    fn next(&mut self) -> Option<&'a str> {
        let tok = self.tokens.get(self.pos).copied()?;
        self.pos += 1;
        Some(tok)
    }
    fn next_str(&mut self) -> Option<String> {
        self.next().map(ToString::to_string)
    }
    fn next_unquoted(&mut self) -> Option<String> {
        self.next().map(|v| v.trim_matches('"').to_string())
    }
    fn req(&mut self, line_no: usize, msg: &str) -> Result<&'a str, LinuxParseError> {
        self.next().ok_or_else(|| err(line_no, msg))
    }
    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.pos).copied()
    }
    fn eat(&mut self, expected: &str) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
}

fn parse_mark_u32(raw: &str) -> Option<u32> {
    parse_u32_hex_or_dec(raw.split('/').next().unwrap_or(raw))
}

fn ensure_interface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name))
}

/// Parses a Linux networking snippet (`ip`, `iptables-save`, `ip6tables-save`, `nftables`, `tc`)
/// into a fresh [`DeviceConfig`].
///
/// # Errors
///
/// Returns [`LinuxParseError`] if a recognized command has malformed arguments.
pub fn parse_linux_network_config(input: &str) -> Result<DeviceConfig, LinuxParseError> {
    let mut device = DeviceConfig::from_model(NeutralConfig::new());
    parse_linux_network_config_into(input, &mut device)?;
    Ok(device)
}

/// Parses a Linux networking snippet and merges the extracted entities into `device`.
///
/// # Errors
///
/// Returns [`LinuxParseError`] if a recognized command has malformed arguments.
pub fn parse_linux_network_config_into(
    input: &str,
    device: &mut DeviceConfig,
) -> Result<(), LinuxParseError> {
    parse_linux_network_config_with_family_into(
        input,
        IptablesFamily::V4,
        &mut device.neutral,
        &mut device.vendor_ext,
    )
}

/// Parses an `ip6tables-save` (IPv6) rule set and merges it into `device.neutral.ipv6_acls`.
///
/// # Errors
///
/// Returns [`LinuxParseError`] if a recognized command has malformed arguments.
pub fn parse_ip6tables_save_into(
    input: &str,
    device: &mut DeviceConfig,
) -> Result<(), LinuxParseError> {
    parse_linux_network_config_with_family_into(
        input,
        IptablesFamily::V6,
        &mut device.neutral,
        &mut device.vendor_ext,
    )
}

/// Parses both an IPv4 `iptables-save` snippet and an IPv6 `ip6tables-save` snippet
/// simultaneously for a single Linux host, populating both `ipv4_acls` and `ipv6_acls`.
///
/// # Errors
///
/// Returns [`LinuxParseError`] if either rule set contains malformed arguments.
pub fn parse_linux_dual_stack_iptables(
    iptables_v4: &str,
    ip6tables_v6: &str,
) -> Result<DeviceConfig, LinuxParseError> {
    let mut device = DeviceConfig::from_model(NeutralConfig::new());
    parse_linux_dual_stack_iptables_into(iptables_v4, ip6tables_v6, &mut device)?;
    Ok(device)
}

/// Parses both an IPv4 `iptables-save` snippet and an IPv6 `ip6tables-save` snippet
/// and merges them into `device`, populating both `ipv4_acls` and `ipv6_acls`.
///
/// # Errors
///
/// Returns [`LinuxParseError`] if either rule set contains malformed arguments.
pub fn parse_linux_dual_stack_iptables_into(
    iptables_v4: &str,
    ip6tables_v6: &str,
    device: &mut DeviceConfig,
) -> Result<(), LinuxParseError> {
    parse_linux_network_config_into(iptables_v4, device)?;
    parse_ip6tables_save_into(ip6tables_v6, device)
}

fn parse_linux_network_config_with_family_into(
    input: &str,
    default_family: IptablesFamily,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let mut ctx = LinuxCtx::new(model, vendor_ext);
    let trimmed_all = input.trim();
    if trimmed_all.starts_with('{')
        && let Ok(json_val) = serde_json::from_str::<Value>(trimmed_all)
        && json_val.get("nftables").is_some()
    {
        parse_nftables_json_into(&json_val, &mut ctx);
        return Ok(());
    }

    let mut current_iptables_table: Option<String> = None;
    let mut current_iptables_family = default_family;
    let mut nft_state = NftTextState::default();
    let mut ipset_types: BTreeMap<String, String> = BTreeMap::new();
    let mut ipset_families: BTreeMap<String, IptablesFamily> = BTreeMap::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            continue;
        }
        if trimmed.starts_with('#') {
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("ip6tables-save") {
                current_iptables_family = IptablesFamily::V6;
            } else if lower.contains("iptables-save") {
                current_iptables_family = IptablesFamily::V4;
            }
            continue;
        }
        if let Some(tbl) = trimmed.strip_prefix('*') {
            current_iptables_table = Some(tbl.trim().to_ascii_lowercase());
            continue;
        }
        if trimmed == "COMMIT" {
            current_iptables_table = None;
            continue;
        }
        if trimmed.starts_with("-A ") {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            if tokens.len() >= 2 {
                let table = current_iptables_table.as_deref().unwrap_or("filter");
                let parsed = parse_iptables_tokens(&tokens[2..], line_no)?;
                apply_iptables_rule(
                    table,
                    tokens[1],
                    current_iptables_family,
                    &ipset_families,
                    parsed,
                    &mut ctx,
                );
            }
            continue;
        }
        if handle_nft_line(trimmed, &mut nft_state, line_no, &mut ctx)? {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        match tokens.first().copied() {
            Some("ip") => parse_ip_command(&tokens[1..], line_no, &mut ctx)?,
            Some("tc") => parse_tc_command(&tokens[1..], line_no, &mut ctx)?,
            Some("ipset") => {
                parse_ipset_command(
                    &tokens[1..],
                    &mut ipset_types,
                    &mut ipset_families,
                    line_no,
                    ctx.model,
                )?;
            }
            Some("create" | "add") => {
                parse_ipset_command(
                    &tokens,
                    &mut ipset_types,
                    &mut ipset_families,
                    line_no,
                    ctx.model,
                )?;
            }
            _ => {}
        }
    }

    Ok(())
}

#[derive(Default)]
struct NftTextState {
    table_family: Option<String>,
    chain: Option<String>,
    chain_policy_drop: bool,
    set_name: Option<String>,
    in_set_elements: bool,
}

fn handle_nft_line(
    trimmed: &str,
    state: &mut NftTextState,
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<bool, LinuxParseError> {
    if state.set_name.is_some() {
        return Ok(handle_nft_set_body_line(trimmed, state, ctx.model));
    }
    if trimmed.starts_with("table ") && trimmed.ends_with('{') {
        state.table_family = trimmed
            .split_whitespace()
            .nth(1)
            .map(str::to_ascii_lowercase);
        return Ok(true);
    }
    if trimmed.starts_with("set ") && trimmed.ends_with('{') {
        if let Some(name) = trimmed.split_whitespace().nth(1) {
            ensure_network_object_group(ctx.model, name);
            state.set_name = Some(name.to_string());
            state.in_set_elements = false;
        }
        return Ok(true);
    }
    if trimmed.starts_with("type ") && trimmed.contains("hook ") {
        state.chain_policy_drop |= trimmed.contains("policy drop");
        return Ok(true);
    }
    if trimmed.starts_with("chain ") && trimmed.ends_with('{') {
        if let Some(name) = trimmed.split_whitespace().nth(1) {
            state.chain = Some(name.to_string());
            state.chain_policy_drop = false;
        }
        return Ok(true);
    }
    if trimmed == "}" {
        if let Some(chain) = state.chain.take() {
            if state.chain_policy_drop {
                append_nft_default_drop_policy(&chain, state.table_family.as_deref(), ctx.model);
            }
            state.chain_policy_drop = false;
        } else {
            state.table_family = None;
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("nft add rule ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 4 {
            let rule = parse_nft_tokens(&parts[3..], line_no)?;
            apply_nft_rule(parts[2], Some(parts[0]), rule, ctx);
        }
        return Ok(true);
    }
    if let Some(chain) = state.chain.as_deref() {
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let rule = parse_nft_tokens(&tokens, line_no)?;
        apply_nft_rule(chain, state.table_family.as_deref(), rule, ctx);
        return Ok(true);
    }
    Ok(false)
}

fn handle_nft_set_body_line(
    trimmed: &str,
    state: &mut NftTextState,
    model: &mut NeutralConfig,
) -> bool {
    let Some(set_name) = state.set_name.clone() else {
        return false;
    };
    if trimmed == "}" {
        if state.in_set_elements {
            state.in_set_elements = false;
        } else {
            state.set_name = None;
        }
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once("elements") {
        let after_eq = rhs.trim_start().strip_prefix('=').unwrap_or(rhs).trim();
        extract_nft_set_elements(after_eq, &set_name, model);
        if after_eq.contains('{') && !after_eq.contains('}') {
            state.in_set_elements = true;
        }
        return true;
    }
    if state.in_set_elements {
        extract_nft_set_elements(trimmed, &set_name, model);
        if trimmed.contains('}') {
            state.in_set_elements = false;
        }
    }
    true
}

fn extract_nft_set_elements(raw: &str, set_name: &str, model: &mut NeutralConfig) {
    let cleaned = raw.trim_matches(|c| matches!(c, '{' | '}' | ';'));
    for part in cleaned.split([',', ';']) {
        let tok = part.trim().trim_matches(|c| matches!(c, '{' | '}' | '"'));
        if !tok.is_empty()
            && let Some(prefix) = parse_ip_or_prefix(tok)
        {
            add_prefix_to_object_group(model, set_name, prefix);
        }
    }
}

fn append_nft_default_drop_policy(chain: &str, family: Option<&str>, model: &mut NeutralConfig) {
    let acl_name = format!("nft_{}", chain.to_ascii_lowercase());
    let matcher = TcMatch::default();
    let extra = AclExtraMatch::default();
    let spec = FirewallAclSpec {
        acl_name: &acl_name,
        line_name: Some("nft_policy:drop".to_string()),
        action: AclAction::Deny,
        matcher: &matcher,
        tcp_flags: None,
        tracked: false,
        in_iface: None,
        extra: &extra,
    };
    if family != Some("ip6") {
        push_firewall_acl(IptablesFamily::V4, &spec, model);
    }
    if matches!(family, Some("ip6" | "inet")) {
        push_firewall_acl(IptablesFamily::V6, &spec, model);
    }
}

// ---------------------------------------------------------------------------
// Canonical Linux emitter
// ---------------------------------------------------------------------------

/// Emits a canonical Linux networking snippet (`ip`, `iptables-save`, `tc`)
/// representing the Linux-relevant fields of `model`.
#[must_use]
pub fn emit_linux_network_config(device: &DeviceConfig) -> String {
    let model = &device.neutral;
    let ext = device.vendor_ext.as_deref().map(VendorExtension::data);
    let mut out = String::new();
    for iface in model.interfaces.values() {
        for addr in iface.ipv4_addresses() {
            let _ = writeln!(out, "ip addr add {addr} dev {}", iface.name);
        }
        for addr in iface.ipv6_addresses() {
            let _ = writeln!(out, "ip addr add {addr} dev {}", iface.name);
        }
        if !iface.enabled {
            let _ = writeln!(out, "ip link set dev {} down", iface.name);
        }
    }
    emit_routes(&mut out, model);
    if let Some(ext) = ext {
        emit_policy_rules(&mut out, ext);
        emit_iptables_mangle(&mut out, ext);
    }
    emit_iptables_nat(&mut out, model);
    if let Some(ext) = ext {
        emit_tc_qdiscs(&mut out, ext);
        emit_tc_classes(&mut out, ext);
        emit_tc_filters(&mut out, ext);
    }
    out
}

fn emit_routes(out: &mut String, model: &NeutralConfig) {
    for route in &model.routing.static_routes {
        let mut line = match &route.next_hop {
            StaticRouteNextHop::Ip { address } => {
                format!("ip route add {} via {address}", route.prefix)
            }
            StaticRouteNextHop::Interface { interface } => {
                format!("ip route add {} dev {interface}", route.prefix)
            }
            StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                format!(
                    "ip route add {} via {address} dev {interface}",
                    route.prefix
                )
            }
            StaticRouteNextHop::Discard => format!("ip route add blackhole {}", route.prefix),
            StaticRouteNextHop::NextVrf { vrf } => {
                format!("ip route add {} table {vrf}", route.prefix)
            }
        };
        if route.vrf != DEFAULT_VRF && !matches!(route.next_hop, StaticRouteNextHop::NextVrf { .. })
        {
            let _ = write!(line, " table {}", route.vrf);
        }
        let _ = writeln!(out, "{line}");
    }
}

fn push_opt<T: fmt::Display>(line: &mut String, prefix: &str, val: Option<T>) {
    if let Some(v) = val {
        let _ = write!(line, " {prefix} {v}");
    }
}

fn emit_policy_rules(out: &mut String, ext: &PlatformExtensionData) {
    let mut rules = ext.linux_policy_rules.clone();
    rules.sort_by_key(|r| r.priority);
    for rule in &rules {
        let mut line = format!("ip rule add pref {}", rule.priority);
        push_opt(&mut line, "from", rule.src_prefix);
        push_opt(&mut line, "to", rule.dst_prefix);
        if let Some(mark) = rule.fwmark {
            let _ = write!(line, " fwmark 0x{mark:x}");
        }
        push_opt(&mut line, "iif", rule.iif.as_deref());
        match &rule.action {
            LinuxRuleAction::Lookup { table } => {
                let _ = write!(line, " lookup {table}");
            }
            LinuxRuleAction::Blackhole => line.push_str(" blackhole"),
            LinuxRuleAction::Unreachable => line.push_str(" unreachable"),
        }
        let _ = writeln!(out, "{line}");
    }
}

fn emit_iptables_mangle(out: &mut String, ext: &PlatformExtensionData) {
    if ext.linux_mangle_rules.is_empty() {
        return;
    }
    out.push_str("*mangle\n");
    for rule in &ext.linux_mangle_rules {
        let mut line = String::from("-A PREROUTING");
        push_opt(&mut line, "-i", rule.interface.as_deref());
        append_tc_match(&mut line, &rule.matcher, false);
        if let Some(mark) = rule.set_mark {
            let _ = write!(line, " -j MARK --set-mark 0x{mark:x}");
        } else if let Some(dscp) = rule.set_dscp {
            let _ = write!(line, " -j DSCP --set-dscp {dscp}");
        }
        let _ = writeln!(out, "{line}");
    }
    out.push_str("COMMIT\n");
}

fn emit_iptables_nat(out: &mut String, model: &NeutralConfig) {
    if model.nat_rules().is_empty() {
        return;
    }
    out.push_str("*nat\n");
    for nat in model.nat_rules() {
        let (chain, iface_flag, prefix_flag, pflag) = match nat.direction {
            NatDirection::Destination => ("PREROUTING", "-i", "-d", "--dport"),
            NatDirection::Source => ("POSTROUTING", "-o", "-s", "--sport"),
        };
        let mut line = format!("-A {chain}");
        push_opt(&mut line, iface_flag, nat.interface.as_deref());
        push_opt(&mut line, prefix_flag, nat.match_ipv4_prefix());
        push_opt(
            &mut line,
            "-p",
            nat.ip_protocol.map(|p| if p == 17 { "udp" } else { "tcp" }),
        );
        push_opt(&mut line, pflag, nat.match_port);
        if nat.overload && nat.translated_prefix.is_none() {
            line.push_str(" -j MASQUERADE");
        } else if let Some(tr) = nat.translated_ipv4_prefix() {
            let target = match nat.direction {
                NatDirection::Destination => "DNAT --to-destination",
                NatDirection::Source => "SNAT --to-source",
            };
            if let Some(tp) = nat.translated_port {
                let _ = write!(line, " -j {target} {}:{tp}", tr.addr());
            } else {
                let _ = write!(line, " -j {target} {}", tr.addr());
            }
        }
        let _ = writeln!(out, "{line}");
    }
    out.push_str("COMMIT\n");
}

fn emit_tc_qdiscs(out: &mut String, ext: &PlatformExtensionData) {
    for qdisc in &ext.linux_tc.qdiscs {
        let mut line = format!("tc qdisc add dev {}", qdisc.interface);
        match qdisc.kind {
            TcQdiscKind::Clsact => line.push_str(" clsact"),
            TcQdiscKind::Ingress => line.push_str(" ingress"),
            _ => {
                if let Some(parent) = &qdisc.parent {
                    let _ = write!(line, " parent {parent}");
                } else {
                    line.push_str(" root");
                }
                if !qdisc.handle.is_empty() {
                    let _ = write!(line, " handle {}", qdisc.handle);
                }
                let _ = write!(line, " {}", qdisc.kind.as_str());
                push_opt(&mut line, "default", qdisc.default_class.as_deref());
                if let Some(delay) = qdisc.delay_ms {
                    let _ = write!(line, " delay {delay}ms");
                }
                if let Some(loss) = qdisc.loss_pct_x100 {
                    let (whole, frac) = (loss / 100, loss % 100);
                    if frac == 0 {
                        let _ = write!(line, " loss {whole}%");
                    } else {
                        let _ = write!(line, " loss {whole}.{frac:02}%");
                    }
                }
            }
        }
        let _ = writeln!(out, "{line}");
    }
}

fn emit_tc_classes(out: &mut String, ext: &PlatformExtensionData) {
    for class in &ext.linux_tc.classes {
        let mut line = format!(
            "tc class add dev {} parent {} classid {} htb rate {}",
            class.interface,
            class.parent,
            class.handle,
            format_tc_rate(class.rate_bps),
        );
        push_opt(&mut line, "ceil", class.ceil_bps.map(format_tc_rate));
        push_opt(&mut line, "prio", class.priority);
        let _ = writeln!(out, "{line}");
    }
}

fn emit_tc_filters(out: &mut String, ext: &PlatformExtensionData) {
    let mut filters = ext.linux_tc.filters.clone();
    filters.sort_by_key(|f| (f.interface.clone(), f.direction as u8, f.priority));
    for filter in &filters {
        let dir = match filter.direction {
            TcDirection::Ingress => "ingress",
            TcDirection::Egress => "egress",
        };
        let mut line = format!(
            "tc filter add dev {} {dir} protocol ip pref {} flower",
            filter.interface, filter.priority
        );
        append_tc_match(&mut line, &filter.matcher, true);
        for action in &filter.actions {
            append_tc_action(&mut line, action);
        }
        let _ = writeln!(out, "{line}");
    }
}

fn append_tc_match(line: &mut String, matcher: &TcMatch, flower: bool) {
    let (sf, df, pf, spf, dpf) = if flower {
        ("src_ip", "dst_ip", "ip_proto", "src_port", "dst_port")
    } else {
        ("-s", "-d", "-p", "--sport", "--dport")
    };
    push_opt(line, sf, matcher.src_prefix);
    push_opt(line, df, matcher.dst_prefix);
    push_opt(line, pf, matcher.protocol.and_then(proto_to_keyword));
    push_opt(line, spf, matcher.src_port.map(format_port_range));
    push_opt(line, dpf, matcher.dst_port.map(format_port_range));
    if let Some(dscp) = matcher.dscp {
        if flower {
            let _ = write!(line, " ip_tos 0x{:02x}/0xfc", dscp << 2);
        } else {
            let _ = write!(line, " -m dscp --dscp {dscp}");
        }
    }
    if let Some(mark) = matcher.fwmark {
        let mf = if flower { "fwmark" } else { "-m mark --mark" };
        let _ = write!(line, " {mf} 0x{mark:x}");
    }
}

fn append_tc_action(line: &mut String, action: &TcAction) {
    match action {
        TcAction::Drop => line.push_str(" action drop"),
        TcAction::MirredRedirect { target_iface } => {
            let _ = write!(line, " action mirred egress redirect dev {target_iface}");
        }
        TcAction::Nat {
            direction,
            translated_ip,
        } => {
            let dir_kw = match direction {
                NatDirection::Destination => "ingress",
                NatDirection::Source => "egress",
            };
            let _ = write!(line, " action nat {dir_kw} 0.0.0.0/0 {translated_ip}");
        }
        TcAction::SkbEditMark(mark) => {
            let _ = write!(line, " action skbedit mark 0x{mark:x}");
        }
        TcAction::SetDscp(dscp) => {
            let _ = write!(line, " action set_dscp {dscp}");
        }
        TcAction::Police {
            rate_bps,
            exceed_drop,
        } => {
            let mode = if *exceed_drop { "drop" } else { "continue" };
            let _ = write!(
                line,
                " action police rate {} conform-exceed {mode}",
                format_tc_rate(*rate_bps)
            );
        }
        TcAction::Classify(classid) => {
            let _ = write!(line, " flowid {classid}");
        }
    }
}

/// Parses a `tc` rate string (e.g. `"100mbit"`, `"1gbit"`, `"500kbit"`, `"1000000"`)
/// into bits per second (`u64`).
#[must_use]
pub fn parse_tc_rate_bps(token: &str) -> Option<u64> {
    const UNITS: &[(&str, u64)] = &[
        ("gbit", 1_000_000_000),
        ("gbps", 1_000_000_000),
        ("mbit", 1_000_000),
        ("mbps", 1_000_000),
        ("kbit", 1_000),
        ("kbps", 1_000),
        ("bit", 1),
        ("bps", 1),
    ];
    let lower = token.trim().to_ascii_lowercase();
    let (num_str, mult) = UNITS
        .iter()
        .find_map(|&(suffix, m)| lower.strip_suffix(suffix).map(|s| (s, m)))
        .unwrap_or((lower.as_str(), 1));
    num_str.parse::<u64>().ok()?.checked_mul(mult)
}

/// Formats a bit-per-second rate into a canonical `tc` rate literal.
#[must_use]
pub fn format_tc_rate(rate_bps: u64) -> String {
    for (unit, div) in [
        ("gbit", 1_000_000_000),
        ("mbit", 1_000_000),
        ("kbit", 1_000),
    ] {
        if rate_bps > 0 && rate_bps.is_multiple_of(div) {
            return format!("{}{unit}", rate_bps / div);
        }
    }
    format!("{rate_bps}bit")
}

/// Parses a 6-bit DSCP token (numeric `0..=63`, hex `0x..`, or standard name such as `ef`, `af41`, `cs6`).
#[must_use]
pub fn parse_dscp_value(token: &str) -> Option<u8> {
    const NAMES: &[(&str, u8)] = &[
        ("be", 0),
        ("default", 0),
        ("cs0", 0),
        ("cs1", 8),
        ("af11", 10),
        ("af12", 12),
        ("af13", 14),
        ("cs2", 16),
        ("af21", 18),
        ("af22", 20),
        ("af23", 22),
        ("cs3", 24),
        ("af31", 26),
        ("af32", 28),
        ("af33", 30),
        ("cs4", 32),
        ("af41", 34),
        ("af42", 36),
        ("af43", 38),
        ("cs5", 40),
        ("ef", 46),
        ("cs6", 48),
        ("cs7", 56),
    ];
    let lower = token.trim().to_ascii_lowercase();
    NAMES
        .iter()
        .find_map(|&(name, val)| (name == lower).then_some(val))
        .or_else(|| {
            parse_u32_hex_or_dec(&lower)
                .and_then(|v| u8::try_from(v).ok())
                .filter(|&v| v <= 63)
        })
}

// ---------------------------------------------------------------------------
// `ip` command parsing
// ---------------------------------------------------------------------------

fn parse_ip_command(
    mut tokens: &[&str],
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<(), LinuxParseError> {
    let mut netns: Option<String> = None;
    while let Some(&first) = tokens.first() {
        if first == "-n" || first == "-netns" {
            let ns = *tokens
                .get(1)
                .ok_or_else(|| err(line_no, "missing netns name after -n"))?;
            netns = Some(ns.to_string());
            ctx.ensure_vrf(ns);
            tokens = &tokens[2..];
        } else if first == "-4" || first == "-6" {
            tokens = &tokens[1..];
        } else {
            break;
        }
    }
    let Some(&subcmd) = tokens.first() else {
        return Ok(());
    };
    let rest = &tokens[1..];
    match subcmd {
        "netns" => match rest.first().copied() {
            Some("add") => {
                if let Some(&ns) = rest.get(1) {
                    ctx.ensure_vrf(ns);
                }
                Ok(())
            }
            Some("exec") => {
                let ns = *rest
                    .get(1)
                    .ok_or_else(|| err(line_no, "missing namespace after ip netns exec"))?;
                ctx.ensure_vrf(ns);
                let inner = &rest[2..];
                if inner.first().copied() == Some("ip") {
                    let mut prefixed = vec!["-n", ns];
                    prefixed.extend_from_slice(&inner[1..]);
                    return parse_ip_command(&prefixed, line_no, ctx);
                }
                if inner.first().copied() == Some("tc") {
                    return parse_tc_command(&inner[1..], line_no, ctx);
                }
                Ok(())
            }
            _ => Ok(()),
        },
        "addr" | "address" | "a" => parse_ip_addr(rest, netns.as_deref(), line_no, ctx.model),
        "link" | "l" => {
            parse_ip_link(rest, netns.as_deref(), ctx.model);
            Ok(())
        }
        "route" | "r" => parse_ip_route(rest, netns.as_deref(), line_no, ctx.model),
        "rule" | "ru" => parse_ip_rule(rest, line_no, ctx),
        _ => Ok(()),
    }
}

fn parse_ip_addr(
    tokens: &[&str],
    netns: Option<&str>,
    line_no: usize,
    model: &mut NeutralConfig,
) -> Result<(), LinuxParseError> {
    let Some(&"add" | &"replace" | &"change") = tokens.first() else {
        return Ok(());
    };
    let args = &tokens[1..];
    let prefix_str = *args
        .first()
        .ok_or_else(|| err(line_no, "missing prefix in ip addr"))?;
    let prefix = parse_ip_or_prefix(prefix_str)
        .ok_or_else(|| err(line_no, format!("invalid prefix '{prefix_str}'")))?;
    let dev = args
        .windows(2)
        .find_map(|w| (w[0] == "dev").then_some(w[1]))
        .ok_or_else(|| err(line_no, "missing 'dev <iface>' in ip addr"))?;

    let iface = ensure_interface(model, dev);
    if let Some(ns) = netns {
        iface.l3_mut().vrf = Some(ns.to_string());
    }
    match prefix {
        IpPrefix::V4(v4) if !iface.ipv4_addresses().contains(&v4) => {
            iface.l3_mut().ipv4_addresses.push(v4);
        }
        IpPrefix::V6(v6) if !iface.ipv6_addresses().contains(&v6) => {
            iface.l3_mut().ipv6_addresses.push(v6);
        }
        _ => {}
    }
    Ok(())
}

fn parse_ip_link(tokens: &[&str], netns: Option<&str>, model: &mut NeutralConfig) {
    if tokens.first().copied() != Some("set") {
        return;
    }
    let mut cur = TokenCursor::new(&tokens[1..]);
    let (mut dev, mut enabled, mut vrf) = (None, None, netns.map(ToString::to_string));
    while let Some(tok) = cur.next() {
        match tok {
            "dev" => dev = cur.next(),
            "up" | "down" => enabled = Some(tok == "up"),
            "master" | "netns" => {
                if let Some(target) = cur.next() {
                    vrf = Some(target.to_string());
                    ensure_vrf(model, target);
                }
            }
            other if dev.is_none() => dev = Some(other),
            _ => {}
        }
    }
    if let Some(iface_name) = dev {
        let iface = ensure_interface(model, iface_name);
        if let Some(en) = enabled {
            iface.enabled = en;
        }
        if let Some(v) = vrf {
            iface.l3_mut().vrf = Some(v);
        }
    }
}

fn parse_ip_route(
    tokens: &[&str],
    netns: Option<&str>,
    line_no: usize,
    model: &mut NeutralConfig,
) -> Result<(), LinuxParseError> {
    let Some(&"add" | &"replace" | &"change" | &"append") = tokens.first() else {
        return Ok(());
    };
    let args = &tokens[1..];
    let is_blackhole = args
        .first()
        .is_some_and(|t| matches!(*t, "blackhole" | "unreachable" | "prohibit"));
    let start = usize::from(is_blackhole);
    let dest_tok = *args
        .get(start)
        .ok_or_else(|| err(line_no, "missing destination in ip route"))?;

    let mut cur = TokenCursor::new(&args[start + 1..]);
    let (mut via, mut dev, mut metric) = (None, None, None);
    let mut table = netns.map(ToString::to_string);
    while let Some(tok) = cur.next() {
        match tok {
            "via" => {
                let ip_s = cur.req(line_no, "missing IP after via")?;
                via = Some(
                    ip_s.parse::<IpAddr>()
                        .map_err(|_| err(line_no, format!("invalid via IP '{ip_s}'")))?,
                );
            }
            "dev" => dev = Some(cur.req(line_no, "missing interface after dev")?.to_string()),
            "table" => table = Some(cur.req(line_no, "missing table name")?.to_string()),
            "metric" => {
                metric = cur
                    .next()
                    .and_then(|m| m.parse::<u32>().ok())
                    .map(|v| u8::try_from(v).unwrap_or(u8::MAX));
            }
            _ => {}
        }
    }

    let prefix = if dest_tok == "default" {
        if matches!(via, Some(IpAddr::V6(_))) {
            IpPrefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0).expect("valid /0"))
        } else {
            IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid /0"))
        }
    } else {
        parse_ip_or_prefix(dest_tok)
            .ok_or_else(|| err(line_no, format!("invalid route prefix '{dest_tok}'")))?
    };
    let vrf = match table.as_deref() {
        None | Some("main" | "default") => DEFAULT_VRF.to_string(),
        Some(custom) => {
            ensure_vrf(model, custom);
            custom.to_string()
        }
    };
    let next_hop = if is_blackhole {
        StaticRouteNextHop::Discard
    } else {
        match (dev, via) {
            (Some(interface), Some(address)) => {
                StaticRouteNextHop::InterfaceAndIp { interface, address }
            }
            (None, Some(address)) => StaticRouteNextHop::Ip { address },
            (Some(interface), None) => StaticRouteNextHop::Interface { interface },
            (None, None) => return Err(err(line_no, "ip route requires via, dev, or blackhole")),
        }
    };

    model.routing.static_routes.push(StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance: metric,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    Ok(())
}

fn parse_ip_rule(
    tokens: &[&str],
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<(), LinuxParseError> {
    if tokens.first().copied() != Some("add") {
        return Ok(());
    }
    let (mut priority, mut src_prefix, mut dst_prefix) = (32766u32, None, None);
    let (mut fwmark, mut iif, mut action) = (None, None, None);
    let mut cur = TokenCursor::new(&tokens[1..]);
    while let Some(tok) = cur.next() {
        match tok {
            "pref" | "prio" | "priority" => {
                let p = cur.req(line_no, "missing priority value")?;
                priority = p
                    .parse::<u32>()
                    .map_err(|_| err(line_no, format!("invalid ip rule priority '{p}'")))?;
            }
            "from" | "to" => {
                let s = cur.req(line_no, &format!("missing prefix after {tok}"))?;
                if s != "all" {
                    let pfx = parse_ip_or_prefix(s)
                        .ok_or_else(|| err(line_no, format!("invalid {tok} prefix '{s}'")))?;
                    if tok == "from" {
                        src_prefix = Some(pfx);
                    } else {
                        dst_prefix = Some(pfx);
                    }
                }
            }
            "fwmark" => {
                let m = cur.req(line_no, "missing value after fwmark")?;
                fwmark = Some(
                    parse_mark_u32(m)
                        .ok_or_else(|| err(line_no, format!("invalid fwmark '{m}'")))?,
                );
            }
            "iif" => iif = Some(cur.req(line_no, "missing interface after iif")?.to_string()),
            "lookup" | "table" => {
                let tbl = cur.req(line_no, "missing table after lookup")?;
                ctx.ensure_vrf(tbl);
                action = Some(LinuxRuleAction::Lookup {
                    table: tbl.to_string(),
                });
            }
            "blackhole" => action = Some(LinuxRuleAction::Blackhole),
            "unreachable" | "prohibit" => action = Some(LinuxRuleAction::Unreachable),
            _ => {}
        }
    }
    let action = action.ok_or_else(|| {
        err(
            line_no,
            "ip rule requires lookup <table>, blackhole, or unreachable",
        )
    })?;
    ctx.ext_mut().linux_policy_rules.push(LinuxPolicyRule {
        priority,
        src_prefix,
        dst_prefix,
        fwmark,
        iif,
        action,
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// `iptables-save` parsing
// ---------------------------------------------------------------------------

#[derive(Default)]
struct AclExtraMatch {
    src_object_group: Option<String>,
    dst_object_group: Option<String>,
    service_object_group: Option<String>,
    extra_src_ports: Vec<PortRange>,
    extra_dst_ports: Vec<PortRange>,
}

#[derive(Default)]
struct ParsedFirewallRule {
    in_iface: Option<String>,
    out_iface: Option<String>,
    matcher: TcMatch,
    extra: AclExtraMatch,
    target: Option<String>,
    set_mark: Option<u32>,
    set_dscp: Option<u8>,
    to_dest: Option<IpAddr>,
    to_dest_port: Option<u16>,
    to_src: Option<IpAddr>,
    to_src_port: Option<u16>,
    masquerade: bool,
    verdict: Option<AclAction>,
    conntrack_states: Vec<ConntrackState>,
    conntrack_module: Option<&'static str>,
    explicit_ip_family: Option<IptablesFamily>,
}

fn parse_conntrack_states(
    raw: &str,
    line_no: usize,
) -> Result<Vec<ConntrackState>, LinuxParseError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let state = match part.trim().to_ascii_lowercase().as_str() {
            "new" => ConntrackState::New,
            "established" => ConntrackState::Established,
            "related" => ConntrackState::Related,
            "invalid" => ConntrackState::Invalid,
            "untracked" => ConntrackState::Untracked,
            "snat" => ConntrackState::Snat,
            "dnat" => ConntrackState::Dnat,
            _ => {
                return Err(err(
                    line_no,
                    format!("invalid conntrack/state value '{part}'"),
                ));
            }
        };
        if !out.contains(&state) {
            out.push(state);
        }
    }
    if out.is_empty() {
        return Err(err(line_no, "empty conntrack state list"));
    }
    Ok(out)
}

fn push_conntrack_states(rule: &mut ParsedFirewallRule, states: Vec<ConntrackState>) {
    for state in states {
        if !rule.conntrack_states.contains(&state) {
            rule.conntrack_states.push(state);
        }
    }
}

fn push_ports(
    ports: impl IntoIterator<Item = PortRange>,
    primary: &mut Option<PortRange>,
    extra: &mut Vec<PortRange>,
) {
    for pr in ports {
        if primary.is_none() {
            *primary = Some(pr);
        } else {
            extra.push(pr);
        }
    }
}

fn parse_nat_endpoint(
    addr_s: &str,
    err_ctx: &str,
    line_no: usize,
) -> Result<(IpAddr, Option<u16>), LinuxParseError> {
    split_ip_and_port(addr_s).ok_or_else(|| err(line_no, format!("invalid {err_ctx} '{addr_s}'")))
}

fn parse_iptables_tokens(
    tokens: &[&str],
    line_no: usize,
) -> Result<ParsedFirewallRule, LinuxParseError> {
    let mut rule = ParsedFirewallRule::default();
    let mut cur = TokenCursor::new(tokens);
    while let Some(tok) = cur.next() {
        match tok {
            "-i" => rule.in_iface = cur.next_str(),
            "-o" => rule.out_iface = cur.next_str(),
            "-s" | "--source" | "-d" | "--destination" => {
                let is_src = matches!(tok, "-s" | "--source");
                if let Some(s) = cur.next() {
                    let flag = if is_src { "-s" } else { "-d" };
                    let pfx = parse_ip_or_prefix(s)
                        .ok_or_else(|| err(line_no, format!("invalid {flag} prefix '{s}'")))?;
                    if is_src {
                        rule.matcher.src_prefix = Some(pfx);
                    } else {
                        rule.matcher.dst_prefix = Some(pfx);
                    }
                }
            }
            "-p" | "--protocol" => rule.matcher.protocol = cur.next().and_then(parse_ip_protocol),
            "--sport" => rule.matcher.src_port = cur.next().and_then(parse_port_range),
            "--dport" => rule.matcher.dst_port = cur.next().and_then(parse_port_range),
            "--dscp" => rule.matcher.dscp = cur.next().and_then(parse_dscp_value),
            "--mark" => rule.matcher.fwmark = cur.next().and_then(parse_mark_u32),
            "-m" | "--match" => {
                if let Some(m) = cur.next() {
                    if m.eq_ignore_ascii_case("state") {
                        rule.conntrack_module = Some("state");
                    } else if m.eq_ignore_ascii_case("conntrack") {
                        rule.conntrack_module = Some("conntrack");
                    }
                }
            }
            "--state" | "--ctstate" => {
                let raw = cur.req(line_no, &format!("missing state list after {tok}"))?;
                push_conntrack_states(&mut rule, parse_conntrack_states(raw, line_no)?);
                rule.conntrack_module.get_or_insert(if tok == "--ctstate" {
                    "conntrack"
                } else {
                    "state"
                });
            }
            "!" if cur.eat("--match-set") => {
                parse_iptables_match_set(&mut cur, true, line_no, &mut rule)?;
            }
            "--match-set" => parse_iptables_match_set(&mut cur, false, line_no, &mut rule)?,
            "-j" | "--jump" => rule.target = cur.next_str(),
            "--set-mark" | "--set-xmark" | "--set-dscp" | "--set-dscp-class"
            | "--to-destination" | "--to-source" => {
                parse_iptables_target_option(tok, cur.next(), line_no, &mut rule)?;
            }
            _ => {}
        }
    }
    Ok(rule)
}

fn parse_iptables_match_set(
    cur: &mut TokenCursor<'_>,
    negated: bool,
    line_no: usize,
    rule: &mut ParsedFirewallRule,
) -> Result<(), LinuxParseError> {
    let name = cur.req(line_no, "missing ipset name after --match-set")?;
    let dir_flags = cur.req(
        line_no,
        "missing direction flags (src/dst) after --match-set",
    )?;
    let group_ref = if negated {
        format!("!{name}")
    } else {
        name.to_string()
    };
    let flags: Vec<String> = dir_flags
        .split(',')
        .map(|f| f.trim().to_ascii_lowercase())
        .collect();
    match flags.first().map(String::as_str) {
        Some("src") => rule.extra.src_object_group = Some(group_ref),
        Some("dst") => rule.extra.dst_object_group = Some(group_ref),
        _ => {}
    }
    if flags.len() >= 2 && !negated {
        rule.extra.service_object_group = Some(name.to_string());
    }
    Ok(())
}

fn parse_iptables_target_option(
    flag: &str,
    val: Option<&str>,
    line_no: usize,
    rule: &mut ParsedFirewallRule,
) -> Result<(), LinuxParseError> {
    let Some(v) = val else {
        return Ok(());
    };
    match flag {
        "--set-mark" | "--set-xmark" => {
            rule.set_mark = Some(
                parse_mark_u32(v)
                    .ok_or_else(|| err(line_no, format!("invalid --set-mark '{v}'")))?,
            );
        }
        "--set-dscp" | "--set-dscp-class" => {
            rule.set_dscp = Some(
                parse_dscp_value(v)
                    .ok_or_else(|| err(line_no, format!("invalid --set-dscp '{v}'")))?,
            );
        }
        "--to-destination" => {
            let (ip, port) = parse_nat_endpoint(v, "--to-destination", line_no)?;
            (rule.to_dest, rule.to_dest_port) = (Some(ip), port);
        }
        "--to-source" => {
            let (ip, port) = parse_nat_endpoint(v, "--to-source", line_no)?;
            (rule.to_src, rule.to_src_port) = (Some(ip), port);
        }
        _ => {}
    }
    Ok(())
}

fn split_ip_and_port(raw: &str) -> Option<(IpAddr, Option<u16>)> {
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((v6_s, tail)) = rest.split_once(']')
    {
        let ip = v6_s.parse::<Ipv6Addr>().ok()?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.split('-').next())
            .and_then(|p| p.parse::<u16>().ok());
        return Some((IpAddr::V6(ip), port));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some((ip, None));
    }
    if let Some((ip_part, port_part)) = raw.split_once(':')
        && let Ok(v4) = ip_part.parse::<Ipv4Addr>()
    {
        let port = port_part
            .split('-')
            .next()
            .and_then(|p| p.parse::<u16>().ok());
        return Some((IpAddr::V4(v4), port));
    }
    None
}

fn apply_iptables_rule(
    table: &str,
    chain: &str,
    family: IptablesFamily,
    ipset_families: &BTreeMap<String, IptablesFamily>,
    mut rule: ParsedFirewallRule,
    ctx: &mut LinuxCtx<'_>,
) {
    match table {
        "mangle"
            if matches!(rule.target.as_deref(), Some("MARK" | "DSCP"))
                && (rule.set_mark.is_some() || rule.set_dscp.is_some()) =>
        {
            ctx.push_mangle(rule);
        }
        "nat" => match (chain, rule.target.as_deref()) {
            ("PREROUTING", Some("DNAT")) if rule.to_dest.is_some() => {
                ctx.push_nat("iptables", "dnat", &rule, rule.to_dest);
            }
            ("POSTROUTING", Some("SNAT")) if rule.to_src.is_some() => {
                ctx.push_nat("iptables", "snat", &rule, rule.to_src);
            }
            ("POSTROUTING", Some("MASQUERADE")) => ctx.push_nat("iptables", "masq", &rule, None),
            _ => {}
        },
        "filter" => {
            let Some(act) = (match rule.target.as_deref() {
                Some("ACCEPT") => Some(AclAction::Permit),
                Some("DROP" | "REJECT") => Some(AclAction::Deny),
                _ => None,
            }) else {
                return;
            };
            if let Some(ref sog) = rule.extra.service_object_group
                && !ctx
                    .model
                    .security
                    .as_deref()
                    .is_some_and(|s| s.service_object_groups.contains_key(sog))
            {
                rule.extra.service_object_group = None;
            }
            let og_is_v6 = |og: &Option<String>| {
                og.as_deref()
                    .map(|s| s.trim_start_matches('!'))
                    .and_then(|n| ipset_families.get(n))
                    == Some(&IptablesFamily::V6)
            };
            let effective_family = if og_is_v6(&rule.extra.src_object_group)
                || og_is_v6(&rule.extra.dst_object_group)
                || rule.matcher.src_prefix.is_some_and(IpPrefix::is_ipv6)
                || rule.matcher.dst_prefix.is_some_and(IpPrefix::is_ipv6)
                || matches!(rule.matcher.protocol, Some(IpProtocol::Icmpv6))
            {
                IptablesFamily::V6
            } else {
                family
            };
            let acl_prefix = match effective_family {
                IptablesFamily::V4 => "iptables",
                IptablesFamily::V6 => "ip6tables",
            };
            let protocol = rule.matcher.protocol.unwrap_or(IpProtocol::Any);
            let (line_name, tcp_flags, tracked) = conntrack_acl_semantics(
                &rule.conntrack_states,
                rule.conntrack_module,
                protocol,
                ctx.model,
            );
            let acl_name = format!("{acl_prefix}_{}", chain.to_ascii_lowercase());
            let spec = FirewallAclSpec {
                acl_name: &acl_name,
                line_name,
                action: act,
                matcher: &rule.matcher,
                tcp_flags,
                tracked,
                in_iface: rule.in_iface,
                extra: &rule.extra,
            };
            push_firewall_acl(effective_family, &spec, ctx.model);
        }
        _ => {}
    }
}

fn conntrack_acl_semantics(
    states: &[ConntrackState],
    module: Option<&str>,
    protocol: IpProtocol,
    model: &mut NeutralConfig,
) -> (Option<String>, Option<TcpFlags>, bool) {
    if states.is_empty() {
        return (None, None, false);
    }
    let state_list = states
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let name = Some(format!("{}:{state_list}", module.unwrap_or("conntrack")));
    let has_est_rel = states
        .iter()
        .any(|s| matches!(s, ConntrackState::Established | ConntrackState::Related));
    let has_new = states.contains(&ConntrackState::New);
    let only_invalid = states.iter().all(|s| *s == ConntrackState::Invalid);
    if has_est_rel {
        let sess = &mut model.security_mut().firewall_sessions;
        sess.enabled = true;
        sess.match_return_flows = true;
    }
    let (tcp_flags, tracked) = if only_invalid {
        (
            Some(TcpFlags::require_all(TcpFlags::SYN | TcpFlags::FIN)),
            false,
        )
    } else if has_est_rel && !has_new {
        if matches!(protocol, IpProtocol::Any | IpProtocol::Tcp) {
            (Some(TcpFlags::require_all(TcpFlags::ACK)), false)
        } else {
            (None, true)
        }
    } else if has_new && !has_est_rel && protocol == IpProtocol::Tcp {
        (
            Some(TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN)),
            false,
        )
    } else {
        (None, false)
    };
    (name, tcp_flags, tracked)
}

// ---------------------------------------------------------------------------
// `ipset` parsing (`create` / `add`)
// ---------------------------------------------------------------------------

fn parse_ipset_command(
    tokens: &[&str],
    ipset_types: &mut BTreeMap<String, String>,
    ipset_families: &mut BTreeMap<String, IptablesFamily>,
    line_no: usize,
    model: &mut NeutralConfig,
) -> Result<(), LinuxParseError> {
    match tokens.first().copied() {
        Some("create") => {
            let name = *tokens
                .get(1)
                .ok_or_else(|| err(line_no, "ipset create missing set name"))?;
            let kind = *tokens
                .get(2)
                .ok_or_else(|| err(line_no, "ipset create missing set type"))?;
            let kind_lower = kind.to_ascii_lowercase();
            if !(kind_lower.starts_with("hash:")
                || kind_lower.starts_with("bitmap:")
                || kind_lower == "list:set")
            {
                return Ok(());
            }
            let is_v6 = tokens
                .windows(2)
                .any(|w| w[0].eq_ignore_ascii_case("family") && w[1].eq_ignore_ascii_case("inet6"));
            ipset_families.insert(
                name.to_string(),
                if is_v6 {
                    IptablesFamily::V6
                } else {
                    IptablesFamily::V4
                },
            );
            ipset_types.insert(name.to_string(), kind_lower);
            ensure_network_object_group(model, name);
            Ok(())
        }
        Some("add") => {
            let (Some(&name), Some(&entry)) = (tokens.get(1), tokens.get(2)) else {
                return Ok(());
            };
            if ipset_types.get(name).is_some_and(|kind| kind == "list:set") {
                let group = ensure_network_object_group(model, name);
                if !group.nested_groups.iter().any(|g| g == entry) {
                    group.nested_groups.push(entry.to_string());
                }
                return Ok(());
            }
            let mut parts = entry.split(',');
            let addr_part = parts.next().unwrap_or(entry);
            if let Some(prefix) = parse_ip_or_prefix(addr_part) {
                if prefix.is_ipv6() {
                    ipset_families.insert(name.to_string(), IptablesFamily::V6);
                }
                add_prefix_to_object_group(model, name, prefix);
            }
            if let Some(port_spec) = parts.next() {
                add_port_spec_to_service_group(model, name, port_spec);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn add_port_spec_to_service_group(model: &mut NeutralConfig, name: &str, spec: &str) {
    use hier_config_ir::policy_fwd::{ServiceObjectEntry, ServiceObjectGroup};

    let (proto, port_s) = match spec.split_once(':') {
        Some((p_s, port_raw)) => (
            parse_ip_protocol(p_s).unwrap_or(IpProtocol::Tcp),
            port_raw.trim(),
        ),
        None => (IpProtocol::Tcp, spec.trim()),
    };
    let Some(pr) = parse_port_range(port_s) else {
        return;
    };
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::ServiceObjectGroup, name));
    let arc = model
        .security_mut()
        .service_object_groups
        .entry(name.to_string())
        .or_insert_with(|| Arc::new(ServiceObjectGroup::new(name)));
    let grp = Arc::make_mut(arc);
    let entry = ServiceObjectEntry {
        protocol: proto,
        src_ports: Vec::new(),
        dst_ports: vec![pr],
        icmp_type: None,
        icmp_code: None,
    };
    if !grp.entries.contains(&entry) {
        grp.entries.push(entry);
    }
}

fn ensure_network_object_group<'a>(
    model: &'a mut NeutralConfig,
    name: &str,
) -> &'a mut NetworkObjectGroup {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::NetworkObjectGroup, name));
    let arc = model
        .security_mut()
        .network_object_groups
        .entry(name.to_string())
        .or_insert_with(|| Arc::new(NetworkObjectGroup::new(name)));
    Arc::make_mut(arc)
}

fn add_prefix_to_object_group(model: &mut NeutralConfig, name: &str, prefix: IpPrefix) {
    let group = ensure_network_object_group(model, name);
    match prefix {
        IpPrefix::V4(v4) if !group.prefixes.contains(&v4) => group.prefixes.push(v4),
        IpPrefix::V6(v6) if !group.ipv6_prefixes.contains(&v6) => group.ipv6_prefixes.push(v6),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// `nftables` text and JSON ruleset parsing
// ---------------------------------------------------------------------------

fn parse_nft_tokens(
    tokens: &[&str],
    line_no: usize,
) -> Result<ParsedFirewallRule, LinuxParseError> {
    let mut rule = ParsedFirewallRule::default();
    let mut cur = TokenCursor::new(tokens);
    while let Some(tok) = cur.next() {
        match tok {
            "iifname" | "iif" => rule.in_iface = cur.next_unquoted(),
            "oifname" | "oif" => rule.out_iface = cur.next_unquoted(),
            "ip" | "ip6" => {
                rule.explicit_ip_family = Some(if tok == "ip" {
                    IptablesFamily::V4
                } else {
                    IptablesFamily::V6
                });
                parse_nft_ip_expr(&mut cur, &mut rule);
            }
            "tcp" | "udp" => {
                rule.matcher.protocol = Some(if tok == "tcp" {
                    IpProtocol::Tcp
                } else {
                    IpProtocol::Udp
                });
                match cur.peek() {
                    Some("dport") => {
                        cur.next();
                        parse_nft_port_list(
                            &mut cur,
                            &mut rule.matcher.dst_port,
                            &mut rule.extra.extra_dst_ports,
                        );
                    }
                    Some("sport") => {
                        cur.next();
                        parse_nft_port_list(
                            &mut cur,
                            &mut rule.matcher.src_port,
                            &mut rule.extra.extra_src_ports,
                        );
                    }
                    _ => {}
                }
            }
            "icmp" => {
                rule.explicit_ip_family = Some(IptablesFamily::V4);
                rule.matcher.protocol = Some(IpProtocol::Icmp);
            }
            "icmpv6" => {
                rule.explicit_ip_family = Some(IptablesFamily::V6);
                rule.matcher.protocol = Some(IpProtocol::Icmpv6);
            }
            "meta" => match cur.peek() {
                Some("mark") => {
                    cur.next();
                    if cur.eat("set") {
                        rule.set_mark = cur.next().and_then(parse_u32_hex_or_dec);
                    } else {
                        rule.matcher.fwmark = cur.next().and_then(parse_u32_hex_or_dec);
                    }
                }
                Some("l4proto") => {
                    cur.next();
                    rule.matcher.protocol = cur.next().and_then(parse_ip_protocol);
                }
                Some("iifname" | "iif") => {
                    cur.next();
                    rule.in_iface = cur.next_unquoted();
                }
                Some("oifname" | "oif") => {
                    cur.next();
                    rule.out_iface = cur.next_unquoted();
                }
                _ => {}
            },
            "ct" if cur.eat("state") => {
                if let Some(first) = cur.peek() {
                    let raw = if first.starts_with('{') {
                        collect_brace_tokens(&mut cur)
                    } else {
                        cur.next().unwrap_or_default().to_string()
                    };
                    push_conntrack_states(&mut rule, parse_conntrack_states(&raw, line_no)?);
                    rule.conntrack_module = Some("conntrack");
                }
            }
            "dnat" | "snat" if cur.eat("to") => {
                if let Some(addr_s) = cur.next() {
                    let (ip, port) = parse_nat_endpoint(addr_s, &format!("nft {tok} IP"), line_no)?;
                    if tok == "dnat" {
                        (rule.to_dest, rule.to_dest_port) = (Some(ip), port);
                    } else {
                        (rule.to_src, rule.to_src_port) = (Some(ip), port);
                    }
                }
            }
            "masquerade" => rule.masquerade = true,
            "accept" => rule.verdict = Some(AclAction::Permit),
            "drop" | "reject" => rule.verdict = Some(AclAction::Deny),
            _ => {}
        }
    }
    Ok(rule)
}

fn collect_brace_tokens(cur: &mut TokenCursor<'_>) -> String {
    let mut parts = Vec::new();
    while let Some(tok) = cur.next() {
        let trimmed = tok.trim_matches(|c| matches!(c, '{' | '}' | ','));
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
        if tok.contains('}') {
            break;
        }
    }
    parts.join(",")
}

fn apply_nft_addr_token(val: &str, prefix: &mut Option<IpPrefix>, og: &mut Option<String>) {
    if let Some(set_name) = val.strip_prefix('@') {
        *og = Some(set_name.to_string());
    } else {
        *prefix = parse_ip_or_prefix(val);
    }
}

fn parse_nft_ip_expr(cur: &mut TokenCursor<'_>, rule: &mut ParsedFirewallRule) {
    match cur.peek() {
        Some("saddr") => {
            cur.next();
            if let Some(v) = cur.next() {
                apply_nft_addr_token(
                    v,
                    &mut rule.matcher.src_prefix,
                    &mut rule.extra.src_object_group,
                );
            }
        }
        Some("daddr") => {
            cur.next();
            if let Some(v) = cur.next() {
                apply_nft_addr_token(
                    v,
                    &mut rule.matcher.dst_prefix,
                    &mut rule.extra.dst_object_group,
                );
            }
        }
        Some("protocol") => {
            cur.next();
            rule.matcher.protocol = cur.next().and_then(parse_ip_protocol);
        }
        Some("dscp") => {
            cur.next();
            if cur.eat("set") {
                rule.set_dscp = cur.next().and_then(parse_dscp_value);
            } else {
                rule.matcher.dscp = cur.next().and_then(parse_dscp_value);
            }
        }
        _ => {}
    }
}

fn parse_nft_port_list(
    cur: &mut TokenCursor<'_>,
    primary: &mut Option<PortRange>,
    extra: &mut Vec<PortRange>,
) {
    let Some(first) = cur.peek() else {
        return;
    };
    if first.starts_with('{') {
        let list = collect_brace_tokens(cur);
        push_ports(list.split(',').filter_map(parse_port_range), primary, extra);
    } else if let Some(tok) = cur.next() {
        *primary = parse_port_range(tok);
    }
}

fn apply_nft_rule(
    chain: &str,
    table_family: Option<&str>,
    rule: ParsedFirewallRule,
    ctx: &mut LinuxCtx<'_>,
) {
    if rule.set_mark.is_some() || rule.set_dscp.is_some() {
        ctx.push_mangle(rule);
    } else if rule.to_dest.is_some() {
        ctx.push_nat("nft", "dnat", &rule, rule.to_dest);
    } else if rule.to_src.is_some() {
        ctx.push_nat("nft", "snat", &rule, rule.to_src);
    } else if rule.masquerade {
        ctx.push_nat("nft", "masq", &rule, None);
    } else if let Some(action) = rule.verdict {
        let protocol = rule.matcher.protocol.unwrap_or(IpProtocol::Any);
        let (line_name, tcp_flags, tracked) = conntrack_acl_semantics(
            &rule.conntrack_states,
            rule.conntrack_module,
            protocol,
            ctx.model,
        );
        let acl_name = format!("nft_{}", chain.to_ascii_lowercase());
        let has_v6_selector = rule.explicit_ip_family == Some(IptablesFamily::V6)
            || rule.matcher.src_prefix.is_some_and(IpPrefix::is_ipv6)
            || rule.matcher.dst_prefix.is_some_and(IpPrefix::is_ipv6)
            || matches!(rule.matcher.protocol, Some(IpProtocol::Icmpv6));
        let has_v4_selector = rule.explicit_ip_family == Some(IptablesFamily::V4)
            || rule.matcher.src_prefix.is_some_and(IpPrefix::is_ipv4)
            || rule.matcher.dst_prefix.is_some_and(IpPrefix::is_ipv4)
            || matches!(rule.matcher.protocol, Some(IpProtocol::Icmp));
        let emit_v6 = table_family == Some("ip6")
            || has_v6_selector
            || (table_family == Some("inet") && !has_v4_selector);
        let emit_v4 = table_family != Some("ip6") && (!has_v6_selector || has_v4_selector);
        let spec = FirewallAclSpec {
            acl_name: &acl_name,
            line_name,
            action,
            matcher: &rule.matcher,
            tcp_flags,
            tracked,
            in_iface: rule.in_iface,
            extra: &rule.extra,
        };
        if emit_v4 {
            push_firewall_acl(IptablesFamily::V4, &spec, ctx.model);
        }
        if emit_v6 {
            push_firewall_acl(IptablesFamily::V6, &spec, ctx.model);
        }
    }
}

fn parse_nftables_json_into(root: &Value, ctx: &mut LinuxCtx<'_>) {
    let Some(entries) = root.get("nftables").and_then(Value::as_array) else {
        return;
    };
    let mut drop_policy_chains: Vec<(String, String)> = Vec::new();
    for entry in entries {
        if let Some(set_obj) = entry.get("set").and_then(Value::as_object) {
            if let Some(name) = set_obj.get("name").and_then(Value::as_str) {
                ensure_network_object_group(ctx.model, name);
                if let Some(elems) = set_obj.get("elem").and_then(Value::as_array) {
                    for pfx in elems.iter().filter_map(parse_nft_json_ip_value) {
                        add_prefix_to_object_group(ctx.model, name, pfx);
                    }
                }
            }
        } else if let Some(chain_obj) = entry.get("chain").and_then(Value::as_object) {
            if chain_obj.get("policy").and_then(Value::as_str) == Some("drop")
                && let Some(cname) = chain_obj.get("name").and_then(Value::as_str)
            {
                let fam = chain_obj
                    .get("family")
                    .and_then(Value::as_str)
                    .unwrap_or("ip");
                drop_policy_chains.push((cname.to_string(), fam.to_string()));
            }
        } else if let Some(rule_obj) = entry.get("rule").and_then(Value::as_object) {
            parse_nft_json_rule(rule_obj, ctx);
        }
    }
    for (chain, family) in drop_policy_chains {
        append_nft_default_drop_policy(&chain, Some(&family), ctx.model);
    }
}

fn parse_nft_json_ip_value(val: &Value) -> Option<IpPrefix> {
    if let Some(s) = val.as_str() {
        return parse_ip_or_prefix(s);
    }
    let pfx_obj = val.get("prefix").and_then(Value::as_object)?;
    let addr_s = pfx_obj.get("addr")?.as_str()?;
    let len = u8::try_from(pfx_obj.get("len")?.as_u64()?).ok()?;
    if let Ok(v4) = addr_s.parse::<Ipv4Addr>() {
        Ipv4Prefix::new(v4, len).ok().map(IpPrefix::V4)
    } else if let Ok(v6) = addr_s.parse::<Ipv6Addr>() {
        Ipv6Prefix::new(v6, len).ok().map(IpPrefix::V6)
    } else {
        None
    }
}

fn parse_nft_json_nat_target(obj: &Map<String, Value>) -> (Option<IpAddr>, Option<u16>) {
    (
        obj.get("addr")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<IpAddr>().ok()),
        obj.get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok()),
    )
}

fn apply_nft_json_addr(right: &Value, prefix: &mut Option<IpPrefix>, og: &mut Option<String>) {
    if let Some(set_name) = right.as_str().and_then(|s| s.strip_prefix('@')) {
        *og = Some(set_name.to_string());
    } else {
        *prefix = parse_nft_json_ip_value(right);
    }
}

fn parse_nft_json_rule(rule_obj: &Map<String, Value>, ctx: &mut LinuxCtx<'_>) {
    let Some(chain) = rule_obj.get("chain").and_then(Value::as_str) else {
        return;
    };
    let family = rule_obj.get("family").and_then(Value::as_str);
    let Some(exprs) = rule_obj.get("expr").and_then(Value::as_array) else {
        return;
    };

    let mut rule = ParsedFirewallRule::default();
    for expr in exprs {
        if let Some(m) = expr.get("match").and_then(Value::as_object) {
            apply_nft_json_match(m, &mut rule);
        } else if expr.get("accept").is_some() {
            rule.verdict = Some(AclAction::Permit);
        } else if expr.get("drop").is_some() || expr.get("reject").is_some() {
            rule.verdict = Some(AclAction::Deny);
        } else if expr.get("masquerade").is_some() {
            rule.masquerade = true;
        } else if let Some(dnat) = expr.get("dnat").and_then(Value::as_object) {
            let (ip, port) = parse_nft_json_nat_target(dnat);
            if ip.is_some() {
                rule.to_dest = ip;
            }
            if port.is_some() {
                rule.to_dest_port = port;
            }
        } else if let Some(snat) = expr.get("snat").and_then(Value::as_object) {
            let (ip, port) = parse_nft_json_nat_target(snat);
            if ip.is_some() {
                rule.to_src = ip;
            }
            if port.is_some() {
                rule.to_src_port = port;
            }
        } else if let Some(mangle) = expr.get("mangle")
            && mangle.pointer("/key/meta/key").and_then(Value::as_str) == Some("mark")
            && let Some(v) = mangle.get("value").and_then(Value::as_u64)
        {
            rule.set_mark = u32::try_from(v).ok();
        }
    }
    apply_nft_rule(chain, family, rule, ctx);
}

fn apply_nft_json_match(m: &Map<String, Value>, rule: &mut ParsedFirewallRule) {
    let (Some(left), Some(right)) = (m.get("left"), m.get("right")) else {
        return;
    };
    if let Some(payload) = left.get("payload").and_then(Value::as_object) {
        let proto = payload.get("protocol").and_then(Value::as_str);
        let field = payload.get("field").and_then(Value::as_str);
        match (proto, field) {
            (Some("ip" | "ip6"), Some("saddr")) => apply_nft_json_addr(
                right,
                &mut rule.matcher.src_prefix,
                &mut rule.extra.src_object_group,
            ),
            (Some("ip" | "ip6"), Some("daddr")) => apply_nft_json_addr(
                right,
                &mut rule.matcher.dst_prefix,
                &mut rule.extra.dst_object_group,
            ),
            (Some("ip" | "ip6"), Some("protocol")) => {
                if let Some(p) = right.as_str() {
                    rule.matcher.protocol = parse_ip_protocol(p);
                }
            }
            (Some("tcp" | "udp"), Some(port_field)) => {
                rule.matcher.protocol = Some(if proto == Some("tcp") {
                    IpProtocol::Tcp
                } else {
                    IpProtocol::Udp
                });
                let ports = parse_nft_json_ports(right);
                if port_field == "dport" {
                    push_ports(
                        ports,
                        &mut rule.matcher.dst_port,
                        &mut rule.extra.extra_dst_ports,
                    );
                } else if port_field == "sport" {
                    push_ports(
                        ports,
                        &mut rule.matcher.src_port,
                        &mut rule.extra.extra_src_ports,
                    );
                }
            }
            _ => {}
        }
    } else if let Some(meta_key) = left.pointer("/meta/key").and_then(Value::as_str) {
        match meta_key {
            "iifname" | "iif" => rule.in_iface = right.as_str().map(ToString::to_string),
            "oifname" | "oif" => rule.out_iface = right.as_str().map(ToString::to_string),
            "l4proto" => {
                if let Some(p) = right.as_str() {
                    rule.matcher.protocol = parse_ip_protocol(p);
                } else if let Some(n) = right.as_u64().and_then(|v| u8::try_from(v).ok()) {
                    rule.matcher.protocol = parse_ip_protocol(&n.to_string());
                }
            }
            "mark" => {
                if let Some(v) = right.as_u64() {
                    rule.matcher.fwmark = u32::try_from(v).ok();
                }
            }
            _ => {}
        }
    } else if left.pointer("/ct/key").and_then(Value::as_str) == Some("state") {
        let raw: Vec<&str> = if let Some(s) = right.as_str() {
            vec![s]
        } else {
            right
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect())
        };
        if !raw.is_empty()
            && let Ok(states) = parse_conntrack_states(&raw.join(","), 0)
        {
            push_conntrack_states(rule, states);
            rule.conntrack_module = Some("conntrack");
        }
    }
}

fn parse_nft_json_ports(val: &Value) -> Vec<PortRange> {
    let mut out = Vec::new();
    if let Some(n) = val.as_u64().and_then(|v| u16::try_from(v).ok()) {
        out.push(PortRange::single(n));
    } else if let Some(range) = val.get("range").and_then(Value::as_array)
        && range.len() == 2
        && let (Some(lo), Some(hi)) = (
            range[0].as_u64().and_then(|v| u16::try_from(v).ok()),
            range[1].as_u64().and_then(|v| u16::try_from(v).ok()),
        )
        && let Ok(pr) = PortRange::new(lo, hi)
    {
        out.push(pr);
    } else if let Some(set_elems) = val.get("set").and_then(Value::as_array) {
        for item in set_elems {
            out.extend(parse_nft_json_ports(item));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// `tc` qdisc / class / filter parsing
// ---------------------------------------------------------------------------

fn parse_tc_command(
    tokens: &[&str],
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<(), LinuxParseError> {
    let Some(&subcmd) = tokens.first() else {
        return Ok(());
    };
    let rest = &tokens[1..];
    match subcmd {
        "qdisc" => parse_tc_qdisc(rest, line_no, ctx),
        "class" => parse_tc_class(rest, line_no, ctx),
        "filter" => parse_tc_filter(rest, line_no, ctx),
        _ => Ok(()),
    }
}

fn parse_qdisc_kind(tok: &str) -> Option<TcQdiscKind> {
    match tok {
        "htb" => Some(TcQdiscKind::Htb),
        "tbf" => Some(TcQdiscKind::Tbf),
        "fq_codel" => Some(TcQdiscKind::FqCodel),
        "prio" => Some(TcQdiscKind::Prio),
        "netem" => Some(TcQdiscKind::Netem),
        "ingress" => Some(TcQdiscKind::Ingress),
        "clsact" => Some(TcQdiscKind::Clsact),
        "sfq" => Some(TcQdiscKind::Sfq),
        _ => None,
    }
}

fn parse_tc_qdisc(
    tokens: &[&str],
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<(), LinuxParseError> {
    let Some(&"add" | &"replace" | &"change") = tokens.first() else {
        return Ok(());
    };
    let (mut interface, mut handle, mut parent, mut kind) = (None, String::new(), None, None);
    let (mut default_class, mut delay_ms, mut loss_pct_x100) = (None, None, None);
    let mut cur = TokenCursor::new(&tokens[1..]);
    while let Some(tok) = cur.next() {
        match tok {
            "dev" => interface = cur.next_str(),
            "root" => parent = None,
            "parent" => parent = cur.next_str(),
            "handle" => {
                if let Some(h) = cur.next() {
                    handle = h.to_string();
                }
            }
            "default" => default_class = cur.next_str(),
            "delay" => delay_ms = cur.next().and_then(parse_delay_ms),
            "loss" => loss_pct_x100 = cur.next().and_then(parse_loss_pct_x100),
            other => {
                if let Some(k) = parse_qdisc_kind(other) {
                    kind = Some(k);
                    if matches!(k, TcQdiscKind::Ingress | TcQdiscKind::Clsact) && handle.is_empty()
                    {
                        handle = "ffff:".to_string();
                    }
                }
            }
        }
    }
    let interface = interface.ok_or_else(|| err(line_no, "tc qdisc missing 'dev <iface>'"))?;
    let kind = kind.ok_or_else(|| err(line_no, "tc qdisc missing recognized kind"))?;
    ctx.ext_mut().linux_tc.qdiscs.push(TcQdisc {
        interface,
        handle,
        parent,
        kind,
        default_class,
        delay_ms,
        loss_pct_x100,
    });
    Ok(())
}

fn parse_tc_class(
    tokens: &[&str],
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<(), LinuxParseError> {
    let Some(&"add" | &"replace" | &"change") = tokens.first() else {
        return Ok(());
    };
    let (mut interface, mut parent, mut handle) = (None, None, None);
    let (mut rate_bps, mut ceil_bps, mut priority) = (None, None, None);
    let mut cur = TokenCursor::new(&tokens[1..]);
    while let Some(tok) = cur.next() {
        match tok {
            "dev" => interface = cur.next_str(),
            "parent" => parent = cur.next_str(),
            "classid" | "handle" => handle = cur.next_str(),
            "rate" | "ceil" => {
                let raw = cur.req(line_no, &format!("tc class missing {tok} value"))?;
                let bps = parse_tc_rate_bps(raw)
                    .ok_or_else(|| err(line_no, format!("invalid tc {tok} '{raw}'")))?;
                if tok == "rate" {
                    rate_bps = Some(bps);
                } else {
                    ceil_bps = Some(bps);
                }
            }
            "prio" | "priority" => priority = cur.next().and_then(|p| p.parse::<u32>().ok()),
            _ => {}
        }
    }
    let interface = interface.ok_or_else(|| err(line_no, "tc class missing 'dev <iface>'"))?;
    let parent = parent.ok_or_else(|| err(line_no, "tc class missing 'parent <p>'"))?;
    let handle = handle.ok_or_else(|| err(line_no, "tc class missing 'classid <h>'"))?;
    let rate_bps = rate_bps.ok_or_else(|| err(line_no, "tc class missing 'rate <r>'"))?;
    ctx.ext_mut().linux_tc.classes.push(TcClass {
        interface,
        handle,
        parent,
        rate_bps,
        ceil_bps,
        priority,
    });
    Ok(())
}

fn parse_tc_filter(
    tokens: &[&str],
    line_no: usize,
    ctx: &mut LinuxCtx<'_>,
) -> Result<(), LinuxParseError> {
    let Some(&"add" | &"replace" | &"change") = tokens.first() else {
        return Ok(());
    };
    let (mut interface, mut direction, mut priority) = (None, TcDirection::Egress, 49152u32);
    let (mut matcher, mut actions, mut handle_val) = (TcMatch::default(), Vec::new(), None);
    let mut cur = TokenCursor::new(&tokens[1..]);
    while let Some(tok) = cur.next() {
        match tok {
            "dev" => interface = cur.next_str(),
            "ingress" => direction = TcDirection::Ingress,
            "egress" => direction = TcDirection::Egress,
            "parent" => {
                direction = if cur.next() == Some("ffff:") {
                    TcDirection::Ingress
                } else {
                    TcDirection::Egress
                };
            }
            "pref" | "prio" | "priority" => {
                if let Some(p) = cur.next() {
                    priority = p
                        .parse::<u32>()
                        .map_err(|_| err(line_no, format!("invalid tc filter pref '{p}'")))?;
                }
            }
            "handle" => handle_val = cur.next().and_then(parse_u32_hex_or_dec),
            "fw" => {
                if let Some(mark) = handle_val {
                    matcher.fwmark = Some(mark);
                }
            }
            "match" => parse_u32_match(&mut cur, &mut matcher),
            "flowid" | "classid" => {
                if let Some(cid) = cur.next_str() {
                    actions.push(TcAction::Classify(cid));
                }
            }
            "action" => parse_tc_action(&mut cur, line_no, &mut actions)?,
            "src_ip" | "dst_ip" => {
                if let Some(s) = cur.next() {
                    let pfx = parse_ip_or_prefix(s)
                        .ok_or_else(|| err(line_no, format!("invalid {tok} '{s}'")))?;
                    if tok == "src_ip" {
                        matcher.src_prefix = Some(pfx);
                    } else {
                        matcher.dst_prefix = Some(pfx);
                    }
                }
            }
            "ip_proto" => matcher.protocol = cur.next().and_then(parse_ip_protocol),
            "src_port" => matcher.src_port = cur.next().and_then(parse_port_range),
            "dst_port" => matcher.dst_port = cur.next().and_then(parse_port_range),
            "ip_tos" => {
                if let Some(v) = cur.next().and_then(parse_mark_u32) {
                    matcher.dscp = u8::try_from((v >> 2) & 0x3f).ok();
                }
            }
            "dscp" => matcher.dscp = cur.next().and_then(parse_dscp_value),
            "fwmark" => matcher.fwmark = cur.next().and_then(parse_mark_u32),
            _ => {}
        }
    }
    let interface = interface.ok_or_else(|| err(line_no, "tc filter missing 'dev <iface>'"))?;
    ctx.ext_mut().linux_tc.filters.push(TcFilter {
        interface,
        direction,
        priority,
        matcher,
        actions,
    });
    Ok(())
}

fn parse_u32_match(cur: &mut TokenCursor<'_>, matcher: &mut TcMatch) {
    if cur.eat("mark") {
        matcher.fwmark = cur.next().and_then(parse_u32_hex_or_dec);
        cur.next();
        return;
    }
    if !cur.eat("ip") {
        return;
    }
    match cur.peek() {
        Some("src") => {
            cur.next();
            matcher.src_prefix = cur.next().and_then(parse_ip_or_prefix);
        }
        Some("dst") => {
            cur.next();
            matcher.dst_prefix = cur.next().and_then(parse_ip_or_prefix);
        }
        Some("protocol") => {
            cur.next();
            matcher.protocol = cur.next().and_then(parse_ip_protocol);
            cur.next();
        }
        Some("sport") => {
            cur.next();
            matcher.src_port = cur.next().and_then(parse_port_range);
            cur.next();
        }
        Some("dport") => {
            cur.next();
            matcher.dst_port = cur.next().and_then(parse_port_range);
            cur.next();
        }
        Some("dsfield" | "tos") => {
            cur.next();
            if let Some(raw) = cur.next().and_then(parse_u32_hex_or_dec) {
                matcher.dscp = u8::try_from((raw >> 2) & 0x3f).ok();
            }
            cur.next();
        }
        _ => {}
    }
}

fn parse_tc_action(
    cur: &mut TokenCursor<'_>,
    line_no: usize,
    actions: &mut Vec<TcAction>,
) -> Result<(), LinuxParseError> {
    let Some(kind) = cur.next() else {
        return Ok(());
    };
    match kind {
        "drop" => actions.push(TcAction::Drop),
        "gact" if cur.eat("drop") => actions.push(TcAction::Drop),
        "mirred" => {
            let mut target_iface = None;
            while let Some(tok) = cur.peek() {
                if matches!(tok, "action" | "flowid" | "classid") {
                    break;
                }
                cur.next();
                if tok == "dev" {
                    target_iface = cur.next_str();
                    break;
                }
            }
            let target_iface =
                target_iface.ok_or_else(|| err(line_no, "mirred action missing 'dev <iface>'"))?;
            actions.push(TcAction::MirredRedirect { target_iface });
        }
        "nat" => {
            let direction = match cur.next() {
                Some("ingress") => NatDirection::Destination,
                Some("egress") => NatDirection::Source,
                _ => {
                    return Err(err(line_no, "tc nat action requires 'ingress' or 'egress'"));
                }
            };
            let _old = cur.next();
            let new_ip_s = cur.req(line_no, "tc nat action requires '<old> <new>' addresses")?;
            let ip_part = new_ip_s.split('/').next().unwrap_or(new_ip_s);
            let translated_ip = ip_part
                .parse::<IpAddr>()
                .map_err(|_| err(line_no, format!("invalid tc nat IP '{new_ip_s}'")))?;
            actions.push(TcAction::Nat {
                direction,
                translated_ip,
            });
        }
        "skbedit" if cur.eat("mark") => {
            let val_s = cur.req(line_no, "skbedit mark missing value")?;
            let mark = parse_u32_hex_or_dec(val_s)
                .ok_or_else(|| err(line_no, format!("invalid skbedit mark '{val_s}'")))?;
            actions.push(TcAction::SkbEditMark(mark));
        }
        "set_dscp" => {
            let val_s = cur.req(line_no, "set_dscp missing value")?;
            let dscp = parse_dscp_value(val_s)
                .ok_or_else(|| err(line_no, format!("invalid dscp '{val_s}'")))?;
            actions.push(TcAction::SetDscp(dscp));
        }
        "police" => {
            let (mut rate_bps, mut exceed_drop) = (None, true);
            while let Some(tok) = cur.peek() {
                if matches!(tok, "action" | "flowid" | "classid") {
                    break;
                }
                cur.next();
                match tok {
                    "rate" => rate_bps = cur.next().and_then(parse_tc_rate_bps),
                    "burst" | "mtu" | "buffer" => {
                        cur.next();
                    }
                    "conform-exceed" => {
                        if let Some(m) = cur.next() {
                            exceed_drop = m.contains("drop");
                        }
                    }
                    "drop" => exceed_drop = true,
                    "continue" | "ok" | "pass" => exceed_drop = false,
                    _ => {}
                }
            }
            let rate_bps =
                rate_bps.ok_or_else(|| err(line_no, "tc police action missing 'rate <r>'"))?;
            actions.push(TcAction::Police {
                rate_bps,
                exceed_drop,
            });
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared model & formatting helpers
// ---------------------------------------------------------------------------

fn ensure_vrf(model: &mut NeutralConfig, name: &str) {
    if name != DEFAULT_VRF && name != "main" {
        model
            .vrfs
            .entry(name.to_string())
            .or_insert_with(|| NeutralVrf {
                name: name.to_string(),
                description: None,
                route_distinguisher: None,
                import_route_targets: BTreeSet::new(),
                export_route_targets: BTreeSet::new(),
                max_ecmp_paths: None,
                leak_policy: None,
            });
    }
}

const fn v4_only(prefix: Option<IpPrefix>) -> Option<Ipv4Prefix> {
    match prefix {
        Some(IpPrefix::V4(v4)) => Some(v4),
        _ => None,
    }
}

const fn v6_only(prefix: Option<IpPrefix>) -> Option<Ipv6Prefix> {
    match prefix {
        Some(IpPrefix::V6(v6)) => Some(v6),
        _ => None,
    }
}

struct FirewallAclSpec<'a> {
    acl_name: &'a str,
    line_name: Option<String>,
    action: AclAction,
    matcher: &'a TcMatch,
    tcp_flags: Option<TcpFlags>,
    tracked: bool,
    in_iface: Option<String>,
    extra: &'a AclExtraMatch,
}

macro_rules! push_acl_line {
    ($map:expr, $list_ty:ident, $line_ty:ident, $acl_name:expr, $spec:expr, $src_p:expr, $dst_p:expr, $src_ports:expr, $dst_ports:expr) => {{
        let acl = $map
            .entry($acl_name.to_string())
            .or_insert_with(|| $list_ty {
                name: $acl_name.to_string(),
                lines: Vec::new(),
            });
        let seq = u32::try_from((acl.lines.len() + 1) * 10).unwrap_or(u32::MAX);
        acl.lines.push($line_ty {
            name: $spec.line_name.clone(),
            sequence: Some(seq),
            action: $spec.action,
            protocol: $spec.matcher.protocol.unwrap_or(IpProtocol::Any),
            src_prefix: $src_p,
            dst_prefix: $dst_p,
            src_ports: $src_ports,
            dst_ports: $dst_ports,
            tcp_flags: $spec.tcp_flags,
            icmp_type: None,
            icmp_code: None,
            log: false,
            src_object_group: $spec.extra.src_object_group.clone(),
            dst_object_group: $spec.extra.dst_object_group.clone(),
            service_object_group: $spec.extra.service_object_group.clone(),
            dscps: Vec::new(),
            ttl: None,
            tracked: $spec.tracked,
            interface_match: None,
        });
    }};
}

fn push_firewall_acl(
    family: IptablesFamily,
    spec: &FirewallAclSpec<'_>,
    model: &mut NeutralConfig,
) {
    let acl_name = spec.acl_name;
    let mut src_ports: Vec<PortRange> = spec.matcher.src_port.into_iter().collect();
    src_ports.extend_from_slice(&spec.extra.extra_src_ports);
    let mut dst_ports: Vec<PortRange> = spec.matcher.dst_port.into_iter().collect();
    dst_ports.extend_from_slice(&spec.extra.extra_dst_ports);

    let ctx_prefix = match family {
        IptablesFamily::V4 => "acl",
        IptablesFamily::V6 => "acl6",
    };
    for (og_opt, kind, field) in [
        (
            spec.extra.src_object_group.as_deref(),
            StructureKind::NetworkObjectGroup,
            "src_object_group",
        ),
        (
            spec.extra.dst_object_group.as_deref(),
            StructureKind::NetworkObjectGroup,
            "dst_object_group",
        ),
        (
            spec.extra.service_object_group.as_deref(),
            StructureKind::ServiceObjectGroup,
            "service_object_group",
        ),
    ] {
        if let Some(og) = og_opt {
            let base = if kind == StructureKind::NetworkObjectGroup {
                og.trim_start_matches('!')
            } else {
                og
            };
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(kind, base),
                context: format!("{ctx_prefix} {acl_name} {field}"),
                line_text: None,
            });
        }
    }

    match family {
        IptablesFamily::V4 => push_acl_line!(
            model.security_mut().ipv4_acls,
            IpAccessList,
            AclLine,
            acl_name,
            spec,
            v4_only(spec.matcher.src_prefix),
            v4_only(spec.matcher.dst_prefix),
            src_ports,
            dst_ports
        ),
        IptablesFamily::V6 => push_acl_line!(
            model.security_mut().ipv6_acls,
            Ipv6AccessList,
            Ipv6AclLine,
            acl_name,
            spec,
            v6_only(spec.matcher.src_prefix),
            v6_only(spec.matcher.dst_prefix),
            src_ports,
            dst_ports
        ),
    }
    if let Some(ref iface_name) = spec.in_iface {
        let iface = ensure_interface(model, iface_name);
        match family {
            IptablesFamily::V4 if iface.ingress_ipv4_acl().is_none() => {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
            }
            IptablesFamily::V6 if iface.ingress_ipv6_acl().is_none() => {
                iface.security_mut().ingress_ipv6_acl = Some(acl_name.to_string());
            }
            _ => {}
        }
    }
}

/// Emits a canonical `nftables` ruleset (`table inet filter` and `table ip/ip6 nat`)
/// from a lowered [`NeutralConfig`] (#8965).
#[must_use]
pub fn emit_nftables_ruleset(model: &NeutralConfig) -> String {
    let mut out = String::new();
    emit_nft_inet_filter(model, &mut out);
    emit_nft_inet_nat(model, &mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_nft_acl_line<P: fmt::Display>(
    out: &mut String,
    ip_kw: &str,
    src: Option<P>,
    dst: Option<P>,
    protocol: IpProtocol,
    dst_ports: &[PortRange],
    line_name: Option<&str>,
    action: AclAction,
) {
    let mut parts = Vec::new();
    if let Some(s) = src {
        parts.push(format!("{ip_kw} saddr {s}"));
    }
    if let Some(d) = dst {
        parts.push(format!("{ip_kw} daddr {d}"));
    }
    if line_name.is_some_and(|n| n.contains("ESTABLISHED")) {
        parts.push("ct state established,related".to_string());
    }
    match protocol {
        IpProtocol::Tcp | IpProtocol::Udp => {
            let kw = if protocol == IpProtocol::Tcp {
                "tcp"
            } else {
                "udp"
            };
            if let Some(pr) = dst_ports.first() {
                parts.push(format!("{kw} dport {}", pr.start()));
            } else {
                parts.push(format!("meta l4proto {kw}"));
            }
        }
        IpProtocol::Icmp => parts.push("icmp".to_string()),
        IpProtocol::Icmpv6 => parts.push("icmpv6".to_string()),
        _ => {}
    }
    parts.push(match action {
        AclAction::Permit => "accept".to_string(),
        AclAction::Deny => "drop".to_string(),
    });
    let _ = writeln!(out, "    {}", parts.join(" "));
}

fn emit_nft_inet_filter(model: &NeutralConfig, out: &mut String) {
    let (empty_v4, empty_v6) = (BTreeMap::new(), BTreeMap::new());
    let ipv4_acls = model.ipv4_acls().unwrap_or(&empty_v4);
    let ipv6_acls = model.ipv6_acls().unwrap_or(&empty_v6);
    let chains: BTreeSet<&str> = ipv4_acls
        .keys()
        .chain(ipv6_acls.keys())
        .filter_map(|name| name.strip_prefix("nft_"))
        .collect();
    if chains.is_empty() {
        return;
    }
    out.push_str("table inet filter {\n");
    for chain in chains {
        let acl_key = format!("nft_{chain}");
        let _ = writeln!(out, "  chain {chain} {{");
        if let Some(acl) = ipv4_acls.get(&acl_key) {
            for l in &acl.lines {
                if l.name.as_deref() == Some("nft_policy:drop") {
                    out.push_str("    type filter hook input priority 0; policy drop;\n");
                    continue;
                }
                emit_nft_acl_line(
                    out,
                    "ip",
                    l.src_prefix,
                    l.dst_prefix,
                    l.protocol,
                    &l.dst_ports,
                    l.name.as_deref(),
                    l.action,
                );
            }
        }
        if let Some(acl6) = ipv6_acls.get(&acl_key) {
            for l in &acl6.lines {
                if l.name.as_deref() == Some("nft_policy:drop")
                    || (l.src_prefix.is_none()
                        && l.dst_prefix.is_none()
                        && l.protocol != IpProtocol::Icmpv6
                        && ipv4_acls.contains_key(&acl_key))
                {
                    continue;
                }
                emit_nft_acl_line(
                    out,
                    "ip6",
                    l.src_prefix,
                    l.dst_prefix,
                    l.protocol,
                    &l.dst_ports,
                    l.name.as_deref(),
                    l.action,
                );
            }
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
}

fn format_nft_nat_target(addr: IpAddr, port: Option<u16>) -> String {
    match (addr, port) {
        (IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
        (ip, Some(p)) => format!("{ip}:{p}"),
        (ip, None) => ip.to_string(),
    }
}

fn emit_nft_inet_nat(model: &NeutralConfig, out: &mut String) {
    let nft_nats: Vec<&NatRule> = model
        .nat_rules()
        .iter()
        .filter(|r| r.name.starts_with("nft_"))
        .collect();
    if nft_nats.is_empty() {
        return;
    }
    out.push_str("table inet nat {\n  chain prerouting {\n");
    for r in &nft_nats {
        if r.direction == NatDirection::Destination
            && let Some(tp) = r.translated_prefix
        {
            let mut parts = Vec::new();
            if let Some(mp) = r.match_prefix {
                parts.push(format!(
                    "{} daddr {mp}",
                    if mp.is_ipv6() { "ip6" } else { "ip" }
                ));
            }
            if let Some(mport) = r.match_port {
                parts.push(format!(
                    "{} dport {mport}",
                    if r.ip_protocol == Some(17) {
                        "udp"
                    } else {
                        "tcp"
                    }
                ));
            }
            parts.push(format!(
                "dnat to {}",
                format_nft_nat_target(tp.addr(), r.translated_port)
            ));
            let _ = writeln!(out, "    {}", parts.join(" "));
        }
    }
    out.push_str("  }\n  chain postrouting {\n");
    for r in &nft_nats {
        if r.direction == NatDirection::Source {
            let mut parts = Vec::new();
            if let Some(iface) = &r.interface {
                parts.push(format!("oifname \"{iface}\""));
            }
            if let Some(mp) = r.match_prefix {
                parts.push(format!(
                    "{} saddr {mp}",
                    if mp.is_ipv6() { "ip6" } else { "ip" }
                ));
            }
            if let Some(tp) = r.translated_prefix {
                parts.push(format!(
                    "snat to {}",
                    format_nft_nat_target(tp.addr(), r.translated_port)
                ));
            } else {
                parts.push("masquerade".to_string());
            }
            let _ = writeln!(out, "    {}", parts.join(" "));
        }
    }
    out.push_str("  }\n}\n");
}

fn parse_ip_or_prefix(token: &str) -> Option<IpPrefix> {
    if token.contains('/') {
        IpPrefix::from_str(token).ok()
    } else if let Ok(v4) = token.parse::<Ipv4Addr>() {
        Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4)
    } else if let Ok(v6) = token.parse::<Ipv6Addr>() {
        Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6)
    } else {
        None
    }
}

fn parse_u32_hex_or_dec(token: &str) -> Option<u32> {
    let s = token.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_ip_protocol(token: &str) -> Option<IpProtocol> {
    match token.trim().to_ascii_lowercase().as_str() {
        "ip" | "all" | "any" => Some(IpProtocol::Any),
        "icmp" | "1" => Some(IpProtocol::Icmp),
        "igmp" | "2" => Some(IpProtocol::Igmp),
        "tcp" | "6" => Some(IpProtocol::Tcp),
        "udp" | "17" => Some(IpProtocol::Udp),
        "gre" | "47" => Some(IpProtocol::Gre),
        "esp" | "50" => Some(IpProtocol::Esp),
        "ah" | "51" => Some(IpProtocol::Ah),
        "icmpv6" | "ipv6-icmp" | "58" => Some(IpProtocol::Icmpv6),
        "ospf" | "89" => Some(IpProtocol::Ospf),
        other => other.parse::<u8>().ok().map(IpProtocol::Number),
    }
}

const fn proto_to_keyword(proto: IpProtocol) -> Option<&'static str> {
    match proto {
        IpProtocol::Icmp => Some("icmp"),
        IpProtocol::Igmp => Some("igmp"),
        IpProtocol::Tcp => Some("tcp"),
        IpProtocol::Udp => Some("udp"),
        IpProtocol::Gre => Some("gre"),
        IpProtocol::Esp => Some("esp"),
        IpProtocol::Ah => Some("ah"),
        IpProtocol::Icmpv6 => Some("icmpv6"),
        IpProtocol::Ospf => Some("ospf"),
        IpProtocol::Any | IpProtocol::Number(_) => None,
    }
}

fn parse_port_range(token: &str) -> Option<PortRange> {
    let trimmed = token.trim();
    if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) {
        PortRange::new(a.parse().ok()?, b.parse().ok()?).ok()
    } else {
        Some(PortRange::single(trimmed.parse().ok()?))
    }
}

fn format_port_range(range: PortRange) -> String {
    if range.start() == range.end() {
        range.start().to_string()
    } else {
        format!("{}-{}", range.start(), range.end())
    }
}

fn parse_delay_ms(token: &str) -> Option<u32> {
    let lower = token.trim().to_ascii_lowercase();
    if let Some(s) = lower.strip_suffix("ms") {
        s.parse::<u32>().ok()
    } else if let Some(s) = lower.strip_suffix('s') {
        s.parse::<u32>().ok().and_then(|v| v.checked_mul(1000))
    } else {
        lower.parse::<u32>().ok()
    }
}

fn parse_loss_pct_x100(token: &str) -> Option<u32> {
    let cleaned = token.trim().trim_end_matches('%');
    if let Some((whole_s, frac_s)) = cleaned.split_once('.') {
        let whole = whole_s.parse::<u32>().ok()?;
        let frac = match frac_s.len() {
            0 => 0,
            1 => frac_s.parse::<u32>().ok()? * 10,
            _ => frac_s[..2].parse::<u32>().ok()?,
        };
        whole.checked_mul(100)?.checked_add(frac)
    } else {
        cleaned.parse::<u32>().ok()?.checked_mul(100)
    }
}
