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

impl LinuxParseError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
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

fn linux_ext_mut(vendor_ext: &mut Option<Box<VendorExtension>>) -> &mut PlatformExtensionData {
    vendor_ext
        .get_or_insert_with(|| Box::new(VendorExtension::Linux(PlatformExtensionData::default())))
        .data_mut()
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
    parse_linux_network_config_with_family_into(
        iptables_v4,
        IptablesFamily::V4,
        &mut device.neutral,
        &mut device.vendor_ext,
    )?;
    parse_linux_network_config_with_family_into(
        ip6tables_v6,
        IptablesFamily::V6,
        &mut device.neutral,
        &mut device.vendor_ext,
    )?;
    Ok(())
}

fn parse_linux_network_config_with_family_into(
    input: &str,
    default_family: IptablesFamily,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let trimmed_all = input.trim();
    if trimmed_all.starts_with('{')
        && let Ok(json_val) = serde_json::from_str::<serde_json::Value>(trimmed_all)
        && json_val.get("nftables").is_some()
    {
        parse_nftables_json_into(&json_val, model, vendor_ext);
        return Ok(());
    }

    let mut current_iptables_table: Option<String> = None;
    let mut current_iptables_family = default_family;
    let mut nft_state = NftTextState::default();
    let mut nat_seq: usize = model.nat_rules().len();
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
            let table = current_iptables_table.as_deref().unwrap_or("filter");
            parse_iptables_append(
                trimmed,
                table,
                current_iptables_family,
                &ipset_families,
                line_no,
                &mut nat_seq,
                model,
                vendor_ext,
            )?;
            continue;
        }
        if handle_nft_line(
            trimmed,
            &mut nft_state,
            line_no,
            &mut nat_seq,
            model,
            vendor_ext,
        )? {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        match tokens.first().copied() {
            Some("ip") => parse_ip_command(&tokens[1..], line_no, model, vendor_ext)?,
            Some("tc") => parse_tc_command(&tokens[1..], line_no, vendor_ext)?,
            Some("ipset") => parse_ipset_command(
                &tokens[1..],
                &mut ipset_types,
                &mut ipset_families,
                line_no,
                model,
            )?,
            Some("create" | "add") => {
                parse_ipset_command(
                    &tokens,
                    &mut ipset_types,
                    &mut ipset_families,
                    line_no,
                    model,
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
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<bool, LinuxParseError> {
    if state.set_name.is_some() {
        return Ok(handle_nft_set_body_line(trimmed, state, model));
    }
    if trimmed.starts_with("table ") && trimmed.ends_with('{') {
        let toks: Vec<&str> = trimmed.split_whitespace().collect();
        state.table_family = toks.get(1).map(|s| s.to_ascii_lowercase());
        return Ok(true);
    }
    if trimmed.starts_with("set ") && trimmed.ends_with('{') {
        if let Some(name) = trimmed.split_whitespace().nth(1) {
            ensure_network_object_group(model, name);
            state.set_name = Some(name.to_string());
            state.in_set_elements = false;
        }
        return Ok(true);
    }
    if trimmed.starts_with("type ") && trimmed.contains("hook ") {
        if trimmed.contains("policy drop") {
            state.chain_policy_drop = true;
        }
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
                append_nft_default_drop_policy(&chain, state.table_family.as_deref(), model);
            }
            state.chain_policy_drop = false;
        } else {
            state.table_family = None;
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("nft add rule ") {
        parse_nft_add_rule(rest, line_no, nat_seq, model, vendor_ext)?;
        return Ok(true);
    }
    if let Some(chain) = state.chain.as_deref() {
        parse_nft_rule_body(
            trimmed,
            chain,
            state.table_family.as_deref(),
            line_no,
            nat_seq,
            model,
            vendor_ext,
        )?;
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
        let opened = after_eq.contains('{');
        let closed = after_eq.contains('}');
        extract_nft_set_elements(after_eq, &set_name, model);
        if opened && !closed {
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
    let cleaned = raw.trim_matches(|c| c == '{' || c == '}' || c == ';');
    for part in cleaned.split([',', ';']) {
        let tok = part
            .trim()
            .trim_matches(|c| c == '{' || c == '}' || c == '"');
        if tok.is_empty() {
            continue;
        }
        if let Some(prefix) = parse_ip_or_prefix(tok) {
            add_prefix_to_object_group(model, set_name, prefix);
        }
    }
}

fn append_nft_default_drop_policy(chain: &str, family: Option<&str>, model: &mut NeutralConfig) {
    let acl_name = format!("nft_{}", chain.to_ascii_lowercase());
    let matcher = TcMatch::default();
    if family != Some("ip6") {
        push_firewall_acl_line(
            &acl_name,
            Some("nft_policy:drop".to_string()),
            AclAction::Deny,
            &matcher,
            None,
            false,
            None,
            &AclExtraMatch::default(),
            model,
        );
    }
    if matches!(family, Some("ip6" | "inet")) {
        push_firewall_ipv6_acl_line(
            &acl_name,
            Some("nft_policy:drop".to_string()),
            AclAction::Deny,
            &matcher,
            None,
            false,
            None,
            &AclExtraMatch::default(),
            model,
        );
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
    emit_interfaces(&mut out, model);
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

fn emit_interfaces(out: &mut String, model: &NeutralConfig) {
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

fn emit_policy_rules(out: &mut String, ext: &PlatformExtensionData) {
    let mut rules = ext.linux_policy_rules.clone();
    rules.sort_by_key(|r| r.priority);
    for rule in &rules {
        let mut line = format!("ip rule add pref {}", rule.priority);
        if let Some(src) = rule.src_prefix {
            let _ = write!(line, " from {src}");
        }
        if let Some(dst) = rule.dst_prefix {
            let _ = write!(line, " to {dst}");
        }
        if let Some(mark) = rule.fwmark {
            let _ = write!(line, " fwmark 0x{mark:x}");
        }
        if let Some(iif) = &rule.iif {
            let _ = write!(line, " iif {iif}");
        }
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
        if let Some(iface) = &rule.interface {
            let _ = write!(line, " -i {iface}");
        }
        append_iptables_matcher(&mut line, &rule.matcher);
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
        let (chain, iface_flag, prefix_flag) = match nat.direction {
            NatDirection::Destination => ("PREROUTING", "-i", "-d"),
            NatDirection::Source => ("POSTROUTING", "-o", "-s"),
        };
        let mut line = format!("-A {chain}");
        if let Some(iface) = &nat.interface {
            let _ = write!(line, " {iface_flag} {iface}");
        }
        if let Some(prefix) = nat.match_ipv4_prefix() {
            let _ = write!(line, " {prefix_flag} {prefix}");
        }
        if let Some(proto) = nat.ip_protocol {
            let pname = if proto == 17 { "udp" } else { "tcp" };
            let _ = write!(line, " -p {pname}");
        }
        if let Some(mp) = nat.match_port {
            let pflag = match nat.direction {
                NatDirection::Destination => "--dport",
                NatDirection::Source => "--sport",
            };
            let _ = write!(line, " {pflag} {mp}");
        }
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
            _ => emit_non_hook_qdisc(&mut line, qdisc),
        }
        let _ = writeln!(out, "{line}");
    }
}

fn emit_non_hook_qdisc(line: &mut String, qdisc: &TcQdisc) {
    if let Some(parent) = &qdisc.parent {
        let _ = write!(line, " parent {parent}");
    } else {
        line.push_str(" root");
    }
    if !qdisc.handle.is_empty() {
        let _ = write!(line, " handle {}", qdisc.handle);
    }
    let _ = write!(line, " {}", qdisc.kind.as_str());
    if let Some(def) = &qdisc.default_class {
        let _ = write!(line, " default {def}");
    }
    if let Some(delay) = qdisc.delay_ms {
        let _ = write!(line, " delay {delay}ms");
    }
    if let Some(loss) = qdisc.loss_pct_x100 {
        let whole = loss / 100;
        let frac = loss % 100;
        if frac == 0 {
            let _ = write!(line, " loss {whole}%");
        } else {
            let _ = write!(line, " loss {whole}.{frac:02}%");
        }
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
        if let Some(ceil) = class.ceil_bps {
            let _ = write!(line, " ceil {}", format_tc_rate(ceil));
        }
        if let Some(prio) = class.priority {
            let _ = write!(line, " prio {prio}");
        }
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
        append_flower_matcher(&mut line, &filter.matcher);
        for action in &filter.actions {
            append_tc_action(&mut line, action);
        }
        let _ = writeln!(out, "{line}");
    }
}

fn append_flower_matcher(line: &mut String, matcher: &TcMatch) {
    if let Some(src) = matcher.src_prefix {
        let _ = write!(line, " src_ip {src}");
    }
    if let Some(dst) = matcher.dst_prefix {
        let _ = write!(line, " dst_ip {dst}");
    }
    if let Some(proto) = matcher.protocol
        && let Some(kw) = proto_to_keyword(proto)
    {
        let _ = write!(line, " ip_proto {kw}");
    }
    if let Some(sport) = matcher.src_port {
        let _ = write!(line, " src_port {}", format_port_range(sport));
    }
    if let Some(dport) = matcher.dst_port {
        let _ = write!(line, " dst_port {}", format_port_range(dport));
    }
    if let Some(dscp) = matcher.dscp {
        let _ = write!(line, " ip_tos 0x{:02x}/0xfc", dscp << 2);
    }
    if let Some(mark) = matcher.fwmark {
        let _ = write!(line, " fwmark 0x{mark:x}");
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
    let lower = token.trim().to_ascii_lowercase();
    let (num_str, mult): (&str, u64) = if let Some(s) = lower
        .strip_suffix("gbit")
        .or_else(|| lower.strip_suffix("gbps"))
    {
        (s, 1_000_000_000)
    } else if let Some(s) = lower
        .strip_suffix("mbit")
        .or_else(|| lower.strip_suffix("mbps"))
    {
        (s, 1_000_000)
    } else if let Some(s) = lower
        .strip_suffix("kbit")
        .or_else(|| lower.strip_suffix("kbps"))
    {
        (s, 1_000)
    } else if let Some(s) = lower
        .strip_suffix("bit")
        .or_else(|| lower.strip_suffix("bps"))
    {
        (s, 1)
    } else {
        (lower.as_str(), 1)
    };
    let val: u64 = num_str.parse().ok()?;
    val.checked_mul(mult)
}

/// Formats a bit-per-second rate into a canonical `tc` rate literal.
#[must_use]
pub fn format_tc_rate(rate_bps: u64) -> String {
    if rate_bps > 0 && rate_bps.is_multiple_of(1_000_000_000) {
        format!("{}gbit", rate_bps / 1_000_000_000)
    } else if rate_bps > 0 && rate_bps.is_multiple_of(1_000_000) {
        format!("{}mbit", rate_bps / 1_000_000)
    } else if rate_bps > 0 && rate_bps.is_multiple_of(1_000) {
        format!("{}kbit", rate_bps / 1_000)
    } else {
        format!("{rate_bps}bit")
    }
}

/// Parses a 6-bit DSCP token (numeric `0..=63`, hex `0x..`, or standard name such as `ef`, `af41`, `cs6`).
#[must_use]
pub fn parse_dscp_value(token: &str) -> Option<u8> {
    let lower = token.trim().to_ascii_lowercase();
    match lower.as_str() {
        "be" | "default" | "cs0" => Some(0),
        "cs1" => Some(8),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "cs2" => Some(16),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "cs3" => Some(24),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "cs4" => Some(32),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        "cs5" => Some(40),
        "ef" => Some(46),
        "cs6" => Some(48),
        "cs7" => Some(56),
        _ => parse_u32_hex_or_dec(&lower)
            .and_then(|v| u8::try_from(v).ok())
            .filter(|&v| v <= 63),
    }
}

// ---------------------------------------------------------------------------
// `ip` command parsing
// ---------------------------------------------------------------------------

fn parse_ip_command(
    mut tokens: &[&str],
    line_no: usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let mut netns: Option<String> = None;

    while let Some(&first) = tokens.first() {
        if first == "-n" || first == "-netns" {
            let Some(&ns) = tokens.get(1) else {
                return Err(LinuxParseError::new(line_no, "missing netns name after -n"));
            };
            netns = Some(ns.to_string());
            ensure_vrf(model, ns);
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
        "netns" => parse_ip_netns(rest, line_no, model, vendor_ext),
        "addr" | "address" | "a" => parse_ip_addr(rest, netns.as_deref(), line_no, model),
        "link" | "l" => {
            parse_ip_link(rest, netns.as_deref(), model);
            Ok(())
        }
        "route" | "r" => parse_ip_route(rest, netns.as_deref(), line_no, model),
        "rule" | "ru" => parse_ip_rule(rest, line_no, model, vendor_ext),
        _ => Ok(()),
    }
}

fn parse_ip_netns(
    tokens: &[&str],
    line_no: usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    match tokens.first().copied() {
        Some("add") => {
            if let Some(&ns) = tokens.get(1) {
                ensure_vrf(model, ns);
            }
            Ok(())
        }
        Some("exec") => {
            let Some(&ns) = tokens.get(1) else {
                return Err(LinuxParseError::new(
                    line_no,
                    "missing namespace after ip netns exec",
                ));
            };
            ensure_vrf(model, ns);
            let inner = &tokens[2..];
            if inner.first().copied() == Some("ip") {
                let mut prefixed = vec!["-n", ns];
                prefixed.extend_from_slice(&inner[1..]);
                return parse_ip_command(&prefixed, line_no, model, vendor_ext);
            }
            if inner.first().copied() == Some("tc") {
                return parse_tc_command(&inner[1..], line_no, vendor_ext);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn parse_ip_addr(
    tokens: &[&str],
    netns: Option<&str>,
    line_no: usize,
    model: &mut NeutralConfig,
) -> Result<(), LinuxParseError> {
    let args = match tokens.first().copied() {
        Some("add" | "replace" | "change") => &tokens[1..],
        _ => return Ok(()),
    };
    let Some(&prefix_str) = args.first() else {
        return Err(LinuxParseError::new(line_no, "missing prefix in ip addr"));
    };
    let prefix = parse_ip_or_prefix(prefix_str)
        .ok_or_else(|| LinuxParseError::new(line_no, format!("invalid prefix '{prefix_str}'")))?;

    let dev = args
        .windows(2)
        .find_map(|w| (w[0] == "dev").then_some(w[1]))
        .ok_or_else(|| LinuxParseError::new(line_no, "missing 'dev <iface>' in ip addr"))?;

    let iface = model
        .interfaces
        .entry(dev.to_string())
        .or_insert_with(|| NeutralInterface::new(dev));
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
    let args = &tokens[1..];
    let mut dev: Option<&str> = None;
    let mut enabled: Option<bool> = None;
    let mut vrf: Option<String> = netns.map(ToString::to_string);
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "dev" => {
                dev = args.get(i + 1).copied();
                i += 2;
            }
            "up" => {
                enabled = Some(true);
                i += 1;
            }
            "down" => {
                enabled = Some(false);
                i += 1;
            }
            "master" | "netns" => {
                if let Some(&target) = args.get(i + 1) {
                    vrf = Some(target.to_string());
                    ensure_vrf(model, target);
                }
                i += 2;
            }
            other if dev.is_none() => {
                dev = Some(other);
                i += 1;
            }
            _ => i += 1,
        }
    }
    if let Some(iface_name) = dev {
        let iface = model
            .interfaces
            .entry(iface_name.to_string())
            .or_insert_with(|| NeutralInterface::new(iface_name));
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
    let args = match tokens.first().copied() {
        Some("add" | "replace" | "change" | "append") => &tokens[1..],
        _ => return Ok(()),
    };
    let is_blackhole = args
        .first()
        .is_some_and(|t| matches!(*t, "blackhole" | "unreachable" | "prohibit"));
    let start = usize::from(is_blackhole);
    let Some(&dest_tok) = args.get(start) else {
        return Err(LinuxParseError::new(
            line_no,
            "missing destination in ip route",
        ));
    };

    let (via, dev, table, metric) = parse_route_attrs(&args[start + 1..], netns, line_no)?;
    let prefix = parse_route_dest(dest_tok, via, line_no)?;
    let vrf = match table.as_deref() {
        None | Some("main" | "default") => DEFAULT_VRF.to_string(),
        Some(custom) => {
            ensure_vrf(model, custom);
            custom.to_string()
        }
    };
    let next_hop = build_route_next_hop(is_blackhole, dev, via, line_no)?;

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

type RouteAttrs = (Option<IpAddr>, Option<String>, Option<String>, Option<u8>);

fn parse_route_attrs(
    args: &[&str],
    netns: Option<&str>,
    line_no: usize,
) -> Result<RouteAttrs, LinuxParseError> {
    let mut via = None;
    let mut dev = None;
    let mut table = netns.map(ToString::to_string);
    let mut metric = None;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx] {
            "via" => {
                let ip_s = args
                    .get(idx + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing IP after via"))?;
                via = Some(ip_s.parse::<IpAddr>().map_err(|_| {
                    LinuxParseError::new(line_no, format!("invalid via IP '{ip_s}'"))
                })?);
                idx += 2;
            }
            "dev" => {
                let d = args
                    .get(idx + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing interface after dev"))?;
                dev = Some((*d).to_string());
                idx += 2;
            }
            "table" => {
                let t = args
                    .get(idx + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing table name"))?;
                table = Some((*t).to_string());
                idx += 2;
            }
            "metric" => {
                if let Some(&m) = args.get(idx + 1) {
                    metric = m
                        .parse::<u32>()
                        .ok()
                        .map(|v| u8::try_from(v).unwrap_or(u8::MAX));
                }
                idx += 2;
            }
            _ => idx += 1,
        }
    }
    Ok((via, dev, table, metric))
}

fn parse_route_dest(
    dest_tok: &str,
    via: Option<IpAddr>,
    line_no: usize,
) -> Result<IpPrefix, LinuxParseError> {
    if dest_tok == "default" {
        return Ok(if matches!(via, Some(IpAddr::V6(_))) {
            IpPrefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0).expect("valid /0"))
        } else {
            IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid /0"))
        });
    }
    parse_ip_or_prefix(dest_tok)
        .ok_or_else(|| LinuxParseError::new(line_no, format!("invalid route prefix '{dest_tok}'")))
}

fn build_route_next_hop(
    is_blackhole: bool,
    dev: Option<String>,
    via: Option<IpAddr>,
    line_no: usize,
) -> Result<StaticRouteNextHop, LinuxParseError> {
    if is_blackhole {
        return Ok(StaticRouteNextHop::Discard);
    }
    match (dev, via) {
        (Some(interface), Some(address)) => {
            Ok(StaticRouteNextHop::InterfaceAndIp { interface, address })
        }
        (None, Some(address)) => Ok(StaticRouteNextHop::Ip { address }),
        (Some(interface), None) => Ok(StaticRouteNextHop::Interface { interface }),
        (None, None) => Err(LinuxParseError::new(
            line_no,
            "ip route requires via, dev, or blackhole",
        )),
    }
}

fn parse_ip_rule(
    tokens: &[&str],
    line_no: usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let args = match tokens.first().copied() {
        Some("add") => &tokens[1..],
        _ => return Ok(()),
    };

    let mut priority: u32 = 32766;
    let mut src_prefix = None;
    let mut dst_prefix = None;
    let mut fwmark = None;
    let mut iif = None;
    let mut action = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "pref" | "prio" | "priority" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing priority value"))?;
                priority = p.parse::<u32>().map_err(|_| {
                    LinuxParseError::new(line_no, format!("invalid ip rule priority '{p}'"))
                })?;
                i += 2;
            }
            "from" => {
                let s = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing prefix after from"))?;
                if *s != "all" {
                    src_prefix = Some(parse_ip_or_prefix(s).ok_or_else(|| {
                        LinuxParseError::new(line_no, format!("invalid from prefix '{s}'"))
                    })?);
                }
                i += 2;
            }
            "to" => {
                let d = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing prefix after to"))?;
                if *d != "all" {
                    dst_prefix = Some(parse_ip_or_prefix(d).ok_or_else(|| {
                        LinuxParseError::new(line_no, format!("invalid to prefix '{d}'"))
                    })?);
                }
                i += 2;
            }
            "fwmark" => {
                let m = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing value after fwmark"))?;
                let mark_part = m.split('/').next().unwrap_or(m);
                fwmark = Some(parse_u32_hex_or_dec(mark_part).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid fwmark '{m}'"))
                })?);
                i += 2;
            }
            "iif" => {
                let iface = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing interface after iif"))?;
                iif = Some((*iface).to_string());
                i += 2;
            }
            "lookup" | "table" => {
                let tbl = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "missing table after lookup"))?;
                ensure_vrf(model, tbl);
                action = Some(LinuxRuleAction::Lookup {
                    table: (*tbl).to_string(),
                });
                i += 2;
            }
            "blackhole" => {
                action = Some(LinuxRuleAction::Blackhole);
                i += 1;
            }
            "unreachable" | "prohibit" => {
                action = Some(LinuxRuleAction::Unreachable);
                i += 1;
            }
            _ => i += 1,
        }
    }

    let action = action.ok_or_else(|| {
        LinuxParseError::new(
            line_no,
            "ip rule requires lookup <table>, blackhole, or unreachable",
        )
    })?;

    linux_ext_mut(vendor_ext)
        .linux_policy_rules
        .push(LinuxPolicyRule {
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

#[allow(clippy::too_many_arguments)]
fn parse_iptables_append(
    line: &str,
    table: &str,
    family: IptablesFamily,
    ipset_families: &BTreeMap<String, IptablesFamily>,
    line_no: usize,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 || tokens[0] != "-A" {
        return Ok(());
    }
    let chain = tokens[1];
    let parsed = parse_iptables_tokens(&tokens[2..], line_no)?;
    apply_iptables_rule(
        table,
        chain,
        family,
        ipset_families,
        parsed,
        nat_seq,
        model,
        vendor_ext,
    );
    Ok(())
}

fn parse_conntrack_states(
    raw: &str,
    line_no: usize,
) -> Result<Vec<ConntrackState>, LinuxParseError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let tok = part.trim().to_ascii_lowercase();
        let state = match tok.as_str() {
            "new" => ConntrackState::New,
            "established" => ConntrackState::Established,
            "related" => ConntrackState::Related,
            "invalid" => ConntrackState::Invalid,
            "untracked" => ConntrackState::Untracked,
            "snat" => ConntrackState::Snat,
            "dnat" => ConntrackState::Dnat,
            _ => {
                return Err(LinuxParseError::new(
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
        return Err(LinuxParseError::new(line_no, "empty conntrack state list"));
    }
    Ok(out)
}

fn parse_iptables_tokens(
    tokens: &[&str],
    line_no: usize,
) -> Result<ParsedFirewallRule, LinuxParseError> {
    let mut rule = ParsedFirewallRule::default();
    let mut i = 0;
    while i < tokens.len() {
        let val = tokens.get(i + 1).copied();
        match tokens[i] {
            "-i" => {
                rule.in_iface = val.map(ToString::to_string);
                i += 2;
            }
            "-o" => {
                rule.out_iface = val.map(ToString::to_string);
                i += 2;
            }
            "-s" | "--source" => {
                if let Some(s) = val {
                    rule.matcher.src_prefix = Some(parse_ip_or_prefix(s).ok_or_else(|| {
                        LinuxParseError::new(line_no, format!("invalid -s prefix '{s}'"))
                    })?);
                }
                i += 2;
            }
            "-d" | "--destination" => {
                if let Some(d) = val {
                    rule.matcher.dst_prefix = Some(parse_ip_or_prefix(d).ok_or_else(|| {
                        LinuxParseError::new(line_no, format!("invalid -d prefix '{d}'"))
                    })?);
                }
                i += 2;
            }
            "-p" | "--protocol" => {
                rule.matcher.protocol = val.and_then(parse_ip_protocol);
                i += 2;
            }
            "--sport" => {
                rule.matcher.src_port = val.and_then(parse_port_range);
                i += 2;
            }
            "--dport" => {
                rule.matcher.dst_port = val.and_then(parse_port_range);
                i += 2;
            }
            "--dscp" => {
                rule.matcher.dscp = val.and_then(parse_dscp_value);
                i += 2;
            }
            "--mark" => {
                rule.matcher.fwmark =
                    val.and_then(|m| parse_u32_hex_or_dec(m.split('/').next().unwrap_or(m)));
                i += 2;
            }
            "-m" | "--match" => {
                parse_iptables_match_module(val, &mut rule);
                i += 2;
            }
            "--state" | "--ctstate" => {
                parse_iptables_state_flag(tokens[i], val, line_no, &mut rule)?;
                i += 2;
            }
            "!" if tokens.get(i + 1).copied() == Some("--match-set") => {
                parse_iptables_match_set(
                    tokens.get(i + 2).copied(),
                    tokens.get(i + 3).copied(),
                    true,
                    line_no,
                    &mut rule,
                )?;
                i += 4;
            }
            "--match-set" => {
                let negated = i > 0 && tokens[i - 1] == "!";
                parse_iptables_match_set(
                    tokens.get(i + 1).copied(),
                    tokens.get(i + 2).copied(),
                    negated,
                    line_no,
                    &mut rule,
                )?;
                i += 3;
            }
            "-j" | "--jump" => {
                rule.target = val.map(ToString::to_string);
                i += 2;
            }
            "--set-mark" | "--set-xmark" | "--set-dscp" | "--set-dscp-class"
            | "--to-destination" | "--to-source" => {
                parse_iptables_target_option(tokens[i], val, line_no, &mut rule)?;
                i += 2;
            }
            _ => i += 1,
        }
    }
    Ok(rule)
}

const fn parse_iptables_match_module(val: Option<&str>, rule: &mut ParsedFirewallRule) {
    if let Some(m) = val {
        if m.eq_ignore_ascii_case("state") {
            rule.conntrack_module = Some("state");
        } else if m.eq_ignore_ascii_case("conntrack") {
            rule.conntrack_module = Some("conntrack");
        }
    }
}

fn parse_iptables_state_flag(
    flag: &str,
    val: Option<&str>,
    line_no: usize,
    rule: &mut ParsedFirewallRule,
) -> Result<(), LinuxParseError> {
    let raw_states = val
        .ok_or_else(|| LinuxParseError::new(line_no, format!("missing state list after {flag}")))?;
    let states = parse_conntrack_states(raw_states, line_no)?;
    for state in states {
        if !rule.conntrack_states.contains(&state) {
            rule.conntrack_states.push(state);
        }
    }
    if rule.conntrack_module.is_none() {
        rule.conntrack_module = Some(if flag == "--ctstate" {
            "conntrack"
        } else {
            "state"
        });
    }
    Ok(())
}

fn parse_iptables_match_set(
    set_name: Option<&str>,
    flags: Option<&str>,
    negated: bool,
    line_no: usize,
    rule: &mut ParsedFirewallRule,
) -> Result<(), LinuxParseError> {
    let name = set_name
        .ok_or_else(|| LinuxParseError::new(line_no, "missing ipset name after --match-set"))?;
    let dir_flags = flags.ok_or_else(|| {
        LinuxParseError::new(
            line_no,
            "missing direction flags (src/dst) after --match-set",
        )
    })?;
    let group_ref = if negated {
        format!("!{name}")
    } else {
        name.to_string()
    };
    let flags_vec: Vec<String> = dir_flags
        .split(',')
        .map(|f| f.trim().to_ascii_lowercase())
        .collect();
    let has_port_dim = flags_vec.len() >= 2;
    for (idx, flag) in flags_vec.iter().enumerate() {
        match (idx, flag.as_str()) {
            (0, "src") => rule.extra.src_object_group = Some(group_ref.clone()),
            (0, "dst") => rule.extra.dst_object_group = Some(group_ref.clone()),
            _ => {}
        }
    }
    if has_port_dim && !negated {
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
    match flag {
        "--set-mark" | "--set-xmark" => {
            if let Some(m) = val {
                let base = m.split('/').next().unwrap_or(m);
                rule.set_mark = Some(parse_u32_hex_or_dec(base).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid --set-mark '{m}'"))
                })?);
            }
        }
        "--set-dscp" | "--set-dscp-class" => {
            if let Some(d) = val {
                rule.set_dscp = Some(parse_dscp_value(d).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid --set-dscp '{d}'"))
                })?);
            }
        }
        "--to-destination" => {
            if let Some(addr_s) = val {
                let (ip, port_opt) = split_ip_and_port(addr_s).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid --to-destination '{addr_s}'"))
                })?;
                rule.to_dest = Some(ip);
                rule.to_dest_port = port_opt;
            }
        }
        "--to-source" => {
            if let Some(addr_s) = val {
                let (ip, port_opt) = split_ip_and_port(addr_s).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid --to-source '{addr_s}'"))
                })?;
                rule.to_src = Some(ip);
                rule.to_src_port = port_opt;
            }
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

#[allow(clippy::too_many_arguments)]
fn apply_iptables_rule(
    table: &str,
    chain: &str,
    family: IptablesFamily,
    ipset_families: &BTreeMap<String, IptablesFamily>,
    mut rule: ParsedFirewallRule,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) {
    match table {
        "mangle" => {
            if matches!(rule.target.as_deref(), Some("MARK" | "DSCP"))
                && (rule.set_mark.is_some() || rule.set_dscp.is_some())
            {
                linux_ext_mut(vendor_ext)
                    .linux_mangle_rules
                    .push(LinuxMangleRule {
                        interface: rule.in_iface,
                        matcher: rule.matcher,
                        set_mark: rule.set_mark,
                        set_dscp: rule.set_dscp,
                    });
            }
        }
        "nat" => apply_iptables_nat(chain, rule, nat_seq, model),
        "filter" => {
            let action = match rule.target.as_deref() {
                Some("ACCEPT") => Some(AclAction::Permit),
                Some("DROP" | "REJECT") => Some(AclAction::Deny),
                _ => None,
            };
            if let Some(act) = action {
                if let Some(ref sog) = rule.extra.service_object_group
                    && !model
                        .security
                        .as_deref()
                        .is_some_and(|s| s.service_object_groups.contains_key(sog))
                {
                    rule.extra.service_object_group = None;
                }
                let set_is_v6 = rule
                    .extra
                    .src_object_group
                    .as_deref()
                    .map(|s| s.trim_start_matches('!'))
                    .and_then(|n| ipset_families.get(n))
                    == Some(&IptablesFamily::V6)
                    || rule
                        .extra
                        .dst_object_group
                        .as_deref()
                        .map(|s| s.trim_start_matches('!'))
                        .and_then(|n| ipset_families.get(n))
                        == Some(&IptablesFamily::V6);
                let effective_family = if set_is_v6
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
                    model,
                );
                let acl_name = format!("{acl_prefix}_{}", chain.to_ascii_lowercase());
                match effective_family {
                    IptablesFamily::V4 => push_firewall_acl_line(
                        &acl_name,
                        line_name,
                        act,
                        &rule.matcher,
                        tcp_flags,
                        tracked,
                        rule.in_iface,
                        &rule.extra,
                        model,
                    ),
                    IptablesFamily::V6 => push_firewall_ipv6_acl_line(
                        &acl_name,
                        line_name,
                        act,
                        &rule.matcher,
                        tcp_flags,
                        tracked,
                        rule.in_iface,
                        &rule.extra,
                        model,
                    ),
                }
            }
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
    let prefix = module.unwrap_or("conntrack");
    let name = Some(format!("{prefix}:{state_list}"));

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

fn apply_iptables_nat(
    chain: &str,
    rule: ParsedFirewallRule,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
) {
    match (chain, rule.target.as_deref()) {
        ("PREROUTING", Some("DNAT")) => {
            if let Some(ip) = rule.to_dest {
                *nat_seq += 1;
                push_static_nat_with_ports(
                    model,
                    format!("iptables_dnat_{nat_seq}"),
                    NatDirection::Destination,
                    rule.matcher.dst_prefix,
                    ip,
                    rule.matcher.protocol,
                    rule.matcher.dst_port.map(PortRange::start),
                    rule.to_dest_port,
                    rule.in_iface,
                );
            }
        }
        ("POSTROUTING", Some("SNAT")) => {
            if let Some(ip) = rule.to_src {
                *nat_seq += 1;
                push_static_nat_with_ports(
                    model,
                    format!("iptables_snat_{nat_seq}"),
                    NatDirection::Source,
                    rule.matcher.src_prefix,
                    ip,
                    rule.matcher.protocol,
                    rule.matcher.src_port.map(PortRange::start),
                    rule.to_src_port,
                    rule.out_iface,
                );
            }
        }
        ("POSTROUTING", Some("MASQUERADE")) => {
            *nat_seq += 1;
            push_masquerade_nat(
                model,
                format!("iptables_masq_{nat_seq}"),
                rule.matcher.src_prefix,
                rule.out_iface,
            );
        }
        _ => {}
    }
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
            let Some(&name) = tokens.get(1) else {
                return Err(LinuxParseError::new(
                    line_no,
                    "ipset create missing set name",
                ));
            };
            let Some(&kind) = tokens.get(2) else {
                return Err(LinuxParseError::new(
                    line_no,
                    "ipset create missing set type",
                ));
            };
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
            let is_list_set = ipset_types.get(name).is_some_and(|kind| kind == "list:set");
            if is_list_set {
                add_nested_group_to_object_group(model, name, entry);
                return Ok(());
            }
            // Entry may be `<ip>`, `<ip>/<plen>`, or `<ip>,<proto>:<port>` (`hash:ip,port`).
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

fn ensure_network_object_group(model: &mut NeutralConfig, name: &str) {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::NetworkObjectGroup, name));
    model
        .security_mut()
        .network_object_groups
        .entry(name.to_string())
        .or_insert_with(|| Arc::new(NetworkObjectGroup::new(name)));
}

fn add_prefix_to_object_group(model: &mut NeutralConfig, name: &str, prefix: IpPrefix) {
    ensure_network_object_group(model, name);
    if let Some(arc) = model.security_mut().network_object_groups.get_mut(name) {
        let group = Arc::make_mut(arc);
        match prefix {
            IpPrefix::V4(v4) if !group.prefixes.contains(&v4) => group.prefixes.push(v4),
            IpPrefix::V6(v6) if !group.ipv6_prefixes.contains(&v6) => group.ipv6_prefixes.push(v6),
            _ => {}
        }
    }
}

fn add_nested_group_to_object_group(model: &mut NeutralConfig, name: &str, nested: &str) {
    ensure_network_object_group(model, name);
    if let Some(arc) = model.security_mut().network_object_groups.get_mut(name) {
        let group = Arc::make_mut(arc);
        if !group.nested_groups.iter().any(|g| g == nested) {
            group.nested_groups.push(nested.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// `nftables` text and JSON ruleset parsing
// ---------------------------------------------------------------------------

fn parse_nft_add_rule(
    rest: &str,
    line_no: usize,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() < 4 {
        return Ok(());
    }
    let family = parts[0];
    let body = parts[3..].join(" ");
    parse_nft_rule_body(
        &body,
        parts[2],
        Some(family),
        line_no,
        nat_seq,
        model,
        vendor_ext,
    )
}

fn parse_nft_rule_body(
    body: &str,
    chain: &str,
    table_family: Option<&str>,
    line_no: usize,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let rule = parse_nft_tokens(&tokens, line_no)?;
    apply_nft_rule(chain, table_family, rule, nat_seq, model, vendor_ext);
    Ok(())
}

fn parse_nft_tokens(
    tokens: &[&str],
    line_no: usize,
) -> Result<ParsedFirewallRule, LinuxParseError> {
    let mut rule = ParsedFirewallRule::default();
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "iifname" | "iif" => {
                rule.in_iface = tokens.get(i + 1).map(|v| v.trim_matches('"').to_string());
                i += 2;
            }
            "oifname" | "oif" => {
                rule.out_iface = tokens.get(i + 1).map(|v| v.trim_matches('"').to_string());
                i += 2;
            }
            "ip" => {
                rule.explicit_ip_family = Some(IptablesFamily::V4);
                i = parse_nft_ip_expr(tokens, i + 1, &mut rule);
            }
            "ip6" => {
                rule.explicit_ip_family = Some(IptablesFamily::V6);
                i = parse_nft_ip_expr(tokens, i + 1, &mut rule);
            }
            "tcp" | "udp" => i = parse_nft_l4_expr(tokens, i, &mut rule),
            "icmp" => {
                rule.explicit_ip_family = Some(IptablesFamily::V4);
                rule.matcher.protocol = Some(IpProtocol::Icmp);
                i += 1;
            }
            "icmpv6" => {
                rule.explicit_ip_family = Some(IptablesFamily::V6);
                rule.matcher.protocol = Some(IpProtocol::Icmpv6);
                i += 1;
            }
            "meta" => i = parse_nft_meta_expr(tokens, i + 1, &mut rule),
            "ct" if tokens.get(i + 1).copied() == Some("state") => {
                i = parse_nft_ct_state_expr(tokens, i + 2, line_no, &mut rule)?;
            }
            "dnat" if tokens.get(i + 1).copied() == Some("to") => {
                if let Some(&addr_s) = tokens.get(i + 2) {
                    let (ip, port_opt) = split_ip_and_port(addr_s).ok_or_else(|| {
                        LinuxParseError::new(line_no, format!("invalid nft dnat IP '{addr_s}'"))
                    })?;
                    rule.to_dest = Some(ip);
                    rule.to_dest_port = port_opt;
                }
                i += 3;
            }
            "snat" if tokens.get(i + 1).copied() == Some("to") => {
                if let Some(&addr_s) = tokens.get(i + 2) {
                    let (ip, port_opt) = split_ip_and_port(addr_s).ok_or_else(|| {
                        LinuxParseError::new(line_no, format!("invalid nft snat IP '{addr_s}'"))
                    })?;
                    rule.to_src = Some(ip);
                    rule.to_src_port = port_opt;
                }
                i += 3;
            }
            "masquerade" => {
                rule.masquerade = true;
                i += 1;
            }
            "accept" => {
                rule.verdict = Some(AclAction::Permit);
                i += 1;
            }
            "drop" | "reject" => {
                rule.verdict = Some(AclAction::Deny);
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(rule)
}

fn parse_nft_meta_expr(tokens: &[&str], start: usize, rule: &mut ParsedFirewallRule) -> usize {
    match tokens.get(start).copied() {
        Some("mark") => parse_nft_mark_expr(tokens, start + 1, rule),
        Some("l4proto") => {
            if let Some(&p) = tokens.get(start + 1) {
                rule.matcher.protocol = parse_ip_protocol(p);
            }
            (start + 2).min(tokens.len())
        }
        Some("iifname" | "iif") => {
            rule.in_iface = tokens
                .get(start + 1)
                .map(|v| v.trim_matches('"').to_string());
            (start + 2).min(tokens.len())
        }
        Some("oifname" | "oif") => {
            rule.out_iface = tokens
                .get(start + 1)
                .map(|v| v.trim_matches('"').to_string());
            (start + 2).min(tokens.len())
        }
        _ => start,
    }
}

fn parse_nft_ct_state_expr(
    tokens: &[&str],
    start: usize,
    line_no: usize,
    rule: &mut ParsedFirewallRule,
) -> Result<usize, LinuxParseError> {
    let Some(&first) = tokens.get(start) else {
        return Ok(start);
    };
    let (raw_list, next_idx) = if first.starts_with('{') {
        collect_brace_tokens(tokens, start)
    } else {
        (first.to_string(), (start + 1).min(tokens.len()))
    };
    let states = parse_conntrack_states(&raw_list, line_no)?;
    for s in states {
        if !rule.conntrack_states.contains(&s) {
            rule.conntrack_states.push(s);
        }
    }
    rule.conntrack_module = Some("conntrack");
    Ok(next_idx)
}

fn collect_brace_tokens(tokens: &[&str], start: usize) -> (String, usize) {
    let mut parts = Vec::new();
    let mut idx = start;
    while idx < tokens.len() {
        let tok = tokens[idx];
        let trimmed = tok.trim_matches(|c| c == '{' || c == '}' || c == ',');
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
        idx += 1;
        if tok.contains('}') {
            break;
        }
    }
    (parts.join(","), idx)
}

fn parse_nft_ip_expr(tokens: &[&str], start: usize, rule: &mut ParsedFirewallRule) -> usize {
    match tokens.get(start).copied() {
        Some("saddr") => {
            if let Some(&val) = tokens.get(start + 1) {
                if let Some(set_name) = val.strip_prefix('@') {
                    rule.extra.src_object_group = Some(set_name.to_string());
                } else {
                    rule.matcher.src_prefix = parse_ip_or_prefix(val);
                }
            }
            (start + 2).min(tokens.len())
        }
        Some("daddr") => {
            if let Some(&val) = tokens.get(start + 1) {
                if let Some(set_name) = val.strip_prefix('@') {
                    rule.extra.dst_object_group = Some(set_name.to_string());
                } else {
                    rule.matcher.dst_prefix = parse_ip_or_prefix(val);
                }
            }
            (start + 2).min(tokens.len())
        }
        Some("protocol") => {
            if let Some(&p) = tokens.get(start + 1) {
                rule.matcher.protocol = parse_ip_protocol(p);
            }
            (start + 2).min(tokens.len())
        }
        Some("dscp") if tokens.get(start + 1).copied() == Some("set") => {
            rule.set_dscp = tokens.get(start + 2).and_then(|v| parse_dscp_value(v));
            (start + 3).min(tokens.len())
        }
        Some("dscp") => {
            rule.matcher.dscp = tokens.get(start + 1).and_then(|v| parse_dscp_value(v));
            (start + 2).min(tokens.len())
        }
        _ => start,
    }
}

fn parse_nft_l4_expr(tokens: &[&str], idx: usize, rule: &mut ParsedFirewallRule) -> usize {
    rule.matcher.protocol = Some(if tokens[idx] == "tcp" {
        IpProtocol::Tcp
    } else {
        IpProtocol::Udp
    });
    match tokens.get(idx + 1).copied() {
        Some("dport") => parse_nft_port_list(
            tokens,
            idx + 2,
            &mut rule.matcher.dst_port,
            &mut rule.extra.extra_dst_ports,
        ),
        Some("sport") => parse_nft_port_list(
            tokens,
            idx + 2,
            &mut rule.matcher.src_port,
            &mut rule.extra.extra_src_ports,
        ),
        _ => idx + 1,
    }
}

fn parse_nft_port_list(
    tokens: &[&str],
    start: usize,
    primary: &mut Option<PortRange>,
    extra: &mut Vec<PortRange>,
) -> usize {
    let Some(&first) = tokens.get(start) else {
        return start;
    };
    if first.starts_with('{') {
        let (list, next_idx) = collect_brace_tokens(tokens, start);
        for part in list.split(',') {
            if let Some(pr) = parse_port_range(part) {
                if primary.is_none() {
                    *primary = Some(pr);
                } else {
                    extra.push(pr);
                }
            }
        }
        return next_idx;
    }
    *primary = parse_port_range(first);
    (start + 1).min(tokens.len())
}

fn parse_nft_mark_expr(tokens: &[&str], start: usize, rule: &mut ParsedFirewallRule) -> usize {
    if tokens.get(start).copied() == Some("set") {
        rule.set_mark = tokens.get(start + 1).and_then(|v| parse_u32_hex_or_dec(v));
        (start + 2).min(tokens.len())
    } else {
        rule.matcher.fwmark = tokens.get(start).and_then(|v| parse_u32_hex_or_dec(v));
        (start + 1).min(tokens.len())
    }
}

fn apply_nft_rule(
    chain: &str,
    table_family: Option<&str>,
    rule: ParsedFirewallRule,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) {
    if rule.set_mark.is_some() || rule.set_dscp.is_some() {
        linux_ext_mut(vendor_ext)
            .linux_mangle_rules
            .push(LinuxMangleRule {
                interface: rule.in_iface,
                matcher: rule.matcher,
                set_mark: rule.set_mark,
                set_dscp: rule.set_dscp,
            });
    } else if let Some(ip) = rule.to_dest {
        *nat_seq += 1;
        push_static_nat_with_ports(
            model,
            format!("nft_dnat_{nat_seq}"),
            NatDirection::Destination,
            rule.matcher.dst_prefix,
            ip,
            rule.matcher.protocol,
            rule.matcher.dst_port.map(PortRange::start),
            rule.to_dest_port,
            rule.in_iface,
        );
    } else if let Some(ip) = rule.to_src {
        *nat_seq += 1;
        push_static_nat_with_ports(
            model,
            format!("nft_snat_{nat_seq}"),
            NatDirection::Source,
            rule.matcher.src_prefix,
            ip,
            rule.matcher.protocol,
            rule.matcher.src_port.map(PortRange::start),
            rule.to_src_port,
            rule.out_iface,
        );
    } else if rule.masquerade {
        *nat_seq += 1;
        push_masquerade_nat(
            model,
            format!("nft_masq_{nat_seq}"),
            rule.matcher.src_prefix,
            rule.out_iface,
        );
    } else if let Some(action) = rule.verdict {
        let protocol = rule.matcher.protocol.unwrap_or(IpProtocol::Any);
        let (line_name, tcp_flags, tracked) = conntrack_acl_semantics(
            &rule.conntrack_states,
            rule.conntrack_module,
            protocol,
            model,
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
        if emit_v4 {
            push_firewall_acl_line(
                &acl_name,
                line_name.clone(),
                action,
                &rule.matcher,
                tcp_flags,
                tracked,
                rule.in_iface.clone(),
                &rule.extra,
                model,
            );
        }
        if emit_v6 {
            push_firewall_ipv6_acl_line(
                &acl_name,
                line_name,
                action,
                &rule.matcher,
                tcp_flags,
                tracked,
                rule.in_iface,
                &rule.extra,
                model,
            );
        }
    }
}

fn parse_nftables_json_into(
    root: &serde_json::Value,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) {
    let Some(entries) = root.get("nftables").and_then(serde_json::Value::as_array) else {
        return;
    };
    let mut nat_seq: usize = model.nat_rules().len();
    let mut drop_policy_chains: Vec<(String, String)> = Vec::new();

    for entry in entries {
        if let Some(set_obj) = entry.get("set").and_then(serde_json::Value::as_object) {
            parse_nft_json_set(set_obj, model);
        } else if let Some(chain_obj) = entry.get("chain").and_then(serde_json::Value::as_object) {
            let policy = chain_obj.get("policy").and_then(serde_json::Value::as_str);
            let name = chain_obj.get("name").and_then(serde_json::Value::as_str);
            let family = chain_obj
                .get("family")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ip");
            if policy == Some("drop")
                && let Some(cname) = name
            {
                drop_policy_chains.push((cname.to_string(), family.to_string()));
            }
        } else if let Some(rule_obj) = entry.get("rule").and_then(serde_json::Value::as_object) {
            parse_nft_json_rule(rule_obj, &mut nat_seq, model, vendor_ext);
        }
    }

    for (chain, family) in drop_policy_chains {
        append_nft_default_drop_policy(&chain, Some(&family), model);
    }
}

fn parse_nft_json_set(
    set_obj: &serde_json::Map<String, serde_json::Value>,
    model: &mut NeutralConfig,
) {
    let Some(name) = set_obj.get("name").and_then(serde_json::Value::as_str) else {
        return;
    };
    ensure_network_object_group(model, name);
    if let Some(elems) = set_obj.get("elem").and_then(serde_json::Value::as_array) {
        for elem in elems {
            if let Some(pfx) = parse_nft_json_ip_value(elem) {
                add_prefix_to_object_group(model, name, pfx);
            }
        }
    }
}

fn parse_nft_json_ip_value(val: &serde_json::Value) -> Option<IpPrefix> {
    if let Some(s) = val.as_str() {
        return parse_ip_or_prefix(s);
    }
    if let Some(pfx_obj) = val.get("prefix").and_then(serde_json::Value::as_object) {
        let addr_s = pfx_obj.get("addr")?.as_str()?;
        let len = u8::try_from(pfx_obj.get("len")?.as_u64()?).ok()?;
        if let Ok(v4) = addr_s.parse::<Ipv4Addr>() {
            return Ipv4Prefix::new(v4, len).ok().map(IpPrefix::V4);
        }
        if let Ok(v6) = addr_s.parse::<Ipv6Addr>() {
            return Ipv6Prefix::new(v6, len).ok().map(IpPrefix::V6);
        }
    }
    None
}

fn parse_nft_json_rule(
    rule_obj: &serde_json::Map<String, serde_json::Value>,
    nat_seq: &mut usize,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) {
    let Some(chain) = rule_obj.get("chain").and_then(serde_json::Value::as_str) else {
        return;
    };
    let family = rule_obj.get("family").and_then(serde_json::Value::as_str);
    let Some(exprs) = rule_obj.get("expr").and_then(serde_json::Value::as_array) else {
        return;
    };

    let mut rule = ParsedFirewallRule::default();
    for expr in exprs {
        if let Some(m) = expr.get("match").and_then(serde_json::Value::as_object) {
            apply_nft_json_match(m, &mut rule);
        } else if expr.get("accept").is_some() {
            rule.verdict = Some(AclAction::Permit);
        } else if expr.get("drop").is_some() || expr.get("reject").is_some() {
            rule.verdict = Some(AclAction::Deny);
        } else if expr.get("masquerade").is_some() {
            rule.masquerade = true;
        } else if let Some(dnat) = expr.get("dnat").and_then(serde_json::Value::as_object) {
            if let Some(addr_s) = dnat.get("addr").and_then(serde_json::Value::as_str) {
                rule.to_dest = addr_s.parse::<IpAddr>().ok();
            }
            if let Some(port) = dnat.get("port").and_then(serde_json::Value::as_u64) {
                rule.to_dest_port = u16::try_from(port).ok();
            }
        } else if let Some(snat) = expr.get("snat").and_then(serde_json::Value::as_object) {
            if let Some(addr_s) = snat.get("addr").and_then(serde_json::Value::as_str) {
                rule.to_src = addr_s.parse::<IpAddr>().ok();
            }
            if let Some(port) = snat.get("port").and_then(serde_json::Value::as_u64) {
                rule.to_src_port = u16::try_from(port).ok();
            }
        } else if let Some(mangle) = expr.get("mangle")
            && mangle
                .pointer("/key/meta/key")
                .and_then(serde_json::Value::as_str)
                == Some("mark")
            && let Some(v) = mangle.get("value").and_then(serde_json::Value::as_u64)
        {
            rule.set_mark = u32::try_from(v).ok();
        }
    }

    apply_nft_rule(chain, family, rule, nat_seq, model, vendor_ext);
}

fn apply_nft_json_match(
    m: &serde_json::Map<String, serde_json::Value>,
    rule: &mut ParsedFirewallRule,
) {
    let Some(left) = m.get("left") else {
        return;
    };
    let Some(right) = m.get("right") else {
        return;
    };

    if let Some(payload) = left.get("payload").and_then(serde_json::Value::as_object) {
        let proto = payload.get("protocol").and_then(serde_json::Value::as_str);
        let field = payload.get("field").and_then(serde_json::Value::as_str);
        apply_nft_json_payload_match(proto, field, right, rule);
    } else if let Some(meta_key) = left
        .pointer("/meta/key")
        .and_then(serde_json::Value::as_str)
    {
        match meta_key {
            "iifname" | "iif" => {
                rule.in_iface = right.as_str().map(ToString::to_string);
            }
            "oifname" | "oif" => {
                rule.out_iface = right.as_str().map(ToString::to_string);
            }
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
    } else if left.pointer("/ct/key").and_then(serde_json::Value::as_str) == Some("state") {
        apply_nft_json_ct_state(right, rule);
    }
}

fn apply_nft_json_payload_match(
    proto: Option<&str>,
    field: Option<&str>,
    right: &serde_json::Value,
    rule: &mut ParsedFirewallRule,
) {
    match (proto, field) {
        (Some("ip" | "ip6"), Some("saddr")) => {
            if let Some(set_name) = right.as_str().and_then(|s| s.strip_prefix('@')) {
                rule.extra.src_object_group = Some(set_name.to_string());
            } else {
                rule.matcher.src_prefix = parse_nft_json_ip_value(right);
            }
        }
        (Some("ip" | "ip6"), Some("daddr")) => {
            if let Some(set_name) = right.as_str().and_then(|s| s.strip_prefix('@')) {
                rule.extra.dst_object_group = Some(set_name.to_string());
            } else {
                rule.matcher.dst_prefix = parse_nft_json_ip_value(right);
            }
        }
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
                for pr in ports {
                    if rule.matcher.dst_port.is_none() {
                        rule.matcher.dst_port = Some(pr);
                    } else {
                        rule.extra.extra_dst_ports.push(pr);
                    }
                }
            } else if port_field == "sport" {
                for pr in ports {
                    if rule.matcher.src_port.is_none() {
                        rule.matcher.src_port = Some(pr);
                    } else {
                        rule.extra.extra_src_ports.push(pr);
                    }
                }
            }
        }
        _ => {}
    }
}

fn parse_nft_json_ports(val: &serde_json::Value) -> Vec<PortRange> {
    let mut out = Vec::new();
    if let Some(n) = val.as_u64().and_then(|v| u16::try_from(v).ok()) {
        out.push(PortRange::single(n));
    } else if let Some(range) = val.get("range").and_then(serde_json::Value::as_array)
        && range.len() == 2
        && let (Some(lo), Some(hi)) = (
            range[0].as_u64().and_then(|v| u16::try_from(v).ok()),
            range[1].as_u64().and_then(|v| u16::try_from(v).ok()),
        )
        && let Ok(pr) = PortRange::new(lo, hi)
    {
        out.push(pr);
    } else if let Some(set_elems) = val.get("set").and_then(serde_json::Value::as_array) {
        for item in set_elems {
            out.extend(parse_nft_json_ports(item));
        }
    }
    out
}

fn apply_nft_json_ct_state(right: &serde_json::Value, rule: &mut ParsedFirewallRule) {
    let mut raw_states: Vec<String> = Vec::new();
    if let Some(s) = right.as_str() {
        raw_states.push(s.to_string());
    } else if let Some(arr) = right.as_array() {
        for item in arr {
            if let Some(s) = item.as_str() {
                raw_states.push(s.to_string());
            }
        }
    }
    if !raw_states.is_empty()
        && let Ok(states) = parse_conntrack_states(&raw_states.join(","), 0)
    {
        for s in states {
            if !rule.conntrack_states.contains(&s) {
                rule.conntrack_states.push(s);
            }
        }
        rule.conntrack_module = Some("conntrack");
    }
}

// ---------------------------------------------------------------------------
// `tc` qdisc / class / filter parsing
// ---------------------------------------------------------------------------

fn parse_tc_command(
    tokens: &[&str],
    line_no: usize,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let Some(&subcmd) = tokens.first() else {
        return Ok(());
    };
    let rest = &tokens[1..];
    match subcmd {
        "qdisc" => parse_tc_qdisc(rest, line_no, vendor_ext),
        "class" => parse_tc_class(rest, line_no, vendor_ext),
        "filter" => parse_tc_filter(rest, line_no, vendor_ext),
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
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let args = match tokens.first().copied() {
        Some("add" | "replace" | "change") => &tokens[1..],
        _ => return Ok(()),
    };

    let mut interface = None;
    let mut handle = String::new();
    let mut parent = None;
    let mut kind = None;
    let mut default_class = None;
    let mut delay_ms = None;
    let mut loss_pct_x100 = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "dev" => {
                interface = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "root" => {
                parent = None;
                i += 1;
            }
            "parent" => {
                parent = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "handle" => {
                if let Some(&h) = args.get(i + 1) {
                    handle = h.to_string();
                }
                i += 2;
            }
            "default" => {
                default_class = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "delay" => {
                delay_ms = args.get(i + 1).and_then(|d| parse_delay_ms(d));
                i += 2;
            }
            "loss" => {
                loss_pct_x100 = args.get(i + 1).and_then(|l| parse_loss_pct_x100(l));
                i += 2;
            }
            tok => {
                if let Some(k) = parse_qdisc_kind(tok) {
                    kind = Some(k);
                    if matches!(k, TcQdiscKind::Ingress | TcQdiscKind::Clsact) && handle.is_empty()
                    {
                        handle = "ffff:".to_string();
                    }
                }
                i += 1;
            }
        }
    }

    let interface =
        interface.ok_or_else(|| LinuxParseError::new(line_no, "tc qdisc missing 'dev <iface>'"))?;
    let kind =
        kind.ok_or_else(|| LinuxParseError::new(line_no, "tc qdisc missing recognized kind"))?;

    linux_ext_mut(vendor_ext).linux_tc.qdiscs.push(TcQdisc {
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
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let args = match tokens.first().copied() {
        Some("add" | "replace" | "change") => &tokens[1..],
        _ => return Ok(()),
    };

    let mut interface = None;
    let mut parent = None;
    let mut handle = None;
    let mut rate_bps = None;
    let mut ceil_bps = None;
    let mut priority = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "dev" => {
                interface = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "parent" => {
                parent = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "classid" | "handle" => {
                handle = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "rate" => {
                let r = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "tc class missing rate value"))?;
                rate_bps = Some(parse_tc_rate_bps(r).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid tc rate '{r}'"))
                })?);
                i += 2;
            }
            "ceil" => {
                let c = args
                    .get(i + 1)
                    .ok_or_else(|| LinuxParseError::new(line_no, "tc class missing ceil value"))?;
                ceil_bps = Some(parse_tc_rate_bps(c).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid tc ceil '{c}'"))
                })?);
                i += 2;
            }
            "prio" | "priority" => {
                priority = args.get(i + 1).and_then(|p| p.parse::<u32>().ok());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let interface =
        interface.ok_or_else(|| LinuxParseError::new(line_no, "tc class missing 'dev <iface>'"))?;
    let parent =
        parent.ok_or_else(|| LinuxParseError::new(line_no, "tc class missing 'parent <p>'"))?;
    let handle =
        handle.ok_or_else(|| LinuxParseError::new(line_no, "tc class missing 'classid <h>'"))?;
    let rate_bps =
        rate_bps.ok_or_else(|| LinuxParseError::new(line_no, "tc class missing 'rate <r>'"))?;

    linux_ext_mut(vendor_ext).linux_tc.classes.push(TcClass {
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
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> Result<(), LinuxParseError> {
    let args = match tokens.first().copied() {
        Some("add" | "replace" | "change") => &tokens[1..],
        _ => return Ok(()),
    };

    let mut interface = None;
    let mut direction = TcDirection::Egress;
    let mut priority: u32 = 49152;
    let mut matcher = TcMatch::default();
    let mut actions = Vec::new();
    let mut handle_val = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "dev" => {
                interface = args.get(i + 1).map(|s| (*s).to_string());
                i += 2;
            }
            "ingress" => {
                direction = TcDirection::Ingress;
                i += 1;
            }
            "egress" => {
                direction = TcDirection::Egress;
                i += 1;
            }
            "parent" => {
                direction = if args.get(i + 1).copied() == Some("ffff:") {
                    TcDirection::Ingress
                } else {
                    TcDirection::Egress
                };
                i += 2;
            }
            "pref" | "prio" | "priority" => {
                if let Some(&p) = args.get(i + 1) {
                    priority = p.parse::<u32>().map_err(|_| {
                        LinuxParseError::new(line_no, format!("invalid tc filter pref '{p}'"))
                    })?;
                }
                i += 2;
            }
            "handle" => {
                handle_val = args.get(i + 1).and_then(|h| parse_u32_hex_or_dec(h));
                i += 2;
            }
            "fw" => {
                if let Some(mark) = handle_val {
                    matcher.fwmark = Some(mark);
                }
                i += 1;
            }
            "match" => i = parse_u32_match(args, i + 1, &mut matcher),
            "flowid" | "classid" => {
                if let Some(&cid) = args.get(i + 1) {
                    actions.push(TcAction::Classify(cid.to_string()));
                }
                i += 2;
            }
            "action" => i = parse_tc_action(args, i + 1, line_no, &mut actions)?,
            _ => i = parse_flower_token(args, i, line_no, &mut matcher)?,
        }
    }

    let interface = interface
        .ok_or_else(|| LinuxParseError::new(line_no, "tc filter missing 'dev <iface>'"))?;

    linux_ext_mut(vendor_ext).linux_tc.filters.push(TcFilter {
        interface,
        direction,
        priority,
        matcher,
        actions,
    });
    Ok(())
}

fn parse_flower_token(
    args: &[&str],
    i: usize,
    line_no: usize,
    matcher: &mut TcMatch,
) -> Result<usize, LinuxParseError> {
    let val = args.get(i + 1).copied();
    match args[i] {
        "src_ip" => {
            if let Some(s) = val {
                matcher.src_prefix = Some(parse_ip_or_prefix(s).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid src_ip '{s}'"))
                })?);
            }
            Ok(i + 2)
        }
        "dst_ip" => {
            if let Some(d) = val {
                matcher.dst_prefix = Some(parse_ip_or_prefix(d).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid dst_ip '{d}'"))
                })?);
            }
            Ok(i + 2)
        }
        "ip_proto" => {
            matcher.protocol = val.and_then(parse_ip_protocol);
            Ok(i + 2)
        }
        "src_port" => {
            matcher.src_port = val.and_then(parse_port_range);
            Ok(i + 2)
        }
        "dst_port" => {
            matcher.dst_port = val.and_then(parse_port_range);
            Ok(i + 2)
        }
        "ip_tos" => {
            if let Some(tos) = val
                && let Some(v) = parse_u32_hex_or_dec(tos.split('/').next().unwrap_or(tos))
            {
                matcher.dscp = u8::try_from((v >> 2) & 0x3f).ok();
            }
            Ok(i + 2)
        }
        "dscp" => {
            matcher.dscp = val.and_then(parse_dscp_value);
            Ok(i + 2)
        }
        "fwmark" => {
            matcher.fwmark =
                val.and_then(|m| parse_u32_hex_or_dec(m.split('/').next().unwrap_or(m)));
            Ok(i + 2)
        }
        _ => Ok(i + 1),
    }
}

fn parse_u32_match(args: &[&str], start: usize, matcher: &mut TcMatch) -> usize {
    if args.get(start).copied() == Some("mark") {
        matcher.fwmark = args.get(start + 1).and_then(|v| parse_u32_hex_or_dec(v));
        return (start + 3).min(args.len());
    }
    if args.get(start).copied() != Some("ip") {
        return start;
    }
    match args.get(start + 1).copied() {
        Some("src") => {
            matcher.src_prefix = args.get(start + 2).and_then(|p| parse_ip_or_prefix(p));
            (start + 3).min(args.len())
        }
        Some("dst") => {
            matcher.dst_prefix = args.get(start + 2).and_then(|p| parse_ip_or_prefix(p));
            (start + 3).min(args.len())
        }
        Some("protocol") => {
            matcher.protocol = args.get(start + 2).and_then(|p| parse_ip_protocol(p));
            (start + 4).min(args.len())
        }
        Some("sport") => {
            matcher.src_port = args.get(start + 2).and_then(|p| parse_port_range(p));
            (start + 4).min(args.len())
        }
        Some("dport") => {
            matcher.dst_port = args.get(start + 2).and_then(|p| parse_port_range(p));
            (start + 4).min(args.len())
        }
        Some("dsfield" | "tos") => {
            if let Some(&v) = args.get(start + 2)
                && let Some(raw) = parse_u32_hex_or_dec(v)
            {
                matcher.dscp = u8::try_from((raw >> 2) & 0x3f).ok();
            }
            (start + 4).min(args.len())
        }
        _ => start + 1,
    }
}

fn parse_tc_action(
    args: &[&str],
    start: usize,
    line_no: usize,
    actions: &mut Vec<TcAction>,
) -> Result<usize, LinuxParseError> {
    let Some(&kind) = args.get(start) else {
        return Ok(start);
    };
    match kind {
        "drop" => {
            actions.push(TcAction::Drop);
            Ok(start + 1)
        }
        "gact" => {
            if args.get(start + 1).copied() == Some("drop") {
                actions.push(TcAction::Drop);
                return Ok(start + 2);
            }
            Ok(start + 1)
        }
        "mirred" => parse_tc_mirred_action(args, start + 1, line_no, actions),
        "nat" => parse_tc_nat_action(args, start + 1, line_no, actions),
        "skbedit" => {
            if args.get(start + 1).copied() == Some("mark") {
                let val_s = args
                    .get(start + 2)
                    .ok_or_else(|| LinuxParseError::new(line_no, "skbedit mark missing value"))?;
                let mark = parse_u32_hex_or_dec(val_s).ok_or_else(|| {
                    LinuxParseError::new(line_no, format!("invalid skbedit mark '{val_s}'"))
                })?;
                actions.push(TcAction::SkbEditMark(mark));
                return Ok((start + 3).min(args.len()));
            }
            Ok(start + 1)
        }
        "set_dscp" => {
            let val_s = args
                .get(start + 1)
                .ok_or_else(|| LinuxParseError::new(line_no, "set_dscp missing value"))?;
            let dscp = parse_dscp_value(val_s)
                .ok_or_else(|| LinuxParseError::new(line_no, format!("invalid dscp '{val_s}'")))?;
            actions.push(TcAction::SetDscp(dscp));
            Ok((start + 2).min(args.len()))
        }
        "police" => parse_tc_police_action(args, start + 1, line_no, actions),
        _ => Ok(start + 1),
    }
}

fn parse_tc_mirred_action(
    args: &[&str],
    mut idx: usize,
    line_no: usize,
    actions: &mut Vec<TcAction>,
) -> Result<usize, LinuxParseError> {
    let mut target_iface = None;
    while idx < args.len() {
        if args[idx] == "dev" {
            target_iface = args.get(idx + 1).map(|s| (*s).to_string());
            idx += 2;
            break;
        }
        if matches!(args[idx], "action" | "flowid" | "classid") {
            break;
        }
        idx += 1;
    }
    let target_iface = target_iface
        .ok_or_else(|| LinuxParseError::new(line_no, "mirred action missing 'dev <iface>'"))?;
    actions.push(TcAction::MirredRedirect { target_iface });
    Ok(idx)
}

fn parse_tc_nat_action(
    args: &[&str],
    start: usize,
    line_no: usize,
    actions: &mut Vec<TcAction>,
) -> Result<usize, LinuxParseError> {
    let direction = match args.get(start).copied() {
        Some("ingress") => NatDirection::Destination,
        Some("egress") => NatDirection::Source,
        _ => {
            return Err(LinuxParseError::new(
                line_no,
                "tc nat action requires 'ingress' or 'egress'",
            ));
        }
    };
    let new_ip_s = args.get(start + 2).ok_or_else(|| {
        LinuxParseError::new(line_no, "tc nat action requires '<old> <new>' addresses")
    })?;
    let ip_part = new_ip_s.split('/').next().unwrap_or(new_ip_s);
    let translated_ip = ip_part
        .parse::<IpAddr>()
        .map_err(|_| LinuxParseError::new(line_no, format!("invalid tc nat IP '{new_ip_s}'")))?;
    actions.push(TcAction::Nat {
        direction,
        translated_ip,
    });
    Ok((start + 3).min(args.len()))
}

fn parse_tc_police_action(
    args: &[&str],
    mut idx: usize,
    line_no: usize,
    actions: &mut Vec<TcAction>,
) -> Result<usize, LinuxParseError> {
    let mut rate_bps = None;
    let mut exceed_drop = true;
    while idx < args.len() {
        match args[idx] {
            "rate" => {
                rate_bps = args.get(idx + 1).and_then(|r| parse_tc_rate_bps(r));
                idx += 2;
            }
            "burst" | "mtu" | "buffer" => idx += 2,
            "conform-exceed" => {
                if let Some(&m) = args.get(idx + 1) {
                    exceed_drop = m.contains("drop");
                }
                idx += 2;
            }
            "drop" => {
                exceed_drop = true;
                idx += 1;
            }
            "continue" | "ok" | "pass" => {
                exceed_drop = false;
                idx += 1;
            }
            "action" | "flowid" | "classid" => break,
            _ => idx += 1,
        }
    }
    let rate_bps = rate_bps
        .ok_or_else(|| LinuxParseError::new(line_no, "tc police action missing 'rate <r>'"))?;
    actions.push(TcAction::Police {
        rate_bps,
        exceed_drop,
    });
    Ok(idx)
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

#[allow(clippy::too_many_arguments)]
fn push_static_nat_with_ports(
    model: &mut NeutralConfig,
    name: String,
    direction: NatDirection,
    match_prefix: Option<IpPrefix>,
    translated_ip: IpAddr,
    protocol: Option<IpProtocol>,
    match_port: Option<u16>,
    translated_port: Option<u16>,
    interface: Option<String>,
) {
    let ip_protocol = match protocol {
        Some(IpProtocol::Tcp) => Some(6),
        Some(IpProtocol::Udp) => Some(17),
        Some(IpProtocol::Icmp) => Some(1),
        Some(IpProtocol::Icmpv6) => Some(58),
        Some(IpProtocol::Number(n)) => Some(n),
        _ => None,
    };
    let translated_prefix = match translated_ip {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
    };
    model.security_mut().nat_rules.push(NatRule {
        name,
        direction,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix,
        translated_prefix,
        ip_protocol,
        match_port,
        translated_port,
        pool_name: None,
        interface,
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
}

fn push_masquerade_nat(
    model: &mut NeutralConfig,
    name: String,
    match_prefix: Option<IpPrefix>,
    interface: Option<String>,
) {
    model.security_mut().nat_rules.push(NatRule {
        name,
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix,
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface,
        vrf: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });
}

const fn v6_only(prefix: Option<IpPrefix>) -> Option<Ipv6Prefix> {
    match prefix {
        Some(IpPrefix::V6(v6)) => Some(v6),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_firewall_acl_line(
    acl_name: &str,
    line_name: Option<String>,
    action: AclAction,
    matcher: &TcMatch,
    tcp_flags: Option<TcpFlags>,
    tracked: bool,
    in_iface: Option<String>,
    extra: &AclExtraMatch,
    model: &mut NeutralConfig,
) {
    let mut src_ports: Vec<PortRange> = matcher.src_port.into_iter().collect();
    src_ports.extend_from_slice(&extra.extra_src_ports);
    let mut dst_ports: Vec<PortRange> = matcher.dst_port.into_iter().collect();
    dst_ports.extend_from_slice(&extra.extra_dst_ports);

    if let Some(ref og) = extra.src_object_group {
        let base_og = og.trim_start_matches('!');
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::NetworkObjectGroup, base_og),
            context: format!("acl {acl_name} src_object_group"),
            line_text: None,
        });
    }
    if let Some(ref og) = extra.dst_object_group {
        let base_og = og.trim_start_matches('!');
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::NetworkObjectGroup, base_og),
            context: format!("acl {acl_name} dst_object_group"),
            line_text: None,
        });
    }
    if let Some(ref sog) = extra.service_object_group {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::ServiceObjectGroup, sog),
            context: format!("acl {acl_name} service_object_group"),
            line_text: None,
        });
    }

    let acl = model
        .security_mut()
        .ipv4_acls
        .entry(acl_name.to_string())
        .or_insert_with(|| IpAccessList {
            name: acl_name.to_string(),
            lines: Vec::new(),
        });
    let seq = u32::try_from((acl.lines.len() + 1) * 10).unwrap_or(u32::MAX);
    acl.lines.push(AclLine {
        name: line_name,
        sequence: Some(seq),
        action,
        protocol: matcher.protocol.unwrap_or(IpProtocol::Any),
        src_prefix: v4_only(matcher.src_prefix),
        dst_prefix: v4_only(matcher.dst_prefix),
        src_ports,
        dst_ports,
        tcp_flags,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: extra.src_object_group.clone(),
        dst_object_group: extra.dst_object_group.clone(),
        service_object_group: extra.service_object_group.clone(),
        dscps: Vec::new(),
        ttl: None,
        tracked,
        interface_match: None,
    });
    if let Some(iface_name) = in_iface {
        let iface = model
            .interfaces
            .entry(iface_name.clone())
            .or_insert_with(|| NeutralInterface::new(iface_name));
        if iface.ingress_ipv4_acl().is_none() {
            iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_firewall_ipv6_acl_line(
    acl_name: &str,
    line_name: Option<String>,
    action: AclAction,
    matcher: &TcMatch,
    tcp_flags: Option<TcpFlags>,
    tracked: bool,
    in_iface: Option<String>,
    extra: &AclExtraMatch,
    model: &mut NeutralConfig,
) {
    let mut src_ports: Vec<PortRange> = matcher.src_port.into_iter().collect();
    src_ports.extend_from_slice(&extra.extra_src_ports);
    let mut dst_ports: Vec<PortRange> = matcher.dst_port.into_iter().collect();
    dst_ports.extend_from_slice(&extra.extra_dst_ports);

    if let Some(ref og) = extra.src_object_group {
        let base_og = og.trim_start_matches('!');
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::NetworkObjectGroup, base_og),
            context: format!("acl6 {acl_name} src_object_group"),
            line_text: None,
        });
    }
    if let Some(ref og) = extra.dst_object_group {
        let base_og = og.trim_start_matches('!');
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::NetworkObjectGroup, base_og),
            context: format!("acl6 {acl_name} dst_object_group"),
            line_text: None,
        });
    }
    if let Some(ref sog) = extra.service_object_group {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::ServiceObjectGroup, sog),
            context: format!("acl6 {acl_name} service_object_group"),
            line_text: None,
        });
    }

    let acl = model
        .security_mut()
        .ipv6_acls
        .entry(acl_name.to_string())
        .or_insert_with(|| Ipv6AccessList {
            name: acl_name.to_string(),
            lines: Vec::new(),
        });
    let seq = u32::try_from((acl.lines.len() + 1) * 10).unwrap_or(u32::MAX);
    acl.lines.push(Ipv6AclLine {
        name: line_name,
        sequence: Some(seq),
        action,
        protocol: matcher.protocol.unwrap_or(IpProtocol::Any),
        src_prefix: v6_only(matcher.src_prefix),
        dst_prefix: v6_only(matcher.dst_prefix),
        src_ports,
        dst_ports,
        tcp_flags,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: extra.src_object_group.clone(),
        dst_object_group: extra.dst_object_group.clone(),
        service_object_group: extra.service_object_group.clone(),
        dscps: Vec::new(),
        ttl: None,
        tracked,
        interface_match: None,
    });
    if let Some(iface_name) = in_iface {
        let iface = model
            .interfaces
            .entry(iface_name.clone())
            .or_insert_with(|| NeutralInterface::new(iface_name));
        if iface.ingress_ipv6_acl().is_none() {
            iface.security_mut().ingress_ipv6_acl = Some(acl_name.to_string());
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

#[allow(clippy::cognitive_complexity)]
fn emit_nft_inet_filter(model: &NeutralConfig, out: &mut String) {
    use std::fmt::Write as _;

    let empty_v4 = BTreeMap::new();
    let empty_v6 = BTreeMap::new();
    let ipv4_acls = model.ipv4_acls().unwrap_or(&empty_v4);
    let ipv6_acls = model.ipv6_acls().unwrap_or(&empty_v6);
    let has_nft_v4 = ipv4_acls.keys().any(|k| k.starts_with("nft_"));
    let has_nft_v6 = ipv6_acls.keys().any(|k| k.starts_with("nft_"));
    if !has_nft_v4 && !has_nft_v6 {
        return;
    }
    out.push_str("table inet filter {\n");
    let mut chains: BTreeSet<&str> = BTreeSet::new();
    for name in ipv4_acls.keys().chain(ipv6_acls.keys()) {
        if let Some(c) = name.strip_prefix("nft_") {
            chains.insert(c);
        }
    }
    for chain in chains {
        let acl_key = format!("nft_{chain}");
        let _ = writeln!(out, "  chain {chain} {{");
        if let Some(acl) = ipv4_acls.get(&acl_key) {
            for line in &acl.lines {
                if line.name.as_deref() == Some("nft_policy:drop") {
                    out.push_str("    type filter hook input priority 0; policy drop;\n");
                    continue;
                }
                let mut parts = Vec::new();
                if let Some(src) = line.src_prefix {
                    parts.push(format!("ip saddr {src}"));
                }
                if let Some(dst) = line.dst_prefix {
                    parts.push(format!("ip daddr {dst}"));
                }
                emit_nft_l4_parts(
                    line.protocol,
                    &line.dst_ports,
                    line.name.as_deref(),
                    &mut parts,
                );
                parts.push(match line.action {
                    AclAction::Permit => "accept".to_string(),
                    AclAction::Deny => "drop".to_string(),
                });
                let _ = writeln!(out, "    {}", parts.join(" "));
            }
        }
        if let Some(acl6) = ipv6_acls.get(&acl_key) {
            for line in &acl6.lines {
                if line.name.as_deref() == Some("nft_policy:drop") {
                    continue;
                }
                if line.src_prefix.is_none()
                    && line.dst_prefix.is_none()
                    && line.protocol != IpProtocol::Icmpv6
                    && ipv4_acls.contains_key(&acl_key)
                {
                    continue;
                }
                let mut parts = Vec::new();
                if let Some(src) = line.src_prefix {
                    parts.push(format!("ip6 saddr {src}"));
                }
                if let Some(dst) = line.dst_prefix {
                    parts.push(format!("ip6 daddr {dst}"));
                }
                emit_nft_l4_parts(
                    line.protocol,
                    &line.dst_ports,
                    line.name.as_deref(),
                    &mut parts,
                );
                parts.push(match line.action {
                    AclAction::Permit => "accept".to_string(),
                    AclAction::Deny => "drop".to_string(),
                });
                let _ = writeln!(out, "    {}", parts.join(" "));
            }
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
}

#[allow(clippy::cognitive_complexity)]
fn emit_nft_inet_nat(model: &NeutralConfig, out: &mut String) {
    use std::fmt::Write as _;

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
                let kw = if mp.is_ipv6() { "ip6" } else { "ip" };
                parts.push(format!("{kw} daddr {mp}"));
            }
            if let Some(mport) = r.match_port {
                let pkw = if r.ip_protocol == Some(17) {
                    "udp"
                } else {
                    "tcp"
                };
                parts.push(format!("{pkw} dport {mport}"));
            }
            let target = match (tp.addr(), r.translated_port) {
                (IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
                (ip, Some(p)) => format!("{ip}:{p}"),
                (ip, None) => ip.to_string(),
            };
            parts.push(format!("dnat to {target}"));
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
                let kw = if mp.is_ipv6() { "ip6" } else { "ip" };
                parts.push(format!("{kw} saddr {mp}"));
            }
            if let Some(tp) = r.translated_prefix {
                let target = match (tp.addr(), r.translated_port) {
                    (IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
                    (ip, Some(p)) => format!("{ip}:{p}"),
                    (ip, None) => ip.to_string(),
                };
                parts.push(format!("snat to {target}"));
            } else {
                parts.push("masquerade".to_string());
            }
            let _ = writeln!(out, "    {}", parts.join(" "));
        }
    }
    out.push_str("  }\n}\n");
}

fn emit_nft_l4_parts(
    protocol: IpProtocol,
    dst_ports: &[PortRange],
    line_name: Option<&str>,
    parts: &mut Vec<String>,
) {
    if line_name.is_some_and(|n| n.contains("ESTABLISHED")) {
        parts.push("ct state established,related".to_string());
    }
    match protocol {
        IpProtocol::Tcp => {
            if let Some(pr) = dst_ports.first() {
                parts.push(format!("tcp dport {}", pr.start()));
            } else {
                parts.push("meta l4proto tcp".to_string());
            }
        }
        IpProtocol::Udp => {
            if let Some(pr) = dst_ports.first() {
                parts.push(format!("udp dport {}", pr.start()));
            } else {
                parts.push("meta l4proto udp".to_string());
            }
        }
        IpProtocol::Icmp => parts.push("icmp".to_string()),
        IpProtocol::Icmpv6 => parts.push("icmpv6".to_string()),
        _ => {}
    }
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
        let start = a.parse::<u16>().ok()?;
        let end = b.parse::<u16>().ok()?;
        PortRange::new(start, end).ok()
    } else {
        let port = trimmed.parse::<u16>().ok()?;
        Some(PortRange::single(port))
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

fn append_iptables_matcher(line: &mut String, matcher: &TcMatch) {
    if let Some(src) = matcher.src_prefix {
        let _ = write!(line, " -s {src}");
    }
    if let Some(dst) = matcher.dst_prefix {
        let _ = write!(line, " -d {dst}");
    }
    if let Some(proto) = matcher.protocol
        && let Some(kw) = proto_to_keyword(proto)
    {
        let _ = write!(line, " -p {kw}");
    }
    if let Some(sport) = matcher.src_port {
        let _ = write!(line, " --sport {}", format_port_range(sport));
    }
    if let Some(dport) = matcher.dst_port {
        let _ = write!(line, " --dport {}", format_port_range(dport));
    }
    if let Some(dscp) = matcher.dscp {
        let _ = write!(line, " -m dscp --dscp {dscp}");
    }
    if let Some(mark) = matcher.fwmark {
        let _ = write!(line, " -m mark --mark 0x{mark:x}");
    }
}
