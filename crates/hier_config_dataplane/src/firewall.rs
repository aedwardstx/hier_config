//! Security-zone policy evaluation, stateful firewall session tracking, and
//! symbolic BDD compilation for zone-to-zone firewall policies.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, NeutralConfig, PortRange as IrPortRange, SecurityZone,
    ZonePolicyRule, resolve_firewall_application,
};
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags,
};

/// A single stateful firewall session installed when a forward packet matches
/// a stateful permit [`ZonePolicyRule`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FirewallSessionEntry {
    /// Device name where this session was installed.
    pub node: String,
    /// Forward flow source IP address.
    pub src_ip: IpAddr,
    /// Forward flow destination IP address.
    pub dst_ip: IpAddr,
    /// IP protocol number (e.g. `6` for TCP, `17` for UDP, `1` for ICMP).
    pub ip_protocol: u8,
    /// Forward flow source L4 port.
    pub src_port: u16,
    /// Forward flow destination L4 port.
    pub dst_port: u16,
    /// Security zone on which the forward packet entered `node`.
    pub ingress_zone: String,
    /// Security zone on which the forward packet exited `node`.
    pub egress_zone: String,
    /// Name of the [`ZonePolicyRule`] that created this session.
    pub rule_name: String,
}

impl FirewallSessionEntry {
    /// Returns `true` if `return_flow` transitioning from `return_ingress_zone` to
    /// `return_egress_zone` on `node` matches the reverse direction of this session.
    pub fn matches_return(
        &self,
        node: &str,
        return_flow: Flow,
        return_ingress_zone: &str,
        return_egress_zone: &str,
    ) -> bool {
        if self.node != node
            || self.ingress_zone != return_egress_zone
            || self.egress_zone != return_ingress_zone
            || self.src_ip != return_flow.dst_ip
            || self.dst_ip != return_flow.src_ip
            || self.ip_protocol != return_flow.ip_protocol
        {
            return false;
        }
        if matches!(self.ip_protocol, 6 | 17) {
            self.src_port == return_flow.dst_port && self.dst_port == return_flow.src_port
        } else {
            true
        }
    }
}

/// Table of active stateful firewall sessions across devices in a [`crate::Dataplane`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSessionTable {
    entries: Vec<FirewallSessionEntry>,
}

impl FirewallSessionTable {
    /// Creates an empty [`FirewallSessionTable`].
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns all active session entries.
    pub fn entries(&self) -> &[FirewallSessionEntry] {
        &self.entries
    }

    /// Returns the number of active session entries.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no sessions are recorded.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts a forward stateful session entry if an identical entry is not already present.
    pub fn insert_forward_session(
        &mut self,
        node: &str,
        flow: Flow,
        ingress_zone: &str,
        egress_zone: &str,
        rule_name: &str,
    ) {
        let entry = FirewallSessionEntry {
            node: node.to_string(),
            src_ip: flow.src_ip,
            dst_ip: flow.dst_ip,
            ip_protocol: flow.ip_protocol,
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            ingress_zone: ingress_zone.to_string(),
            egress_zone: egress_zone.to_string(),
            rule_name: rule_name.to_string(),
        };
        if !self.entries.contains(&entry) {
            self.entries.push(entry);
        }
    }

    /// Searches for an active session whose reverse direction matches `return_flow`
    /// transitioning from `return_ingress_zone` to `return_egress_zone` on `node`.
    pub fn find_return_session(
        &self,
        node: &str,
        return_flow: Flow,
        return_ingress_zone: &str,
        return_egress_zone: &str,
    ) -> Option<&FirewallSessionEntry> {
        self.entries.iter().find(|entry| {
            entry.matches_return(node, return_flow, return_ingress_zone, return_egress_zone)
        })
    }
}

/// Outcome of evaluating a concrete [`Flow`] transitioning between two security zones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZonePolicyDecision {
    /// Ingress security zone name.
    pub src_zone: String,
    /// Egress security zone name.
    pub dst_zone: String,
    /// Resulting permit or deny action.
    pub action: AclAction,
    /// Matching rule name (`None` for implicit intra-zone or inter-zone default action).
    pub rule_name: Option<String>,
    /// `true` if permitted via an existing stateful return-flow session.
    pub matched_session: bool,
}

/// Compiled header-space BDDs for a `(src_zone, dst_zone)` policy pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledZonePolicy {
    /// BDD of all packets permitted from `src_zone` to `dst_zone`.
    pub permit_bdd: BddId,
    /// BDD of all packets denied from `src_zone` to `dst_zone`.
    pub deny_bdd: BddId,
}

/// Finds the [`SecurityZone`] containing `iface` on `config`, if any.
pub fn interface_security_zone<'a>(
    config: &'a NeutralConfig,
    iface: &str,
) -> Option<&'a SecurityZone> {
    config
        .security_zones
        .values()
        .find(|zone| zone.interfaces.contains(iface))
}

/// Constructs the canonical reverse [`Flow`] for a forward packet (swapping IPs,
/// L4 ports, ICMP echo request -> reply, and adding ACK to TCP SYN).
pub const fn build_return_flow(flow: Flow) -> Flow {
    let icmp_type = match (flow.ip_protocol, flow.icmp_type) {
        (1, 8) => 0,
        (58, 128) => 129,
        (_, other) => other,
    };
    let tcp_flags = if flow.ip_protocol == 6
        && (flow.tcp_flags.bits() & TcpFlags::SYN) != 0
        && (flow.tcp_flags.bits() & TcpFlags::ACK) == 0
    {
        TcpFlags::from_bits(flow.tcp_flags.bits() | TcpFlags::ACK)
    } else {
        flow.tcp_flags
    };
    Flow {
        src_ip: flow.dst_ip,
        dst_ip: flow.src_ip,
        ip_protocol: flow.ip_protocol,
        src_port: flow.dst_port,
        dst_port: flow.src_port,
        icmp_type,
        icmp_code: flow.icmp_code,
        tcp_flags,
    }
}

/// Evaluates security-zone policies for a packet on `node` entering `ingress_iface`
/// and exiting `egress_iface`.
///
/// Returns `None` if the device has no security zones/policies or either interface
/// does not belong to a security zone.
pub fn evaluate_zone_transition(
    node: &str,
    config: &NeutralConfig,
    ingress_iface: Option<&str>,
    egress_iface: &str,
    flow: Flow,
    mut sessions: Option<&mut FirewallSessionTable>,
) -> Option<ZonePolicyDecision> {
    if config.security_zones.is_empty() && config.zone_policies.is_empty() {
        return None;
    }
    let ingress = ingress_iface?;
    let src_zone = interface_security_zone(config, ingress)?;
    let dst_zone = interface_security_zone(config, egress_iface)?;

    // 1. Check active stateful sessions for matching return flow first.
    if config.firewall_sessions.enabled
        && config.firewall_sessions.match_return_flows
        && let Some(table) = sessions.as_deref()
        && let Some(hit) = table.find_return_session(node, flow, &src_zone.name, &dst_zone.name)
    {
        return Some(ZonePolicyDecision {
            src_zone: src_zone.name.clone(),
            dst_zone: dst_zone.name.clone(),
            action: AclAction::Permit,
            rule_name: Some(hit.rule_name.clone()),
            matched_session: true,
        });
    }

    // 2. Evaluate explicit zone policy rules top-down.
    for rule in &config.zone_policies {
        if rule.matches_zones(&src_zone.name, &dst_zone.name)
            && zone_rule_matches_flow_with_groups(rule, flow, &config.application_groups)
        {
            if rule.action == AclAction::Permit
                && rule.stateful
                && config.firewall_sessions.enabled
                && let Some(table) = sessions.as_deref_mut()
            {
                table.insert_forward_session(
                    node,
                    flow,
                    &src_zone.name,
                    &dst_zone.name,
                    &rule.name,
                );
            }
            return Some(ZonePolicyDecision {
                src_zone: src_zone.name.clone(),
                dst_zone: dst_zone.name.clone(),
                action: rule.action,
                rule_name: Some(rule.name.clone()),
                matched_session: false,
            });
        }
    }

    // 3. Default action: intra-zone uses SecurityZone.intra_zone_action; inter-zone denies.
    let default_action = if src_zone.name == dst_zone.name {
        src_zone.intra_zone_action
    } else {
        AclAction::Deny
    };

    Some(ZonePolicyDecision {
        src_zone: src_zone.name.clone(),
        dst_zone: dst_zone.name.clone(),
        action: default_action,
        rule_name: None,
        matched_session: false,
    })
}

/// Evaluates whether a single [`ZonePolicyRule`]'s header selectors match `flow`.
pub fn zone_rule_matches_flow(rule: &ZonePolicyRule, flow: Flow) -> bool {
    zone_rule_matches_flow_with_groups(rule, flow, &BTreeMap::new())
}

/// Evaluates whether a single [`ZonePolicyRule`]'s header selectors match `flow`,
/// recursively expanding any referenced [`ApplicationGroup`]s with cycle protection.
pub fn zone_rule_matches_flow_with_groups(
    rule: &ZonePolicyRule,
    flow: Flow,
    application_groups: &BTreeMap<String, ApplicationGroup>,
) -> bool {
    if !rule.src_prefixes.is_empty()
        && !rule
            .src_prefixes
            .iter()
            .any(|pfx| ip_prefix_contains(*pfx, flow.src_ip))
    {
        return false;
    }

    if !rule.dst_prefixes.is_empty()
        && !rule
            .dst_prefixes
            .iter()
            .any(|pfx| ip_prefix_contains(*pfx, flow.dst_ip))
    {
        return false;
    }

    if !rule.ip_protocols.is_empty()
        && !rule
            .ip_protocols
            .iter()
            .any(|proto| protocol_matches(*proto, flow.ip_protocol))
    {
        return false;
    }

    if !rule.dst_ports.is_empty() {
        if !matches!(flow.ip_protocol, 6 | 17) {
            return false;
        }
        if !rule.dst_ports.iter().any(|r| r.contains(flow.dst_port)) {
            return false;
        }
    }

    if rule.applications.is_empty() {
        return true;
    }

    rule.applications.iter().any(|app| {
        let mut visited = BTreeSet::new();
        application_or_group_matches_flow(app, flow, application_groups, &mut visited)
    })
}

/// Recursively expands `name` against `application_groups` into leaf application
/// identifiers, guarding against reference cycles.
#[must_use]
pub fn expand_application_name(
    name: &str,
    application_groups: &BTreeMap<String, ApplicationGroup>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut leaves = Vec::new();
    collect_expanded_applications(name, application_groups, &mut visited, &mut leaves);
    leaves
}

fn collect_expanded_applications<'a>(
    name: &'a str,
    application_groups: &'a BTreeMap<String, ApplicationGroup>,
    visited: &mut BTreeSet<&'a str>,
    leaves: &mut Vec<String>,
) {
    if let Some(group) = application_groups.get(name) {
        if !visited.insert(group.name.as_str()) {
            return;
        }
        for member in &group.members {
            collect_expanded_applications(member, application_groups, visited, leaves);
        }
    } else {
        leaves.push(name.to_string());
    }
}

fn application_or_group_matches_flow<'a>(
    app: &'a str,
    flow: Flow,
    application_groups: &'a BTreeMap<String, ApplicationGroup>,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if let Some(group) = application_groups.get(app) {
        if !visited.insert(group.name.as_str()) {
            return false;
        }
        return group
            .members
            .iter()
            .any(|m| application_or_group_matches_flow(m, flow, application_groups, visited));
    }
    application_matches_flow(app, flow)
}

const fn ip_prefix_contains(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(v4_pfx), IpAddr::V4(v4_ip)) => v4_pfx.contains(v4_ip),
        (IpPrefix::V6(v6_pfx), IpAddr::V6(v6_ip)) => v6_pfx.contains(v6_ip),
        _ => false,
    }
}

const fn protocol_matches(proto: IpProtocol, flow_proto: u8) -> bool {
    match proto {
        IpProtocol::Any => true,
        IpProtocol::Icmp => flow_proto == 1,
        IpProtocol::Igmp => flow_proto == 2,
        IpProtocol::Tcp => flow_proto == 6,
        IpProtocol::Udp => flow_proto == 17,
        IpProtocol::Gre => flow_proto == 47,
        IpProtocol::Esp => flow_proto == 50,
        IpProtocol::Ah => flow_proto == 51,
        IpProtocol::Icmpv6 => flow_proto == 58,
        IpProtocol::Ospf => flow_proto == 89,
        IpProtocol::Number(n) => flow_proto == n,
    }
}

fn application_matches_flow(app: &str, flow: Flow) -> bool {
    if app.trim().eq_ignore_ascii_case("dns") {
        return matches!(flow.ip_protocol, 6 | 17) && flow.dst_port == 53;
    }
    let Some((proto, port)) = resolve_firewall_application(app) else {
        return false;
    };
    if !protocol_matches(proto, flow.ip_protocol) {
        return false;
    }
    if let Some(port_range) = port {
        if !matches!(flow.ip_protocol, 6 | 17) {
            return false;
        }
        return port_range.contains(flow.dst_port);
    }
    true
}

/// Compiles all [`ZonePolicyRule`] entries applicable to `(src_zone, dst_zone)`
/// on `config` into permit/deny header-space BDDs.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_zone_policy_to_bdds(
    arena: &mut BddArena,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
) -> Result<CompiledZonePolicy, BddLimitError> {
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for rule in &config.zone_policies {
        if !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        let rule_bdd = encode_zone_rule_bdd(arena, rule, &config.application_groups)?;
        let effective = arena.diff(rule_bdd, matched)?;
        match rule.action {
            AclAction::Permit => permit_bdd = arena.or(permit_bdd, effective)?,
            AclAction::Deny => deny_bdd = arena.or(deny_bdd, effective)?,
        }
        matched = arena.or(matched, rule_bdd)?;
    }

    let remaining = arena.diff(BddId::TRUE, matched)?;
    let default_action = if src_zone == dst_zone {
        config
            .security_zones
            .get(src_zone)
            .map_or(AclAction::Permit, |z| z.intra_zone_action)
    } else {
        AclAction::Deny
    };

    match default_action {
        AclAction::Permit => permit_bdd = arena.or(permit_bdd, remaining)?,
        AclAction::Deny => deny_bdd = arena.or(deny_bdd, remaining)?,
    }

    Ok(CompiledZonePolicy {
        permit_bdd,
        deny_bdd,
    })
}

fn encode_zone_rule_bdd(
    arena: &mut BddArena,
    rule: &ZonePolicyRule,
    application_groups: &BTreeMap<String, ApplicationGroup>,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;

    if !rule.src_prefixes.is_empty() {
        let mut disj = BddId::FALSE;
        for &pfx in &rule.src_prefixes {
            let bdd = encode_src_ir_prefix(arena, pfx)?;
            disj = arena.or(disj, bdd)?;
        }
        acc = arena.and(acc, disj)?;
    }

    if !rule.dst_prefixes.is_empty() {
        let mut disj = BddId::FALSE;
        for &pfx in &rule.dst_prefixes {
            let bdd = encode_dst_ir_prefix(arena, pfx)?;
            disj = arena.or(disj, bdd)?;
        }
        acc = arena.and(acc, disj)?;
    }

    if !rule.ip_protocols.is_empty() {
        let mut disj = BddId::FALSE;
        for &proto in &rule.ip_protocols {
            let bdd = encode_ip_protocol(arena, proto)?;
            disj = arena.or(disj, bdd)?;
        }
        acc = arena.and(acc, disj)?;
    }

    if !rule.dst_ports.is_empty() {
        let tcp = HeaderSpace::encode_ip_protocol(arena, 6)?;
        let udp = HeaderSpace::encode_ip_protocol(arena, 17)?;
        let l4 = arena.or(tcp, udp)?;
        acc = arena.and(acc, l4)?;

        let mut disj = BddId::FALSE;
        for &range in &rule.dst_ports {
            let bdd = encode_dst_ir_port_range(arena, range)?;
            disj = arena.or(disj, bdd)?;
        }
        acc = arena.and(acc, disj)?;
    }

    if !rule.applications.is_empty() {
        let mut disj = BddId::FALSE;
        for app in &rule.applications {
            for leaf in expand_application_name(app, application_groups) {
                if leaf.trim().eq_ignore_ascii_case("dns") {
                    let tcp = encode_ip_protocol(arena, IpProtocol::Tcp)?;
                    let udp = encode_ip_protocol(arena, IpProtocol::Udp)?;
                    let l4 = arena.or(tcp, udp)?;
                    let port_bdd = encode_dst_ir_port_range(arena, IrPortRange::single(53))?;
                    let app_bdd = arena.and(l4, port_bdd)?;
                    disj = arena.or(disj, app_bdd)?;
                } else if let Some((proto, port)) = resolve_firewall_application(&leaf) {
                    let mut app_bdd = encode_ip_protocol(arena, proto)?;
                    if let Some(range) = port {
                        let port_bdd = encode_dst_ir_port_range(arena, range)?;
                        app_bdd = arena.and(app_bdd, port_bdd)?;
                    }
                    disj = arena.or(disj, app_bdd)?;
                }
            }
        }
        acc = arena.and(acc, disj)?;
    }

    Ok(acc)
}

fn encode_src_ir_prefix(arena: &mut BddArena, prefix: IpPrefix) -> Result<BddId, BddLimitError> {
    match prefix {
        IpPrefix::V4(v4) => {
            let Ok(hs) = HsIpv4Prefix::new(v4.addr(), v4.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_src_ipv4_prefix(arena, hs)
        }
        IpPrefix::V6(v6) => {
            let Ok(hs) = HsIpv6Prefix::new(v6.addr(), v6.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_src_ipv6_prefix(arena, hs)
        }
    }
}

fn encode_dst_ir_prefix(arena: &mut BddArena, prefix: IpPrefix) -> Result<BddId, BddLimitError> {
    match prefix {
        IpPrefix::V4(v4) => {
            let Ok(hs) = HsIpv4Prefix::new(v4.addr(), v4.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_dst_ipv4_prefix(arena, hs)
        }
        IpPrefix::V6(v6) => {
            let Ok(hs) = HsIpv6Prefix::new(v6.addr(), v6.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_dst_ipv6_prefix(arena, hs)
        }
    }
}

fn encode_ip_protocol(arena: &mut BddArena, proto: IpProtocol) -> Result<BddId, BddLimitError> {
    match proto {
        IpProtocol::Any => Ok(BddId::TRUE),
        IpProtocol::Icmp => HeaderSpace::encode_ip_protocol(arena, 1),
        IpProtocol::Igmp => HeaderSpace::encode_ip_protocol(arena, 2),
        IpProtocol::Tcp => HeaderSpace::encode_ip_protocol(arena, 6),
        IpProtocol::Udp => HeaderSpace::encode_ip_protocol(arena, 17),
        IpProtocol::Gre => HeaderSpace::encode_ip_protocol(arena, 47),
        IpProtocol::Esp => HeaderSpace::encode_ip_protocol(arena, 50),
        IpProtocol::Ah => HeaderSpace::encode_ip_protocol(arena, 51),
        IpProtocol::Icmpv6 => HeaderSpace::encode_ip_protocol(arena, 58),
        IpProtocol::Ospf => HeaderSpace::encode_ip_protocol(arena, 89),
        IpProtocol::Number(n) => HeaderSpace::encode_ip_protocol(arena, n),
    }
}

fn encode_dst_ir_port_range(
    arena: &mut BddArena,
    range: IrPortRange,
) -> Result<BddId, BddLimitError> {
    let Ok(hs) = HsPortRange::new(range.start(), range.end()) else {
        return Ok(BddId::FALSE);
    };
    HeaderSpace::encode_dst_port_range(arena, hs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn tcp_flow(dst_port: u16) -> Flow {
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
            ip_protocol: 6,
            src_port: 49152,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        }
    }

    fn udp_flow(dst_port: u16) -> Flow {
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
            ip_protocol: 17,
            src_port: 53000,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(0),
        }
    }

    #[test]
    fn application_group_recursive_expansion_flow_matching_and_bdd() {
        let mut cfg = NeutralConfig::new();
        cfg.security_zones.insert(
            "TRUST".to_string(),
            SecurityZone::new("TRUST").with_interface("ethernet1/1"),
        );
        cfg.security_zones.insert(
            "UNTRUST".to_string(),
            SecurityZone::new("UNTRUST").with_interface("ethernet1/2"),
        );
        cfg.application_groups.insert(
            "WEB_LEAF".to_string(),
            ApplicationGroup {
                name: "WEB_LEAF".to_string(),
                members: vec!["web-browsing".to_string(), "ssl".to_string()],
            },
        );
        cfg.application_groups.insert(
            "CORP_APPS".to_string(),
            ApplicationGroup {
                name: "CORP_APPS".to_string(),
                members: vec![
                    "WEB_LEAF".to_string(),
                    "dns".to_string(),
                    "tcp/8443".to_string(),
                ],
            },
        );
        cfg.zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-corp", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_application("CORP_APPS"),
        ));

        assert_eq!(
            expand_application_name("CORP_APPS", &cfg.application_groups),
            vec!["web-browsing", "ssl", "dns", "tcp/8443"]
        );

        // ssl -> tcp/443 permitted
        let d_https = evaluate_zone_transition(
            "fw1",
            &cfg,
            Some("ethernet1/1"),
            "ethernet1/2",
            tcp_flow(443),
            None,
        )
        .expect("https");
        assert_eq!(d_https.action, AclAction::Permit);

        // web-browsing -> tcp/80 permitted
        let d_http = evaluate_zone_transition(
            "fw1",
            &cfg,
            Some("ethernet1/1"),
            "ethernet1/2",
            tcp_flow(80),
            None,
        )
        .expect("http");
        assert_eq!(d_http.action, AclAction::Permit);

        // dns -> udp/53 and tcp/53 both permitted
        assert_eq!(
            evaluate_zone_transition(
                "fw1",
                &cfg,
                Some("ethernet1/1"),
                "ethernet1/2",
                udp_flow(53),
                None,
            )
            .expect("dns udp")
            .action,
            AclAction::Permit
        );
        assert_eq!(
            evaluate_zone_transition(
                "fw1",
                &cfg,
                Some("ethernet1/1"),
                "ethernet1/2",
                tcp_flow(53),
                None,
            )
            .expect("dns tcp")
            .action,
            AclAction::Permit
        );

        // tcp/8443 permitted
        assert_eq!(
            evaluate_zone_transition(
                "fw1",
                &cfg,
                Some("ethernet1/1"),
                "ethernet1/2",
                tcp_flow(8443),
                None,
            )
            .expect("custom tcp")
            .action,
            AclAction::Permit
        );

        // ssh -> tcp/22 denied
        let d_ssh = evaluate_zone_transition(
            "fw1",
            &cfg,
            Some("ethernet1/1"),
            "ethernet1/2",
            tcp_flow(22),
            None,
        )
        .expect("ssh");
        assert_eq!(d_ssh.action, AclAction::Deny);

        // BDD compilation also expands ApplicationGroup
        let mut arena = BddArena::new();
        let compiled =
            compile_zone_policy_to_bdds(&mut arena, &cfg, "TRUST", "UNTRUST").expect("bdd");
        assert_ne!(compiled.permit_bdd, BddId::FALSE);
    }

    #[test]
    fn application_group_cycle_guard_terminates_cleanly() {
        let mut groups = BTreeMap::new();
        groups.insert(
            "GRP_A".to_string(),
            ApplicationGroup {
                name: "GRP_A".to_string(),
                members: vec!["GRP_B".to_string()],
            },
        );
        groups.insert(
            "GRP_B".to_string(),
            ApplicationGroup {
                name: "GRP_B".to_string(),
                members: vec!["GRP_A".to_string(), "ssl".to_string()],
            },
        );

        let rule = ZonePolicyRule::new("cyclic", AclAction::Permit).with_application("GRP_A");
        assert!(zone_rule_matches_flow_with_groups(
            &rule,
            tcp_flow(443),
            &groups
        ));
        assert!(!zone_rule_matches_flow_with_groups(
            &rule,
            tcp_flow(22),
            &groups
        ));
    }
}
