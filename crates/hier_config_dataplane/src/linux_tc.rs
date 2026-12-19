//! Linux Traffic Control (`tc`) filter/`QoS` evaluator, netfilter mangle
//! evaluator, and policy-based routing (`ip rule`) evaluator for
//! [`crate::TracerouteEngine`] and `hier_config_questions`.

use std::net::IpAddr;

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, IpProtocol, LinuxRuleAction, NatDirection, TcAction, TcClass,
    TcDirection, TcFilter, TcMatch, TcQdisc, TcQdiscKind,
};
use serde::{Deserialize, Serialize};

use crate::Dataplane;
use crate::header_space::Flow;

/// Default IPv4/IPv6 initial packet TTL / hop-limit when [`PacketMeta::ttl`] is `None`.
pub const DEFAULT_PACKET_TTL: u8 = 64;

/// Per-packet kernel metadata carried alongside a concrete [`Flow`] during
/// Linux and extended ACL/QoS dataplane evaluation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PacketMeta {
    /// Netfilter / `skbedit` firewall mark (`skb->mark`, reset to `0` at each device hop).
    pub fwmark: u32,
    /// 6-bit IP DSCP value (`0..=63`, preserved across L3 hops unless rewritten).
    pub dscp: u8,
    /// Optional explicit IPv4 TTL / IPv6 hop-limit (`None` defaults to [`DEFAULT_PACKET_TTL`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    /// Whether the packet matches an established / tracked conntrack or firewall session (`#8232`).
    #[serde(default)]
    pub tracked: bool,
    /// Original pre-DNAT flow at the current hop, used by `pre_nat_zone_policy` firewalls (e.g. PAN-OS).
    #[serde(skip)]
    pub(crate) pre_dnat_flow: Option<Flow>,
}

impl PacketMeta {
    /// Creates [`PacketMeta`] with the given DSCP and zero `fwmark`.
    #[must_use]
    pub const fn with_dscp(dscp: u8) -> Self {
        Self {
            fwmark: 0,
            dscp: dscp & 0x3f,
            ttl: None,
            tracked: false,
            pre_dnat_flow: None,
        }
    }

    /// Returns a copy of `self` with an explicit TTL / hop-limit.
    #[must_use]
    pub const fn with_ttl(mut self, ttl: u8) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Returns a copy of `self` with `tracked` session state set.
    #[must_use]
    pub const fn with_tracked(mut self, tracked: bool) -> Self {
        self.tracked = tracked;
        self
    }

    /// Returns the effective TTL / hop-limit (`self.ttl.unwrap_or(DEFAULT_PACKET_TTL)`).
    #[must_use]
    pub const fn effective_ttl(self) -> u8 {
        match self.ttl {
            Some(ttl) => ttl,
            None => DEFAULT_PACKET_TTL,
        }
    }
}

/// Outcome of evaluating all `tc` filters on an interface in a given direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcFilterOutcome {
    /// `true` if a `Drop` (or zero-rate `Police` with `exceed_drop`) action dropped the packet.
    pub dropped: bool,
    /// Priority of the dropping filter, if `dropped` is `true`.
    pub drop_priority: Option<u32>,
    /// Target interface if a `MirredRedirect` action redirected the packet.
    pub redirect_iface: Option<String>,
    /// Ordered NAT IP rewrites performed by `TcAction::Nat` (`(direction, original_ip, translated_ip)`).
    pub nat_transforms: Vec<(NatDirection, IpAddr, IpAddr)>,
    /// Resulting concrete [`Flow`] after any `TcAction::Nat` rewrites.
    pub flow: Flow,
    /// Resulting [`PacketMeta`] after any `SkbEditMark` / `SetDscp` actions.
    pub meta: PacketMeta,
    /// Matched `tc` class handle from `TcAction::Classify`, if any.
    pub class_handle: Option<String>,
    /// Last matching `TcAction::Police` rate in bits per second, if any.
    pub policed_rate_bps: Option<u64>,
}

/// Decision produced by evaluating [`hier_config_ir::LinuxPolicyRule`] (`ip rule`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxPolicyDecision {
    /// Route lookup matched a route in the specified canonical VRF/table name.
    LookupTable(String),
    /// Packet matched a `blackhole` rule (`NullRouted`).
    Blackhole,
    /// Packet matched an `unreachable` rule (`NoRoute`).
    Unreachable,
}

/// Result of classifying a flow through an interface's egress `tc` qdisc/class/filter hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcQosClassification {
    /// Interface on which classification occurred.
    pub interface: String,
    /// Root qdisc kind string (e.g. `"htb"`, `"prio"`, `"fq_codel"`).
    pub qdisc: String,
    /// Optional leaf qdisc kind attached to the matched class (e.g. `"fq_codel"`, `"sfq"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_qdisc: Option<String>,
    /// Matched or default class handle (e.g. `"1:10"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_handle: Option<String>,
    /// Guaranteed rate in bits per second from the matched [`TcClass`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
    /// Ceiling rate in bits per second from the matched [`TcClass`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceil_bps: Option<u64>,
    /// Scheduling priority from the matched [`TcClass`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    /// Effective 6-bit DSCP value after any `SetDscp` actions.
    pub dscp: u8,
    /// Effective firewall mark after any `SkbEditMark` actions.
    pub fwmark: u32,
    /// `true` if an egress `tc` filter dropped the flow.
    pub dropped: bool,
}

/// Evaluates whether a [`TcMatch`] predicate matches `(flow, meta)`.
#[must_use]
pub const fn tc_match_flow(matcher: &TcMatch, flow: Flow, meta: PacketMeta) -> bool {
    if let Some(src) = matcher.src_prefix
        && !ip_prefix_contains(src, flow.src_ip)
    {
        return false;
    }
    if let Some(dst) = matcher.dst_prefix
        && !ip_prefix_contains(dst, flow.dst_ip)
    {
        return false;
    }
    if let Some(proto) = matcher.protocol
        && !protocol_matches(proto, flow.ip_protocol)
    {
        return false;
    }
    if let Some(sport) = matcher.src_port
        && !sport.contains(flow.src_port)
    {
        return false;
    }
    if let Some(dport) = matcher.dst_port
        && !dport.contains(flow.dst_port)
    {
        return false;
    }
    if let Some(dscp) = matcher.dscp
        && meta.dscp != dscp
    {
        return false;
    }
    if let Some(mark) = matcher.fwmark
        && meta.fwmark != mark
    {
        return false;
    }
    true
}

/// Evaluates all `tc` filters attached to `(interface, direction)` in ascending
/// priority order against `(flow, meta)`.
#[must_use]
pub fn eval_tc_filters(
    device: &hier_config_ir::DeviceConfig,
    interface: &str,
    direction: TcDirection,
    flow: Flow,
    meta: PacketMeta,
) -> TcFilterOutcome {
    let mut matching_filters: Vec<&TcFilter> = device
        .vendor_ext
        .as_deref()
        .map_or(&[][..], |ve| ve.data().linux_tc.filters.as_slice())
        .iter()
        .filter(|f| f.interface == interface && f.direction == direction)
        .collect();
    matching_filters.sort_by_key(|f| f.priority);

    let mut outcome = TcFilterOutcome {
        dropped: false,
        drop_priority: None,
        redirect_iface: None,
        nat_transforms: Vec::new(),
        flow,
        meta,
        class_handle: None,
        policed_rate_bps: None,
    };

    for filter in matching_filters {
        if !tc_match_flow(&filter.matcher, outcome.flow, outcome.meta) {
            continue;
        }
        if apply_tc_filter_actions(filter, &mut outcome) {
            break;
        }
    }

    outcome
}

/// Applies all actions of a matching `filter` to `outcome`.
/// Returns `true` if filter evaluation should terminate (drop, redirect, or classify).
fn apply_tc_filter_actions(filter: &TcFilter, outcome: &mut TcFilterOutcome) -> bool {
    let mut classified = false;
    for action in &filter.actions {
        match action {
            TcAction::Drop => {
                outcome.dropped = true;
                outcome.drop_priority = Some(filter.priority);
                return true;
            }
            TcAction::MirredRedirect { target_iface } => {
                outcome.redirect_iface = Some(target_iface.clone());
                return true;
            }
            TcAction::Nat {
                direction,
                translated_ip,
            } => {
                apply_tc_nat_action(*direction, *translated_ip, outcome);
            }
            TcAction::SkbEditMark(mark) => {
                outcome.meta.fwmark = *mark;
            }
            TcAction::SetDscp(dscp) => {
                outcome.meta.dscp = *dscp & 0x3f;
            }
            TcAction::Police {
                rate_bps,
                exceed_drop,
            } => {
                outcome.policed_rate_bps = Some(*rate_bps);
                if *exceed_drop && *rate_bps == 0 {
                    outcome.dropped = true;
                    outcome.drop_priority = Some(filter.priority);
                    return true;
                }
            }
            TcAction::Classify(cid) => {
                outcome.class_handle = Some(cid.clone());
                classified = true;
            }
        }
    }
    classified
}

fn apply_tc_nat_action(
    direction: NatDirection,
    translated_ip: IpAddr,
    outcome: &mut TcFilterOutcome,
) {
    match direction {
        NatDirection::Source => {
            if outcome.flow.src_ip.is_ipv4() == translated_ip.is_ipv4() {
                let orig = outcome.flow.src_ip;
                outcome.flow.src_ip = translated_ip;
                outcome
                    .nat_transforms
                    .push((direction, orig, translated_ip));
            }
        }
        NatDirection::Destination => {
            if outcome.flow.dst_ip.is_ipv4() == translated_ip.is_ipv4() {
                let orig = outcome.flow.dst_ip;
                outcome.flow.dst_ip = translated_ip;
                outcome
                    .nat_transforms
                    .push((direction, orig, translated_ip));
            }
        }
    }
}

/// Evaluates `iptables *mangle` / `nftables` marking rules on ingress, updating
/// `meta.fwmark` and `meta.dscp`.
#[must_use]
pub fn eval_linux_mangle(
    device: &hier_config_ir::DeviceConfig,
    ingress_iface: Option<&str>,
    flow: Flow,
    mut meta: PacketMeta,
) -> PacketMeta {
    let rules = device
        .vendor_ext
        .as_deref()
        .map_or(&[][..], |ve| ve.data().linux_mangle_rules.as_slice());
    for rule in rules {
        if let Some(req_iface) = &rule.interface
            && ingress_iface != Some(req_iface.as_str())
        {
            continue;
        }
        if !tc_match_flow(&rule.matcher, flow, meta) {
            continue;
        }
        if let Some(mark) = rule.set_mark {
            meta.fwmark = mark;
        }
        if let Some(dscp) = rule.set_dscp {
            meta.dscp = dscp & 0x3f;
        }
    }
    meta
}

/// Evaluates [`hier_config_ir::LinuxPolicyRule`] entries on `node` in ascending
/// priority order, returning the first matching rule's `(priority, decision)`.
///
/// Matches Linux kernel `ip rule` semantics: if a `Lookup { table }` rule matches
/// but the target routing table has no route for `flow.dst_ip`, evaluation
/// continues to the next lower-priority rule.
#[must_use]
pub fn eval_linux_policy_rules(
    dataplane: &Dataplane,
    node: &str,
    ingress_iface: Option<&str>,
    flow: Flow,
    meta: PacketMeta,
) -> Option<(u32, LinuxPolicyDecision)> {
    let device = dataplane.snapshot().device(node)?;
    let policy_rules = device
        .vendor_ext
        .as_deref()
        .map_or(&[][..], |ve| ve.data().linux_policy_rules.as_slice());
    if policy_rules.is_empty() {
        return None;
    }

    let mut rules: Vec<&hier_config_ir::LinuxPolicyRule> = policy_rules.iter().collect();
    rules.sort_by_key(|r| r.priority);

    for rule in rules {
        if let Some(src) = rule.src_prefix
            && !ip_prefix_contains(src, flow.src_ip)
        {
            continue;
        }
        if let Some(dst) = rule.dst_prefix
            && !ip_prefix_contains(dst, flow.dst_ip)
        {
            continue;
        }
        if let Some(mark) = rule.fwmark
            && meta.fwmark != mark
        {
            continue;
        }
        if let Some(iif) = &rule.iif
            && ingress_iface != Some(iif.as_str())
        {
            continue;
        }

        match &rule.action {
            LinuxRuleAction::Blackhole => {
                return Some((rule.priority, LinuxPolicyDecision::Blackhole));
            }
            LinuxRuleAction::Unreachable => {
                return Some((rule.priority, LinuxPolicyDecision::Unreachable));
            }
            LinuxRuleAction::Lookup { table } => {
                let target_vrf = canonical_linux_table(table);
                if dataplane
                    .vrf_fib(node, target_vrf)
                    .and_then(|fib| fib.lookup(flow.dst_ip))
                    .is_some()
                {
                    return Some((
                        rule.priority,
                        LinuxPolicyDecision::LookupTable(target_vrf.to_string()),
                    ));
                }
            }
        }
    }

    None
}

/// Classifies `(flow, dscp, fwmark)` through `interface`'s egress `tc`
/// qdisc/class/filter hierarchy.
///
/// Returns `None` if no egress `tc` qdisc, class, or filter is configured on
/// `interface`.
#[must_use]
pub fn classify_tc_qos(
    device: &hier_config_ir::DeviceConfig,
    interface: &str,
    flow: Flow,
    dscp: u8,
    fwmark: u32,
) -> Option<TcQosClassification> {
    let tc = &device.vendor_ext.as_deref()?.data().linux_tc;
    let root_qdisc: Option<&TcQdisc> = tc.qdiscs.iter().find(|q| {
        q.interface == interface
            && q.parent.is_none()
            && !matches!(q.kind, TcQdiscKind::Ingress | TcQdiscKind::Clsact)
    });

    let has_egress_filters = tc
        .filters
        .iter()
        .any(|f| f.interface == interface && f.direction == TcDirection::Egress);

    let has_classes = tc.classes.iter().any(|c| c.interface == interface);

    if root_qdisc.is_none() && !has_egress_filters && !has_classes {
        return None;
    }

    let outcome = eval_tc_filters(
        device,
        interface,
        TcDirection::Egress,
        flow,
        PacketMeta {
            fwmark,
            dscp: dscp & 0x3f,
            ttl: None,
            tracked: false,
            pre_dnat_flow: None,
        },
    );

    let class_handle = outcome.class_handle.or_else(|| {
        root_qdisc.and_then(|q| {
            q.default_class.as_ref().map(|def| {
                if def.contains(':') {
                    def.clone()
                } else {
                    let major = q.handle.trim_end_matches(':');
                    if major.is_empty() {
                        def.clone()
                    } else {
                        format!("{major}:{def}")
                    }
                }
            })
        })
    });

    let matched_class: Option<&TcClass> = class_handle.as_deref().and_then(|cid| {
        tc.classes
            .iter()
            .find(|c| c.interface == interface && c.handle == cid)
    });

    let leaf_qdisc: Option<String> = class_handle.as_deref().and_then(|cid| {
        tc.qdiscs
            .iter()
            .find(|q| q.interface == interface && q.parent.as_deref() == Some(cid))
            .map(|q| q.kind.as_str().to_string())
    });

    let qdisc_name = root_qdisc
        .map(|q| q.kind.as_str().to_string())
        .or_else(|| leaf_qdisc.clone())
        .unwrap_or_else(|| "clsact".to_string());

    Some(TcQosClassification {
        interface: interface.to_string(),
        qdisc: qdisc_name,
        leaf_qdisc,
        class_handle,
        rate_bps: matched_class.map(|c| c.rate_bps),
        ceil_bps: matched_class.and_then(|c| c.ceil_bps),
        priority: matched_class.and_then(|c| c.priority),
        dscp: outcome.meta.dscp,
        fwmark: outcome.meta.fwmark,
        dropped: outcome.dropped,
    })
}

/// Maps Linux table names `"main"` and `"default"` to [`DEFAULT_VRF`].
#[must_use]
pub fn canonical_linux_table(table: &str) -> &str {
    match table {
        "main" | "default" => DEFAULT_VRF,
        other => other,
    }
}

const fn ip_prefix_contains(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(p), IpAddr::V4(a)) => p.contains(a),
        (IpPrefix::V6(p), IpAddr::V6(a)) => p.contains(a),
        _ => false,
    }
}

const fn protocol_matches(proto: IpProtocol, ip_proto: u8) -> bool {
    match proto {
        IpProtocol::Any => true,
        IpProtocol::Icmp => ip_proto == 1,
        IpProtocol::Igmp => ip_proto == 2,
        IpProtocol::Tcp => ip_proto == 6,
        IpProtocol::Udp => ip_proto == 17,
        IpProtocol::Gre => ip_proto == 47,
        IpProtocol::Esp => ip_proto == 50,
        IpProtocol::Ah => ip_proto == 51,
        IpProtocol::Icmpv6 => ip_proto == 58,
        IpProtocol::Ospf => ip_proto == 89,
        IpProtocol::Number(n) => ip_proto == n,
    }
}
