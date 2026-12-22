//! Linux Traffic Control (`tc`) and policy-based routing (`ip rule`) evaluators.

use hier_config_ir::LinuxRuleAction;

use crate::Dataplane;
use crate::firewall::ip_prefix_contains;
use crate::header_space::Flow;

pub use hier_config_forwarding::trace_types::{
    DEFAULT_PACKET_TTL, LinuxPolicyDecision, PacketMeta, TcFilterOutcome, TcQosClassification,
    canonical_linux_table, classify_tc_qos, eval_linux_mangle, eval_tc_filters, tc_match_flow,
};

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

/// Partitions `flows` over [`hier_config_ir::LinuxPolicyRule`] entries on `node`
/// in ascending priority order for symbolic BDD reachability.
///
/// Preserves Linux `ip rule` semantics: a `Lookup { table }` rule only captures
/// destination flows that have a route in `table`'s FIB; unrouted flows continue
/// to lower-priority rules and finally fall back to the default VRF FIB.
pub(crate) fn partition_symbolic_linux_policy_rules(
    arena: &mut crate::bdd::BddArena,
    dataplane: &Dataplane,
    node: &str,
    ingress_iface: Option<&str>,
    flows: crate::bdd::BddId,
) -> Result<
    (
        Vec<(LinuxPolicyDecision, crate::bdd::BddId)>,
        crate::bdd::BddId,
    ),
    crate::bdd::BddLimitError,
> {
    use crate::bdd::BddId;
    if flows.is_false() {
        return Ok((Vec::new(), BddId::FALSE));
    }
    let Some(device) = dataplane.snapshot().device(node) else {
        return Ok((Vec::new(), flows));
    };
    let policy_rules = device
        .vendor_ext
        .as_deref()
        .map_or(&[][..], |ve| ve.data().linux_policy_rules.as_slice());
    if policy_rules.is_empty() {
        return Ok((Vec::new(), flows));
    }

    let mut rules: Vec<&hier_config_ir::LinuxPolicyRule> = policy_rules.iter().collect();
    rules.sort_by_key(|r| r.priority);

    let mut remaining = flows;
    let mut out = Vec::new();
    for rule in rules {
        if remaining.is_false() {
            break;
        }
        if rule.fwmark.is_some_and(|m| m != 0) {
            continue;
        }
        if let Some(iif) = &rule.iif
            && ingress_iface != Some(iif.as_str())
        {
            continue;
        }
        let mut rule_bdd = BddId::TRUE;
        if let Some(src) = rule.src_prefix {
            let b = crate::firewall::encode_ir_prefix(arena, src, true)?;
            rule_bdd = arena.and(rule_bdd, b)?;
        }
        if let Some(dst) = rule.dst_prefix {
            let b = crate::firewall::encode_ir_prefix(arena, dst, false)?;
            rule_bdd = arena.and(rule_bdd, b)?;
        }
        let cand = arena.and(remaining, rule_bdd)?;
        if cand.is_false() {
            continue;
        }
        match &rule.action {
            LinuxRuleAction::Blackhole => {
                remaining = arena.diff(remaining, cand)?;
                out.push((LinuxPolicyDecision::Blackhole, cand));
            }
            LinuxRuleAction::Unreachable => {
                remaining = arena.diff(remaining, cand)?;
                out.push((LinuxPolicyDecision::Unreachable, cand));
            }
            LinuxRuleAction::Lookup { table } => {
                let target_vrf = canonical_linux_table(table);
                let Some(fib) = dataplane.vrf_fib(node, target_vrf) else {
                    continue;
                };
                let (_, v4_no_route) = fib.compile_ipv4_bdd_partition(arena)?;
                let (_, v6_no_route) = fib.compile_ipv6_bdd_partition(arena)?;
                let v4_only = crate::HeaderSpace::encode_ipv4_only(arena)?;
                let v6_only = crate::HeaderSpace::encode_ipv6_only(arena)?;
                let v4_routed = arena.diff(v4_only, v4_no_route)?;
                let v6_routed = arena.diff(v6_only, v6_no_route)?;
                let has_route = arena.or(v4_routed, v6_routed)?;
                let matched = arena.and(cand, has_route)?;
                if !matched.is_false() {
                    remaining = arena.diff(remaining, matched)?;
                    out.push((
                        LinuxPolicyDecision::LookupTable(target_vrf.to_string()),
                        matched,
                    ));
                }
            }
        }
    }
    Ok((out, remaining))
}
