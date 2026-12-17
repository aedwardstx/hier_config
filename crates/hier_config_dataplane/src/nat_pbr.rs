//! ACL object-group expansion, concrete & symbolic NAT transforms, and
//! Policy-Based Routing (PBR) evaluation helpers for [`crate::TracerouteEngine`]
//! and [`crate::SymbolicReachabilityEngine`].

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix as IrIpPrefix, Ipv4Prefix as IrIpv4Prefix,
    Ipv6AccessList, Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NatDirection, NatKind, NatRule,
    NeutralConfig, PbrEntry, ServiceObjectEntry,
};
use hier_config_topology::{NodeInterface, RuntimeResolutions};
use rustc_hash::FxHashMap;

use crate::Dataplane;
use crate::acl::{compile_acl_to_bdds, compile_ipv6_acl_to_bdds, test_filter, test_ipv6_filter};
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::fib::FibAction;
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, VAR_DST_IP_BASE,
    VAR_IP_VERSION, VAR_SRC_IP_BASE,
};

/// Cycle-safely expands all `src_object_group`, `dst_object_group`, and
/// `service_object_group` references in `acl` against `config`, returning an
/// equivalent flat [`IpAccessList`] with no object-group references.
///
/// Nested object-groups containing cycles are broken safely without infinite
/// recursion. Missing or empty object-groups expand to zero lines (matching no
/// packets).
#[must_use]
pub fn expand_object_groups(config: &NeutralConfig, acl: &IpAccessList) -> IpAccessList {
    expand_object_groups_with_resolutions(config, acl, None)
}

/// Like [`expand_object_groups`], additionally hydrating FQDN / wildcard-FQDN
/// entries inside [`hier_config_ir::NetworkObjectGroup`]s using `resolutions`.
#[must_use]
pub fn expand_object_groups_with_resolutions(
    config: &NeutralConfig,
    acl: &IpAccessList,
    resolutions: Option<&RuntimeResolutions>,
) -> IpAccessList {
    let mut expanded_lines = Vec::with_capacity(acl.lines.len());
    for line in &acl.lines {
        if line.src_object_group.is_none()
            && line.dst_object_group.is_none()
            && line.service_object_group.is_none()
        {
            expanded_lines.push(line.clone());
            continue;
        }

        let srcs: Vec<Option<IrIpv4Prefix>> = match &line.src_object_group {
            Some(group_name) => {
                resolve_network_object_group_v4_with_resolutions(config, group_name, resolutions)
                    .into_iter()
                    .map(Some)
                    .collect()
            }
            None => vec![line.src_prefix],
        };
        let dsts: Vec<Option<IrIpv4Prefix>> = match &line.dst_object_group {
            Some(group_name) => {
                resolve_network_object_group_v4_with_resolutions(config, group_name, resolutions)
                    .into_iter()
                    .map(Some)
                    .collect()
            }
            None => vec![line.dst_prefix],
        };
        let services: Vec<ServiceObjectEntry> = match &line.service_object_group {
            Some(group_name) => resolve_service_object_group(config, group_name),
            None => vec![ServiceObjectEntry {
                protocol: line.protocol,
                src_ports: line.src_ports.clone(),
                dst_ports: line.dst_ports.clone(),
                icmp_type: line.icmp_type,
                icmp_code: line.icmp_code,
            }],
        };

        for svc in &services {
            for &src_prefix in &srcs {
                for &dst_prefix in &dsts {
                    expanded_lines.push(AclLine {
                        name: line.name.clone(),
                        sequence: line.sequence,
                        action: line.action,
                        protocol: svc.protocol,
                        src_prefix,
                        dst_prefix,
                        src_ports: svc.src_ports.clone(),
                        dst_ports: svc.dst_ports.clone(),
                        tcp_flags: line.tcp_flags,
                        icmp_type: svc.icmp_type,
                        icmp_code: svc.icmp_code,
                        log: line.log,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                    });
                }
            }
        }
    }

    IpAccessList {
        name: acl.name.clone(),
        lines: expanded_lines,
    }
}

/// Returns a borrowed [`IpAccessList`] when no line references an object-group,
/// or expands object-group references into an owned [`IpAccessList`] otherwise.
#[must_use]
pub fn expand_object_groups_cow<'a>(
    config: &NeutralConfig,
    acl: &'a IpAccessList,
) -> Cow<'a, IpAccessList> {
    let has_any_ref = acl.lines.iter().any(|line| {
        line.src_object_group.is_some()
            || line.dst_object_group.is_some()
            || line.service_object_group.is_some()
    });
    if !has_any_ref {
        return Cow::Borrowed(acl);
    }
    Cow::Owned(expand_object_groups(config, acl))
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively with
/// cycle detection, returning deduplicated IPv4 prefixes in deterministic order.
#[must_use]
pub fn resolve_network_object_group(config: &NeutralConfig, name: &str) -> Vec<IrIpv4Prefix> {
    resolve_network_object_group_v4_with_resolutions(config, name, None)
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively with
/// cycle detection, hydrating any FQDN / wildcard-FQDN hostnames via `resolutions`
/// and returning deduplicated IPv4/IPv6 [`IrIpPrefix`] values.
#[must_use]
pub fn resolve_network_object_group_with_resolutions(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<IrIpPrefix> {
    let mut visiting = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    collect_network_group_ip(
        config,
        name,
        resolutions,
        &mut visiting,
        &mut seen,
        &mut out,
    );
    out
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively into IPv4
/// prefixes, hydrating IPv4 FQDN resolutions from `resolutions`.
#[must_use]
pub fn resolve_network_object_group_v4_with_resolutions(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<IrIpv4Prefix> {
    resolve_network_object_group_with_resolutions(config, name, resolutions)
        .into_iter()
        .filter_map(|p| match p {
            IrIpPrefix::V4(v4) => Some(v4),
            IrIpPrefix::V6(_) => None,
        })
        .collect()
}

/// Cycle-safely expands all `src_object_group`, `dst_object_group`, and
/// `service_object_group` references in an IPv6 [`Ipv6AccessList`] against `config`.
#[must_use]
pub fn expand_ipv6_object_groups(config: &NeutralConfig, acl: &Ipv6AccessList) -> Ipv6AccessList {
    expand_ipv6_object_groups_with_resolutions(config, acl, None)
}

/// Like [`expand_ipv6_object_groups`], additionally hydrating IPv6 FQDN
/// resolutions from `resolutions`.
#[must_use]
pub fn expand_ipv6_object_groups_with_resolutions(
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
    resolutions: Option<&RuntimeResolutions>,
) -> Ipv6AccessList {
    let mut expanded_lines = Vec::with_capacity(acl.lines.len());
    for line in &acl.lines {
        if line.src_object_group.is_none()
            && line.dst_object_group.is_none()
            && line.service_object_group.is_none()
        {
            expanded_lines.push(line.clone());
            continue;
        }

        let srcs: Vec<Option<IrIpv6Prefix>> = match &line.src_object_group {
            Some(group_name) => {
                resolve_network_object_group_v6_with_resolutions(config, group_name, resolutions)
                    .into_iter()
                    .map(Some)
                    .collect()
            }
            None => vec![line.src_prefix],
        };
        let dsts: Vec<Option<IrIpv6Prefix>> = match &line.dst_object_group {
            Some(group_name) => {
                resolve_network_object_group_v6_with_resolutions(config, group_name, resolutions)
                    .into_iter()
                    .map(Some)
                    .collect()
            }
            None => vec![line.dst_prefix],
        };
        let services: Vec<ServiceObjectEntry> = match &line.service_object_group {
            Some(group_name) => resolve_service_object_group(config, group_name),
            None => vec![ServiceObjectEntry {
                protocol: line.protocol,
                src_ports: line.src_ports.clone(),
                dst_ports: line.dst_ports.clone(),
                icmp_type: line.icmp_type,
                icmp_code: line.icmp_code,
            }],
        };

        for svc in &services {
            for &src_prefix in &srcs {
                for &dst_prefix in &dsts {
                    expanded_lines.push(Ipv6AclLine {
                        name: line.name.clone(),
                        sequence: line.sequence,
                        action: line.action,
                        protocol: svc.protocol,
                        src_prefix,
                        dst_prefix,
                        src_ports: svc.src_ports.clone(),
                        dst_ports: svc.dst_ports.clone(),
                        tcp_flags: line.tcp_flags,
                        icmp_type: svc.icmp_type,
                        icmp_code: svc.icmp_code,
                        log: line.log,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                    });
                }
            }
        }
    }

    Ipv6AccessList {
        name: acl.name.clone(),
        lines: expanded_lines,
    }
}

/// Returns a borrowed [`Ipv6AccessList`] when no line references an object-group,
/// or expands object-group references into an owned [`Ipv6AccessList`] otherwise.
#[must_use]
pub fn expand_ipv6_object_groups_cow<'a>(
    config: &NeutralConfig,
    acl: &'a Ipv6AccessList,
) -> Cow<'a, Ipv6AccessList> {
    let has_any_ref = acl.lines.iter().any(|line| {
        line.src_object_group.is_some()
            || line.dst_object_group.is_some()
            || line.service_object_group.is_some()
    });
    if !has_any_ref {
        return Cow::Borrowed(acl);
    }
    Cow::Owned(expand_ipv6_object_groups(config, acl))
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively into IPv6
/// prefixes, hydrating IPv6 FQDN resolutions from `resolutions`.
#[must_use]
pub fn resolve_network_object_group_v6_with_resolutions(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<IrIpv6Prefix> {
    resolve_network_object_group_with_resolutions(config, name, resolutions)
        .into_iter()
        .filter_map(|p| match p {
            IrIpPrefix::V6(v6) => Some(v6),
            IrIpPrefix::V4(_) => None,
        })
        .collect()
}

fn collect_network_group_ip<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    resolutions: Option<&RuntimeResolutions>,
    visiting: &mut BTreeSet<&'a str>,
    seen: &mut BTreeSet<IrIpPrefix>,
    out: &mut Vec<IrIpPrefix>,
) {
    if !visiting.insert(name) {
        return;
    }
    if let Some(group) = config.network_object_groups.get(name) {
        for &prefix in &group.prefixes {
            let canon = IrIpPrefix::V4(prefix.canonical());
            if seen.insert(canon) {
                out.push(canon);
            }
        }
        for &prefix in &group.ipv6_prefixes {
            let canon = IrIpPrefix::V6(prefix.canonical());
            if seen.insert(canon) {
                out.push(canon);
            }
        }
        if let Some(res) = resolutions {
            for fqdn in &group.fqdns {
                if let Some(resolved) = res.resolve_fqdn(fqdn) {
                    for &pfx in resolved {
                        if seen.insert(pfx) {
                            out.push(pfx);
                        }
                    }
                }
            }
        }
        for nested in &group.nested_groups {
            collect_network_group_ip(config, nested, resolutions, visiting, seen, out);
        }
    }
    visiting.remove(name);
}

/// Resolves a named [`hier_config_ir::ServiceObjectGroup`] recursively with
/// cycle detection, returning deduplicated [`ServiceObjectEntry`] values.
#[must_use]
pub fn resolve_service_object_group(config: &NeutralConfig, name: &str) -> Vec<ServiceObjectEntry> {
    let mut visiting = BTreeSet::new();
    let mut out = Vec::new();
    collect_service_group(config, name, &mut visiting, &mut out);
    out
}

fn collect_service_group<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visiting: &mut BTreeSet<&'a str>,
    out: &mut Vec<ServiceObjectEntry>,
) {
    if !visiting.insert(name) {
        return;
    }
    if let Some(group) = config.service_object_groups.get(name) {
        for entry in &group.entries {
            if !out.contains(entry) {
                out.push(entry.clone());
            }
        }
        for nested in &group.nested_groups {
            collect_service_group(config, nested, visiting, out);
        }
    }
    visiting.remove(name);
}

/// Concrete NAT rewrite outcome produced by [`apply_concrete_nat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatTransformResult {
    /// Name of the matching NAT rule.
    pub rule_name: String,
    /// Translation direction (`Source` or `Destination`).
    pub direction: NatDirection,
    /// Original IP address before translation.
    pub original_ip: IpAddr,
    /// Translated IP address after translation.
    pub translated_ip: IpAddr,
    /// Rewritten concrete [`Flow`].
    pub flow: Flow,
}

/// Evaluates ordered NAT rules for `direction` on `(vrf, iface)` against `flow`.
///
/// Supports IPv4-to-IPv4, IPv6-to-IPv6 (NAT66), IPv6-to-IPv4 / IPv4-to-IPv6 (NAT64/NAT46),
/// and L4 port-forwarding (`ip_protocol`, `match_port` -> `translated_port`).
/// Returns `Some(NatTransformResult)` for the first matching rule, or `None` if no rule matches.
#[must_use]
pub fn apply_concrete_nat(
    config: &NeutralConfig,
    vrf: &str,
    iface: Option<&str>,
    direction: NatDirection,
    flow: Flow,
) -> Option<NatTransformResult> {
    for rule in &config.nat_rules {
        if !rule_in_scope(rule, vrf, iface, direction) {
            continue;
        }
        if !nat_rule_matches_concrete(config, rule, flow) {
            continue;
        }
        let Some(target_prefix) = resolve_nat_target_ip_prefix(config, rule) else {
            continue;
        };

        let orig_ip = match direction {
            NatDirection::Source => flow.src_ip,
            NatDirection::Destination => flow.dst_ip,
        };
        let translated_ip = translate_ip(orig_ip, target_prefix, rule.kind);
        let mut rewritten = flow;
        match direction {
            NatDirection::Source => {
                rewritten.src_ip = translated_ip;
                if let Some(tp) = rule.translated_port {
                    rewritten.src_port = tp;
                }
            }
            NatDirection::Destination => {
                rewritten.dst_ip = translated_ip;
                if let Some(tp) = rule.translated_port {
                    rewritten.dst_port = tp;
                }
            }
        }

        return Some(NatTransformResult {
            rule_name: rule.name.clone(),
            direction,
            original_ip: orig_ip,
            translated_ip,
            flow: rewritten,
        });
    }

    None
}

/// Single symbolic NAT rule partition returned by [`partition_symbolic_nat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolicNatMatch {
    /// Original (pre-NAT) header-space BDD matched by this rule.
    pub matched: BddId,
    /// Rewritten (post-NAT) header-space BDD to propagate downstream.
    pub transformed: BddId,
    /// Translation direction (`Source` or `Destination`).
    pub direction: NatDirection,
    /// Resolved target IPv4 prefix.
    pub target_prefix: IrIpv4Prefix,
    /// Number of high-order IPv4 bits rewritten (`32` for host/dynamic, `<32` for prefix NAT).
    pub rewrite_prefix_len: u8,
}

/// Partitions `flows` across ordered NAT rules for `direction` on `(vrf, iface)`.
///
/// Returns `(matched_transforms, unmatched_flows)`. Each [`SymbolicNatMatch`]
/// pairs the pre-NAT `matched` BDD with the post-NAT `transformed` BDD so the
/// caller can propagate `transformed` downstream and pull dispositions back to
/// pre-NAT flows via [`symbolic_preimage_ipv4`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn partition_symbolic_nat(
    arena: &mut BddArena,
    config: &NeutralConfig,
    vrf: &str,
    iface: Option<&str>,
    direction: NatDirection,
    flows: BddId,
) -> Result<(Vec<SymbolicNatMatch>, BddId), BddLimitError> {
    if flows.is_false() || config.nat_rules.is_empty() {
        return Ok((Vec::new(), flows));
    }

    let mut remaining = flows;
    let mut partitions = Vec::new();

    for rule in &config.nat_rules {
        if remaining.is_false() {
            break;
        }
        if !rule_in_scope(rule, vrf, iface, direction) {
            continue;
        }
        let Some(target_prefix) = resolve_nat_target_prefix(config, rule) else {
            continue;
        };
        let match_bdd = compile_nat_rule_match(arena, config, rule)?;
        if match_bdd.is_false() {
            continue;
        }
        let matched = arena.and(remaining, match_bdd)?;
        if matched.is_false() {
            continue;
        }
        let rewrite_prefix_len = match rule.kind {
            NatKind::Static => target_prefix.prefix_len(),
            NatKind::DynamicPool => 32,
        };
        let transformed =
            symbolic_rewrite_ipv4(arena, matched, direction, target_prefix, rewrite_prefix_len)?;
        remaining = arena.diff(remaining, match_bdd)?;
        partitions.push(SymbolicNatMatch {
            matched,
            transformed,
            direction,
            target_prefix,
            rewrite_prefix_len,
        });
    }

    Ok((partitions, remaining))
}

/// Single symbolic IPv6 NAT66 rule partition returned by [`partition_symbolic_nat_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SymbolicNat66Match {
    /// Original (pre-NAT66) header-space BDD matched by this rule.
    pub matched: BddId,
    /// Rewritten (post-NAT66) header-space BDD to propagate downstream.
    pub transformed: BddId,
    /// Translation direction (`Source` or `Destination`).
    pub direction: NatDirection,
    /// Resolved target IPv6 prefix.
    pub target_prefix: IrIpv6Prefix,
    /// Number of high-order IPv6 bits rewritten (`128` for host/dynamic, `<128` for prefix NAT66).
    pub rewrite_prefix_len: u8,
}

/// Family-tagged symbolic NAT rule partition (IPv4 NAT or IPv6 NAT66).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SymbolicAnyNatMatch {
    /// IPv4 NAT rewrite.
    V4(SymbolicNatMatch),
    /// IPv6 NAT66 / `NPTv6` rewrite.
    V6(SymbolicNat66Match),
}

impl SymbolicAnyNatMatch {
    pub(crate) const fn transformed(self) -> BddId {
        match self {
            Self::V4(m) => m.transformed,
            Self::V6(m) => m.transformed,
        }
    }
}

/// Cache key for compiled symbolic NAT rule match BDDs: `(node, rule_index, is_v6)`.
pub(crate) type NatRuleCacheKey = (String, usize, bool);

/// Cache key for compiled symbolic PBR entry match BDDs: `(node, policy_name, entry_index, is_v6)`.
pub(crate) type PbrEntryCacheKey = (String, String, usize, bool);

/// Returns `(may_have_v4, may_have_v6)` in `O(1)` by inspecting `VAR_IP_VERSION` at the root.
#[inline]
pub(crate) fn bdd_ip_family_flags(arena: &BddArena, flows: BddId) -> (bool, bool) {
    if flows.is_false() {
        return (false, false);
    }
    if let Some((var, low, high)) = arena.node(flows)
        && var == VAR_IP_VERSION
    {
        return (!low.is_false(), !high.is_false());
    }
    (true, true)
}

fn dst_v4_prefix_disjoint(
    flow_dst_v4: Option<(u32, u8)>,
    rule_prefix: Option<IrIpPrefix>,
    direction: NatDirection,
) -> bool {
    if direction != NatDirection::Destination {
        return false;
    }
    let (Some((f_bits, f_len)), Some(IrIpPrefix::V4(r_pfx))) = (flow_dst_v4, rule_prefix) else {
        return false;
    };
    let common = f_len.min(r_pfx.prefix_len());
    if common == 0 {
        return false;
    }
    let mask = u32::MAX << (32 - common);
    (f_bits & mask) != (r_pfx.network().to_bits() & mask)
}

fn dst_v6_prefix_disjoint(
    flow_dst_v6: Option<(u128, u8)>,
    rule_prefix: Option<IrIpPrefix>,
    direction: NatDirection,
) -> bool {
    if direction != NatDirection::Destination {
        return false;
    }
    let (Some((f_bits, f_len)), Some(IrIpPrefix::V6(r_pfx))) = (flow_dst_v6, rule_prefix) else {
        return false;
    };
    let common = f_len.min(r_pfx.prefix_len());
    if common == 0 {
        return false;
    }
    let mask = u128::MAX << (128 - common);
    (f_bits & mask) != (r_pfx.network().to_bits() & mask)
}

/// Cached symbolic NAT partitioning over ordered IPv4 NAT and IPv6 NAT66 rules
/// for `direction` on `(vrf, iface)`, reusing compiled NAT rule match BDDs across
/// hops and origins in `SymbolicCaches`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn partition_symbolic_nat_all_cached(
    arena: &mut BddArena,
    node: &str,
    config: &NeutralConfig,
    vrf: &str,
    iface: Option<&str>,
    direction: NatDirection,
    flows: BddId,
    nat_cache: &mut FxHashMap<NatRuleCacheKey, BddId>,
) -> Result<(Vec<SymbolicAnyNatMatch>, BddId), BddLimitError> {
    if flows.is_false() || config.nat_rules.is_empty() {
        return Ok((Vec::new(), flows));
    }

    let (may_have_v4, may_have_v6) = bdd_ip_family_flags(arena, flows);
    let flow_dst_v4 = if may_have_v4 && !may_have_v6 && direction == NatDirection::Destination {
        arena
            .node(flows)
            .and_then(|(v, lo, _)| (v == VAR_IP_VERSION).then_some(lo))
            .and_then(|lo| arena.fixed_leading_bits_u32(lo, VAR_DST_IP_BASE, 32))
    } else {
        None
    };
    let flow_dst_v6 = if may_have_v6 && !may_have_v4 && direction == NatDirection::Destination {
        arena
            .node(flows)
            .and_then(|(v, _, hi)| (v == VAR_IP_VERSION).then_some(hi))
            .and_then(|hi| arena.fixed_leading_bits_u128(hi, VAR_DST_IP_BASE, 128))
    } else {
        None
    };

    let mut remaining = flows;
    let mut partitions = Vec::new();

    for (rule_idx, rule) in config.nat_rules.iter().enumerate() {
        if remaining.is_false() {
            break;
        }
        if !rule_in_scope(rule, vrf, iface, direction) {
            continue;
        }
        let Some(target_prefix) = resolve_nat_target_ip_prefix(config, rule) else {
            continue;
        };
        match target_prefix {
            IrIpPrefix::V4(v4_target) => {
                if !may_have_v4 || dst_v4_prefix_disjoint(flow_dst_v4, rule.match_prefix, direction)
                {
                    continue;
                }
                let match_bdd = get_or_compile_nat_match(
                    arena, node, config, rule_idx, rule, false, nat_cache,
                )?;
                if match_bdd.is_false() {
                    continue;
                }
                let matched = arena.and(remaining, match_bdd)?;
                if matched.is_false() {
                    continue;
                }
                let rewrite_prefix_len = match rule.kind {
                    NatKind::Static => v4_target.prefix_len(),
                    NatKind::DynamicPool => 32,
                };
                let transformed = symbolic_rewrite_ipv4(
                    arena,
                    matched,
                    direction,
                    v4_target,
                    rewrite_prefix_len,
                )?;
                remaining = arena.diff(remaining, match_bdd)?;
                partitions.push(SymbolicAnyNatMatch::V4(SymbolicNatMatch {
                    matched,
                    transformed,
                    direction,
                    target_prefix: v4_target,
                    rewrite_prefix_len,
                }));
            }
            IrIpPrefix::V6(v6_target) => {
                if !may_have_v6 || dst_v6_prefix_disjoint(flow_dst_v6, rule.match_prefix, direction)
                {
                    continue;
                }
                let match_bdd =
                    get_or_compile_nat_match(arena, node, config, rule_idx, rule, true, nat_cache)?;
                if match_bdd.is_false() {
                    continue;
                }
                let matched = arena.and(remaining, match_bdd)?;
                if matched.is_false() {
                    continue;
                }
                let rewrite_prefix_len = match rule.kind {
                    NatKind::Static => v6_target.prefix_len(),
                    NatKind::DynamicPool => 128,
                };
                let transformed = symbolic_rewrite_ipv6(
                    arena,
                    matched,
                    direction,
                    v6_target,
                    rewrite_prefix_len,
                )?;
                remaining = arena.diff(remaining, match_bdd)?;
                partitions.push(SymbolicAnyNatMatch::V6(SymbolicNat66Match {
                    matched,
                    transformed,
                    direction,
                    target_prefix: v6_target,
                    rewrite_prefix_len,
                }));
            }
        }
    }

    Ok((partitions, remaining))
}

fn get_or_compile_nat_match(
    arena: &mut BddArena,
    node: &str,
    config: &NeutralConfig,
    rule_idx: usize,
    rule: &NatRule,
    is_v6: bool,
    nat_cache: &mut FxHashMap<NatRuleCacheKey, BddId>,
) -> Result<BddId, BddLimitError> {
    if !node.is_empty() {
        let key = (node.to_string(), rule_idx, is_v6);
        if let Some(&cached) = nat_cache.get(&key) {
            return Ok(cached);
        }
        let compiled = if is_v6 {
            compile_nat66_rule_match(arena, config, rule)?
        } else {
            compile_nat_rule_match(arena, config, rule)?
        };
        nat_cache.insert(key, compiled);
        return Ok(compiled);
    }
    if is_v6 {
        compile_nat66_rule_match(arena, config, rule)
    } else {
        compile_nat_rule_match(arena, config, rule)
    }
}

/// Applies a forward symbolic IPv4 NAT rewrite to `flows` in `arena`.
///
/// Existentially quantifies the rewritten high-order bits (`0..rewrite_prefix_len`)
/// of `src_ip` or `dst_ip` and conjoins the translated prefix constraint.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_rewrite_ipv4(
    arena: &mut BddArena,
    flows: BddId,
    direction: NatDirection,
    target_prefix: IrIpv4Prefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    let base = match direction {
        NatDirection::Source => VAR_SRC_IP_BASE,
        NatDirection::Destination => VAR_DST_IP_BASE,
    };
    let len = u16::from(rewrite_prefix_len.min(32));
    let quantified = arena.exists_range(flows, base, base + len)?;
    let target_bdd = encode_ipv4_field_prefix(arena, direction, target_prefix, rewrite_prefix_len)?;
    arena.and(quantified, target_bdd)
}

/// Computes the exact pre-NAT header-space BDD of flows in `matched` whose
/// NAT-transformed image belongs to `post_bdd`.
///
/// Preserves 1-to-1 concrete/symbolic witness equivalence across arbitrary
/// single-hop or chained NAT transforms.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_preimage_ipv4(
    arena: &mut BddArena,
    matched: BddId,
    post_bdd: BddId,
    direction: NatDirection,
    target_prefix: IrIpv4Prefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if matched.is_false() || post_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let base = match direction {
        NatDirection::Source => VAR_SRC_IP_BASE,
        NatDirection::Destination => VAR_DST_IP_BASE,
    };
    let len = u16::from(rewrite_prefix_len.min(32));
    let target_bdd = encode_ipv4_field_prefix(arena, direction, target_prefix, rewrite_prefix_len)?;
    let restricted = arena.and(post_bdd, target_bdd)?;
    let lifted = arena.exists_range(restricted, base, base + len)?;
    arena.and(matched, lifted)
}

/// Applies a forward symbolic IPv6 NAT66 / `NPTv6` rewrite to `flows` in `arena`.
///
/// Existentially quantifies the rewritten high-order bits (`0..rewrite_prefix_len`)
/// of IPv6 `src_ip` or `dst_ip` and conjoins the translated IPv6 prefix constraint.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_rewrite_ipv6(
    arena: &mut BddArena,
    flows: BddId,
    direction: NatDirection,
    target_prefix: IrIpv6Prefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    let base = match direction {
        NatDirection::Source => VAR_SRC_IP_BASE,
        NatDirection::Destination => VAR_DST_IP_BASE,
    };
    let len = u16::from(rewrite_prefix_len.min(128));
    let quantified = arena.exists_range(flows, base, base + len)?;
    let target_bdd = encode_ipv6_field_prefix(arena, direction, target_prefix, rewrite_prefix_len)?;
    arena.and(quantified, target_bdd)
}

/// Computes the exact pre-NAT IPv6 header-space BDD of flows in `matched` whose
/// NAT66-transformed image belongs to `post_bdd`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_preimage_ipv6(
    arena: &mut BddArena,
    matched: BddId,
    post_bdd: BddId,
    direction: NatDirection,
    target_prefix: IrIpv6Prefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if matched.is_false() || post_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let base = match direction {
        NatDirection::Source => VAR_SRC_IP_BASE,
        NatDirection::Destination => VAR_DST_IP_BASE,
    };
    let len = u16::from(rewrite_prefix_len.min(128));
    let target_bdd = encode_ipv6_field_prefix(arena, direction, target_prefix, rewrite_prefix_len)?;
    let restricted = arena.and(post_bdd, target_bdd)?;
    let lifted = arena.exists_range(restricted, base, base + len)?;
    arena.and(matched, lifted)
}

fn encode_ipv6_field_prefix(
    arena: &mut BddArena,
    direction: NatDirection,
    target_prefix: IrIpv6Prefix,
    prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    let Ok(hs_pfx) = HsIpv6Prefix::new(target_prefix.addr(), prefix_len.min(128)) else {
        return Ok(BddId::FALSE);
    };
    let v6_only = HeaderSpace::encode_ipv6_only(arena)?;
    let pfx_bdd = match direction {
        NatDirection::Source => HeaderSpace::encode_src_ipv6_prefix(arena, hs_pfx)?,
        NatDirection::Destination => HeaderSpace::encode_dst_ipv6_prefix(arena, hs_pfx)?,
    };
    arena.and(v6_only, pfx_bdd)
}

/// Resolved forwarding action from a matching Policy-Based Routing (PBR) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedPbrAction {
    /// Drop the packet (`set interface Null0`).
    Drop,
    /// Redirect lookup into another VRF (`set vrf <vrf>`).
    NextVrf(String),
    /// Forward via resolved FIB actions for `set ip next-hop <ip>`.
    Forward(Vec<FibAction>),
}

/// Evaluates ingress PBR policy on `(node, vrf, ingress_iface)` for a concrete
/// [`Flow`].
///
/// Returns `Some(ResolvedPbrAction)` if an entry matches and its target is
/// reachable, or `None` to fall back to standard FIB lookup.
#[must_use]
pub fn eval_concrete_pbr(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    ingress_iface: &str,
    flow: Flow,
) -> Option<ResolvedPbrAction> {
    let device = dataplane.snapshot().device(node)?;
    let policy_name = device
        .model
        .interfaces
        .get(ingress_iface)?
        .pbr_policy
        .as_deref()?;
    let policy = device.model.pbr_policies.get(policy_name)?;

    for entry in &policy.entries {
        if !pbr_entry_matches_concrete(&device.model, entry, flow) {
            continue;
        }
        return resolve_pbr_entry_action(dataplane, node, vrf, entry);
    }
    None
}

/// Partitions `flows` entering `(node, vrf, ingress_iface)` across the
/// interface's ingress PBR policy.
///
/// Returns `(pbr_actions, fallback_to_fib_flows)`. Unmatched flows and flows
/// matching an entry whose next-hop/VRF is unreachable are returned in
/// `fallback_to_fib_flows`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn partition_symbolic_pbr(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    ingress_iface: &str,
    flows: BddId,
) -> Result<(Vec<(ResolvedPbrAction, BddId)>, BddId), BddLimitError> {
    let mut local_cache = FxHashMap::default();
    partition_symbolic_pbr_cached(
        arena,
        dataplane,
        node,
        vrf,
        ingress_iface,
        flows,
        &mut local_cache,
    )
}

/// Cached variant of [`partition_symbolic_pbr`] that reuses compiled PBR entry
/// match BDDs across hops and origins in `SymbolicCaches`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub(crate) fn partition_symbolic_pbr_cached(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    ingress_iface: &str,
    flows: BddId,
    pbr_cache: &mut FxHashMap<PbrEntryCacheKey, BddId>,
) -> Result<(Vec<(ResolvedPbrAction, BddId)>, BddId), BddLimitError> {
    if flows.is_false() {
        return Ok((Vec::new(), BddId::FALSE));
    }
    let Some(device) = dataplane.snapshot().device(node) else {
        return Ok((Vec::new(), flows));
    };
    let Some(policy_name) = device
        .model
        .interfaces
        .get(ingress_iface)
        .and_then(|i| i.pbr_policy.as_deref())
    else {
        return Ok((Vec::new(), flows));
    };
    let Some(policy) = device.model.pbr_policies.get(policy_name) else {
        return Ok((Vec::new(), flows));
    };

    let (may_have_v4, may_have_v6) = bdd_ip_family_flags(arena, flows);
    let mut remaining = flows;
    let mut fallback = BddId::FALSE;
    let mut actions = Vec::new();

    for (entry_idx, entry) in policy.entries.iter().enumerate() {
        if remaining.is_false() {
            break;
        }
        let entry_bdd = compile_pbr_entry_match_cached(
            arena,
            node,
            policy_name,
            entry_idx,
            &device.model,
            entry,
            may_have_v4,
            may_have_v6,
            pbr_cache,
        )?;
        if entry_bdd.is_false() {
            continue;
        }
        let matched = arena.and(remaining, entry_bdd)?;
        if matched.is_false() {
            continue;
        }
        remaining = arena.diff(remaining, entry_bdd)?;
        if let Some(action) = resolve_pbr_entry_action(dataplane, node, vrf, entry) {
            actions.push((action, matched));
        } else {
            fallback = arena.or(fallback, matched)?;
        }
    }

    let to_fib = arena.or(remaining, fallback)?;
    Ok((actions, to_fib))
}

fn resolve_pbr_entry_action(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    entry: &PbrEntry,
) -> Option<ResolvedPbrAction> {
    if entry.drop {
        return Some(ResolvedPbrAction::Drop);
    }
    if let Some(next_vrf) = &entry.set_next_vrf {
        return dataplane
            .vrf_fib(node, next_vrf)
            .map(|_| ResolvedPbrAction::NextVrf(next_vrf.clone()));
    }
    if let Some(nh_ip) = entry.set_next_hop {
        let fib = dataplane.vrf_fib(node, vrf)?;
        let nh_actions = fib.lookup(nh_ip)?;
        let mut resolved = Vec::new();
        for action in nh_actions {
            match action {
                FibAction::DeliverToSubnet { iface } => {
                    let endpoint = NodeInterface::new(node.to_string(), iface.clone());
                    let has_peer = dataplane
                        .topology()
                        .layer3
                        .neighbors(&endpoint)
                        .into_iter()
                        .any(|edge| edge.ip2 == nh_ip);
                    if has_peer {
                        resolved.push(FibAction::Forward {
                            egress_iface: iface.clone(),
                            arp_ip: Some(nh_ip),
                        });
                    }
                }
                FibAction::Forward {
                    egress_iface,
                    arp_ip,
                } => {
                    let endpoint = NodeInterface::new(node.to_string(), egress_iface.clone());
                    let target_arp = arp_ip.unwrap_or(nh_ip);
                    let has_peer = dataplane
                        .topology()
                        .layer3
                        .neighbors(&endpoint)
                        .into_iter()
                        .any(|edge| edge.ip2 == target_arp);
                    if has_peer {
                        resolved.push(FibAction::Forward {
                            egress_iface: egress_iface.clone(),
                            arp_ip: Some(target_arp),
                        });
                    }
                }
                FibAction::Accept | FibAction::DropNullRoute | FibAction::NextVrf(_) => {}
            }
        }
        if !resolved.is_empty() {
            return Some(ResolvedPbrAction::Forward(resolved));
        }
    }
    None
}

fn pbr_entry_matches_concrete(config: &NeutralConfig, entry: &PbrEntry, flow: Flow) -> bool {
    let Some(acl_name) = &entry.match_acl else {
        return true;
    };
    match flow.src_ip {
        IpAddr::V4(_) => {
            let Some(acl) = config.ipv4_acls.get(acl_name) else {
                return false;
            };
            let expanded = expand_object_groups_cow(config, acl);
            test_filter(&expanded, flow).action == AclAction::Permit
        }
        IpAddr::V6(_) => {
            let Some(acl) = config.ipv6_acls.get(acl_name) else {
                return false;
            };
            let expanded = expand_ipv6_object_groups_cow(config, acl);
            test_ipv6_filter(&expanded, flow).action == AclAction::Permit
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_pbr_entry_match_cached(
    arena: &mut BddArena,
    node: &str,
    policy_name: &str,
    entry_idx: usize,
    config: &NeutralConfig,
    entry: &PbrEntry,
    may_have_v4: bool,
    may_have_v6: bool,
    pbr_cache: &mut FxHashMap<PbrEntryCacheKey, BddId>,
) -> Result<BddId, BddLimitError> {
    let Some(acl_name) = &entry.match_acl else {
        return Ok(BddId::TRUE);
    };
    let mut acc = BddId::FALSE;
    if may_have_v4 && let Some(acl) = config.ipv4_acls.get(acl_name) {
        let key = (node.to_string(), policy_name.to_string(), entry_idx, false);
        let permit = if let Some(&cached) = pbr_cache.get(&key) {
            cached
        } else {
            let expanded = expand_object_groups_cow(config, acl);
            let compiled = compile_acl_to_bdds(arena, &expanded)?;
            pbr_cache.insert(key, compiled.permit_bdd);
            compiled.permit_bdd
        };
        acc = arena.or(acc, permit)?;
    }
    if may_have_v6 && let Some(acl6) = config.ipv6_acls.get(acl_name) {
        let key = (node.to_string(), policy_name.to_string(), entry_idx, true);
        let permit = if let Some(&cached) = pbr_cache.get(&key) {
            cached
        } else {
            let expanded = expand_ipv6_object_groups_cow(config, acl6);
            let compiled = compile_ipv6_acl_to_bdds(arena, &expanded)?;
            pbr_cache.insert(key, compiled.permit_bdd);
            compiled.permit_bdd
        };
        acc = arena.or(acc, permit)?;
    }
    Ok(acc)
}

fn rule_in_scope(rule: &NatRule, vrf: &str, iface: Option<&str>, direction: NatDirection) -> bool {
    if rule.direction != direction {
        return false;
    }
    if rule.vrf.as_deref().is_some_and(|rv| rv != vrf) {
        return false;
    }
    if rule
        .interface
        .as_deref()
        .is_some_and(|ri| iface != Some(ri))
    {
        return false;
    }
    true
}

fn nat_rule_matches_concrete(config: &NeutralConfig, rule: &NatRule, flow: Flow) -> bool {
    if rule.match_acl.is_none() && rule.match_prefix.is_none() {
        return false;
    }
    if let Some(proto) = rule.ip_protocol
        && flow.ip_protocol != proto
    {
        return false;
    }
    if let Some(mp) = rule.match_port {
        let port = match rule.direction {
            NatDirection::Source => flow.src_port,
            NatDirection::Destination => flow.dst_port,
        };
        if port != mp {
            return false;
        }
    }
    if let Some(prefix) = rule.match_prefix {
        let ip = match rule.direction {
            NatDirection::Source => flow.src_ip,
            NatDirection::Destination => flow.dst_ip,
        };
        let matched = match (prefix, ip) {
            (IrIpPrefix::V4(p4), IpAddr::V4(v4)) => p4.contains(v4),
            (IrIpPrefix::V6(p6), IpAddr::V6(v6)) => p6.contains(v6),
            _ => false,
        };
        if !matched {
            return false;
        }
    }
    if let Some(acl_name) = &rule.match_acl {
        if flow.dst_ip.is_ipv6() {
            let Some(acl6) = config.ipv6_acls.get(acl_name) else {
                return false;
            };
            let expanded = expand_ipv6_object_groups_cow(config, acl6);
            if test_ipv6_filter(&expanded, flow).action != AclAction::Permit {
                return false;
            }
        } else {
            let Some(acl) = config.ipv4_acls.get(acl_name) else {
                return false;
            };
            let expanded = expand_object_groups_cow(config, acl);
            if test_filter(&expanded, flow).action != AclAction::Permit {
                return false;
            }
        }
    }
    true
}

fn compile_nat_rule_match(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rule: &NatRule,
) -> Result<BddId, BddLimitError> {
    if rule.match_acl.is_none() && rule.match_prefix.is_none() {
        return Ok(BddId::FALSE);
    }
    let mut acc = HeaderSpace::encode_ipv4_only(arena)?;
    if let Some(prefix) = rule.match_prefix {
        let IrIpPrefix::V4(prefix) = prefix else {
            return Ok(BddId::FALSE);
        };
        let Ok(hs) = HsIpv4Prefix::new(prefix.addr(), prefix.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let p_bdd = match rule.direction {
            NatDirection::Source => HeaderSpace::encode_src_ipv4_prefix(arena, hs)?,
            NatDirection::Destination => HeaderSpace::encode_dst_ipv4_prefix(arena, hs)?,
        };
        acc = arena.and(acc, p_bdd)?;
    }
    if let Some(proto) = rule.ip_protocol {
        let proto_bdd = HeaderSpace::encode_ip_protocol(arena, proto)?;
        acc = arena.and(acc, proto_bdd)?;
    }
    if let Some(mp) = rule.match_port {
        let pr = crate::header_space::PortRange::single(mp);
        let port_bdd = match rule.direction {
            NatDirection::Source => HeaderSpace::encode_src_port_range(arena, pr)?,
            NatDirection::Destination => HeaderSpace::encode_dst_port_range(arena, pr)?,
        };
        acc = arena.and(acc, port_bdd)?;
    }
    if let Some(acl_name) = &rule.match_acl {
        let Some(acl) = config.ipv4_acls.get(acl_name) else {
            return Ok(BddId::FALSE);
        };
        let expanded = expand_object_groups_cow(config, acl);
        let compiled = compile_acl_to_bdds(arena, &expanded)?;
        acc = arena.and(acc, compiled.permit_bdd)?;
    }
    Ok(acc)
}

fn compile_nat66_rule_match(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rule: &NatRule,
) -> Result<BddId, BddLimitError> {
    if rule.match_acl.is_none() && rule.match_prefix.is_none() {
        return Ok(BddId::FALSE);
    }
    let mut acc = HeaderSpace::encode_ipv6_only(arena)?;
    if let Some(prefix) = rule.match_prefix {
        let IrIpPrefix::V6(prefix) = prefix else {
            return Ok(BddId::FALSE);
        };
        let Ok(hs) = HsIpv6Prefix::new(prefix.addr(), prefix.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let p_bdd = match rule.direction {
            NatDirection::Source => HeaderSpace::encode_src_ipv6_prefix(arena, hs)?,
            NatDirection::Destination => HeaderSpace::encode_dst_ipv6_prefix(arena, hs)?,
        };
        acc = arena.and(acc, p_bdd)?;
    }
    if let Some(proto) = rule.ip_protocol {
        let proto_bdd = HeaderSpace::encode_ip_protocol(arena, proto)?;
        acc = arena.and(acc, proto_bdd)?;
    }
    if let Some(mp) = rule.match_port {
        let pr = crate::header_space::PortRange::single(mp);
        let port_bdd = match rule.direction {
            NatDirection::Source => HeaderSpace::encode_src_port_range(arena, pr)?,
            NatDirection::Destination => HeaderSpace::encode_dst_port_range(arena, pr)?,
        };
        acc = arena.and(acc, port_bdd)?;
    }
    if let Some(acl_name) = &rule.match_acl {
        let Some(acl6) = config.ipv6_acls.get(acl_name) else {
            return Ok(BddId::FALSE);
        };
        let expanded = expand_ipv6_object_groups_cow(config, acl6);
        let compiled = compile_ipv6_acl_to_bdds(arena, &expanded)?;
        acc = arena.and(acc, compiled.permit_bdd)?;
    }
    Ok(acc)
}

fn resolve_nat_target_ip_prefix(config: &NeutralConfig, rule: &NatRule) -> Option<IrIpPrefix> {
    if let Some(prefix) = rule.translated_prefix {
        return Some(prefix);
    }
    if let Some(pool_name) = &rule.pool_name
        && let Some(pool) = config.nat_pools.get(pool_name)
    {
        return IrIpv4Prefix::new(pool.start_ip, 32)
            .ok()
            .map(IrIpPrefix::V4);
    }
    if let Some(iface_name) = &rule.interface
        && let Some(iface) = config.interfaces.get(iface_name)
    {
        if let Some(first_addr) = iface.ipv4_addresses.first() {
            return IrIpv4Prefix::new(first_addr.addr(), 32)
                .ok()
                .map(IrIpPrefix::V4);
        }
        if let Some(first_v6) = iface.ipv6_addresses.first() {
            return IrIpv6Prefix::new(first_v6.addr(), 128)
                .ok()
                .map(IrIpPrefix::V6);
        }
    }
    None
}

fn resolve_nat_target_prefix(config: &NeutralConfig, rule: &NatRule) -> Option<IrIpv4Prefix> {
    match resolve_nat_target_ip_prefix(config, rule) {
        Some(IrIpPrefix::V4(p4)) => Some(p4),
        _ => None,
    }
}

const fn translate_ipv6(orig: Ipv6Addr, target: IrIpv6Prefix, kind: NatKind) -> Ipv6Addr {
    match kind {
        NatKind::DynamicPool => target.addr(),
        NatKind::Static => {
            let len = target.prefix_len();
            if len >= 128 {
                target.addr()
            } else if len == 0 {
                orig
            } else {
                let mask = u128::MAX << (128 - len);
                let bits = (target.addr().to_bits() & mask) | (orig.to_bits() & !mask);
                Ipv6Addr::from_bits(bits)
            }
        }
    }
}

fn translate_ip(orig: IpAddr, target: IrIpPrefix, kind: NatKind) -> IpAddr {
    match (orig, target) {
        (IpAddr::V4(v4), IrIpPrefix::V4(t4)) => IpAddr::V4(translate_ipv4(v4, t4, kind)),
        (IpAddr::V6(v6), IrIpPrefix::V6(t6)) => IpAddr::V6(translate_ipv6(v6, t6, kind)),
        // NAT64: IPv6 -> IPv4 (extract embedded low 32 bits for RFC 6052 prefix NAT, or static host).
        (IpAddr::V6(v6), IrIpPrefix::V4(t4)) => {
            if matches!(kind, NatKind::Static) && t4.prefix_len() < 32 {
                #[allow(clippy::cast_possible_truncation)]
                let low32 = v6.to_bits() as u32;
                IpAddr::V4(translate_ipv4(Ipv4Addr::from_bits(low32), t4, kind))
            } else {
                IpAddr::V4(t4.addr())
            }
        }
        // NAT46: IPv4 -> IPv6 (embed IPv4 into low 32 bits for `/96` prefix NAT, or static host).
        (IpAddr::V4(v4), IrIpPrefix::V6(t6)) => {
            if matches!(kind, NatKind::Static) && t6.prefix_len() <= 96 {
                let mask = if t6.prefix_len() == 0 {
                    0
                } else {
                    u128::MAX << (128 - t6.prefix_len())
                };
                let bits = (t6.addr().to_bits() & mask) | u128::from(v4.to_bits());
                IpAddr::V6(Ipv6Addr::from_bits(bits))
            } else {
                IpAddr::V6(t6.addr())
            }
        }
    }
}

const fn translate_ipv4(orig: Ipv4Addr, target: IrIpv4Prefix, kind: NatKind) -> Ipv4Addr {
    match kind {
        NatKind::DynamicPool => target.addr(),
        NatKind::Static => {
            let len = target.prefix_len();
            if len >= 32 {
                target.addr()
            } else if len == 0 {
                orig
            } else {
                let mask = u32::MAX << (32 - len);
                let bits = (target.addr().to_bits() & mask) | (orig.to_bits() & !mask);
                Ipv4Addr::from_bits(bits)
            }
        }
    }
}

fn encode_ipv4_field_prefix(
    arena: &mut BddArena,
    direction: NatDirection,
    target_prefix: IrIpv4Prefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    let Ok(hs) = HsIpv4Prefix::new(target_prefix.addr(), rewrite_prefix_len.min(32)) else {
        return Ok(BddId::FALSE);
    };
    match direction {
        NatDirection::Source => HeaderSpace::encode_src_ipv4_prefix(arena, hs),
        NatDirection::Destination => HeaderSpace::encode_dst_ipv4_prefix(arena, hs),
    }
}
