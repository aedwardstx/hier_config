//! ACL object-group expansion, concrete & symbolic NAT transforms, and
//! Policy-Based Routing (PBR) evaluation helpers for [`crate::TracerouteEngine`]
//! and [`crate::SymbolicReachabilityEngine`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix as IrIpPrefix, Ipv4Prefix as IrIpv4Prefix,
    Ipv6Prefix as IrIpv6Prefix, NatDirection, NatKind, NatRule, NeutralConfig, PrefixList,
    RoutePolicyAction,
};
use rustc_hash::FxHashMap;

use crate::acl::{
    compile_acl_to_bdds_with_config, compile_ipv6_acl_to_bdds, test_filter_with_meta,
    test_ipv6_filter_with_meta,
};
use crate::bdd::{BddArena, BddId, BddLimitError, BddVar};
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, VAR_DSCP_BASE,
    VAR_DST_IP_BASE, VAR_ICMP_TYPE_BASE, VAR_IP_PROTOCOL_BASE, VAR_IP_VERSION, VAR_SRC_IP_BASE,
};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};

pub use hier_config_symbolic::object_groups::{
    expand_ipv6_object_groups, expand_ipv6_object_groups_cow,
    expand_ipv6_object_groups_with_resolutions, expand_object_groups, expand_object_groups_cow,
    expand_object_groups_with_resolutions, resolve_network_object_group,
    resolve_network_object_group_v4_with_resolutions,
    resolve_network_object_group_v6_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_service_object_group,
};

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
    for rule in config.nat_rules() {
        if direction == NatDirection::Destination
            && rule.direction == NatDirection::Source
            && rule.reversible
            && reversible_rule_in_scope(config, rule, vrf, iface)
            && let Some(rev) = apply_reversible_inbound_dnat_concrete(config, rule, iface, flow)
        {
            return Some(rev);
        }
        if !rule_in_scope(config, rule, vrf, iface, direction) {
            continue;
        }
        if !nat_rule_matches_concrete(config, rule, iface, flow) {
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
        let rewritten = crate::trace_types::rewrite_flow_nat_dir(
            flow,
            direction,
            translated_ip,
            rule.translated_port,
        );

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
    let (all, remaining) = partition_symbolic_nat_core(
        arena,
        NatCtx {
            node: "",
            config,
            vrf,
            iface,
            direction,
        },
        flows,
        false,
        None,
    )?;
    let v4 = all
        .into_iter()
        .filter_map(|m| match m {
            SymbolicAnyNatMatch::V4(v4) => Some(v4),
            SymbolicAnyNatMatch::V6(_) | SymbolicAnyNatMatch::Nat64(_) => None,
        })
        .collect();
    Ok((v4, remaining))
}

/// Single symbolic IPv6-to-IPv4 `NAT64` rule partition returned by `partition_symbolic_nat_all_cached`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolicNat64Match {
    /// Original (pre-NAT64 IPv6) header-space BDD matched by this rule.
    pub matched: BddId,
    /// Rewritten (post-NAT64 IPv4) header-space BDD to propagate downstream.
    pub transformed: BddId,
    /// Matched IPv6 NAT64 prefix (typically `/96`, e.g. `64:ff9b::/96`).
    pub nat64_prefix_v6: IrIpv6Prefix,
    /// Translated IPv4 source prefix/address.
    pub target_src_v4: IrIpv4Prefix,
    /// Number of high-order IPv4 source bits rewritten (`32` for host/dynamic).
    pub src_prefix_len: u8,
}

/// Single symbolic IPv6 NAT66 rule partition returned by [`partition_symbolic_nat_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolicNat66Match {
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

/// Family-tagged symbolic NAT rule partition (IPv4 NAT, IPv6 NAT66, or cross-family NAT64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolicAnyNatMatch {
    /// IPv4 NAT rewrite.
    V4(SymbolicNatMatch),
    /// IPv6 NAT66 / `NPTv6` rewrite.
    V6(SymbolicNat66Match),
    /// Cross-family IPv6 -> IPv4 `NAT64` rewrite.
    Nat64(SymbolicNat64Match),
}

impl SymbolicAnyNatMatch {
    pub const fn transformed(self) -> BddId {
        match self {
            Self::V4(m) => m.transformed,
            Self::V6(m) => m.transformed,
            Self::Nat64(m) => m.transformed,
        }
    }
}

/// Cache key for compiled symbolic NAT rule match BDDs: `(node, rule_index, is_v6, scoped_iface)`.
pub type NatRuleCacheKey = (String, usize, bool, Option<String>);

/// Cache key for compiled symbolic PBR entry match BDDs: `(node, policy_name, entry_index, is_v6)`.
pub type PbrEntryCacheKey = (String, String, usize, bool);

/// Returns `(may_have_v4, may_have_v6)` in `O(1)` by inspecting `VAR_IP_VERSION` at the root.
#[inline]
pub fn bdd_ip_family_flags(arena: &BddArena, flows: BddId) -> (bool, bool) {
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

#[inline]
fn dst_prefix_disjoint<F: IpFamily>(
    flow_dst: Option<(F::Bits, u8)>,
    rule_prefix: Option<IrIpPrefix>,
    direction: NatDirection,
) -> bool {
    if direction != NatDirection::Destination {
        return false;
    }
    let (Some((f_bits, f_len)), Some(r_pfx)) =
        (flow_dst, rule_prefix.and_then(F::unwrap_ir_ip_prefix))
    else {
        return false;
    };
    !F::prefixes_overlap(
        f_bits,
        f_len,
        F::ir_prefix_to_bits(r_pfx),
        F::ir_prefix_len(r_pfx),
    )
}

struct SymbolicNatFlowBounds {
    may_have_v4: bool,
    may_have_v6: bool,
    flow_dst_v4: Option<(u32, u8)>,
    flow_dst_v6: Option<(u128, u8)>,
}

#[derive(Clone, Copy)]
struct NatCtx<'a> {
    node: &'a str,
    config: &'a NeutralConfig,
    vrf: &'a str,
    iface: Option<&'a str>,
    direction: NatDirection,
}

fn symbolic_nat_flow_bounds(
    arena: &BddArena,
    flows: BddId,
    direction: NatDirection,
) -> SymbolicNatFlowBounds {
    let (may_have_v4, may_have_v6) = bdd_ip_family_flags(arena, flows);
    let version_branch = (direction == NatDirection::Destination)
        .then(|| arena.node(flows).filter(|&(v, _, _)| v == VAR_IP_VERSION))
        .flatten();
    SymbolicNatFlowBounds {
        may_have_v4,
        may_have_v6,
        flow_dst_v4: version_branch
            .filter(|_| may_have_v4 && !may_have_v6)
            .and_then(|(_, lo, _)| arena.fixed_leading_bits_u32(lo, VAR_DST_IP_BASE, 32)),
        flow_dst_v6: version_branch
            .filter(|_| may_have_v6 && !may_have_v4)
            .and_then(|(_, _, hi)| arena.fixed_leading_bits_u128(hi, VAR_DST_IP_BASE, 128)),
    }
}

/// Cached symbolic NAT partitioning over ordered IPv4 NAT and IPv6 NAT66 rules
/// for `direction` on `(vrf, iface)`, reusing compiled NAT rule match BDDs across
/// hops and origins in `SymbolicCaches`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::implicit_hasher)]
pub fn partition_symbolic_nat_all_cached(
    arena: &mut BddArena,
    node: &str,
    config: &NeutralConfig,
    vrf: &str,
    iface: Option<&str>,
    direction: NatDirection,
    flows: BddId,
    nat_cache: &mut FxHashMap<NatRuleCacheKey, BddId>,
) -> Result<(Vec<SymbolicAnyNatMatch>, BddId), BddLimitError> {
    let ctx = NatCtx {
        node,
        config,
        vrf,
        iface,
        direction,
    };
    partition_symbolic_nat_core(arena, ctx, flows, true, Some(nat_cache))
}

fn partition_symbolic_nat_core(
    arena: &mut BddArena,
    ctx: NatCtx<'_>,
    flows: BddId,
    include_v6: bool,
    mut nat_cache: Option<&mut FxHashMap<NatRuleCacheKey, BddId>>,
) -> Result<(Vec<SymbolicAnyNatMatch>, BddId), BddLimitError> {
    if flows.is_false() || ctx.config.nat_rules().is_empty() {
        return Ok((Vec::new(), flows));
    }

    let bounds = symbolic_nat_flow_bounds(arena, flows, ctx.direction);
    let mut remaining = flows;
    let mut partitions = Vec::new();

    for (rule_idx, rule) in ctx.config.nat_rules().iter().enumerate() {
        if remaining.is_false() {
            break;
        }
        if ctx.direction == NatDirection::Destination
            && rule.direction == NatDirection::Source
            && rule.reversible
            && reversible_rule_in_scope(ctx.config, rule, ctx.vrf, ctx.iface)
            && bounds.may_have_v4
        {
            apply_reversible_inbound_dnat_v4(
                arena,
                ctx.config,
                rule,
                ctx.iface,
                &mut remaining,
                &mut |m| partitions.push(SymbolicAnyNatMatch::V4(m)),
            )?;
            continue;
        }
        if !rule_in_scope(ctx.config, rule, ctx.vrf, ctx.iface, ctx.direction) {
            continue;
        }
        let Some(target_prefix) = resolve_nat_target_ip_prefix(ctx.config, rule) else {
            continue;
        };
        if include_v6
            && bounds.may_have_v6
            && rule.is_nat64()
            && let Some(nat64_match) =
                try_apply_nat64_rule(arena, rule, target_prefix, &mut remaining)?
        {
            partitions.push(SymbolicAnyNatMatch::Nat64(nat64_match));
            continue;
        }
        match target_prefix {
            IrIpPrefix::V4(v4_target) if bounds.may_have_v4 => {
                if let Some((matched, transformed, rewrite_prefix_len)) = try_apply_nat_rule::<Ipv4>(
                    arena,
                    ctx,
                    rule_idx,
                    rule,
                    v4_target,
                    bounds.flow_dst_v4,
                    &mut remaining,
                    nat_cache.as_deref_mut(),
                )? {
                    partitions.push(SymbolicAnyNatMatch::V4(SymbolicNatMatch {
                        matched,
                        transformed,
                        direction: ctx.direction,
                        target_prefix: v4_target,
                        rewrite_prefix_len,
                    }));
                }
            }
            IrIpPrefix::V6(v6_target) if include_v6 && bounds.may_have_v6 => {
                if let Some((matched, transformed, rewrite_prefix_len)) = try_apply_nat_rule::<Ipv6>(
                    arena,
                    ctx,
                    rule_idx,
                    rule,
                    v6_target,
                    bounds.flow_dst_v6,
                    &mut remaining,
                    nat_cache.as_deref_mut(),
                )? {
                    partitions.push(SymbolicAnyNatMatch::V6(SymbolicNat66Match {
                        matched,
                        transformed,
                        direction: ctx.direction,
                        target_prefix: v6_target,
                        rewrite_prefix_len,
                    }));
                }
            }
            _ => {}
        }
    }

    Ok((partitions, remaining))
}

fn try_apply_nat64_rule(
    arena: &mut BddArena,
    rule: &NatRule,
    target_prefix: IrIpPrefix,
    remaining: &mut BddId,
) -> Result<Option<SymbolicNat64Match>, BddLimitError> {
    let (Some(IrIpPrefix::V6(v6_match)), IrIpPrefix::V4(v4_target)) =
        (rule.match_prefix, target_prefix)
    else {
        return Ok(None);
    };
    let Ok(hs_v6) = HsIpv6Prefix::new(v6_match.addr(), v6_match.prefix_len()) else {
        return Ok(None);
    };
    let mut match_bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, hs_v6)?;
    if let Some(proto) = rule.ip_protocol {
        let p_bdd = HeaderSpace::encode_ip_protocol(arena, proto)?;
        match_bdd = arena.and(match_bdd, p_bdd)?;
    }
    let matched = arena.and(*remaining, match_bdd)?;
    if matched.is_false() {
        return Ok(None);
    }
    let src_prefix_len = match rule.kind {
        NatKind::Static => v4_target.prefix_len(),
        NatKind::DynamicPool => 32,
    };
    let transformed = symbolic_rewrite_nat64(arena, matched, v6_match, v4_target, src_prefix_len)?;
    *remaining = arena.diff(*remaining, match_bdd)?;
    Ok(Some(SymbolicNat64Match {
        matched,
        transformed,
        nat64_prefix_v6: v6_match,
        target_src_v4: v4_target,
        src_prefix_len,
    }))
}

#[allow(clippy::too_many_arguments)]
fn try_apply_nat_rule<F: IpFamily>(
    arena: &mut BddArena,
    ctx: NatCtx<'_>,
    rule_idx: usize,
    rule: &NatRule,
    target: F::IrPrefix,
    flow_dst: Option<(F::Bits, u8)>,
    remaining: &mut BddId,
    nat_cache: Option<&mut FxHashMap<NatRuleCacheKey, BddId>>,
) -> Result<Option<(BddId, BddId, u8)>, BddLimitError> {
    if dst_prefix_disjoint::<F>(flow_dst, rule.match_prefix, ctx.direction) {
        return Ok(None);
    }
    let match_bdd = if let Some(cache) = nat_cache {
        get_or_compile_nat_match::<F>(arena, ctx, rule_idx, rule, cache)?
    } else {
        compile_nat_rule_match_family::<F>(arena, ctx.config, rule, ctx.iface)?
    };
    if match_bdd.is_false() {
        return Ok(None);
    }
    let matched = arena.and(*remaining, match_bdd)?;
    if matched.is_false() {
        return Ok(None);
    }
    let rewrite_prefix_len = match rule.kind {
        NatKind::Static => F::ir_prefix_len(target),
        NatKind::DynamicPool => F::BITS,
    };
    let transformed =
        symbolic_rewrite_family::<F>(arena, matched, ctx.direction, target, rewrite_prefix_len)?;
    *remaining = arena.diff(*remaining, match_bdd)?;
    Ok(Some((matched, transformed, rewrite_prefix_len)))
}

fn get_or_compile_nat_match<F: IpFamily>(
    arena: &mut BddArena,
    ctx: NatCtx<'_>,
    rule_idx: usize,
    rule: &NatRule,
    nat_cache: &mut FxHashMap<NatRuleCacheKey, BddId>,
) -> Result<BddId, BddLimitError> {
    if ctx.node.is_empty() {
        return compile_nat_rule_match_family::<F>(arena, ctx.config, rule, ctx.iface);
    }
    let rm_depends_on_iface = rule
        .match_route_map
        .as_deref()
        .and_then(|rm| ctx.config.policy.route_policies.get(rm))
        .is_some_and(|pol| {
            pol.statements
                .iter()
                .any(|s| !s.match_interfaces.is_empty())
        });
    let scoped_iface = rm_depends_on_iface
        .then(|| ctx.iface.map(str::to_owned))
        .flatten();
    let key = (ctx.node.to_string(), rule_idx, F::IS_V6, scoped_iface);
    if let Some(&cached) = nat_cache.get(&key) {
        return Ok(cached);
    }
    let compiled = compile_nat_rule_match_family::<F>(arena, ctx.config, rule, ctx.iface)?;
    nat_cache.insert(key, compiled);
    Ok(compiled)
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
    symbolic_rewrite_family::<Ipv4>(arena, flows, direction, target_prefix, rewrite_prefix_len)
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
    symbolic_preimage_family::<Ipv4>(
        arena,
        matched,
        post_bdd,
        direction,
        target_prefix,
        rewrite_prefix_len,
    )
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
    symbolic_rewrite_family::<Ipv6>(arena, flows, direction, target_prefix, rewrite_prefix_len)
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
    symbolic_preimage_family::<Ipv6>(
        arena,
        matched,
        post_bdd,
        direction,
        target_prefix,
        rewrite_prefix_len,
    )
}

/// Applies a forward symbolic `NAT64` (`IPv6 -> IPv4`, RFC 6052 / RFC 6146) rewrite to `flows`.
///
/// Restricts `flows` to IPv6 packets matching `nat64_prefix_v6`, quantifies the upper 96 IPv6
/// destination prefix bits and source IPv6 bits, shifts the embedded 32-bit IPv4 destination
/// suffix (`97..=128` -> `1..=32`), flips [`VAR_IP_VERSION`] (`true -> false`), translates
/// `ICMPv6` (`58`) to `ICMPv4` (`1`), and assigns `target_src_v4 / src_prefix_len` to `src_ip`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_rewrite_nat64(
    arena: &mut BddArena,
    flows: BddId,
    nat64_prefix_v6: IrIpv6Prefix,
    target_src_v4: IrIpv4Prefix,
    src_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if flows.is_false() {
        return Ok(BddId::FALSE);
    }
    let Ok(hs_v6) = HsIpv6Prefix::new(nat64_prefix_v6.addr(), nat64_prefix_v6.prefix_len()) else {
        return Ok(BddId::FALSE);
    };
    let dst6_bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, hs_v6)?;
    let matched = arena.and(flows, dst6_bdd)?;
    if matched.is_false() {
        return Ok(BddId::FALSE);
    }
    // Quantify VAR_IP_VERSION (0), upper 96 bits of dst_ip (1..97), and all 128 bits of src_ip.
    let body = arena.exists_range(matched, 0, VAR_DST_IP_BASE + 96)?;
    let body = arena.exists_range(body, VAR_SRC_IP_BASE, VAR_SRC_IP_BASE + 128)?;
    // Shift embedded 32-bit IPv4 suffix from 97..129 down to 1..33 (preserves BDD variable order).
    let mut shifted = shift_bdd_var_range(
        arena,
        body,
        VAR_DST_IP_BASE + 96,
        VAR_DST_IP_BASE + 128,
        -96,
    )?;
    shifted = translate_icmp_bdd_v6_to_v4(arena, shifted)?;
    let src4_bdd =
        encode_field_prefix::<Ipv4>(arena, NatDirection::Source, target_src_v4, src_prefix_len)?;
    arena.and(shifted, src4_bdd)
}

/// Computes the exact pre-`NAT64` IPv6 header-space BDD of flows in `matched` whose
/// `NAT64`-translated IPv4 image belongs to `post_bdd`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_preimage_nat64(
    arena: &mut BddArena,
    matched: BddId,
    post_bdd: BddId,
    nat64_prefix_v6: IrIpv6Prefix,
    target_src_v4: IrIpv4Prefix,
    src_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if matched.is_false() || post_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let Ok(hs_v6) = HsIpv6Prefix::new(nat64_prefix_v6.addr(), nat64_prefix_v6.prefix_len()) else {
        return Ok(BddId::FALSE);
    };
    let src4_bdd =
        encode_field_prefix::<Ipv4>(arena, NatDirection::Source, target_src_v4, src_prefix_len)?;
    let restricted = arena.and(post_bdd, src4_bdd)?;
    if restricted.is_false() {
        return Ok(BddId::FALSE);
    }
    let lifted = arena.exists_var(restricted, VAR_IP_VERSION)?;
    let lifted = arena.exists_range(lifted, VAR_DST_IP_BASE + 32, VAR_DST_IP_BASE + 128)?;
    let lifted = arena.exists_range(lifted, VAR_SRC_IP_BASE, VAR_SRC_IP_BASE + 128)?;
    // Shift 32-bit IPv4 dst_ip (1..33) up to embedded IPv6 suffix (97..129).
    let mut shifted =
        shift_bdd_var_range(arena, lifted, VAR_DST_IP_BASE, VAR_DST_IP_BASE + 32, 96)?;
    shifted = translate_icmp_bdd_v4_to_v6(arena, shifted)?;
    let dst6_bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, hs_v6)?;
    let pre = arena.and(shifted, dst6_bdd)?;
    arena.and(matched, pre)
}

/// Applies a forward symbolic `NAT46` (`IPv4 -> IPv6`) rewrite to `flows`, embedding the 32-bit
/// IPv4 destination address into the low 32 bits of `nat64_prefix_v6`, flipping [`VAR_IP_VERSION`]
/// (`false -> true`), translating `ICMPv4` (`1`) to `ICMPv6` (`58`), and assigning
/// `target_src_v6 / src_prefix_len` to `src_ip`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_rewrite_nat46(
    arena: &mut BddArena,
    flows: BddId,
    nat64_prefix_v6: IrIpv6Prefix,
    target_src_v6: IrIpv6Prefix,
    src_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if flows.is_false() {
        return Ok(BddId::FALSE);
    }
    let Ok(hs_v6) = HsIpv6Prefix::new(nat64_prefix_v6.addr(), nat64_prefix_v6.prefix_len()) else {
        return Ok(BddId::FALSE);
    };
    let v4_flows = ensure_family_flows::<Ipv4>(arena, flows)?;
    if v4_flows.is_false() {
        return Ok(BddId::FALSE);
    }
    let body = arena.exists_var(v4_flows, VAR_IP_VERSION)?;
    let body = arena.exists_range(body, VAR_DST_IP_BASE + 32, VAR_DST_IP_BASE + 128)?;
    let body = arena.exists_range(body, VAR_SRC_IP_BASE, VAR_SRC_IP_BASE + 128)?;
    let mut shifted = shift_bdd_var_range(arena, body, VAR_DST_IP_BASE, VAR_DST_IP_BASE + 32, 96)?;
    shifted = translate_icmp_bdd_v4_to_v6(arena, shifted)?;
    let dst6_bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, hs_v6)?;
    let src6_bdd =
        encode_field_prefix::<Ipv6>(arena, NatDirection::Source, target_src_v6, src_prefix_len)?;
    let targets = arena.and(dst6_bdd, src6_bdd)?;
    arena.and(shifted, targets)
}

/// Computes the exact pre-`NAT46` IPv4 header-space BDD of flows in `matched` whose
/// `NAT46`-translated IPv6 image belongs to `post_bdd`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_preimage_nat46(
    arena: &mut BddArena,
    matched: BddId,
    post_bdd: BddId,
    nat64_prefix_v6: IrIpv6Prefix,
    target_src_v6: IrIpv6Prefix,
    src_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if matched.is_false() || post_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let Ok(hs_v6) = HsIpv6Prefix::new(nat64_prefix_v6.addr(), nat64_prefix_v6.prefix_len()) else {
        return Ok(BddId::FALSE);
    };
    let dst6_bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, hs_v6)?;
    let src6_bdd =
        encode_field_prefix::<Ipv6>(arena, NatDirection::Source, target_src_v6, src_prefix_len)?;
    let targets = arena.and(dst6_bdd, src6_bdd)?;
    let restricted = arena.and(post_bdd, targets)?;
    if restricted.is_false() {
        return Ok(BddId::FALSE);
    }
    let lifted = arena.exists_range(restricted, 0, VAR_DST_IP_BASE + 96)?;
    let lifted = arena.exists_range(lifted, VAR_SRC_IP_BASE, VAR_SRC_IP_BASE + 128)?;
    let mut shifted = shift_bdd_var_range(
        arena,
        lifted,
        VAR_DST_IP_BASE + 96,
        VAR_DST_IP_BASE + 128,
        -96,
    )?;
    shifted = translate_icmp_bdd_v6_to_v4(arena, shifted)?;
    let v4_only = HeaderSpace::encode_ipv4_only(arena)?;
    let pre = arena.and(shifted, v4_only)?;
    arena.and(matched, pre)
}

/// Applies symbolic DSCP remarking (`dscp := new_dscp`) in a single fused BDD pass
/// via [`BddArena::replace_contiguous_prefix`] on [`VAR_DSCP_BASE`].
///
/// Returns [`BddId::FALSE`] if `new_dscp > 63` or `flows` is empty.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_remark_dscp(
    arena: &mut BddArena,
    flows: BddId,
    new_dscp: u8,
) -> Result<BddId, BddLimitError> {
    if flows.is_false() || new_dscp > 63 {
        return Ok(BddId::FALSE);
    }
    arena.replace_contiguous_prefix(flows, VAR_DSCP_BASE, 6, u128::from(new_dscp), 6)
}

/// Computes the exact pre-remarking header-space BDD of flows in `matched` whose
/// DSCP-remarked image (`dscp == new_dscp`) belongs to `post_bdd`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_preimage_dscp(
    arena: &mut BddArena,
    matched: BddId,
    post_bdd: BddId,
    new_dscp: u8,
) -> Result<BddId, BddLimitError> {
    if matched.is_false() || post_bdd.is_false() || new_dscp > 63 {
        return Ok(BddId::FALSE);
    }
    let dscp_bdd = HeaderSpace::encode_dscp(arena, new_dscp)?;
    let restricted = arena.and(post_bdd, dscp_bdd)?;
    if restricted.is_false() {
        return Ok(BddId::FALSE);
    }
    let lifted = arena.exists(restricted, &HeaderSpace::dscp_vars())?;
    arena.and(matched, lifted)
}

fn shift_bdd_var_range(
    arena: &mut BddArena,
    id: BddId,
    start_var: BddVar,
    end_var: BddVar,
    delta: i32,
) -> Result<BddId, BddLimitError> {
    fn rec(
        arena: &mut BddArena,
        id: BddId,
        start_var: BddVar,
        end_var: BddVar,
        delta: i32,
        memo: &mut FxHashMap<BddId, BddId>,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() {
            return Ok(id);
        }
        if id.is_complemented() {
            return Ok(rec(arena, id.negate(), start_var, end_var, delta, memo)?.negate());
        }
        if let Some(&cached) = memo.get(&id) {
            return Ok(cached);
        }
        let Some((var, lo, hi)) = arena.node(id) else {
            return Ok(id);
        };
        if var >= end_var {
            return Ok(id);
        }
        let s_lo = rec(arena, lo, start_var, end_var, delta, memo)?;
        let s_hi = rec(arena, hi, start_var, end_var, delta, memo)?;
        let new_var = if var >= start_var {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let shifted = (i32::from(var) + delta) as u16;
            shifted
        } else {
            var
        };
        let v_bdd = arena.var(new_var)?;
        let res = arena.ite(v_bdd, s_hi, s_lo)?;
        memo.insert(id, res);
        Ok(res)
    }

    let mut memo = FxHashMap::default();
    rec(arena, id, start_var, end_var, delta, &mut memo)
}

fn translate_icmp_bdd_v6_to_v4(arena: &mut BddArena, flows: BddId) -> Result<BddId, BddLimitError> {
    let icmp6 = HeaderSpace::encode_ip_protocol(arena, 58)?;
    let icmp6_flows = arena.and(flows, icmp6)?;
    if icmp6_flows.is_false() {
        return Ok(flows);
    }
    let non_icmp6 = arena.diff(flows, icmp6)?;
    let as_icmp4 = arena.replace_contiguous_prefix(icmp6_flows, VAR_IP_PROTOCOL_BASE, 8, 1, 8)?;
    let t128 = HeaderSpace::encode_icmp_type(arena, 128)?;
    let t129 = HeaderSpace::encode_icmp_type(arena, 129)?;
    let echo_request = arena.and(as_icmp4, t128)?;
    let echo_reply = arena.and(as_icmp4, t129)?;
    let without_128 = arena.diff(as_icmp4, t128)?;
    let other_icmp = arena.diff(without_128, t129)?;
    let v4_request = arena.replace_contiguous_prefix(echo_request, VAR_ICMP_TYPE_BASE, 8, 8, 8)?;
    let v4_reply = arena.replace_contiguous_prefix(echo_reply, VAR_ICMP_TYPE_BASE, 8, 0, 8)?;
    let req_or_rep = arena.or(v4_request, v4_reply)?;
    let translated = arena.or(req_or_rep, other_icmp)?;
    arena.or(non_icmp6, translated)
}

fn translate_icmp_bdd_v4_to_v6(arena: &mut BddArena, flows: BddId) -> Result<BddId, BddLimitError> {
    let icmp4 = HeaderSpace::encode_ip_protocol(arena, 1)?;
    let icmp4_flows = arena.and(flows, icmp4)?;
    if icmp4_flows.is_false() {
        return Ok(flows);
    }
    let non_icmp4 = arena.diff(flows, icmp4)?;
    let as_icmp6 = arena.replace_contiguous_prefix(icmp4_flows, VAR_IP_PROTOCOL_BASE, 8, 58, 8)?;
    let t8 = HeaderSpace::encode_icmp_type(arena, 8)?;
    let t0 = HeaderSpace::encode_icmp_type(arena, 0)?;
    let echo_request = arena.and(as_icmp6, t8)?;
    let echo_reply = arena.and(as_icmp6, t0)?;
    let without_8 = arena.diff(as_icmp6, t8)?;
    let other_icmp = arena.diff(without_8, t0)?;
    let v6_request =
        arena.replace_contiguous_prefix(echo_request, VAR_ICMP_TYPE_BASE, 8, 128, 8)?;
    let v6_reply = arena.replace_contiguous_prefix(echo_reply, VAR_ICMP_TYPE_BASE, 8, 129, 8)?;
    let req_or_rep = arena.or(v6_request, v6_reply)?;
    let translated = arena.or(req_or_rep, other_icmp)?;
    arena.or(non_icmp4, translated)
}

#[inline]
fn ensure_family_flows<F: IpFamily>(
    arena: &mut BddArena,
    flows: BddId,
) -> Result<BddId, BddLimitError> {
    if let Some((var, low, high)) = arena.node(flows)
        && var == VAR_IP_VERSION
    {
        if F::IS_V6 && low.is_false() {
            return Ok(flows);
        }
        if !F::IS_V6 && high.is_false() {
            return Ok(flows);
        }
    }
    let family_bdd = F::encode_family_bdd(arena)?;
    arena.and(flows, family_bdd)
}

#[inline]
fn symbolic_rewrite_family<F: IpFamily>(
    arena: &mut BddArena,
    flows: BddId,
    direction: NatDirection,
    target_prefix: F::IrPrefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if flows.is_false() {
        return Ok(BddId::FALSE);
    }
    let family_flows = ensure_family_flows::<F>(arena, flows)?;
    if family_flows.is_false() {
        return Ok(BddId::FALSE);
    }
    let base = match direction {
        NatDirection::Source => VAR_SRC_IP_BASE,
        NatDirection::Destination => VAR_DST_IP_BASE,
    };
    let clamped_len = rewrite_prefix_len.min(F::BITS);
    let fixed_bits = F::prefix_bounds_u128(
        F::addr_to_bits(F::ir_prefix_addr(target_prefix)),
        clamped_len,
    )
    .0;
    arena.replace_contiguous_prefix(family_flows, base, F::BITS, fixed_bits, clamped_len)
}

#[inline]
fn symbolic_preimage_family<F: IpFamily>(
    arena: &mut BddArena,
    matched: BddId,
    post_bdd: BddId,
    direction: NatDirection,
    target_prefix: F::IrPrefix,
    rewrite_prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    if matched.is_false() || post_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let base = match direction {
        NatDirection::Source => VAR_SRC_IP_BASE,
        NatDirection::Destination => VAR_DST_IP_BASE,
    };
    let len = u16::from(rewrite_prefix_len.min(F::BITS));
    let target_bdd = encode_field_prefix::<F>(arena, direction, target_prefix, rewrite_prefix_len)?;
    let restricted = arena.and(post_bdd, target_bdd)?;
    let lifted = arena.exists_range(restricted, base, base + len)?;
    arena.and(matched, lifted)
}

#[inline]
fn encode_field_prefix<F: IpFamily>(
    arena: &mut BddArena,
    direction: NatDirection,
    target_prefix: F::IrPrefix,
    prefix_len: u8,
) -> Result<BddId, BddLimitError> {
    let Ok(hs_pfx) = F::prefix_new(F::ir_prefix_addr(target_prefix), prefix_len.min(F::BITS))
    else {
        return Ok(BddId::FALSE);
    };
    match direction {
        NatDirection::Source => F::encode_src_prefix_bdd(arena, hs_pfx),
        NatDirection::Destination => F::encode_dst_prefix_bdd(arena, hs_pfx),
    }
}

pub fn acl_permits_flow(config: &NeutralConfig, acl_name: &str, flow: Flow) -> bool {
    acl_permits_flow_with_meta(
        config,
        acl_name,
        flow,
        crate::linux_tc::PacketMeta::default(),
    )
}

pub fn acl_permits_flow_with_meta(
    config: &NeutralConfig,
    acl_name: &str,
    flow: Flow,
    meta: crate::linux_tc::PacketMeta,
) -> bool {
    if flow.dst_ip.is_ipv6() {
        config
            .ipv6_acls()
            .and_then(|m| m.get(acl_name))
            .is_some_and(|acl6| {
                let expanded = expand_ipv6_object_groups_cow(config, acl6);
                test_ipv6_filter_with_meta(&expanded, flow, meta).action == AclAction::Permit
            })
    } else {
        config
            .ipv4_acls()
            .and_then(|m| m.get(acl_name))
            .is_some_and(|acl| {
                let expanded = expand_object_groups_cow(config, acl);
                test_filter_with_meta(&expanded, flow, meta).action == AclAction::Permit
            })
    }
}

/// Compiles a named ACL on `config` into its permit BDD.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_named_acl_permit_bdd(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl_name: &str,
    is_v6: bool,
) -> Result<Option<BddId>, BddLimitError> {
    if is_v6 {
        let Some(acl6) = config.ipv6_acls().and_then(|m| m.get(acl_name)) else {
            return Ok(None);
        };
        let expanded = expand_ipv6_object_groups_cow(config, acl6);
        Ok(Some(compile_ipv6_acl_to_bdds(arena, &expanded)?.permit_bdd))
    } else {
        let Some(acl) = config.ipv4_acls().and_then(|m| m.get(acl_name)) else {
            return Ok(None);
        };
        Ok(Some(
            compile_acl_to_bdds_with_config(arena, config, acl)?.permit_bdd,
        ))
    }
}

fn nat_iface_or_zone_matches(
    config: &NeutralConfig,
    rule_iface: &str,
    iface: Option<&str>,
) -> bool {
    let Some(ifn) = iface else {
        return false;
    };
    if ifn == rule_iface {
        return true;
    }
    config
        .security_zones()
        .and_then(|m| m.get(rule_iface))
        .is_some_and(|z| z.interfaces.contains(ifn))
}

fn rule_in_scope(
    config: &NeutralConfig,
    rule: &NatRule,
    vrf: &str,
    iface: Option<&str>,
    direction: NatDirection,
) -> bool {
    rule.direction == direction && reversible_rule_in_scope(config, rule, vrf, iface)
}

fn reversible_rule_in_scope(
    config: &NeutralConfig,
    rule: &NatRule,
    vrf: &str,
    iface: Option<&str>,
) -> bool {
    rule.vrf.as_deref().is_none_or(|rv| rv == vrf)
        && rule
            .interface
            .as_deref()
            .is_none_or(|ri| nat_iface_or_zone_matches(config, ri, iface))
}

fn nat_rule_matches_concrete(
    config: &NeutralConfig,
    rule: &NatRule,
    iface: Option<&str>,
    flow: Flow,
) -> bool {
    if rule.match_acl.is_none() && rule.match_prefix.is_none() && rule.match_route_map.is_none() {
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
        if !crate::firewall::ip_prefix_contains(prefix, ip) {
            return false;
        }
    }
    if let Some(acl_name) = &rule.match_acl
        && !acl_permits_flow(config, acl_name, flow)
    {
        return false;
    }
    if let Some(rm_name) = &rule.match_route_map
        && !nat_route_map_matches_concrete(config, rm_name, iface, flow)
    {
        return false;
    }
    true
}

fn prefix_list_permits_ip(pl: &PrefixList, ip: IpAddr) -> bool {
    for entry in &pl.entries {
        if crate::firewall::ip_prefix_contains(entry.prefix, ip) {
            return entry.action == AclAction::Permit;
        }
    }
    false
}

pub fn any_prefix_list_permits_ip(config: &NeutralConfig, names: &[String], ip: IpAddr) -> bool {
    names.iter().any(|pl_name| {
        config
            .policy
            .prefix_lists
            .get(pl_name)
            .is_some_and(|pl| prefix_list_permits_ip(pl, ip))
    })
}

fn stmt_iface_matches(stmt: &hier_config_ir::RoutePolicyStatement, iface: Option<&str>) -> bool {
    stmt.match_interfaces.is_empty()
        || stmt
            .match_interfaces
            .iter()
            .any(|mi| iface == Some(mi.as_str()))
}

fn nat_route_map_matches_concrete(
    config: &NeutralConfig,
    rm_name: &str,
    iface: Option<&str>,
    flow: Flow,
) -> bool {
    let Some(rm) = config.policy.route_policies.get(rm_name) else {
        return false;
    };
    for stmt in &rm.statements {
        if !stmt_iface_matches(stmt, iface) {
            continue;
        }
        if !stmt.match_acls.is_empty()
            && !stmt
                .match_acls
                .iter()
                .any(|acl_name| acl_permits_flow(config, acl_name, flow))
        {
            continue;
        }
        if !stmt.match_prefix_lists.is_empty()
            && !any_prefix_list_permits_ip(config, &stmt.match_prefix_lists, flow.src_ip)
        {
            continue;
        }
        if !stmt.match_not_prefix_lists.is_empty()
            && any_prefix_list_permits_ip(config, &stmt.match_not_prefix_lists, flow.src_ip)
        {
            continue;
        }
        return stmt.action == RoutePolicyAction::Permit;
    }
    false
}

fn accumulate_first_match(
    arena: &mut BddArena,
    matched: &mut BddId,
    permit: &mut BddId,
    item_bdd: BddId,
    is_permit: bool,
) -> Result<(), BddLimitError> {
    let eff = arena.diff(item_bdd, *matched)?;
    if is_permit {
        *permit = arena.or(*permit, eff)?;
    }
    *matched = arena.or(*matched, item_bdd)?;
    Ok(())
}

/// Compiles an IR prefix list into a source or destination IP BDD.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_prefix_list_ip_bdd(
    arena: &mut BddArena,
    pl: &PrefixList,
    is_src: bool,
    is_v6: bool,
) -> Result<BddId, BddLimitError> {
    let mut matched = BddId::FALSE;
    let mut permit = BddId::FALSE;
    for entry in &pl.entries {
        if matches!(entry.prefix, IrIpPrefix::V6(_)) != is_v6 {
            continue;
        }
        let entry_bdd = crate::firewall::encode_ir_prefix(arena, entry.prefix, is_src)?;
        accumulate_first_match(
            arena,
            &mut matched,
            &mut permit,
            entry_bdd,
            entry.action == AclAction::Permit,
        )?;
    }
    Ok(permit)
}

fn compile_nat_route_map_bdd(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rm_name: &str,
    iface: Option<&str>,
    is_v6: bool,
) -> Result<BddId, BddLimitError> {
    let Some(rm) = config.policy.route_policies.get(rm_name) else {
        return Ok(BddId::FALSE);
    };
    let family_bdd = if is_v6 {
        HeaderSpace::encode_ipv6_only(arena)?
    } else {
        HeaderSpace::encode_ipv4_only(arena)?
    };
    let mut matched = BddId::FALSE;
    let mut permit = BddId::FALSE;
    for stmt in &rm.statements {
        if !stmt_iface_matches(stmt, iface) {
            continue;
        }
        let mut stmt_bdd = family_bdd;
        if !stmt.match_acls.is_empty() {
            let mut acl_disj = BddId::FALSE;
            for acl_name in &stmt.match_acls {
                if let Some(permit_bdd) =
                    compile_named_acl_permit_bdd(arena, config, acl_name, is_v6)?
                {
                    acl_disj = arena.or(acl_disj, permit_bdd)?;
                }
            }
            stmt_bdd = arena.and(stmt_bdd, acl_disj)?;
        }
        for (lists, negate) in [
            (&stmt.match_prefix_lists, false),
            (&stmt.match_not_prefix_lists, true),
        ] {
            if lists.is_empty() {
                continue;
            }
            let mut pl_disj = BddId::FALSE;
            for pl_name in lists {
                if let Some(pl) = config.policy.prefix_lists.get(pl_name) {
                    let bdd = compile_prefix_list_ip_bdd(arena, pl, true, is_v6)?;
                    pl_disj = arena.or(pl_disj, bdd)?;
                }
            }
            stmt_bdd = if negate {
                arena.diff(stmt_bdd, pl_disj)?
            } else {
                arena.and(stmt_bdd, pl_disj)?
            };
        }
        accumulate_first_match(
            arena,
            &mut matched,
            &mut permit,
            stmt_bdd,
            stmt.action == RoutePolicyAction::Permit,
        )?;
    }
    Ok(permit)
}

fn resolve_nat_pool_v4_bounds(
    config: &NeutralConfig,
    rule: &NatRule,
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if let Some(pool_name) = &rule.pool_name
        && let Some(pool) = config.nat_pools().and_then(|m| m.get(pool_name))
    {
        return Some((pool.start_ip, pool.end_ip));
    }
    if let Some(IrIpPrefix::V4(pfx)) = rule.translated_prefix {
        let start = pfx.network();
        let end = Ipv4Addr::from_bits(start.to_bits() | !pfx.mask_bits());
        return Some((start, end));
    }
    if let Some(iface_name) = &rule.interface
        && let Some(iface) = config.interfaces.get(iface_name)
        && let Some(first_addr) = iface.ipv4_addresses().first()
    {
        let ip = first_addr.addr();
        return Some((ip, ip));
    }
    None
}

fn collect_rule_inside_v4_prefixes(config: &NeutralConfig, rule: &NatRule) -> Vec<IrIpv4Prefix> {
    let mut out = Vec::new();
    let mut push_unique = |p: IrIpv4Prefix| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(IrIpPrefix::V4(p4)) = rule.match_prefix {
        push_unique(p4);
    }
    let collect_from_acl = |acl_name: &str, push: &mut dyn FnMut(IrIpv4Prefix)| {
        if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(acl_name)) {
            let expanded = expand_object_groups_cow(config, acl);
            for line in &expanded.lines {
                if line.action == AclAction::Permit
                    && let Some(src) = line.src_prefix
                {
                    push(src);
                }
            }
        }
    };
    if let Some(acl_name) = &rule.match_acl {
        collect_from_acl(acl_name, &mut push_unique);
    }
    if let Some(rm_name) = &rule.match_route_map
        && let Some(rm) = config.policy.route_policies.get(rm_name)
    {
        for stmt in &rm.statements {
            if stmt.action != RoutePolicyAction::Permit {
                continue;
            }
            for acl_name in &stmt.match_acls {
                collect_from_acl(acl_name, &mut push_unique);
            }
            for pl_name in &stmt.match_prefix_lists {
                if let Some(pl) = config.policy.prefix_lists.get(pl_name) {
                    for entry in &pl.entries {
                        if entry.action == AclAction::Permit
                            && let IrIpPrefix::V4(p4) = entry.prefix
                        {
                            push_unique(p4);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Evaluates inbound reverse DNAT for an `ip nat inside source ... reversible` rule (#7137).
fn apply_reversible_inbound_dnat_concrete(
    config: &NeutralConfig,
    rule: &NatRule,
    iface: Option<&str>,
    flow: Flow,
) -> Option<NatTransformResult> {
    let IpAddr::V4(dst_v4) = flow.dst_ip else {
        return None;
    };
    let (pool_start, pool_end) = resolve_nat_pool_v4_bounds(config, rule)?;
    if dst_v4 < pool_start || dst_v4 > pool_end {
        return None;
    }
    let offset = dst_v4.to_bits() - pool_start.to_bits();
    for inside_pfx in collect_rule_inside_v4_prefixes(config, rule) {
        let cand_ip = if inside_pfx.prefix_len() >= 32 {
            if offset != 0 {
                continue;
            }
            inside_pfx.addr()
        } else {
            let base = inside_pfx.network().to_bits();
            let Some(mapped) = base.checked_add(offset) else {
                continue;
            };
            let ip = Ipv4Addr::from_bits(mapped);
            if !inside_pfx.contains(ip) {
                continue;
            }
            ip
        };
        let rev_flow = crate::firewall::build_return_flow(Flow {
            src_ip: flow.src_ip,
            dst_ip: IpAddr::V4(cand_ip),
            ..flow
        });
        if nat_rule_matches_concrete(config, rule, iface, rev_flow) {
            let translated_ip = IpAddr::V4(cand_ip);
            let rewritten = crate::trace_types::rewrite_flow_nat_dir(
                flow,
                NatDirection::Destination,
                translated_ip,
                rule.match_port,
            );
            return Some(NatTransformResult {
                rule_name: rule.name.clone(),
                direction: NatDirection::Destination,
                original_ip: flow.dst_ip,
                translated_ip,
                flow: rewritten,
            });
        }
    }
    None
}

fn encode_dst_ipv4_range_bdd(
    arena: &mut BddArena,
    start: Ipv4Addr,
    end: Ipv4Addr,
) -> Result<BddId, BddLimitError> {
    let s = start.to_bits();
    let e = end.to_bits();
    if s > e {
        return Ok(BddId::FALSE);
    }
    let mut union = BddId::FALSE;
    let mut cur = s;
    while cur <= e {
        let tz = cur.trailing_zeros().min(32);
        let mut plen = 32 - u8::try_from(tz).unwrap_or(32);
        while plen < 32 {
            let block_size = 1u64 << (32 - plen);
            if u64::from(cur) + block_size - 1 <= u64::from(e) {
                break;
            }
            plen += 1;
        }
        if let Ok(hs) = HsIpv4Prefix::new(Ipv4Addr::from_bits(cur), plen) {
            let bdd = HeaderSpace::encode_dst_ipv4_prefix(arena, hs)?;
            union = arena.or(union, bdd)?;
        }
        let step = 1u64 << (32 - plen);
        let next = u64::from(cur) + step;
        if next > u64::from(u32::MAX) {
            break;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            cur = next as u32;
        }
    }
    Ok(union)
}

fn encode_reversed_acl_bdd(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &IpAccessList,
    candidate_inside: IrIpv4Prefix,
) -> Result<BddId, BddLimitError> {
    let expanded = expand_object_groups_cow(config, acl);
    let mut matched = BddId::FALSE;
    let mut permit = BddId::FALSE;
    for line in &expanded.lines {
        if let Some(lp) = line.src_prefix {
            let common = lp.prefix_len().min(candidate_inside.prefix_len());
            if common > 0 {
                let mask = u32::MAX << (32 - common);
                if (lp.network().to_bits() & mask) != (candidate_inside.network().to_bits() & mask)
                {
                    continue;
                }
            }
        }
        let mut rev_line = AclLine::new(line.action);
        rev_line.protocol = line.protocol;
        rev_line.src_prefix = line.dst_prefix;
        rev_line.dst_prefix = None;
        rev_line.src_ports.clone_from(&line.dst_ports);
        rev_line.dst_ports.clone_from(&line.src_ports);
        rev_line.dscps.clone_from(&line.dscps);
        let line_bdd = crate::acl::encode_ipv4_acl_line(arena, &rev_line)?;
        accumulate_first_match(
            arena,
            &mut matched,
            &mut permit,
            line_bdd,
            line.action == AclAction::Permit,
        )?;
    }
    Ok(permit)
}

fn apply_reversible_inbound_dnat_v4(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rule: &NatRule,
    iface: Option<&str>,
    remaining: &mut BddId,
    push: &mut impl FnMut(SymbolicNatMatch),
) -> Result<(), BddLimitError> {
    for (rev_match_bdd, inside_target, rewrite_prefix_len) in
        compile_reversible_inbound_dnat_partitions(arena, config, rule, iface)?
    {
        let matched = arena.and(*remaining, rev_match_bdd)?;
        if matched.is_false() {
            continue;
        }
        let transformed = symbolic_rewrite_ipv4(
            arena,
            matched,
            NatDirection::Destination,
            inside_target,
            rewrite_prefix_len,
        )?;
        *remaining = arena.diff(*remaining, rev_match_bdd)?;
        push(SymbolicNatMatch {
            matched,
            transformed,
            direction: NatDirection::Destination,
            target_prefix: inside_target,
            rewrite_prefix_len,
        });
        if remaining.is_false() {
            break;
        }
    }
    Ok(())
}

fn encode_reversible_route_map_bdd(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rm: &hier_config_ir::RoutePolicy,
    cand_pfx: IrIpv4Prefix,
    iface: Option<&str>,
) -> Result<BddId, BddLimitError> {
    let mut rm_matched = BddId::FALSE;
    let mut rm_permit = BddId::FALSE;
    let cand_ip = IpAddr::V4(cand_pfx.addr());
    for stmt in &rm.statements {
        if !stmt_iface_matches(stmt, iface) {
            continue;
        }
        let mut stmt_bdd = HeaderSpace::encode_ipv4_only(arena)?;
        if !stmt.match_acls.is_empty() {
            let mut disj = BddId::FALSE;
            for acl_name in &stmt.match_acls {
                if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(acl_name)) {
                    let bdd = encode_reversed_acl_bdd(arena, config, acl, cand_pfx)?;
                    disj = arena.or(disj, bdd)?;
                }
            }
            stmt_bdd = arena.and(stmt_bdd, disj)?;
        }
        let pl_denied = (!stmt.match_prefix_lists.is_empty()
            && !any_prefix_list_permits_ip(config, &stmt.match_prefix_lists, cand_ip))
            || any_prefix_list_permits_ip(config, &stmt.match_not_prefix_lists, cand_ip);
        if pl_denied {
            stmt_bdd = BddId::FALSE;
        }
        accumulate_first_match(
            arena,
            &mut rm_matched,
            &mut rm_permit,
            stmt_bdd,
            stmt.action == RoutePolicyAction::Permit,
        )?;
    }
    Ok(rm_permit)
}

/// Compiles symbolic `(match_bdd, inside_target_prefix, rewrite_prefix_len)` partitions
/// for inbound reverse DNAT on an `ip nat inside source ... reversible` rule (#7137).
fn compile_reversible_inbound_dnat_partitions(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rule: &NatRule,
    iface: Option<&str>,
) -> Result<Vec<(BddId, IrIpv4Prefix, u8)>, BddLimitError> {
    let Some((pool_start, pool_end)) = resolve_nat_pool_v4_bounds(config, rule) else {
        return Ok(Vec::new());
    };
    let pool_dst_bdd = encode_dst_ipv4_range_bdd(arena, pool_start, pool_end)?;
    if pool_dst_bdd.is_false() {
        return Ok(Vec::new());
    }
    let candidates = collect_rule_inside_v4_prefixes(config, rule);
    let mut out = Vec::new();
    for cand_pfx in candidates {
        let mut peer_bdd = HeaderSpace::encode_ipv4_only(arena)?;
        if let Some(proto) = rule.ip_protocol {
            let p = HeaderSpace::encode_ip_protocol(arena, proto)?;
            peer_bdd = arena.and(peer_bdd, p)?;
        }
        if let Some(acl_name) = &rule.match_acl {
            let Some(acl) = config.ipv4_acls().and_then(|m| m.get(acl_name)) else {
                continue;
            };
            let rev_acl = encode_reversed_acl_bdd(arena, config, acl, cand_pfx)?;
            peer_bdd = arena.and(peer_bdd, rev_acl)?;
        }
        if let Some(rm_name) = &rule.match_route_map {
            let Some(rm) = config.policy.route_policies.get(rm_name) else {
                continue;
            };
            let rm_permit = encode_reversible_route_map_bdd(arena, config, rm, cand_pfx, iface)?;
            peer_bdd = arena.and(peer_bdd, rm_permit)?;
        }
        let match_bdd = arena.and(pool_dst_bdd, peer_bdd)?;
        if !match_bdd.is_false() {
            let rewrite_len = if pool_start == pool_end {
                32
            } else {
                cand_pfx.prefix_len()
            };
            let inside_target = if rewrite_len == 32 {
                IrIpv4Prefix::new(cand_pfx.addr(), 32).unwrap_or(cand_pfx)
            } else {
                cand_pfx
            };
            out.push((match_bdd, inside_target, rewrite_len));
        }
    }
    Ok(out)
}

fn compile_nat_rule_match_family<F: IpFamily>(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rule: &NatRule,
    iface: Option<&str>,
) -> Result<BddId, BddLimitError> {
    if rule.match_acl.is_none() && rule.match_prefix.is_none() && rule.match_route_map.is_none() {
        return Ok(BddId::FALSE);
    }
    let mut acc = F::encode_family_bdd(arena)?;
    if let Some(prefix) = rule.match_prefix {
        let Some(pfx) = F::unwrap_ir_ip_prefix(prefix) else {
            return Ok(BddId::FALSE);
        };
        let Ok(hs) = F::ir_prefix_to_dp(pfx) else {
            return Ok(BddId::FALSE);
        };
        let p_bdd = match rule.direction {
            NatDirection::Source => F::encode_src_prefix_bdd(arena, hs)?,
            NatDirection::Destination => F::encode_dst_prefix_bdd(arena, hs)?,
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
        let Some(permit_bdd) = compile_named_acl_permit_bdd(arena, config, acl_name, F::IS_V6)?
        else {
            return Ok(BddId::FALSE);
        };
        acc = arena.and(acc, permit_bdd)?;
    }
    if let Some(rm_name) = &rule.match_route_map {
        let rm_bdd = compile_nat_route_map_bdd(arena, config, rm_name, iface, F::IS_V6)?;
        acc = arena.and(acc, rm_bdd)?;
    }
    Ok(acc)
}

fn resolve_nat_target_ip_prefix(config: &NeutralConfig, rule: &NatRule) -> Option<IrIpPrefix> {
    if let Some(prefix) = rule.translated_prefix {
        return Some(prefix);
    }
    if let Some(pool_name) = &rule.pool_name
        && let Some(pool) = config.nat_pools().and_then(|m| m.get(pool_name))
    {
        return IrIpv4Prefix::new(pool.start_ip, 32)
            .ok()
            .map(IrIpPrefix::V4);
    }
    if let Some(iface_name) = &rule.interface
        && let Some(iface) = config.interfaces.get(iface_name)
    {
        if let Some(first_addr) = iface.ipv4_addresses().first() {
            return IrIpv4Prefix::new(first_addr.addr(), 32)
                .ok()
                .map(IrIpPrefix::V4);
        }
        if let Some(first_v6) = iface.ipv6_addresses().first() {
            return IrIpv6Prefix::new(first_v6.addr(), 128)
                .ok()
                .map(IrIpPrefix::V6);
        }
    }
    None
}

fn translate_ip(orig: IpAddr, target: IrIpPrefix, kind: NatKind) -> IpAddr {
    match (orig, target) {
        (IpAddr::V4(v4), IrIpPrefix::V4(t4)) => IpAddr::V4(Ipv4::translate_addr(v4, t4, kind)),
        (IpAddr::V6(v6), IrIpPrefix::V6(t6)) => IpAddr::V6(Ipv6::translate_addr(v6, t6, kind)),
        // NAT64: IPv6 -> IPv4 (extract embedded low 32 bits for RFC 6052 prefix NAT, or static host).
        (IpAddr::V6(v6), IrIpPrefix::V4(t4)) => {
            if matches!(kind, NatKind::Static) && t4.prefix_len() < 32 {
                #[allow(clippy::cast_possible_truncation)]
                let low32 = v6.to_bits() as u32;
                IpAddr::V4(Ipv4::translate_addr(Ipv4Addr::from_bits(low32), t4, kind))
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
