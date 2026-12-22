//! Stateless IPv4 and IPv6 ACL concrete evaluator, BDD compiler, and shadowed-line detector.
//!
//! Provides:
//! - Concrete packet matching via [`test_filter`] (IPv4) and [`test_ipv6_filter`] (IPv6)
//! - Top-down BDD compilation via [`compile_acl_to_bdds`] and [`compile_ipv6_acl_to_bdds`]
//! - Shadowed / unreachable line detection via [`filter_line_reachability`] and
//!   [`ipv6_filter_line_reachability`]

use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::{FilterInterfaceMatch, InterfaceFilterContext};
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NeutralConfig, PortRange as IrPortRange,
    RuntimeResolutions, ServiceObjectEntry, SoaIpv4AclMatcher, TcpFlags as IrTcpFlags, TtlMatch,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{Flow, HeaderSpace, PacketMeta, PortRange as HsPortRange, TcpFlagsMatch};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};
use crate::object_groups::expand_object_groups_cow;

/// Result of evaluating a concrete [`Flow`] against an ACL (`testFilters`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FilterResult {
    /// Final ACL decision (`Permit` or `Deny`, including implicit deny at end of list).
    pub action: AclAction,
    /// Zero-based index of the first matching line, or `None` if the implicit deny matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line: Option<usize>,
    /// Optional name of the matching line (e.g. Junos term name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line_name: Option<String>,
}

/// Result of compiling an ACL into header-space BDDs over a [`BddArena`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledAcl {
    /// BDD representing all packets permitted by this ACL.
    pub permit_bdd: BddId,
    /// BDD representing all packets of this IP family denied by this ACL (explicit + implicit).
    pub deny_bdd: BddId,
    /// Raw match BDD for each line `i` independent of earlier lines.
    pub line_bdds: Vec<BddId>,
    /// Effective match BDD for each line `i` (`line_bdds[i] && !earlier_matched`).
    pub effective_line_bdds: Vec<BddId>,
}

/// Unreachable or shadowed ACL line detected by [`filter_line_reachability`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShadowedLine {
    /// Zero-based index of the unreachable line.
    pub line_index: usize,
    /// Optional line/term name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_name: Option<String>,
    /// Zero-based indices of earlier lines whose combined matches shadow this line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocking_lines: Vec<usize>,
    /// `true` if the line itself is unsatisfiable even without earlier lines.
    pub independently_unmatchable: bool,
}

impl FilterResult {
    const fn implicit_deny() -> Self {
        Self {
            action: AclAction::Deny,
            matched_line: None,
            matched_line_name: None,
        }
    }

    const fn from_match(action: AclAction, idx: usize, name: Option<String>) -> Self {
        Self {
            action,
            matched_line: Some(idx),
            matched_line_name: name,
        }
    }
}

/// Evaluates a concrete IPv4 [`Flow`] against an [`IpAccessList`].
///
/// Returns the first matching line's action and index, or an implicit [`AclAction::Deny`]
/// with `matched_line: None` if no line matches (or if `flow` is not IPv4).
pub fn test_filter(acl: &IpAccessList, flow: Flow) -> FilterResult {
    test_filter_with_meta(acl, flow, PacketMeta::default())
}

fn eval_filter_chunked<F: IpFamily, const N: usize>(
    lines: &[F::AclLine],
    flow: Flow,
    meta: PacketMeta,
    is_pure: impl Fn(&F::AclLine) -> bool,
    match_chunk: impl Fn(&[F::AclLine; N]) -> Option<usize>,
) -> FilterResult {
    let (chunks, remainder) = lines.as_chunks::<N>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let base = chunk_idx * N;
        if chunk.iter().all(&is_pure) {
            if let Some(hit) = match_chunk(chunk) {
                let idx = base + hit;
                let line = &lines[idx];
                return FilterResult::from_match(
                    F::line_action(line),
                    idx,
                    F::line_name(line).map(str::to_owned),
                );
            }
            continue;
        }
        for (offset, line) in chunk.iter().enumerate() {
            if line_matches::<F>(line, flow, meta) {
                return FilterResult::from_match(
                    F::line_action(line),
                    base + offset,
                    F::line_name(line).map(str::to_owned),
                );
            }
        }
    }
    let rem_base = chunks.len() * N;
    for (offset, line) in remainder.iter().enumerate() {
        if line_matches::<F>(line, flow, meta) {
            return FilterResult::from_match(
                F::line_action(line),
                rem_base + offset,
                F::line_name(line).map(str::to_owned),
            );
        }
    }
    FilterResult::implicit_deny()
}

fn is_pure_five_tuple<F: IpFamily>(line: &F::AclLine, has_iface_match: bool) -> bool {
    F::line_tcp_flags(line).is_none()
        && F::line_icmp_type(line).is_none()
        && F::line_icmp_code(line).is_none()
        && F::line_dscps(line).is_empty()
        && F::line_ttl(line).is_none()
        && !F::line_tracked(line)
        && !has_iface_match
        && F::line_src_ports(line).len() <= 1
        && F::line_dst_ports(line).len() <= 1
        && F::line_protocol(line).to_number() != Some(0)
}

/// Evaluates a concrete IPv4 [`Flow`] and [`PacketMeta`] (`dscp`, `ttl`, `tracked`)
/// against an [`IpAccessList`].
pub fn test_filter_with_meta(acl: &IpAccessList, flow: Flow, meta: PacketMeta) -> FilterResult {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return FilterResult::implicit_deny();
    };
    eval_filter_chunked::<Ipv4, 8>(
        &acl.lines,
        flow,
        meta,
        |line| is_pure_five_tuple::<Ipv4>(line, line.interface_match.is_some()),
        |chunk| match_ipv4_chunk_simd(chunk, src_ip, dst_ip, flow),
    )
}

/// Evaluates a concrete IPv4 [`Flow`] against a precompiled [`SoaIpv4AclMatcher`]
/// using 8-wide SIMD batch matching.
///
/// Returns an implicit [`AclAction::Deny`] with `matched_line: None` if no line
/// matches or if `flow` is not IPv4.
pub fn test_soa_filter(matcher: &SoaIpv4AclMatcher, flow: Flow) -> FilterResult {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return FilterResult::implicit_deny();
    };
    if let Some((idx, action)) = matcher.first_match(
        src_ip.to_bits(),
        dst_ip.to_bits(),
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
    ) {
        return FilterResult::from_match(
            action,
            idx,
            matcher.line_name(idx).map(ToOwned::to_owned),
        );
    }
    FilterResult::implicit_deny()
}

struct SimdChunk<B, const N: usize> {
    src_nets: [B; N],
    src_masks: [B; N],
    dst_nets: [B; N],
    dst_masks: [B; N],
    protos: [u8; N],
    src_port_lo: [u16; N],
    src_port_hi: [u16; N],
    dst_port_lo: [u16; N],
    dst_port_hi: [u16; N],
}

fn pack_simd_chunk<F: IpFamily, const N: usize>(chunk: &[F::AclLine; N]) -> SimdChunk<F::Bits, N> {
    let mut packed = SimdChunk {
        src_nets: [F::zero_bits(); N],
        src_masks: [F::zero_bits(); N],
        dst_nets: [F::zero_bits(); N],
        dst_masks: [F::zero_bits(); N],
        protos: [0u8; N],
        src_port_lo: [0u16; N],
        src_port_hi: [u16::MAX; N],
        dst_port_lo: [0u16; N],
        dst_port_hi: [u16::MAX; N],
    };
    for (i, line) in chunk.iter().enumerate() {
        if let Some(p) = F::line_src_prefix(line) {
            packed.src_nets[i] = F::addr_to_bits(F::ir_prefix_network(p));
            packed.src_masks[i] = F::mask_bits(F::max_bits(), F::ir_prefix_len(p));
        }
        if let Some(p) = F::line_dst_prefix(line) {
            packed.dst_nets[i] = F::addr_to_bits(F::ir_prefix_network(p));
            packed.dst_masks[i] = F::mask_bits(F::max_bits(), F::ir_prefix_len(p));
        }
        packed.protos[i] = F::line_protocol(line).to_number().unwrap_or(0);
        if let Some(r) = F::line_src_ports(line).first() {
            packed.src_port_lo[i] = r.start();
            packed.src_port_hi[i] = r.end();
        }
        if let Some(r) = F::line_dst_ports(line).first() {
            packed.dst_port_lo[i] = r.start();
            packed.dst_port_hi[i] = r.end();
        }
    }
    packed
}

fn match_ipv4_chunk_simd(
    chunk: &[AclLine; 8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    flow: Flow,
) -> Option<usize> {
    let p = pack_simd_chunk::<Ipv4, 8>(chunk);
    hier_config_simd::first_matching_ipv4_rule_simd(
        &p.src_nets,
        &p.src_masks,
        &p.dst_nets,
        &p.dst_masks,
        &p.protos,
        &p.src_port_lo,
        &p.src_port_hi,
        &p.dst_port_lo,
        &p.dst_port_hi,
        src_ip.to_bits(),
        dst_ip.to_bits(),
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
    )
}

/// Evaluates a concrete IPv4 [`Flow`] against an [`IpAccessList`], resolving any
/// network or service object-group references against `config` directly without
/// Cartesian expansion.
pub fn test_filter_with_config(
    config: &NeutralConfig,
    acl: &IpAccessList,
    flow: Flow,
) -> FilterResult {
    test_filter_full(Some(config), acl, flow, PacketMeta::default(), None, None)
}

/// Evaluates a concrete IPv4 [`Flow`] and [`PacketMeta`] against an [`IpAccessList`],
/// resolving object groups, `line.interface_match` (`config.interfaces[iface].filter_group`),
/// and optional `InterfaceFilterContext`.
pub fn test_filter_full(
    config: Option<&NeutralConfig>,
    acl: &IpAccessList,
    flow: Flow,
    meta: PacketMeta,
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
) -> FilterResult {
    test_filter_full_with_resolutions(config, None, acl, flow, meta, iface, ctx)
}

/// Evaluates a concrete IPv4 [`Flow`] and [`PacketMeta`] against an [`IpAccessList`],
/// resolving object groups (including FQDN entries via `resolutions`), `line.interface_match`,
/// and optional `InterfaceFilterContext` without Cartesian expansion.
#[allow(clippy::too_many_arguments)]
pub fn test_filter_full_with_resolutions(
    config: Option<&NeutralConfig>,
    resolutions: Option<&RuntimeResolutions>,
    acl: &IpAccessList,
    flow: Flow,
    meta: PacketMeta,
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
) -> FilterResult {
    eval_lines_with_interface::<Ipv4>(
        &acl.name,
        &acl.lines,
        flow,
        iface,
        ctx,
        |l| l.interface_match.as_ref(),
        |l| {
            config.map_or_else(
                || line_matches::<Ipv4>(l, flow, meta),
                |cfg| line_matches_with_config::<Ipv4>(cfg, resolutions, l, flow, meta),
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_lines_with_interface<F: IpFamily>(
    acl_name: &str,
    lines: &[F::AclLine],
    flow: Flow,
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
    iface_match_of: impl Fn(&F::AclLine) -> Option<&FilterInterfaceMatch>,
    mut matches_line: impl FnMut(&F::AclLine) -> bool,
) -> FilterResult {
    if F::flow_src(flow).is_none() || F::flow_dst(flow).is_none() {
        return FilterResult::implicit_deny();
    }
    for (idx, line) in lines.iter().enumerate() {
        if !line_interface_allowed(acl_name, idx, iface_match_of(line), iface, ctx) {
            continue;
        }
        if matches_line(line) {
            return FilterResult::from_match(
                F::line_action(line),
                idx,
                F::line_name(line).map(str::to_owned),
            );
        }
    }
    FilterResult::implicit_deny()
}

/// Evaluates a concrete IPv4 [`Flow`] against an [`IpAccessList`] applied to `iface`,
/// honoring Junos `from interface` and `from interface-group` match conditions in `ctx` (#6186).
pub fn test_filter_on_interface(
    acl: &IpAccessList,
    flow: Flow,
    iface: &str,
    ctx: &InterfaceFilterContext,
) -> FilterResult {
    test_filter_full(
        None,
        acl,
        flow,
        PacketMeta::default(),
        Some(iface),
        Some(ctx),
    )
}

/// Evaluates a concrete IPv6 [`Flow`] against an [`Ipv6AccessList`] applied to `iface`,
/// honoring Junos `from interface` and `from interface-group` match conditions in `ctx` (#6186).
pub fn test_ipv6_filter_on_interface(
    acl: &Ipv6AccessList,
    flow: Flow,
    iface: &str,
    ctx: &InterfaceFilterContext,
) -> FilterResult {
    test_ipv6_filter_full(
        None,
        acl,
        flow,
        PacketMeta::default(),
        Some(iface),
        Some(ctx),
    )
}

/// Evaluates a concrete IPv6 [`Flow`] and [`PacketMeta`] against an [`Ipv6AccessList`],
/// resolving object groups, `line.interface_match` (`config.interfaces[iface].filter_group`),
/// and optional `InterfaceFilterContext`.
pub fn test_ipv6_filter_full(
    config: Option<&NeutralConfig>,
    acl: &Ipv6AccessList,
    flow: Flow,
    meta: PacketMeta,
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
) -> FilterResult {
    test_ipv6_filter_full_with_resolutions(config, None, acl, flow, meta, iface, ctx)
}

/// Evaluates a concrete IPv6 [`Flow`] and [`PacketMeta`] against an [`Ipv6AccessList`],
/// resolving object groups (including FQDN entries via `resolutions`), `line.interface_match`,
/// and optional `InterfaceFilterContext` without Cartesian expansion.
#[allow(clippy::too_many_arguments)]
pub fn test_ipv6_filter_full_with_resolutions(
    config: Option<&NeutralConfig>,
    resolutions: Option<&RuntimeResolutions>,
    acl: &Ipv6AccessList,
    flow: Flow,
    meta: PacketMeta,
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
) -> FilterResult {
    eval_lines_with_interface::<Ipv6>(
        &acl.name,
        &acl.lines,
        flow,
        iface,
        ctx,
        |l| l.interface_match.as_ref(),
        |l| {
            config.map_or_else(
                || line_matches::<Ipv6>(l, flow, meta),
                |cfg| line_matches_with_config::<Ipv6>(cfg, resolutions, l, flow, meta),
            )
        },
    )
}

fn line_interface_allowed(
    acl_name: &str,
    line_idx: usize,
    line_im: Option<&FilterInterfaceMatch>,
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
) -> bool {
    let Some(if_name) = iface else {
        return true;
    };
    if let Some(c) = ctx
        && !c.line_matches_interface(acl_name, line_idx, if_name)
    {
        return false;
    }
    if let Some(im) = line_im {
        let extra_groups = ctx.and_then(|c| c.interface_groups.get(if_name));
        if !im.matches_with_filter_group(if_name, None, extra_groups) {
            return false;
        }
    }
    true
}

/// Compiles an IPv4 [`IpAccessList`] for a specific `iface`, honoring Junos `from interface`
/// and `from interface-group` match conditions in `ctx` (#6186).
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds_for_interface(
    arena: &mut BddArena,
    acl: &IpAccessList,
    iface: &str,
    ctx: &InterfaceFilterContext,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_to_bdds_with_config_for_interface(arena, None, acl, iface, Some(ctx))
}

fn compile_acl_bdds_with<'a, L>(
    arena: &mut BddArena,
    family_bdd: BddId,
    lines: &'a [L],
    mut action_of: impl FnMut(&L) -> AclAction,
    mut encode: impl FnMut(&mut BddArena, usize, &'a L) -> Result<BddId, BddLimitError>,
) -> Result<CompiledAcl, BddLimitError> {
    let mut line_bdds = Vec::with_capacity(lines.len());
    let mut effective_line_bdds = Vec::with_capacity(lines.len());
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for (idx, line) in lines.iter().enumerate() {
        let line_bdd = encode(arena, idx, line)?;
        let effective = arena.diff(line_bdd, matched)?;
        match action_of(line) {
            AclAction::Permit => permit_bdd = arena.or(permit_bdd, effective)?,
            AclAction::Deny => deny_bdd = arena.or(deny_bdd, effective)?,
        }
        matched = arena.or(matched, line_bdd)?;
        line_bdds.push(line_bdd);
        effective_line_bdds.push(effective);
    }

    let implicit_deny = arena.diff(family_bdd, matched)?;
    deny_bdd = arena.or(deny_bdd, implicit_deny)?;

    Ok(CompiledAcl {
        permit_bdd,
        deny_bdd,
        line_bdds,
        effective_line_bdds,
    })
}

/// Compiles an IPv4 [`IpAccessList`] for a specific `iface`, resolving object groups
/// and honoring both `line.interface_match` (`config.interfaces[iface].filter_group`)
/// and optional `InterfaceFilterContext` (#6186).
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds_with_config_for_interface(
    arena: &mut BddArena,
    config: Option<&NeutralConfig>,
    acl: &IpAccessList,
    iface: &str,
    ctx: Option<&InterfaceFilterContext>,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_with_config_opt::<Ipv4>(
        arena,
        config,
        &acl.name,
        &acl.lines,
        Some(iface),
        ctx,
        |l| l.interface_match.as_ref(),
        None,
    )
}

#[doc(hidden)]
pub fn compile_acl_to_bdds_for_interface_with_resolutions(
    arena: &mut BddArena,
    config: Option<&NeutralConfig>,
    acl: &IpAccessList,
    iface: &str,
    ctx: Option<&InterfaceFilterContext>,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_with_config_opt::<Ipv4>(
        arena,
        config,
        &acl.name,
        &acl.lines,
        Some(iface),
        ctx,
        |l| l.interface_match.as_ref(),
        resolutions,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_acl_with_config_opt<F: IpFamily>(
    arena: &mut BddArena,
    config: Option<&NeutralConfig>,
    acl_name: &str,
    lines: &[F::AclLine],
    iface: Option<&str>,
    ctx: Option<&InterfaceFilterContext>,
    iface_match_of: impl Fn(&F::AclLine) -> Option<&FilterInterfaceMatch>,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledAcl, BddLimitError> {
    let family_bdd = F::encode_family_bdd(arena)?;
    let mut net_og_cache: FxHashMap<(&str, bool), BddId> = FxHashMap::default();
    let mut svc_og_cache: FxHashMap<&str, BddId> = FxHashMap::default();
    compile_acl_bdds_with(
        arena,
        family_bdd,
        lines,
        F::line_action,
        |arena, idx, line| {
            if !line_interface_allowed(acl_name, idx, iface_match_of(line), iface, ctx) {
                return Ok(BddId::FALSE);
            }
            if let Some(cfg) = config {
                encode_line_with_config_and_resolutions::<F>(
                    arena,
                    cfg,
                    line,
                    family_bdd,
                    resolutions,
                    &mut net_og_cache,
                    &mut svc_og_cache,
                )
            } else {
                encode_line::<F>(arena, line)
            }
        },
    )
}

/// Compiles an IPv6 [`Ipv6AccessList`] for a specific `iface`, honoring Junos `from interface`
/// and `from interface-group` match conditions in `ctx` (#6186).
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_ipv6_acl_to_bdds_for_interface(
    arena: &mut BddArena,
    acl: &Ipv6AccessList,
    iface: &str,
    ctx: &InterfaceFilterContext,
) -> Result<CompiledAcl, BddLimitError> {
    compile_ipv6_acl_to_bdds_with_config_for_interface(arena, None, acl, iface, Some(ctx))
}

/// Compiles an IPv6 [`Ipv6AccessList`] for a specific `iface`, resolving object groups
/// via memoized per-group BDD compilation (`O(|S| + |D| + |P|)`) without Cartesian expansion
/// and honoring both `line.interface_match` (`config.interfaces[iface].filter_group`)
/// and optional `InterfaceFilterContext` (#6186).
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_ipv6_acl_to_bdds_with_config_for_interface(
    arena: &mut BddArena,
    config: Option<&NeutralConfig>,
    acl: &Ipv6AccessList,
    iface: &str,
    ctx: Option<&InterfaceFilterContext>,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_with_config_opt::<Ipv6>(
        arena,
        config,
        &acl.name,
        &acl.lines,
        Some(iface),
        ctx,
        |l| l.interface_match.as_ref(),
        None,
    )
}

#[doc(hidden)]
pub fn compile_ipv6_acl_to_bdds_for_interface_with_resolutions(
    arena: &mut BddArena,
    config: Option<&NeutralConfig>,
    acl: &Ipv6AccessList,
    iface: &str,
    ctx: Option<&InterfaceFilterContext>,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_with_config_opt::<Ipv6>(
        arena,
        config,
        &acl.name,
        &acl.lines,
        Some(iface),
        ctx,
        |l| l.interface_match.as_ref(),
        resolutions,
    )
}

/// Evaluates a concrete IPv6 [`Flow`] against an [`Ipv6AccessList`].
/// Returns the first matching line's action and index, or an implicit [`AclAction::Deny`]
/// with `matched_line: None` if no line matches (or if `flow` is not IPv6).
pub fn test_ipv6_filter(acl: &Ipv6AccessList, flow: Flow) -> FilterResult {
    test_ipv6_filter_with_meta(acl, flow, PacketMeta::default())
}

/// Evaluates a concrete IPv6 [`Flow`] and [`PacketMeta`] (`dscp`, `ttl`/`hop-limit`, `tracked`)
/// against an [`Ipv6AccessList`].
pub fn test_ipv6_filter_with_meta(
    acl: &Ipv6AccessList,
    flow: Flow,
    meta: PacketMeta,
) -> FilterResult {
    let (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return FilterResult::implicit_deny();
    };
    let (src_bits, dst_bits) = (src_ip.to_bits(), dst_ip.to_bits());
    eval_filter_chunked::<Ipv6, 2>(
        &acl.lines,
        flow,
        meta,
        |line| is_pure_five_tuple::<Ipv6>(line, line.interface_match.is_some()),
        |pair| match_ipv6_pair_simd(pair, src_bits, dst_bits, flow),
    )
}

fn match_ipv6_pair_simd(
    pair: &[Ipv6AclLine; 2],
    src_bits: u128,
    dst_bits: u128,
    flow: Flow,
) -> Option<usize> {
    let p = pack_simd_chunk::<Ipv6, 2>(pair);
    hier_config_simd::first_matching_ipv6_rule_simd(
        &p.src_nets,
        &p.src_masks,
        &p.dst_nets,
        &p.dst_masks,
        &p.protos,
        &p.src_port_lo,
        &p.src_port_hi,
        &p.dst_port_lo,
        &p.dst_port_hi,
        src_bits,
        dst_bits,
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
    )
}

fn compile_acl_family<F: IpFamily>(
    arena: &mut BddArena,
    lines: &[F::AclLine],
) -> Result<CompiledAcl, BddLimitError> {
    let family_bdd = F::encode_family_bdd(arena)?;
    compile_acl_bdds_with(arena, family_bdd, lines, F::line_action, |a, _, l| {
        encode_line::<F>(a, l)
    })
}

/// Compiles an IPv4 [`IpAccessList`] into header-space BDDs in a single top-down pass.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds(
    arena: &mut BddArena,
    acl: &IpAccessList,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_family::<Ipv4>(arena, &acl.lines)
}

/// Compiles an IPv4 [`IpAccessList`] into header-space BDDs, resolving any
/// network or service object-group references against `config` directly via
/// memoized per-group BDDs (`O(|S| + |D| + |P|)`) without Cartesian expansion.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds_with_config(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &IpAccessList,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_to_bdds_with_config_and_resolutions(arena, config, acl, None)
}

/// Compiles an IPv4 [`IpAccessList`] into header-space BDDs, resolving network,
/// service, and FQDN object-group references against `config` and `resolutions`
/// via memoized per-group BDDs (`O(|S| + |D| + |P|)`) without Cartesian expansion.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds_with_config_and_resolutions(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &IpAccessList,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_with_config_opt::<Ipv4>(
        arena,
        Some(config),
        &acl.name,
        &acl.lines,
        None,
        None,
        |l| l.interface_match.as_ref(),
        resolutions,
    )
}

/// Compiles an IPv6 [`Ipv6AccessList`] into header-space BDDs in a single top-down pass.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_ipv6_acl_to_bdds(
    arena: &mut BddArena,
    acl: &Ipv6AccessList,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_family::<Ipv6>(arena, &acl.lines)
}

/// Compiles an IPv6 [`Ipv6AccessList`] into header-space BDDs, resolving any
/// network or service object-group references against `config` directly via
/// memoized per-group BDDs (`O(|S| + |D| + |P|)`) without Cartesian expansion.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_ipv6_acl_to_bdds_with_config(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
) -> Result<CompiledAcl, BddLimitError> {
    compile_ipv6_acl_to_bdds_with_config_and_resolutions(arena, config, acl, None)
}

/// Compiles an IPv6 [`Ipv6AccessList`] into header-space BDDs, resolving network,
/// service, and FQDN object-group references against `config` and `resolutions`
/// via memoized per-group BDDs (`O(|S| + |D| + |P|)`) without Cartesian expansion.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_ipv6_acl_to_bdds_with_config_and_resolutions(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledAcl, BddLimitError> {
    compile_acl_with_config_opt::<Ipv6>(
        arena,
        Some(config),
        &acl.name,
        &acl.lines,
        None,
        None,
        |l| l.interface_match.as_ref(),
        resolutions,
    )
}

/// Exact per-line bounding box for fast IPv4/IPv6 ACL overlap filtering.
#[derive(Debug, Clone, Copy)]
struct LineBbox<F: IpFamily> {
    proto: Option<u8>,
    src_lo: F::Bits,
    src_hi: F::Bits,
    dst_lo: F::Bits,
    dst_hi: F::Bits,
    src_port_lo: u16,
    src_port_hi: u16,
    dst_port_lo: u16,
    dst_port_hi: u16,
    exact_dst_port: Option<u16>,
    invalid_field: bool,
}

const fn is_empty_ttl_match(t: TtlMatch) -> bool {
    let full_range_negated = t.negated && t.start == 0 && t.end == u8::MAX;
    t.start > t.end || full_range_negated
}

impl<F: IpFamily> LineBbox<F> {
    fn from_line(line: &F::AclLine) -> Self {
        let mut invalid_field = false;
        let bounds = |pfx: Option<F::IrPrefix>, invalid: &mut bool| match pfx {
            Some(p) => F::ir_prefix_bounds(p).unwrap_or_else(|| {
                *invalid = true;
                (F::zero_bits(), F::zero_bits())
            }),
            None => (F::zero_bits(), F::max_bits()),
        };
        let (src_lo, src_hi) = bounds(F::line_src_prefix(line), &mut invalid_field);
        let (dst_lo, dst_hi) = bounds(F::line_dst_prefix(line), &mut invalid_field);
        let src_ports = F::line_src_ports(line);
        let dst_ports = F::line_dst_ports(line);
        let (src_port_lo, src_port_hi) = port_list_bounds(src_ports);
        let (dst_port_lo, dst_port_hi) = port_list_bounds(dst_ports);
        let exact_dst_port = if dst_ports.len() == 1 && dst_ports[0].start() == dst_ports[0].end() {
            Some(dst_ports[0].start())
        } else {
            None
        };
        let dscps = F::line_dscps(line);
        if F::line_ttl(line).is_some_and(is_empty_ttl_match)
            || (!dscps.is_empty() && dscps.iter().all(|&d| d > 63))
        {
            invalid_field = true;
        }
        Self {
            proto: F::line_protocol(line).to_number(),
            src_lo,
            src_hi,
            dst_lo,
            dst_hi,
            src_port_lo,
            src_port_hi,
            dst_port_lo,
            dst_port_hi,
            exact_dst_port,
            invalid_field,
        }
    }

    #[inline]
    fn overlaps(self, other: Self) -> bool {
        if let (Some(a), Some(b)) = (self.proto, other.proto)
            && a != b
        {
            return false;
        }
        self.src_lo <= other.src_hi
            && other.src_lo <= self.src_hi
            && self.dst_lo <= other.dst_hi
            && other.dst_lo <= self.dst_hi
            && self.dst_port_lo <= other.dst_port_hi
            && other.dst_port_lo <= self.dst_port_hi
            && self.src_port_lo <= other.src_port_hi
            && other.src_port_lo <= self.src_port_hi
    }
}

fn port_list_bounds(ranges: &[IrPortRange]) -> (u16, u16) {
    if ranges.is_empty() {
        return (0, u16::MAX);
    }
    let mut lo = u16::MAX;
    let mut hi = 0u16;
    for r in ranges {
        lo = lo.min(r.start());
        hi = hi.max(r.end());
    }
    (lo, hi)
}

#[inline]
const fn mark_proto_seen(bits: &mut [u64; 4], proto: u8) {
    bits[(proto >> 6) as usize] |= 1u64 << (proto & 63);
}

#[inline]
const fn all_protos_seen(bits: &[u64; 4]) -> bool {
    bits[0] == u64::MAX && bits[1] == u64::MAX && bits[2] == u64::MAX && bits[3] == u64::MAX
}

fn get_or_encode_line<F: IpFamily>(
    arena: &mut BddArena,
    lines: &[F::AclLine],
    cache: &mut [Option<BddId>],
    idx: usize,
) -> Result<BddId, BddLimitError> {
    if let Some(bdd) = cache[idx] {
        return Ok(bdd);
    }
    let bdd = encode_line::<F>(arena, &lines[idx])?;
    cache[idx] = Some(bdd);
    Ok(bdd)
}

struct ReachabilityIndex<F: IpFamily> {
    bboxes: Vec<LineBbox<F>>,
    exact_buckets: FxHashMap<(u8, u16), Vec<usize>>,
    proto_exact_ports: FxHashMap<u8, Vec<usize>>,
    proto_wildcard_port: FxHashMap<u8, Vec<usize>>,
    any_proto_lines: Vec<usize>,
    proto_seen: [u64; 4],
}

impl<F: IpFamily> ReachabilityIndex<F> {
    fn new(lines: &[F::AclLine]) -> Self {
        let bboxes = lines.iter().map(LineBbox::<F>::from_line).collect();
        Self {
            bboxes,
            exact_buckets: FxHashMap::default(),
            proto_exact_ports: FxHashMap::default(),
            proto_wildcard_port: FxHashMap::default(),
            any_proto_lines: Vec::new(),
            proto_seen: [0u64; 4],
        }
    }

    fn extend_overlapping(&self, list: &[usize], bbox: LineBbox<F>, out: &mut Vec<usize>) {
        for &j in list {
            if self.bboxes[j].overlaps(bbox) {
                out.push(j);
            }
        }
    }

    fn collect_candidates(&self, idx: usize, out: &mut Vec<usize>) -> bool {
        out.clear();
        let bbox = self.bboxes[idx];
        if let Some(proto) = bbox.proto {
            self.extend_overlapping(&self.any_proto_lines, bbox, out);
            if let Some(list) = self.proto_wildcard_port.get(&proto) {
                self.extend_overlapping(list, bbox, out);
            }
            if let Some(port) = bbox.exact_dst_port {
                if let Some(list) = self.exact_buckets.get(&(proto, port)) {
                    self.extend_overlapping(list, bbox, out);
                }
            } else if let Some(list) = self.proto_exact_ports.get(&proto) {
                self.extend_overlapping(list, bbox, out);
            }
        } else {
            // Wildcard protocol line: if no earlier wildcard-proto line exists
            // and fewer than all 256 IP protocols have appeared, at least one
            // protocol is guaranteed uncovered -> provably reachable in O(1).
            if self.any_proto_lines.is_empty() && !all_protos_seen(&self.proto_seen) {
                return false;
            }
            for (j, earlier) in self.bboxes.iter().enumerate().take(idx) {
                if earlier.overlaps(bbox) {
                    out.push(j);
                }
            }
        }
        true
    }

    fn insert(&mut self, idx: usize) {
        let bbox = self.bboxes[idx];
        if let Some(proto) = bbox.proto {
            mark_proto_seen(&mut self.proto_seen, proto);
            if let Some(port) = bbox.exact_dst_port {
                self.exact_buckets
                    .entry((proto, port))
                    .or_default()
                    .push(idx);
                self.proto_exact_ports.entry(proto).or_default().push(idx);
            } else {
                self.proto_wildcard_port.entry(proto).or_default().push(idx);
            }
        } else {
            self.any_proto_lines.push(idx);
        }
    }
}

fn filter_line_reachability_impl<F: IpFamily>(
    arena: &mut BddArena,
    acl: &F::Acl,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let lines = F::acl_lines(acl);
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    let mut index = ReachabilityIndex::<F>::new(lines);
    let mut encoded_cache: Vec<Option<BddId>> = vec![None; lines.len()];
    let mut candidates: Vec<usize> = Vec::new();
    let mut shadowed = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let bbox = index.bboxes[idx];
        let unmatchable = || ShadowedLine {
            line_index: idx,
            line_name: F::line_name(line).map(str::to_owned),
            blocking_lines: Vec::new(),
            independently_unmatchable: true,
        };
        if bbox.invalid_field {
            let raw = get_or_encode_line::<F>(arena, lines, &mut encoded_cache, idx)?;
            if !arena.is_sat(raw) {
                shadowed.push(unmatchable());
                continue;
            }
        }

        let might_be_shadowed = index.collect_candidates(idx, &mut candidates);
        if might_be_shadowed && !candidates.is_empty() {
            candidates.sort_unstable();
            let raw_i = get_or_encode_line::<F>(arena, lines, &mut encoded_cache, idx)?;
            if !arena.is_sat(raw_i) {
                shadowed.push(unmatchable());
                continue;
            }
            let mut remaining = raw_i;
            let mut local_blockers: Vec<usize> = Vec::new();
            for &earlier_idx in &candidates {
                let raw_j = get_or_encode_line::<F>(arena, lines, &mut encoded_cache, earlier_idx)?;
                let hit = arena.and(raw_j, remaining)?;
                if arena.is_sat(hit) {
                    local_blockers.push(earlier_idx);
                    remaining = arena.diff(remaining, hit)?;
                    if !arena.is_sat(remaining) {
                        break;
                    }
                }
            }
            if !arena.is_sat(remaining) {
                shadowed.push(ShadowedLine {
                    line_index: idx,
                    line_name: F::line_name(line).map(str::to_owned),
                    blocking_lines: local_blockers,
                    independently_unmatchable: false,
                });
                // Shadowed line matches zero new packets, so it cannot block
                // any later line; skip inserting it into the index.
                continue;
            }
        }

        index.insert(idx);
    }

    Ok(shadowed)
}

/// Identifies shadowed or unreachable lines in an IPv4 [`IpAccessList`]
/// (`filterLineReachability`).
///
/// Uses exact protocol/port/prefix bounding-box indexing so non-overlapping
/// lines are proven reachable in `O(1)` without BDD allocation, while
/// overlapping candidates are verified with exact restricted ROBDD differences
/// yielding bit-for-bit identical `blocking_lines`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn filter_line_reachability(
    arena: &mut BddArena,
    acl: &IpAccessList,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    filter_line_reachability_impl::<Ipv4>(arena, acl)
}

/// Encodes a single IPv4 [`AclLine`] into a header-space [`BddId`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn encode_ipv4_acl_line(arena: &mut BddArena, line: &AclLine) -> Result<BddId, BddLimitError> {
    encode_line::<Ipv4>(arena, line)
}

/// Encodes a single IPv6 [`Ipv6AclLine`] into a header-space [`BddId`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn encode_ipv6_acl_line(
    arena: &mut BddArena,
    line: &Ipv6AclLine,
) -> Result<BddId, BddLimitError> {
    encode_line::<Ipv6>(arena, line)
}

/// Identifies shadowed or unreachable lines in an IPv4 [`IpAccessList`] after
/// expanding any network or service object-group references against `config`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn filter_line_reachability_with_config(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &IpAccessList,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let expanded = expand_object_groups_cow(config, acl);
    filter_line_reachability(arena, &expanded)
}

/// Evaluates an IPv6 [`Ipv6AccessList`], resolving any network or service
/// object-group references against `config` directly without Cartesian expansion.
#[must_use]
pub fn test_ipv6_filter_with_config(
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
    flow: Flow,
) -> FilterResult {
    test_ipv6_filter_full(Some(config), acl, flow, PacketMeta::default(), None, None)
}

/// Identifies shadowed or unreachable lines in an IPv6 [`Ipv6AccessList`] after
/// expanding any network or service object-group references against `config`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn ipv6_filter_line_reachability_with_config(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let expanded = crate::object_groups::expand_ipv6_object_groups_cow(config, acl);
    ipv6_filter_line_reachability(arena, &expanded)
}

/// Identifies shadowed or unreachable lines in an IPv6 [`Ipv6AccessList`].
///
/// Mirrors [`filter_line_reachability`] with exact 128-bit prefix and
/// protocol/port bounding-box indexing plus restricted ROBDD differences.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn ipv6_filter_line_reachability(
    arena: &mut BddArena,
    acl: &Ipv6AccessList,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    filter_line_reachability_impl::<Ipv6>(arena, acl)
}

fn is_stateful_non_tcp_line(protocol: IpProtocol, name: Option<&str>, flow_proto: u8) -> bool {
    flow_proto != 6
        && protocol == IpProtocol::Any
        && name.is_some_and(|n| n.contains("ESTABLISHED") || n.contains("RELATED"))
}

fn line_matches<F: IpFamily>(line: &F::AclLine, flow: Flow, meta: PacketMeta) -> bool {
    let (Some(src_ip), Some(dst_ip)) = (F::flow_src(flow), F::flow_dst(flow)) else {
        return false;
    };
    if let Some(src_prefix) = F::line_src_prefix(line)
        && !F::ir_prefix_contains(src_prefix, src_ip)
    {
        return false;
    }
    if let Some(dst_prefix) = F::line_dst_prefix(line)
        && !F::ir_prefix_contains(dst_prefix, dst_ip)
    {
        return false;
    }
    if !extended_meta_matches(
        F::line_dscps(line),
        F::line_ttl(line),
        F::line_tracked(line),
        meta,
    ) {
        return false;
    }
    let protocol = F::line_protocol(line);
    let effective_tcp_flags =
        if is_stateful_non_tcp_line(protocol, F::line_name(line), flow.ip_protocol) {
            if !meta.tracked {
                return false;
            }
            None
        } else {
            F::line_tcp_flags(line)
        };
    common_l4_matches(
        protocol,
        F::line_src_ports(line),
        F::line_dst_ports(line),
        effective_tcp_flags,
        F::line_icmp_type(line),
        F::line_icmp_code(line),
        flow,
    )
}

fn extended_meta_matches(
    dscps: &[u8],
    ttl: Option<TtlMatch>,
    tracked: bool,
    meta: PacketMeta,
) -> bool {
    if !dscps.is_empty() && !dscps.contains(&(meta.dscp & 0x3f)) {
        return false;
    }
    if let Some(ttl_match) = ttl
        && !ttl_match.matches(meta.effective_ttl())
    {
        return false;
    }
    !tracked || meta.tracked
}

#[doc(hidden)]
pub fn common_l4_matches(
    protocol: IpProtocol,
    src_ports: &[IrPortRange],
    dst_ports: &[IrPortRange],
    tcp_flags: Option<IrTcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    flow: Flow,
) -> bool {
    if let Some(proto_num) = protocol.to_number()
        && flow.ip_protocol != proto_num
    {
        return false;
    }
    if !src_ports.is_empty() && !src_ports.iter().any(|r| r.contains(flow.src_port)) {
        return false;
    }
    if !dst_ports.is_empty() && !dst_ports.iter().any(|r| r.contains(flow.dst_port)) {
        return false;
    }
    if let Some(flags) = tcp_flags
        && !flags.matches(flow.tcp_flags.bits())
    {
        return false;
    }
    if let Some(t) = icmp_type
        && flow.icmp_type != t
    {
        return false;
    }
    if let Some(c) = icmp_code
        && flow.icmp_code != c
    {
        return false;
    }
    true
}

fn encode_line<F: IpFamily>(
    arena: &mut BddArena,
    line: &F::AclLine,
) -> Result<BddId, BddLimitError> {
    let mut acc = F::encode_family_bdd(arena)?;
    if let Some(src) = F::line_src_prefix(line) {
        let Ok(hs) = F::ir_prefix_to_dp(src) else {
            return Ok(BddId::FALSE);
        };
        let bdd = F::encode_src_prefix_bdd(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    if let Some(dst) = F::line_dst_prefix(line) {
        let Ok(hs) = F::ir_prefix_to_dp(dst) else {
            return Ok(BddId::FALSE);
        };
        let bdd = F::encode_dst_prefix_bdd(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    let acc = encode_common_l4(
        arena,
        acc,
        F::line_protocol(line),
        F::line_src_ports(line),
        F::line_dst_ports(line),
        F::line_tcp_flags(line),
        F::line_icmp_type(line),
        F::line_icmp_code(line),
    )?;
    encode_extended_meta(
        arena,
        acc,
        F::line_dscps(line),
        F::line_ttl(line),
        F::line_tracked(line),
    )
}

fn encode_extended_meta(
    arena: &mut BddArena,
    mut acc: BddId,
    dscps: &[u8],
    ttl: Option<TtlMatch>,
    tracked: bool,
) -> Result<BddId, BddLimitError> {
    if acc.is_false() {
        return Ok(BddId::FALSE);
    }
    if !dscps.is_empty() {
        let mut union = BddId::FALSE;
        for &dscp in dscps {
            let bdd = HeaderSpace::encode_dscp(arena, dscp)?;
            union = arena.or(union, bdd)?;
        }
        acc = arena.and(acc, union)?;
    }
    if let Some(ttl_match) = ttl {
        let ttl_bdd = HeaderSpace::encode_ttl_match(arena, ttl_match)?;
        acc = arena.and(acc, ttl_bdd)?;
    }
    if tracked {
        let tracked_bdd = HeaderSpace::encode_tracked(arena, true)?;
        acc = arena.and(acc, tracked_bdd)?;
    }
    Ok(acc)
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn encode_common_l4(
    arena: &mut BddArena,
    mut acc: BddId,
    protocol: IpProtocol,
    src_ports: &[IrPortRange],
    dst_ports: &[IrPortRange],
    tcp_flags: Option<IrTcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
) -> Result<BddId, BddLimitError> {
    if let Some(proto_num) = protocol.to_number() {
        let proto_bdd = HeaderSpace::encode_ip_protocol(arena, proto_num)?;
        acc = arena.and(acc, proto_bdd)?;
    }
    for (ports, is_src) in [(src_ports, true), (dst_ports, false)] {
        if !ports.is_empty() {
            let mut union = BddId::FALSE;
            for range in ports {
                if let Ok(hs) = HsPortRange::new(range.start(), range.end()) {
                    let bdd = if is_src {
                        HeaderSpace::encode_src_port_range(arena, hs)?
                    } else {
                        HeaderSpace::encode_dst_port_range(arena, hs)?
                    };
                    union = arena.or(union, bdd)?;
                }
            }
            acc = arena.and(acc, union)?;
        }
    }
    if let Some(flags) = tcp_flags {
        let flags_bdd =
            HeaderSpace::encode_tcp_flags(arena, TcpFlagsMatch::new(flags.mask, flags.value))?;
        acc = arena.and(acc, flags_bdd)?;
    }
    if let Some(t) = icmp_type {
        let bdd = HeaderSpace::encode_icmp_type(arena, t)?;
        acc = arena.and(acc, bdd)?;
    }
    if let Some(c) = icmp_code {
        let bdd = HeaderSpace::encode_icmp_code(arena, c)?;
        acc = arena.and(acc, bdd)?;
    }
    Ok(acc)
}

fn addr_matches_with_config<F: IpFamily>(
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
    og: Option<&str>,
    prefix: Option<F::IrPrefix>,
    ip: F::Addr,
) -> bool {
    if let Some(group_name) = og {
        let mut visited = FxHashSet::default();
        return if let Some(base) = group_name.strip_prefix('!') {
            !network_og_contains_family::<F>(config, resolutions, base, ip, &mut visited)
        } else {
            network_og_contains_family::<F>(config, resolutions, group_name, ip, &mut visited)
        };
    }
    prefix.is_none_or(|p| F::ir_prefix_contains(p, ip))
}

fn line_matches_with_config<F: IpFamily>(
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
    line: &F::AclLine,
    flow: Flow,
    meta: PacketMeta,
) -> bool {
    if F::line_src_object_group(line).is_none()
        && F::line_dst_object_group(line).is_none()
        && F::line_service_object_group(line).is_none()
    {
        return line_matches::<F>(line, flow, meta);
    }
    let (Some(src_ip), Some(dst_ip)) = (F::flow_src(flow), F::flow_dst(flow)) else {
        return false;
    };
    if !extended_meta_matches(
        F::line_dscps(line),
        F::line_ttl(line),
        F::line_tracked(line),
        meta,
    ) || !addr_matches_with_config::<F>(
        config,
        resolutions,
        F::line_src_object_group(line),
        F::line_src_prefix(line),
        src_ip,
    ) || !addr_matches_with_config::<F>(
        config,
        resolutions,
        F::line_dst_object_group(line),
        F::line_dst_prefix(line),
        dst_ip,
    ) {
        return false;
    }

    if let Some(flags) = F::line_tcp_flags(line) {
        if is_stateful_non_tcp_line(F::line_protocol(line), F::line_name(line), flow.ip_protocol) {
            if !meta.tracked {
                return false;
            }
        } else if !flags.matches(flow.tcp_flags.bits()) {
            return false;
        }
    }

    if let Some(group_name) = F::line_service_object_group(line) {
        let mut visited = FxHashSet::default();
        return service_og_matches(config, group_name, flow, &mut visited);
    }

    common_l4_matches(
        F::line_protocol(line),
        F::line_src_ports(line),
        F::line_dst_ports(line),
        None,
        F::line_icmp_type(line),
        F::line_icmp_code(line),
        flow,
    )
}

fn visit_object_group<'a, G: 'a, S: AsRef<str> + 'a>(
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    lookup: &impl Fn(&'a str) -> Option<&'a G>,
    nested_of: &impl Fn(&'a G) -> &'a [S],
    visit: &mut impl FnMut(&'a G) -> bool,
) -> bool {
    if !visited.insert(name) {
        return false;
    }
    let Some(group) = lookup(name) else {
        return false;
    };
    if visit(group) {
        return true;
    }
    nested_of(group)
        .iter()
        .any(|nested| visit_object_group(nested.as_ref(), visited, lookup, nested_of, visit))
}

fn network_og_contains_family<'a, F: IpFamily>(
    config: &'a NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
    name: &'a str,
    ip: F::Addr,
    visited: &mut FxHashSet<&'a str>,
) -> bool {
    visit_object_group(
        name,
        visited,
        &|n| {
            config
                .security
                .as_deref()
                .and_then(|s| s.network_object_groups.get(n))
        },
        &|g| g.nested_groups(),
        &mut |g| {
            let prefix_hit = if F::IS_V6 {
                g.ipv6_prefixes().iter().any(|&p| {
                    F::unwrap_ir_ip_prefix(hier_config_ir::IpPrefix::V6(p))
                        .is_some_and(|fp| F::ir_prefix_contains(fp, ip))
                })
            } else {
                g.prefixes().any(|p| {
                    F::unwrap_ir_ip_prefix(hier_config_ir::IpPrefix::V4(p))
                        .is_some_and(|fp| F::ir_prefix_contains(fp, ip))
                })
            };
            if prefix_hit {
                return true;
            }
            resolutions.is_some_and(|res| {
                g.fqdns().iter().any(|fqdn| {
                    res.resolve_fqdn(fqdn).is_some_and(|pfxs| {
                        pfxs.iter().any(|&pfx| {
                            F::unwrap_ir_ip_prefix(pfx)
                                .is_some_and(|fp| F::ir_prefix_contains(fp, ip))
                        })
                    })
                })
            })
        },
    )
}

fn service_og_matches<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    flow: Flow,
    visited: &mut FxHashSet<&'a str>,
) -> bool {
    visit_object_group(
        name,
        visited,
        &|n| {
            config
                .security
                .as_deref()
                .and_then(|s| s.service_object_groups.get(n))
        },
        &|g| &g.nested_groups,
        &mut |g| {
            g.entries.iter().any(|entry| {
                common_l4_matches(
                    entry.protocol,
                    &entry.src_ports,
                    &entry.dst_ports,
                    None,
                    entry.icmp_type,
                    entry.icmp_code,
                    flow,
                )
            })
        },
    )
}

#[doc(hidden)]
#[allow(clippy::implicit_hasher)]
pub fn encode_line_with_config_and_resolutions<'a, F: IpFamily>(
    arena: &mut BddArena,
    config: &'a NeutralConfig,
    line: &'a F::AclLine,
    family_bdd: BddId,
    resolutions: Option<&RuntimeResolutions>,
    net_og_cache: &mut FxHashMap<(&'a str, bool), BddId>,
    svc_og_cache: &mut FxHashMap<&'a str, BddId>,
) -> Result<BddId, BddLimitError> {
    let src_og = F::line_src_object_group(line);
    let dst_og = F::line_dst_object_group(line);
    let service_og = F::line_service_object_group(line);
    if src_og.is_none() && dst_og.is_none() && service_og.is_none() {
        return encode_line::<F>(arena, line);
    }

    let mut acc = family_bdd;
    for (og, prefix, is_src) in [
        (src_og, F::line_src_prefix(line), true),
        (dst_og, F::line_dst_prefix(line), false),
    ] {
        if let Some(group_name) = og {
            let og_bdd = compile_network_og_bdd_family::<F>(
                arena,
                config,
                group_name,
                is_src,
                resolutions,
                net_og_cache,
            )?;
            acc = arena.and(acc, og_bdd)?;
        } else if let Some(p) = prefix {
            let Ok(hs) = F::ir_prefix_to_dp(p) else {
                return Ok(BddId::FALSE);
            };
            let bdd = if is_src {
                F::encode_src_prefix_bdd(arena, hs)?
            } else {
                F::encode_dst_prefix_bdd(arena, hs)?
            };
            acc = arena.and(acc, bdd)?;
        }
        if acc.is_false() {
            return Ok(BddId::FALSE);
        }
    }

    if let Some(group_name) = service_og {
        let service_bdd = compile_service_og_bdd(arena, config, group_name, svc_og_cache)?;
        acc = arena.and(acc, service_bdd)?;
        if let Some(flags) = F::line_tcp_flags(line) {
            let flags_bdd =
                HeaderSpace::encode_tcp_flags(arena, TcpFlagsMatch::new(flags.mask, flags.value))?;
            acc = arena.and(acc, flags_bdd)?;
        }
        return encode_extended_meta(
            arena,
            acc,
            F::line_dscps(line),
            F::line_ttl(line),
            F::line_tracked(line),
        );
    }

    let acc = encode_common_l4(
        arena,
        acc,
        F::line_protocol(line),
        F::line_src_ports(line),
        F::line_dst_ports(line),
        F::line_tcp_flags(line),
        F::line_icmp_type(line),
        F::line_icmp_code(line),
    )?;
    encode_extended_meta(
        arena,
        acc,
        F::line_dscps(line),
        F::line_ttl(line),
        F::line_tracked(line),
    )
}

fn compile_network_og_bdd_family<'a, F: IpFamily>(
    arena: &mut BddArena,
    config: &'a NeutralConfig,
    name: &'a str,
    is_src: bool,
    resolutions: Option<&RuntimeResolutions>,
    cache: &mut FxHashMap<(&'a str, bool), BddId>,
) -> Result<BddId, BddLimitError> {
    if let Some(&cached) = cache.get(&(name, is_src)) {
        return Ok(cached);
    }
    if let Some(base) = name.strip_prefix('!') {
        let pos =
            compile_network_og_bdd_family::<F>(arena, config, base, is_src, resolutions, cache)?;
        let neg = arena.not(pos)?;
        cache.insert((name, is_src), neg);
        return Ok(neg);
    }
    let mut visited = FxHashSet::default();
    let mut prefixes: Vec<F::IrPrefix> = Vec::new();
    collect_network_og_prefixes_family::<F>(config, name, resolutions, &mut visited, &mut prefixes);
    let mut prefix_bdds = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        if let Ok(hs) = F::ir_prefix_to_dp(prefix) {
            let bdd = if is_src {
                F::encode_src_prefix_bdd(arena, hs)?
            } else {
                F::encode_dst_prefix_bdd(arena, hs)?
            };
            if !bdd.is_false() {
                prefix_bdds.push(bdd);
            }
        }
    }
    let id = or_many_bdds(arena, &prefix_bdds)?;
    cache.insert((name, is_src), id);
    Ok(id)
}

fn compile_service_og_bdd<'a>(
    arena: &mut BddArena,
    config: &'a NeutralConfig,
    name: &'a str,
    cache: &mut FxHashMap<&'a str, BddId>,
) -> Result<BddId, BddLimitError> {
    if let Some(&cached) = cache.get(name) {
        return Ok(cached);
    }
    let mut visited = FxHashSet::default();
    let mut entries = Vec::new();
    collect_service_og_entries(config, name, &mut visited, &mut entries);
    let mut entry_bdds = Vec::with_capacity(entries.len());
    for entry in entries {
        let bdd = encode_common_l4(
            arena,
            BddId::TRUE,
            entry.protocol,
            &entry.src_ports,
            &entry.dst_ports,
            None,
            entry.icmp_type,
            entry.icmp_code,
        )?;
        entry_bdds.push(bdd);
    }
    let id = or_many_bdds(arena, &entry_bdds)?;
    cache.insert(name, id);
    Ok(id)
}

fn or_many_bdds(arena: &mut BddArena, ids: &[BddId]) -> Result<BddId, BddLimitError> {
    match ids.len() {
        0 => Ok(BddId::FALSE),
        1 => Ok(ids[0]),
        _ => {
            let mid = ids.len() / 2;
            let left = or_many_bdds(arena, &ids[..mid])?;
            let right = or_many_bdds(arena, &ids[mid..])?;
            arena.or(left, right)
        }
    }
}

#[doc(hidden)]
#[allow(clippy::implicit_hasher)]
pub fn collect_network_og_prefixes_family<'a, F: IpFamily>(
    config: &'a NeutralConfig,
    name: &'a str,
    resolutions: Option<&RuntimeResolutions>,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<F::IrPrefix>,
) {
    visit_object_group(
        name,
        visited,
        &|n| {
            config
                .security
                .as_deref()
                .and_then(|s| s.network_object_groups.get(n))
        },
        &|g| g.nested_groups(),
        &mut |g| {
            if F::IS_V6 {
                for &p in g.ipv6_prefixes() {
                    if let Some(fp) = F::unwrap_ir_ip_prefix(hier_config_ir::IpPrefix::V6(p)) {
                        out.push(fp);
                    }
                }
            } else {
                for p in g.prefixes() {
                    if let Some(fp) = F::unwrap_ir_ip_prefix(hier_config_ir::IpPrefix::V4(p)) {
                        out.push(fp);
                    }
                }
            }
            if let Some(res) = resolutions {
                for fqdn in g.fqdns() {
                    for &pfx in res.resolve_fqdn(fqdn).into_iter().flatten() {
                        if let Some(fp) = F::unwrap_ir_ip_prefix(pfx) {
                            out.push(fp);
                        }
                    }
                }
            }
            false
        },
    );
}

#[allow(dead_code, clippy::implicit_hasher)]
#[doc(hidden)]
pub fn collect_network_og_prefixes<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<IrIpv4Prefix>,
) {
    collect_network_og_prefixes_family::<Ipv4>(config, name, None, visited, out);
}

#[allow(dead_code, clippy::implicit_hasher)]
#[doc(hidden)]
pub fn collect_network_og_v6_prefixes<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<IrIpv6Prefix>,
) {
    collect_network_og_prefixes_family::<Ipv6>(config, name, None, visited, out);
}

#[doc(hidden)]
#[allow(clippy::implicit_hasher)]
pub fn collect_service_og_entries<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<&'a ServiceObjectEntry>,
) {
    visit_object_group(
        name,
        visited,
        &|n| {
            config
                .security
                .as_deref()
                .and_then(|s| s.service_object_groups.get(n))
        },
        &|g| &g.nested_groups,
        &mut |g| {
            out.extend(g.entries.iter());
            false
        },
    );
}
