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
    Ipv6AclLine, NeutralConfig, PortRange as IrPortRange, ServiceObjectEntry, SoaIpv4AclMatcher,
    TcpFlags as IrTcpFlags, TtlMatch,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlagsMatch,
};
use crate::linux_tc::PacketMeta;
use crate::nat_pbr::expand_object_groups_cow;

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

/// Evaluates a concrete IPv4 [`Flow`] against an [`IpAccessList`].
///
/// Returns the first matching line's action and index, or an implicit [`AclAction::Deny`]
/// with `matched_line: None` if no line matches (or if `flow` is not IPv4).
pub fn test_filter(acl: &IpAccessList, flow: Flow) -> FilterResult {
    test_filter_with_meta(acl, flow, PacketMeta::default())
}

/// Evaluates a concrete IPv4 [`Flow`] and [`PacketMeta`] (`dscp`, `ttl`, `tracked`)
/// against an [`IpAccessList`].
pub fn test_filter_with_meta(acl: &IpAccessList, flow: Flow, meta: PacketMeta) -> FilterResult {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return FilterResult {
            action: AclAction::Deny,
            matched_line: None,
            matched_line_name: None,
        };
    };

    let (chunks, remainder) = acl.lines.as_chunks::<8>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let base = chunk_idx * 8;
        if chunk.iter().all(is_pure_five_tuple_line) {
            if let Some(hit) = match_ipv4_chunk_simd(chunk, src_ip, dst_ip, flow) {
                let idx = base + hit;
                let line = &acl.lines[idx];
                return FilterResult {
                    action: line.action,
                    matched_line: Some(idx),
                    matched_line_name: line.name.clone(),
                };
            }
            continue;
        }
        for (offset, line) in chunk.iter().enumerate() {
            if ipv4_line_matches(line, flow, meta) {
                return FilterResult {
                    action: line.action,
                    matched_line: Some(base + offset),
                    matched_line_name: line.name.clone(),
                };
            }
        }
    }

    let rem_base = chunks.len() * 8;
    for (offset, line) in remainder.iter().enumerate() {
        if ipv4_line_matches(line, flow, meta) {
            return FilterResult {
                action: line.action,
                matched_line: Some(rem_base + offset),
                matched_line_name: line.name.clone(),
            };
        }
    }
    FilterResult {
        action: AclAction::Deny,
        matched_line: None,
        matched_line_name: None,
    }
}

/// Evaluates a concrete IPv4 [`Flow`] against a precompiled [`SoaIpv4AclMatcher`]
/// using 8-wide SIMD batch matching.
///
/// Returns an implicit [`AclAction::Deny`] with `matched_line: None` if no line
/// matches or if `flow` is not IPv4.
pub fn test_soa_filter(matcher: &SoaIpv4AclMatcher, flow: Flow) -> FilterResult {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return FilterResult {
            action: AclAction::Deny,
            matched_line: None,
            matched_line_name: None,
        };
    };
    if let Some((idx, action)) = matcher.first_match(
        src_ip.to_bits(),
        dst_ip.to_bits(),
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
    ) {
        return FilterResult {
            action,
            matched_line: Some(idx),
            matched_line_name: matcher.line_name(idx).map(ToOwned::to_owned),
        };
    }
    FilterResult {
        action: AclAction::Deny,
        matched_line: None,
        matched_line_name: None,
    }
}

fn is_pure_five_tuple_line(line: &AclLine) -> bool {
    line.tcp_flags.is_none()
        && line.icmp_type.is_none()
        && line.icmp_code.is_none()
        && line.dscps.is_empty()
        && line.ttl.is_none()
        && !line.tracked
        && line.interface_match.is_none()
        && line.src_ports.len() <= 1
        && line.dst_ports.len() <= 1
        && line.protocol.to_number() != Some(0)
}

fn match_ipv4_chunk_simd(
    chunk: &[AclLine; 8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    flow: Flow,
) -> Option<usize> {
    let mut src_nets = [0u32; 8];
    let mut src_masks = [0u32; 8];
    let mut dst_nets = [0u32; 8];
    let mut dst_masks = [0u32; 8];
    let mut protos = [0u8; 8];
    let mut src_port_lo = [0u16; 8];
    let mut src_port_hi = [u16::MAX; 8];
    let mut dst_port_lo = [0u16; 8];
    let mut dst_port_hi = [u16::MAX; 8];

    for (i, line) in chunk.iter().enumerate() {
        if let Some(p) = line.src_prefix {
            src_nets[i] = p.network().to_bits();
            src_masks[i] = p.mask_bits();
        }
        if let Some(p) = line.dst_prefix {
            dst_nets[i] = p.network().to_bits();
            dst_masks[i] = p.mask_bits();
        }
        protos[i] = line.protocol.to_number().unwrap_or(0);
        if let Some(r) = line.src_ports.first() {
            src_port_lo[i] = r.start();
            src_port_hi[i] = r.end();
        }
        if let Some(r) = line.dst_ports.first() {
            dst_port_lo[i] = r.start();
            dst_port_hi[i] = r.end();
        }
    }

    hier_config_simd::first_matching_ipv4_rule_simd(
        &src_nets,
        &src_masks,
        &dst_nets,
        &dst_masks,
        &protos,
        &src_port_lo,
        &src_port_hi,
        &dst_port_lo,
        &dst_port_hi,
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
    if !matches!((flow.src_ip, flow.dst_ip), (IpAddr::V4(_), IpAddr::V4(_))) {
        return FilterResult {
            action: AclAction::Deny,
            matched_line: None,
            matched_line_name: None,
        };
    }
    for (idx, line) in acl.lines.iter().enumerate() {
        if !line_interface_allowed(
            &acl.name,
            idx,
            line.interface_match.as_ref(),
            config,
            iface,
            ctx,
        ) {
            continue;
        }
        let matched = if let Some(cfg) = config {
            ipv4_line_matches_with_config(cfg, line, flow, meta)
        } else {
            ipv4_line_matches(line, flow, meta)
        };
        if matched {
            return FilterResult {
                action: line.action,
                matched_line: Some(idx),
                matched_line_name: line.name.clone(),
            };
        }
    }
    FilterResult {
        action: AclAction::Deny,
        matched_line: None,
        matched_line_name: None,
    }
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
    if !matches!((flow.src_ip, flow.dst_ip), (IpAddr::V6(_), IpAddr::V6(_))) {
        return FilterResult {
            action: AclAction::Deny,
            matched_line: None,
            matched_line_name: None,
        };
    }
    let expanded_cow = config.map(|cfg| crate::nat_pbr::expand_ipv6_object_groups_cow(cfg, acl));
    let target_acl: &Ipv6AccessList = expanded_cow.as_deref().unwrap_or(acl);
    for (idx, line) in target_acl.lines.iter().enumerate() {
        if !line_interface_allowed(
            &target_acl.name,
            idx,
            line.interface_match.as_ref(),
            config,
            iface,
            ctx,
        ) {
            continue;
        }
        if ipv6_line_matches(line, flow, meta) {
            return FilterResult {
                action: line.action,
                matched_line: Some(idx),
                matched_line_name: line.name.clone(),
            };
        }
    }
    FilterResult {
        action: AclAction::Deny,
        matched_line: None,
        matched_line_name: None,
    }
}

fn line_interface_allowed(
    acl_name: &str,
    line_idx: usize,
    line_im: Option<&FilterInterfaceMatch>,
    config: Option<&NeutralConfig>,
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
        let _ = config;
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
    let family_bdd = HeaderSpace::encode_ipv4_only(arena)?;
    let mut net_og_cache: FxHashMap<(&str, bool), BddId> = FxHashMap::default();
    let mut svc_og_cache: FxHashMap<&str, BddId> = FxHashMap::default();
    let mut line_bdds = Vec::with_capacity(acl.lines.len());
    let mut effective_line_bdds = Vec::with_capacity(acl.lines.len());
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for (idx, line) in acl.lines.iter().enumerate() {
        let line_bdd = if line_interface_allowed(
            &acl.name,
            idx,
            line.interface_match.as_ref(),
            config,
            Some(iface),
            ctx,
        ) {
            if let Some(cfg) = config {
                encode_ipv4_line_with_config(
                    arena,
                    cfg,
                    line,
                    family_bdd,
                    &mut net_og_cache,
                    &mut svc_og_cache,
                )?
            } else {
                encode_ipv4_line(arena, line)?
            }
        } else {
            BddId::FALSE
        };
        let effective = arena.diff(line_bdd, matched)?;
        match line.action {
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
    let family_bdd = HeaderSpace::encode_ipv6_only(arena)?;
    let expanded_cow = config.map(|cfg| crate::nat_pbr::expand_ipv6_object_groups_cow(cfg, acl));
    let target_acl: &Ipv6AccessList = expanded_cow.as_deref().unwrap_or(acl);
    let mut line_bdds = Vec::with_capacity(target_acl.lines.len());
    let mut effective_line_bdds = Vec::with_capacity(target_acl.lines.len());
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for (idx, line) in target_acl.lines.iter().enumerate() {
        let line_bdd = if line_interface_allowed(
            &target_acl.name,
            idx,
            line.interface_match.as_ref(),
            config,
            Some(iface),
            ctx,
        ) {
            encode_ipv6_line(arena, line)?
        } else {
            BddId::FALSE
        };
        let effective = arena.diff(line_bdd, matched)?;
        match line.action {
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
        return FilterResult {
            action: AclAction::Deny,
            matched_line: None,
            matched_line_name: None,
        };
    };

    let src_bits = src_ip.to_bits();
    let dst_bits = dst_ip.to_bits();
    let (pairs, remainder) = acl.lines.as_chunks::<2>();
    for (pair_idx, pair) in pairs.iter().enumerate() {
        let base = pair_idx * 2;
        if pair.iter().all(is_pure_five_tuple_v6_line) {
            if let Some(hit) = match_ipv6_pair_simd(pair, src_bits, dst_bits, flow) {
                let idx = base + hit;
                let line = &acl.lines[idx];
                return FilterResult {
                    action: line.action,
                    matched_line: Some(idx),
                    matched_line_name: line.name.clone(),
                };
            }
            continue;
        }
        for (offset, line) in pair.iter().enumerate() {
            if ipv6_line_matches(line, flow, meta) {
                return FilterResult {
                    action: line.action,
                    matched_line: Some(base + offset),
                    matched_line_name: line.name.clone(),
                };
            }
        }
    }

    let rem_base = pairs.len() * 2;
    for (offset, line) in remainder.iter().enumerate() {
        if ipv6_line_matches(line, flow, meta) {
            return FilterResult {
                action: line.action,
                matched_line: Some(rem_base + offset),
                matched_line_name: line.name.clone(),
            };
        }
    }
    FilterResult {
        action: AclAction::Deny,
        matched_line: None,
        matched_line_name: None,
    }
}

fn is_pure_five_tuple_v6_line(line: &Ipv6AclLine) -> bool {
    line.tcp_flags.is_none()
        && line.icmp_type.is_none()
        && line.icmp_code.is_none()
        && line.dscps.is_empty()
        && line.ttl.is_none()
        && !line.tracked
        && line.interface_match.is_none()
        && line.src_ports.len() <= 1
        && line.dst_ports.len() <= 1
        && line.protocol.to_number() != Some(0)
}

fn match_ipv6_pair_simd(
    pair: &[Ipv6AclLine; 2],
    src_bits: u128,
    dst_bits: u128,
    flow: Flow,
) -> Option<usize> {
    let mut src_nets = [0u128; 2];
    let mut src_masks = [0u128; 2];
    let mut dst_nets = [0u128; 2];
    let mut dst_masks = [0u128; 2];
    let mut protos = [0u8; 2];
    let mut src_port_lo = [0u16; 2];
    let mut src_port_hi = [u16::MAX; 2];
    let mut dst_port_lo = [0u16; 2];
    let mut dst_port_hi = [u16::MAX; 2];

    for (i, line) in pair.iter().enumerate() {
        if let Some(p) = line.src_prefix {
            src_nets[i] = p.network().to_bits();
            src_masks[i] = p.mask_bits();
        }
        if let Some(p) = line.dst_prefix {
            dst_nets[i] = p.network().to_bits();
            dst_masks[i] = p.mask_bits();
        }
        protos[i] = line.protocol.to_number().unwrap_or(0);
        if let Some(r) = line.src_ports.first() {
            src_port_lo[i] = r.start();
            src_port_hi[i] = r.end();
        }
        if let Some(r) = line.dst_ports.first() {
            dst_port_lo[i] = r.start();
            dst_port_hi[i] = r.end();
        }
    }

    hier_config_simd::first_matching_ipv6_rule_simd(
        &src_nets,
        &src_masks,
        &dst_nets,
        &dst_masks,
        &protos,
        &src_port_lo,
        &src_port_hi,
        &dst_port_lo,
        &dst_port_hi,
        src_bits,
        dst_bits,
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
    )
}

/// Compiles an IPv4 [`IpAccessList`] into header-space BDDs in a single top-down pass.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds(
    arena: &mut BddArena,
    acl: &IpAccessList,
) -> Result<CompiledAcl, BddLimitError> {
    let family_bdd = HeaderSpace::encode_ipv4_only(arena)?;
    let mut line_bdds = Vec::with_capacity(acl.lines.len());
    let mut effective_line_bdds = Vec::with_capacity(acl.lines.len());
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for line in &acl.lines {
        let line_bdd = encode_ipv4_line(arena, line)?;
        let effective = arena.diff(line_bdd, matched)?;
        match line.action {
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
    let family_bdd = HeaderSpace::encode_ipv4_only(arena)?;
    let mut net_og_cache: FxHashMap<(&str, bool), BddId> = FxHashMap::default();
    let mut svc_og_cache: FxHashMap<&str, BddId> = FxHashMap::default();
    let mut line_bdds = Vec::with_capacity(acl.lines.len());
    let mut effective_line_bdds = Vec::with_capacity(acl.lines.len());
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for line in &acl.lines {
        let line_bdd = encode_ipv4_line_with_config(
            arena,
            config,
            line,
            family_bdd,
            &mut net_og_cache,
            &mut svc_og_cache,
        )?;
        let effective = arena.diff(line_bdd, matched)?;
        match line.action {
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

/// Compiles an IPv6 [`Ipv6AccessList`] into header-space BDDs in a single top-down pass.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_ipv6_acl_to_bdds(
    arena: &mut BddArena,
    acl: &Ipv6AccessList,
) -> Result<CompiledAcl, BddLimitError> {
    let family_bdd = HeaderSpace::encode_ipv6_only(arena)?;
    let mut line_bdds = Vec::with_capacity(acl.lines.len());
    let mut effective_line_bdds = Vec::with_capacity(acl.lines.len());
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for line in &acl.lines {
        let line_bdd = encode_ipv6_line(arena, line)?;
        let effective = arena.diff(line_bdd, matched)?;
        match line.action {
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

/// Exact per-line bounding box for fast IPv4 ACL overlap filtering.
#[derive(Debug, Clone, Copy)]
struct Ipv4LineBbox {
    proto: Option<u8>,
    src_lo: u32,
    src_hi: u32,
    dst_lo: u32,
    dst_hi: u32,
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

impl Ipv4LineBbox {
    fn from_line(line: &AclLine) -> Self {
        let mut invalid_field = false;
        let (src_lo, src_hi) = match line.src_prefix {
            Some(pfx) if pfx.prefix_len() <= 32 => {
                let net = pfx.network().to_bits();
                let host_mask = !pfx.mask_bits();
                (net, net | host_mask)
            }
            Some(_) => {
                invalid_field = true;
                (0, 0)
            }
            None => (0, u32::MAX),
        };
        let (dst_lo, dst_hi) = match line.dst_prefix {
            Some(pfx) if pfx.prefix_len() <= 32 => {
                let net = pfx.network().to_bits();
                let host_mask = !pfx.mask_bits();
                (net, net | host_mask)
            }
            Some(_) => {
                invalid_field = true;
                (0, 0)
            }
            None => (0, u32::MAX),
        };
        let (src_port_lo, src_port_hi) = port_list_bounds(&line.src_ports);
        let (dst_port_lo, dst_port_hi) = port_list_bounds(&line.dst_ports);
        let exact_dst_port =
            if line.dst_ports.len() == 1 && line.dst_ports[0].start() == line.dst_ports[0].end() {
                Some(line.dst_ports[0].start())
            } else {
                None
            };
        if line.ttl.is_some_and(is_empty_ttl_match)
            || (!line.dscps.is_empty() && line.dscps.iter().all(|&d| d > 63))
        {
            invalid_field = true;
        }
        Self {
            proto: line.protocol.to_number(),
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
    const fn overlaps(self, other: Self) -> bool {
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

fn get_or_encode_ipv4_line(
    arena: &mut BddArena,
    lines: &[AclLine],
    cache: &mut [Option<BddId>],
    idx: usize,
) -> Result<BddId, BddLimitError> {
    if let Some(bdd) = cache[idx] {
        return Ok(bdd);
    }
    let bdd = encode_ipv4_line(arena, &lines[idx])?;
    cache[idx] = Some(bdd);
    Ok(bdd)
}

struct Ipv4ReachabilityIndex {
    bboxes: Vec<Ipv4LineBbox>,
    exact_buckets: FxHashMap<(u8, u16), Vec<usize>>,
    proto_exact_ports: FxHashMap<u8, Vec<usize>>,
    proto_wildcard_port: FxHashMap<u8, Vec<usize>>,
    any_proto_lines: Vec<usize>,
    proto_seen: [u64; 4],
}

impl Ipv4ReachabilityIndex {
    fn new(lines: &[AclLine]) -> Self {
        let bboxes = lines.iter().map(Ipv4LineBbox::from_line).collect();
        Self {
            bboxes,
            exact_buckets: FxHashMap::default(),
            proto_exact_ports: FxHashMap::default(),
            proto_wildcard_port: FxHashMap::default(),
            any_proto_lines: Vec::new(),
            proto_seen: [0u64; 4],
        }
    }

    fn extend_overlapping(&self, list: &[usize], bbox: Ipv4LineBbox, out: &mut Vec<usize>) {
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
    if acl.lines.is_empty() {
        return Ok(Vec::new());
    }
    let mut index = Ipv4ReachabilityIndex::new(&acl.lines);
    let mut encoded_cache: Vec<Option<BddId>> = vec![None; acl.lines.len()];
    let mut candidates: Vec<usize> = Vec::new();
    let mut shadowed = Vec::new();

    for (idx, line) in acl.lines.iter().enumerate() {
        let bbox = index.bboxes[idx];
        if bbox.invalid_field {
            let raw = get_or_encode_ipv4_line(arena, &acl.lines, &mut encoded_cache, idx)?;
            if !arena.is_sat(raw) {
                shadowed.push(ShadowedLine {
                    line_index: idx,
                    line_name: line.name.clone(),
                    blocking_lines: Vec::new(),
                    independently_unmatchable: true,
                });
                continue;
            }
        }

        let might_be_shadowed = index.collect_candidates(idx, &mut candidates);
        if might_be_shadowed && !candidates.is_empty() {
            candidates.sort_unstable();
            let raw_i = get_or_encode_ipv4_line(arena, &acl.lines, &mut encoded_cache, idx)?;
            if !arena.is_sat(raw_i) {
                shadowed.push(ShadowedLine {
                    line_index: idx,
                    line_name: line.name.clone(),
                    blocking_lines: Vec::new(),
                    independently_unmatchable: true,
                });
                continue;
            }
            let mut remaining = raw_i;
            let mut local_blockers: Vec<usize> = Vec::new();
            for &earlier_idx in &candidates {
                let raw_j =
                    get_or_encode_ipv4_line(arena, &acl.lines, &mut encoded_cache, earlier_idx)?;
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
                    line_name: line.name.clone(),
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

/// Encodes a single IPv4 [`AclLine`] into a header-space [`BddId`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn encode_ipv4_acl_line(arena: &mut BddArena, line: &AclLine) -> Result<BddId, BddLimitError> {
    encode_ipv4_line(arena, line)
}

/// Encodes a single IPv6 [`Ipv6AclLine`] into a header-space [`BddId`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn encode_ipv6_acl_line(
    arena: &mut BddArena,
    line: &Ipv6AclLine,
) -> Result<BddId, BddLimitError> {
    encode_ipv6_line(arena, line)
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

/// Evaluates an IPv6 [`Ipv6AccessList`] after expanding any network or service
/// object-group references against `config`.
#[must_use]
pub fn test_ipv6_filter_with_config(
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
    flow: Flow,
) -> FilterResult {
    let expanded = crate::nat_pbr::expand_ipv6_object_groups_cow(config, acl);
    test_ipv6_filter(&expanded, flow)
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
    let expanded = crate::nat_pbr::expand_ipv6_object_groups_cow(config, acl);
    ipv6_filter_line_reachability(arena, &expanded)
}

#[derive(Debug, Clone, Copy)]
struct Ipv6LineBbox {
    proto: Option<u8>,
    src_lo: u128,
    src_hi: u128,
    dst_lo: u128,
    dst_hi: u128,
    src_port_lo: u16,
    src_port_hi: u16,
    dst_port_lo: u16,
    dst_port_hi: u16,
    exact_dst_port: Option<u16>,
    invalid_field: bool,
}

impl Ipv6LineBbox {
    fn from_line(line: &Ipv6AclLine) -> Self {
        let mut invalid_field = false;
        let (src_lo, src_hi) = match line.src_prefix {
            Some(pfx) if pfx.prefix_len() <= 128 => {
                let net = pfx.canonical().addr().to_bits();
                let mask = if pfx.prefix_len() == 0 {
                    0u128
                } else {
                    !0u128 << (128 - pfx.prefix_len())
                };
                (net, net | !mask)
            }
            Some(_) => {
                invalid_field = true;
                (0, 0)
            }
            None => (0, u128::MAX),
        };
        let (dst_lo, dst_hi) = match line.dst_prefix {
            Some(pfx) if pfx.prefix_len() <= 128 => {
                let net = pfx.canonical().addr().to_bits();
                let mask = if pfx.prefix_len() == 0 {
                    0u128
                } else {
                    !0u128 << (128 - pfx.prefix_len())
                };
                (net, net | !mask)
            }
            Some(_) => {
                invalid_field = true;
                (0, 0)
            }
            None => (0, u128::MAX),
        };
        let (src_port_lo, src_port_hi) = port_list_bounds(&line.src_ports);
        let (dst_port_lo, dst_port_hi) = port_list_bounds(&line.dst_ports);
        let exact_dst_port =
            if line.dst_ports.len() == 1 && line.dst_ports[0].start() == line.dst_ports[0].end() {
                Some(line.dst_ports[0].start())
            } else {
                None
            };
        if line.ttl.is_some_and(is_empty_ttl_match)
            || (!line.dscps.is_empty() && line.dscps.iter().all(|&d| d > 63))
        {
            invalid_field = true;
        }
        Self {
            proto: line.protocol.to_number(),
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
    const fn overlaps(self, other: Self) -> bool {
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

fn get_or_encode_ipv6_line(
    arena: &mut BddArena,
    lines: &[Ipv6AclLine],
    cache: &mut [Option<BddId>],
    idx: usize,
) -> Result<BddId, BddLimitError> {
    if let Some(bdd) = cache[idx] {
        return Ok(bdd);
    }
    let bdd = encode_ipv6_line(arena, &lines[idx])?;
    cache[idx] = Some(bdd);
    Ok(bdd)
}

struct Ipv6ReachabilityIndex {
    bboxes: Vec<Ipv6LineBbox>,
    exact_buckets: FxHashMap<(u8, u16), Vec<usize>>,
    proto_exact_ports: FxHashMap<u8, Vec<usize>>,
    proto_wildcard_port: FxHashMap<u8, Vec<usize>>,
    any_proto_lines: Vec<usize>,
    proto_seen: [u64; 4],
}

impl Ipv6ReachabilityIndex {
    fn new(lines: &[Ipv6AclLine]) -> Self {
        let bboxes = lines.iter().map(Ipv6LineBbox::from_line).collect();
        Self {
            bboxes,
            exact_buckets: FxHashMap::default(),
            proto_exact_ports: FxHashMap::default(),
            proto_wildcard_port: FxHashMap::default(),
            any_proto_lines: Vec::new(),
            proto_seen: [0u64; 4],
        }
    }

    fn extend_overlapping(&self, list: &[usize], bbox: Ipv6LineBbox, out: &mut Vec<usize>) {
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
    if acl.lines.is_empty() {
        return Ok(Vec::new());
    }
    let mut index = Ipv6ReachabilityIndex::new(&acl.lines);
    let mut encoded_cache: Vec<Option<BddId>> = vec![None; acl.lines.len()];
    let mut candidates: Vec<usize> = Vec::new();
    let mut shadowed = Vec::new();

    for (idx, line) in acl.lines.iter().enumerate() {
        let bbox = index.bboxes[idx];
        if bbox.invalid_field {
            let raw = get_or_encode_ipv6_line(arena, &acl.lines, &mut encoded_cache, idx)?;
            if !arena.is_sat(raw) {
                shadowed.push(ShadowedLine {
                    line_index: idx,
                    line_name: line.name.clone(),
                    blocking_lines: Vec::new(),
                    independently_unmatchable: true,
                });
                continue;
            }
        }

        let might_be_shadowed = index.collect_candidates(idx, &mut candidates);
        if might_be_shadowed && !candidates.is_empty() {
            candidates.sort_unstable();
            let raw_i = get_or_encode_ipv6_line(arena, &acl.lines, &mut encoded_cache, idx)?;
            if !arena.is_sat(raw_i) {
                shadowed.push(ShadowedLine {
                    line_index: idx,
                    line_name: line.name.clone(),
                    blocking_lines: Vec::new(),
                    independently_unmatchable: true,
                });
                continue;
            }
            let mut remaining = raw_i;
            let mut local_blockers: Vec<usize> = Vec::new();
            for &earlier_idx in &candidates {
                let raw_j =
                    get_or_encode_ipv6_line(arena, &acl.lines, &mut encoded_cache, earlier_idx)?;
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
                    line_name: line.name.clone(),
                    blocking_lines: local_blockers,
                    independently_unmatchable: false,
                });
                continue;
            }
        }

        index.insert(idx);
    }

    Ok(shadowed)
}

fn ipv4_line_matches(line: &AclLine, flow: Flow, meta: PacketMeta) -> bool {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return false;
    };
    if let Some(src_prefix) = line.src_prefix
        && !src_prefix.contains(src_ip)
    {
        return false;
    }
    if let Some(dst_prefix) = line.dst_prefix
        && !dst_prefix.contains(dst_ip)
    {
        return false;
    }
    if !extended_meta_matches(&line.dscps, line.ttl, line.tracked, meta) {
        return false;
    }
    let effective_tcp_flags = if flow.ip_protocol != 6
        && line.protocol == IpProtocol::Any
        && line
            .name
            .as_deref()
            .is_some_and(|n| n.contains("ESTABLISHED") || n.contains("RELATED"))
    {
        if !meta.tracked {
            return false;
        }
        None
    } else {
        line.tcp_flags
    };
    common_l4_matches(
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        effective_tcp_flags,
        line.icmp_type,
        line.icmp_code,
        flow,
    )
}

fn ipv6_line_matches(line: &Ipv6AclLine, flow: Flow, meta: PacketMeta) -> bool {
    let (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return false;
    };
    if let Some(src_prefix) = line.src_prefix
        && !hier_config_simd::ipv6_prefix_matches_simd(
            src_ip.to_bits(),
            src_prefix.addr().to_bits(),
            src_prefix.prefix_len(),
        )
    {
        return false;
    }
    if let Some(dst_prefix) = line.dst_prefix
        && !hier_config_simd::ipv6_prefix_matches_simd(
            dst_ip.to_bits(),
            dst_prefix.addr().to_bits(),
            dst_prefix.prefix_len(),
        )
    {
        return false;
    }
    if !extended_meta_matches(&line.dscps, line.ttl, line.tracked, meta) {
        return false;
    }
    let effective_tcp_flags = if flow.ip_protocol != 6
        && line.protocol == IpProtocol::Any
        && line
            .name
            .as_deref()
            .is_some_and(|n| n.contains("ESTABLISHED") || n.contains("RELATED"))
    {
        if !meta.tracked {
            return false;
        }
        None
    } else {
        line.tcp_flags
    };
    common_l4_matches(
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        effective_tcp_flags,
        line.icmp_type,
        line.icmp_code,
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

fn common_l4_matches(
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

fn encode_ipv4_line(arena: &mut BddArena, line: &AclLine) -> Result<BddId, BddLimitError> {
    let mut acc = HeaderSpace::encode_ipv4_only(arena)?;
    if let Some(src) = line.src_prefix {
        let Ok(hs) = HsIpv4Prefix::new(src.addr(), src.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let bdd = HeaderSpace::encode_src_ipv4_prefix(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    if let Some(dst) = line.dst_prefix {
        let Ok(hs) = HsIpv4Prefix::new(dst.addr(), dst.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let bdd = HeaderSpace::encode_dst_ipv4_prefix(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    let acc = encode_common_l4(
        arena,
        acc,
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
    )?;
    encode_extended_meta(arena, acc, &line.dscps, line.ttl, line.tracked)
}

fn encode_ipv6_line(arena: &mut BddArena, line: &Ipv6AclLine) -> Result<BddId, BddLimitError> {
    let mut acc = HeaderSpace::encode_ipv6_only(arena)?;
    if let Some(src) = line.src_prefix {
        let Ok(hs) = HsIpv6Prefix::new(src.addr(), src.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let bdd = HeaderSpace::encode_src_ipv6_prefix(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    if let Some(dst) = line.dst_prefix {
        let Ok(hs) = HsIpv6Prefix::new(dst.addr(), dst.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let bdd = HeaderSpace::encode_dst_ipv6_prefix(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    let acc = encode_common_l4(
        arena,
        acc,
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
    )?;
    encode_extended_meta(arena, acc, &line.dscps, line.ttl, line.tracked)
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
fn encode_common_l4(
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
    if !src_ports.is_empty() {
        let mut union = BddId::FALSE;
        for range in src_ports {
            if let Ok(hs) = HsPortRange::new(range.start(), range.end()) {
                let bdd = HeaderSpace::encode_src_port_range(arena, hs)?;
                union = arena.or(union, bdd)?;
            }
        }
        acc = arena.and(acc, union)?;
    }
    if !dst_ports.is_empty() {
        let mut union = BddId::FALSE;
        for range in dst_ports {
            if let Ok(hs) = HsPortRange::new(range.start(), range.end()) {
                let bdd = HeaderSpace::encode_dst_port_range(arena, hs)?;
                union = arena.or(union, bdd)?;
            }
        }
        acc = arena.and(acc, union)?;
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

fn ipv4_line_matches_with_config(
    config: &NeutralConfig,
    line: &AclLine,
    flow: Flow,
    meta: PacketMeta,
) -> bool {
    if line.src_object_group.is_none()
        && line.dst_object_group.is_none()
        && line.service_object_group.is_none()
    {
        return ipv4_line_matches(line, flow, meta);
    }
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return false;
    };
    if !extended_meta_matches(&line.dscps, line.ttl, line.tracked, meta) {
        return false;
    }
    if let Some(ref group_name) = line.src_object_group {
        let mut visited = FxHashSet::default();
        let matched = if let Some(base) = group_name.strip_prefix('!') {
            !network_og_contains(config, base, src_ip, &mut visited)
        } else {
            network_og_contains(config, group_name, src_ip, &mut visited)
        };
        if !matched {
            return false;
        }
    } else if let Some(src_prefix) = line.src_prefix
        && !src_prefix.contains(src_ip)
    {
        return false;
    }

    if let Some(ref group_name) = line.dst_object_group {
        let mut visited = FxHashSet::default();
        let matched = if let Some(base) = group_name.strip_prefix('!') {
            !network_og_contains(config, base, dst_ip, &mut visited)
        } else {
            network_og_contains(config, group_name, dst_ip, &mut visited)
        };
        if !matched {
            return false;
        }
    } else if let Some(dst_prefix) = line.dst_prefix
        && !dst_prefix.contains(dst_ip)
    {
        return false;
    }

    if let Some(flags) = line.tcp_flags {
        let stateful_non_tcp = flow.ip_protocol != 6
            && line.protocol == IpProtocol::Any
            && line
                .name
                .as_deref()
                .is_some_and(|n| n.contains("ESTABLISHED") || n.contains("RELATED"));
        if stateful_non_tcp {
            if !meta.tracked {
                return false;
            }
        } else if !flags.matches(flow.tcp_flags.bits()) {
            return false;
        }
    }

    if let Some(ref group_name) = line.service_object_group {
        let mut visited = FxHashSet::default();
        return service_og_matches(config, group_name, flow, &mut visited);
    }

    common_l4_matches(
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        None,
        line.icmp_type,
        line.icmp_code,
        flow,
    )
}

fn network_og_contains<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    ip: Ipv4Addr,
    visited: &mut FxHashSet<&'a str>,
) -> bool {
    if !visited.insert(name) {
        return false;
    }
    let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(name))
    else {
        return false;
    };
    if group.prefixes.iter().any(|p| p.contains(ip)) {
        return true;
    }
    group
        .nested_groups
        .iter()
        .any(|nested| network_og_contains(config, nested, ip, visited))
}

fn service_og_matches<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    flow: Flow,
    visited: &mut FxHashSet<&'a str>,
) -> bool {
    if !visited.insert(name) {
        return false;
    }
    let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get(name))
    else {
        return false;
    };
    if group.entries.iter().any(|entry| {
        common_l4_matches(
            entry.protocol,
            &entry.src_ports,
            &entry.dst_ports,
            None,
            entry.icmp_type,
            entry.icmp_code,
            flow,
        )
    }) {
        return true;
    }
    group
        .nested_groups
        .iter()
        .any(|nested| service_og_matches(config, nested, flow, visited))
}

fn encode_ipv4_line_with_config<'a>(
    arena: &mut BddArena,
    config: &'a NeutralConfig,
    line: &'a AclLine,
    family_bdd: BddId,
    net_og_cache: &mut FxHashMap<(&'a str, bool), BddId>,
    svc_og_cache: &mut FxHashMap<&'a str, BddId>,
) -> Result<BddId, BddLimitError> {
    if line.src_object_group.is_none()
        && line.dst_object_group.is_none()
        && line.service_object_group.is_none()
    {
        return encode_ipv4_line(arena, line);
    }

    let mut acc = family_bdd;

    if let Some(group_name) = line.src_object_group.as_deref() {
        let src_bdd = compile_network_og_bdd(arena, config, group_name, true, net_og_cache)?;
        acc = arena.and(acc, src_bdd)?;
    } else if let Some(src) = line.src_prefix {
        let Ok(hs) = HsIpv4Prefix::new(src.addr(), src.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let bdd = HeaderSpace::encode_src_ipv4_prefix(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    if acc.is_false() {
        return Ok(BddId::FALSE);
    }

    if let Some(group_name) = line.dst_object_group.as_deref() {
        let dst_bdd = compile_network_og_bdd(arena, config, group_name, false, net_og_cache)?;
        acc = arena.and(acc, dst_bdd)?;
    } else if let Some(dst) = line.dst_prefix {
        let Ok(hs) = HsIpv4Prefix::new(dst.addr(), dst.prefix_len()) else {
            return Ok(BddId::FALSE);
        };
        let bdd = HeaderSpace::encode_dst_ipv4_prefix(arena, hs)?;
        acc = arena.and(acc, bdd)?;
    }
    if acc.is_false() {
        return Ok(BddId::FALSE);
    }

    if let Some(group_name) = line.service_object_group.as_deref() {
        let service_bdd = compile_service_og_bdd(arena, config, group_name, svc_og_cache)?;
        acc = arena.and(acc, service_bdd)?;
        if let Some(flags) = line.tcp_flags {
            let flags_bdd =
                HeaderSpace::encode_tcp_flags(arena, TcpFlagsMatch::new(flags.mask, flags.value))?;
            acc = arena.and(acc, flags_bdd)?;
        }
        return encode_extended_meta(arena, acc, &line.dscps, line.ttl, line.tracked);
    }

    let acc = encode_common_l4(
        arena,
        acc,
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
    )?;
    encode_extended_meta(arena, acc, &line.dscps, line.ttl, line.tracked)
}

fn compile_network_og_bdd<'a>(
    arena: &mut BddArena,
    config: &'a NeutralConfig,
    name: &'a str,
    is_src: bool,
    cache: &mut FxHashMap<(&'a str, bool), BddId>,
) -> Result<BddId, BddLimitError> {
    if let Some(&cached) = cache.get(&(name, is_src)) {
        return Ok(cached);
    }
    if let Some(base) = name.strip_prefix('!') {
        let pos = compile_network_og_bdd(arena, config, base, is_src, cache)?;
        let neg = arena.not(pos)?;
        cache.insert((name, is_src), neg);
        return Ok(neg);
    }
    let mut visited = FxHashSet::default();
    let mut prefixes = Vec::new();
    collect_network_og_prefixes_bdd(config, name, &mut visited, &mut prefixes);
    let mut prefix_bdds = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        if let Ok(hs) = HsIpv4Prefix::new(prefix.addr(), prefix.prefix_len()) {
            let bdd = if is_src {
                HeaderSpace::encode_src_ipv4_prefix(arena, hs)?
            } else {
                HeaderSpace::encode_dst_ipv4_prefix(arena, hs)?
            };
            prefix_bdds.push(bdd);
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
    collect_service_og_entries_bdd(config, name, &mut visited, &mut entries);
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

fn collect_network_og_prefixes_bdd<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<IrIpv4Prefix>,
) {
    if !visited.insert(name) {
        return;
    }
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(name))
    {
        out.extend_from_slice(&group.prefixes);
        for nested in &group.nested_groups {
            collect_network_og_prefixes_bdd(config, nested, visited, out);
        }
    }
}

fn collect_service_og_entries_bdd<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visited: &mut FxHashSet<&'a str>,
    out: &mut Vec<&'a ServiceObjectEntry>,
) {
    if !visited.insert(name) {
        return;
    }
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get(name))
    {
        out.extend(group.entries.iter());
        for nested in &group.nested_groups {
            collect_service_og_entries_bdd(config, nested, visited, out);
        }
    }
}
