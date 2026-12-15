//! Stateless IPv4 and IPv6 ACL concrete evaluator, BDD compiler, and shadowed-line detector.
//!
//! Provides:
//! - Concrete packet matching via [`test_filter`] (IPv4) and [`test_ipv6_filter`] (IPv6)
//! - Top-down BDD compilation via [`compile_acl_to_bdds`] and [`compile_ipv6_acl_to_bdds`]
//! - Shadowed / unreachable line detection via [`filter_line_reachability`] and
//!   [`ipv6_filter_line_reachability`]

use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList,
    Ipv6AclLine, NeutralConfig, PortRange as IrPortRange, ServiceObjectEntry, SoaIpv4AclMatcher,
    TcpFlags as IrTcpFlags,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlagsMatch,
};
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
            if ipv4_line_matches(line, flow) {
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
        if ipv4_line_matches(line, flow) {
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
    for (idx, line) in acl.lines.iter().enumerate() {
        if ipv4_line_matches_with_config(config, line, flow) {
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

/// Evaluates a concrete IPv6 [`Flow`] against an [`Ipv6AccessList`].
///
/// Returns the first matching line's action and index, or an implicit [`AclAction::Deny`]
/// with `matched_line: None` if no line matches (or if `flow` is not IPv6).
pub fn test_ipv6_filter(acl: &Ipv6AccessList, flow: Flow) -> FilterResult {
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
            if ipv6_line_matches(line, flow) {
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
        if ipv6_line_matches(line, flow) {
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

/// Identifies shadowed or unreachable lines in an IPv4 [`IpAccessList`]
/// (`filterLineReachability`).
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn filter_line_reachability(
    arena: &mut BddArena,
    acl: &IpAccessList,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let compiled = compile_acl_to_bdds(arena, acl)?;
    let names: Vec<Option<String>> = acl.lines.iter().map(|l| l.name.clone()).collect();
    collect_shadowed_lines(arena, &compiled, &names)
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

/// Identifies shadowed or unreachable lines in an IPv6 [`Ipv6AccessList`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn ipv6_filter_line_reachability(
    arena: &mut BddArena,
    acl: &Ipv6AccessList,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let compiled = compile_ipv6_acl_to_bdds(arena, acl)?;
    let names: Vec<Option<String>> = acl.lines.iter().map(|l| l.name.clone()).collect();
    collect_shadowed_lines(arena, &compiled, &names)
}

fn collect_shadowed_lines(
    arena: &mut BddArena,
    compiled: &CompiledAcl,
    names: &[Option<String>],
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let mut shadowed = Vec::new();
    for (idx, &effective) in compiled.effective_line_bdds.iter().enumerate() {
        if arena.is_sat(effective) {
            continue;
        }
        let raw = compiled.line_bdds[idx];
        let independently_unmatchable = !arena.is_sat(raw);
        let mut blocking_lines = Vec::new();
        if !independently_unmatchable {
            for (earlier_idx, &earlier_eff) in
                compiled.effective_line_bdds[..idx].iter().enumerate()
            {
                let overlap = arena.and(earlier_eff, raw)?;
                if arena.is_sat(overlap) {
                    blocking_lines.push(earlier_idx);
                }
            }
        }
        shadowed.push(ShadowedLine {
            line_index: idx,
            line_name: names.get(idx).cloned().flatten(),
            blocking_lines,
            independently_unmatchable,
        });
    }
    Ok(shadowed)
}

fn ipv4_line_matches(line: &AclLine, flow: Flow) -> bool {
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
    common_l4_matches(
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        flow,
    )
}

fn ipv6_line_matches(line: &Ipv6AclLine, flow: Flow) -> bool {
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
    common_l4_matches(
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        flow,
    )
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
    encode_common_l4(
        arena,
        acc,
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
    )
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
    encode_common_l4(
        arena,
        acc,
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
    )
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

fn ipv4_line_matches_with_config(config: &NeutralConfig, line: &AclLine, flow: Flow) -> bool {
    if line.src_object_group.is_none()
        && line.dst_object_group.is_none()
        && line.service_object_group.is_none()
    {
        return ipv4_line_matches(line, flow);
    }
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (flow.src_ip, flow.dst_ip) else {
        return false;
    };
    if let Some(ref group_name) = line.src_object_group {
        let mut visited = FxHashSet::default();
        if !network_og_contains(config, group_name, src_ip, &mut visited) {
            return false;
        }
    } else if let Some(src_prefix) = line.src_prefix
        && !src_prefix.contains(src_ip)
    {
        return false;
    }

    if let Some(ref group_name) = line.dst_object_group {
        let mut visited = FxHashSet::default();
        if !network_og_contains(config, group_name, dst_ip, &mut visited) {
            return false;
        }
    } else if let Some(dst_prefix) = line.dst_prefix
        && !dst_prefix.contains(dst_ip)
    {
        return false;
    }

    if let Some(flags) = line.tcp_flags
        && !flags.matches(flow.tcp_flags.bits())
    {
        return false;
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
    let Some(group) = config.network_object_groups.get(name) else {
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
    let Some(group) = config.service_object_groups.get(name) else {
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
        return Ok(acc);
    }

    encode_common_l4(
        arena,
        acc,
        line.protocol,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
    )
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
    if let Some(group) = config.network_object_groups.get(name) {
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
    if let Some(group) = config.service_object_groups.get(name) {
        out.extend(group.entries.iter());
        for nested in &group.nested_groups {
            collect_service_og_entries_bdd(config, nested, visited, out);
        }
    }
}
