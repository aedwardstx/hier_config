//! Stateless IPv4 and IPv6 ACL concrete evaluator, BDD compiler, and shadowed-line detector.
//!
//! Provides:
//! - Concrete packet matching via [`test_filter`] (IPv4) and [`test_ipv6_filter`] (IPv6)
//! - Top-down BDD compilation via [`compile_acl_to_bdds`] and [`compile_ipv6_acl_to_bdds`]
//! - Shadowed / unreachable line detection via [`filter_line_reachability`] and
//!   [`ipv6_filter_line_reachability`]

use std::net::IpAddr;

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    PortRange as IrPortRange, TcpFlags as IrTcpFlags,
};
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
    for (idx, line) in acl.lines.iter().enumerate() {
        if ipv4_line_matches(line, flow) {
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

/// Evaluates a concrete IPv4 [`Flow`] against an [`IpAccessList`], expanding any
/// network or service object-group references against `config`.
pub fn test_filter_with_config(
    config: &NeutralConfig,
    acl: &IpAccessList,
    flow: Flow,
) -> FilterResult {
    let expanded = expand_object_groups_cow(config, acl);
    test_filter(&expanded, flow)
}

/// Evaluates a concrete IPv6 [`Flow`] against an [`Ipv6AccessList`].
///
/// Returns the first matching line's action and index, or an implicit [`AclAction::Deny`]
/// with `matched_line: None` if no line matches (or if `flow` is not IPv6).
pub fn test_ipv6_filter(acl: &Ipv6AccessList, flow: Flow) -> FilterResult {
    for (idx, line) in acl.lines.iter().enumerate() {
        if ipv6_line_matches(line, flow) {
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

/// Compiles an IPv4 [`IpAccessList`] into header-space BDDs after expanding any
/// network or service object-group references against `config`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_acl_to_bdds_with_config(
    arena: &mut BddArena,
    config: &NeutralConfig,
    acl: &IpAccessList,
) -> Result<CompiledAcl, BddLimitError> {
    let expanded = expand_object_groups_cow(config, acl);
    compile_acl_to_bdds(arena, &expanded)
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
