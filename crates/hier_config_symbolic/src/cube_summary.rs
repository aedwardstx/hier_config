//! Human-readable header-cube summarization over 336-bit packet-header ROBDDs.
//!
//! Exploits the field-contiguous variable ordering of [`crate::header_space`]
//! (`ip_version -> dst_ip -> ip_protocol -> dst_port -> src_ip -> src_port -> icmp_type ...`)
//! and ROBDD canonical continuation sharing (`BddId` equality in `O(1)`) to group
//! equivalent prefixes, protocols, and port intervals into concise [`HeaderCubeSummary`]
//! records without mutating [`BddArena`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddVar};
use crate::header_space::{
    DEFAULT_PACKET_TTL, Flow, FlowWitness, PacketMeta, TcpFlags, VAR_DSCP_BASE, VAR_DST_IP_BASE,
    VAR_DST_PORT_BASE, VAR_ICMP_CODE_BASE, VAR_ICMP_TYPE_BASE, VAR_IP_PROTOCOL_BASE,
    VAR_IP_VERSION, VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE, VAR_TCP_FLAGS_BASE, VAR_TRACKED,
    VAR_TTL_BASE,
};

/// Human-readable summary of a header-space equivalence cube extracted from a BDD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderCubeSummary {
    /// Address family (`"ipv4"` or `"ipv6"`).
    pub ip_version: String,
    /// Human-readable IP protocol summary (e.g. `"TCP"`, `"UDP"`, `"ICMP"`, `"ICMPv6"`, `"ANY"`).
    pub protocol: String,
    /// Human-readable source IP CIDR/range summary (e.g. `"10.42.10.0/24"`, `"any"`).
    pub src_ips: String,
    /// Human-readable destination IP CIDR/range summary (e.g. `"10.100.20.50/32"`, `"any"`).
    pub dst_ips: String,
    /// Human-readable source L4 port summary (e.g. `"any"`, `"1024-65535"`).
    pub src_ports: String,
    /// Human-readable destination L4 port or ICMP type summary (e.g. `"80, 443"`, `"echo-request (8)"`, `"any"`).
    pub dst_ports: String,
    /// Concrete packet witness guaranteed to satisfy this cube.
    pub witness: Flow,
    /// Concrete packet metadata (`dscp`, `ttl`, `tracked`) paired with [`Self::witness`].
    #[serde(default)]
    pub witness_meta: PacketMeta,
}

impl HeaderCubeSummary {
    /// Returns [`Self::witness`] paired with [`Self::witness_meta`] as a [`FlowWitness`].
    #[must_use]
    pub const fn witness_with_meta(&self) -> FlowWitness {
        FlowWitness {
            flow: self.witness,
            meta: self.witness_meta,
        }
    }
}

/// Summarizes a satisfiable header-space ROBDD `bdd` into at most `max_cubes`
/// human-readable IPv4/IPv6/protocol/port [`HeaderCubeSummary`] entries.
#[must_use]
pub fn summarize_header_space(
    arena: &BddArena,
    bdd: BddId,
    max_cubes: usize,
) -> Vec<HeaderCubeSummary> {
    if bdd.is_false() || max_cubes == 0 {
        return Vec::new();
    }

    let (v4_root, v6_root) = match arena.node(bdd) {
        Some((var, low, high)) if var == VAR_IP_VERSION => (low, high),
        None | Some(_) => (bdd, bdd),
    };

    let mut out = Vec::new();
    if !v4_root.is_false() && !v6_root.is_false() && max_cubes >= 2 {
        let v4_budget = max_cubes.div_ceil(2);
        summarize_family(arena, v4_root, false, v4_budget, &mut out);
        let rem = max_cubes.saturating_sub(out.len());
        summarize_family(arena, v6_root, true, rem, &mut out);
        if out.len() < max_cubes && v4_budget < max_cubes {
            // Top up IPv4 if IPv6 used fewer than its share.
            let mut extra = Vec::new();
            summarize_family(arena, v4_root, false, max_cubes, &mut extra);
            for item in extra {
                if out.len() >= max_cubes {
                    break;
                }
                if !out.contains(&item) {
                    out.push(item);
                }
            }
        }
    } else {
        if !v4_root.is_false() {
            summarize_family(arena, v4_root, false, max_cubes, &mut out);
        }
        if out.len() < max_cubes && !v6_root.is_false() {
            let rem = max_cubes.saturating_sub(out.len());
            summarize_family(arena, v6_root, true, rem, &mut out);
        }
    }
    out.truncate(max_cubes);
    out
}

#[allow(clippy::too_many_lines)]
fn summarize_family(
    arena: &BddArena,
    family_bdd: BddId,
    is_v6: bool,
    budget: usize,
    out: &mut Vec<HeaderCubeSummary>,
) {
    if family_bdd.is_false() || budget == 0 {
        return;
    }
    let branch_cap = budget.saturating_mul(4).max(16);
    let ip_bits: u16 = if is_v6 { 128 } else { 32 };

    let dst_groups = extract_ip_field_groups(
        arena,
        advance_past_unused(arena, family_bdd, VAR_DST_IP_BASE),
        VAR_DST_IP_BASE,
        ip_bits,
        branch_cap,
    );

    for (dst_ranges, after_dst) in dst_groups {
        if out.len() >= budget {
            return;
        }
        let after_dst = advance_past_unused(arena, after_dst, VAR_IP_PROTOCOL_BASE);
        let proto_groups =
            extract_u16_field_groups(arena, after_dst, VAR_IP_PROTOCOL_BASE, 8, branch_cap);

        for (proto_ranges, after_proto) in proto_groups {
            if out.len() >= budget {
                return;
            }
            let dport_groups =
                extract_u16_field_groups(arena, after_proto, VAR_DST_PORT_BASE, 16, branch_cap);

            for (dport_ranges, after_dport) in dport_groups {
                if out.len() >= budget {
                    return;
                }
                let src_groups = extract_ip_field_groups(
                    arena,
                    after_dport,
                    VAR_SRC_IP_BASE,
                    ip_bits,
                    branch_cap,
                );

                for (src_ranges, after_src) in src_groups {
                    if out.len() >= budget {
                        return;
                    }
                    let after_src = advance_past_unused(arena, after_src, VAR_SRC_PORT_BASE);
                    let sport_groups = extract_u16_field_groups(
                        arena,
                        after_src,
                        VAR_SRC_PORT_BASE,
                        16,
                        branch_cap,
                    );

                    for (sport_ranges, tail_bdd) in sport_ranges_or_any(sport_groups) {
                        if out.len() >= budget {
                            return;
                        }
                        if tail_bdd.is_false() {
                            continue;
                        }
                        let tail = extract_tail_witness_and_icmp(arena, tail_bdd);

                        let rep_proto = pick_representative_proto(&proto_ranges, is_v6);
                        let rep_src_ip = pick_first_ip(&src_ranges, is_v6);
                        let rep_dst_ip = pick_first_ip(&dst_ranges, is_v6);
                        let sample_src_port =
                            pick_representative_port(&sport_ranges, rep_proto, true);
                        let sample_dst_port =
                            pick_representative_port(&dport_ranges, rep_proto, false);

                        let dst_ports = if matches!(rep_proto, 1 | 58)
                            && is_SingleProto(&proto_ranges, rep_proto)
                        {
                            tail.icmp_summary.unwrap_or_else(|| "any".to_string())
                        } else {
                            format_u16_ranges(&dport_ranges, u16::MAX)
                        };

                        let witness = Flow {
                            src_ip: rep_src_ip,
                            dst_ip: rep_dst_ip,
                            ip_protocol: rep_proto,
                            src_port: sample_src_port,
                            dst_port: sample_dst_port,
                            icmp_type: tail.icmp_type,
                            icmp_code: tail.icmp_code,
                            tcp_flags: TcpFlags::from_bits(tail.tcp_flags),
                        };

                        out.push(HeaderCubeSummary {
                            ip_version: if is_v6 { "ipv6" } else { "ipv4" }.to_string(),
                            protocol: format_proto_ranges(&proto_ranges),
                            src_ips: format_ip_ranges(&src_ranges, is_v6),
                            dst_ips: format_ip_ranges(&dst_ranges, is_v6),
                            src_ports: format_u16_ranges(&sport_ranges, u16::MAX),
                            dst_ports,
                            witness,
                            witness_meta: tail.meta,
                        });
                    }
                }
            }
        }
    }
}

const fn sport_ranges_or_any(
    groups: Vec<(Vec<(u16, u16)>, BddId)>,
) -> Vec<(Vec<(u16, u16)>, BddId)> {
    groups
}

#[allow(non_snake_case)]
fn is_SingleProto(ranges: &[(u16, u16)], proto: u8) -> bool {
    ranges.len() == 1 && ranges[0] == (u16::from(proto), u16::from(proto))
}

/// Advances a sub-BDD past unused padding variables `< target_var` (such as IPv4's unused
/// upper 96 IP bits) along any satisfiable child edge.
fn advance_past_unused(arena: &BddArena, mut curr: BddId, target_var: BddVar) -> BddId {
    while let Some((var, low, high)) = arena.node(curr) {
        if var >= target_var {
            break;
        }
        curr = if low.is_false() { high } else { low };
    }
    curr
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct IpInterval {
    lo: u128,
    hi: u128,
}

fn extract_ip_field_groups(
    arena: &BddArena,
    root: BddId,
    base_var: BddVar,
    width: u16,
    branch_cap: usize,
) -> Vec<(Vec<IpInterval>, BddId)> {
    let mut by_cont: BTreeMap<BddId, Vec<IpInterval>> = BTreeMap::new();
    let mut leaves_seen = 0usize;
    walk_ip_bits(
        arena,
        root,
        base_var,
        width,
        0,
        0,
        branch_cap.saturating_mul(8),
        &mut leaves_seen,
        &mut by_cont,
    );

    let mut groups: Vec<(Vec<IpInterval>, BddId)> = by_cont
        .into_iter()
        .map(|(cont, mut ivs)| {
            ivs.sort_unstable();
            let merged = merge_ip_intervals(ivs);
            (merged, cont)
        })
        .collect();
    groups.sort_by_key(|(ivs, _)| ivs.first().map_or(u128::MAX, |iv| iv.lo));
    groups.truncate(branch_cap);
    groups
}

fn emit_remaining_ip_interval(
    rem_bits: u16,
    val: u128,
    cont: BddId,
    seen: &mut usize,
    map: &mut BTreeMap<BddId, Vec<IpInterval>>,
) {
    let mask = if rem_bits >= 128 {
        u128::MAX
    } else if rem_bits == 0 {
        0
    } else {
        (1u128 << rem_bits) - 1
    };
    let lo = if rem_bits >= 128 { 0 } else { val << rem_bits };
    let hi = lo | mask;
    *seen += 1;
    map.entry(cont).or_default().push(IpInterval { lo, hi });
}

#[allow(clippy::too_many_arguments)]
fn walk_ip_bits(
    arena: &BddArena,
    curr: BddId,
    base_var: BddVar,
    width: u16,
    bit_offset: u16,
    prefix_val: u128,
    max_leaves: usize,
    leaves_seen: &mut usize,
    by_cont: &mut BTreeMap<BddId, Vec<IpInterval>>,
) {
    if curr.is_false() || *leaves_seen >= max_leaves {
        return;
    }
    if bit_offset >= width {
        emit_remaining_ip_interval(0, prefix_val, curr, leaves_seen, by_cont);
        return;
    }
    let Some((var, low, high)) = arena.node(curr) else {
        emit_remaining_ip_interval(width - bit_offset, prefix_val, curr, leaves_seen, by_cont);
        return;
    };
    if var >= base_var + width {
        emit_remaining_ip_interval(width - bit_offset, prefix_val, curr, leaves_seen, by_cont);
        return;
    }

    let target_offset = var - base_var;
    let skipped = target_offset - bit_offset;
    let shifted_base = if skipped >= 128 {
        0
    } else {
        prefix_val << skipped
    };
    let wildcard_span = if skipped >= 128 {
        u128::MAX
    } else {
        (1u128 << skipped) - 1
    };

    if skipped > 0 && wildcard_span <= 16 {
        for fill in 0..=wildcard_span {
            let p = shifted_base | fill;
            walk_ip_bits(
                arena,
                low,
                base_var,
                width,
                target_offset + 1,
                p << 1,
                max_leaves,
                leaves_seen,
                by_cont,
            );
            walk_ip_bits(
                arena,
                high,
                base_var,
                width,
                target_offset + 1,
                (p << 1) | 1,
                max_leaves,
                leaves_seen,
                by_cont,
            );
        }
    } else {
        walk_ip_bits(
            arena,
            low,
            base_var,
            width,
            target_offset + 1,
            shifted_base << 1,
            max_leaves,
            leaves_seen,
            by_cont,
        );
        walk_ip_bits(
            arena,
            high,
            base_var,
            width,
            target_offset + 1,
            (shifted_base << 1) | 1,
            max_leaves,
            leaves_seen,
            by_cont,
        );
    }
}

fn merge_ip_intervals(ivs: Vec<IpInterval>) -> Vec<IpInterval> {
    let mut out: Vec<IpInterval> = Vec::with_capacity(ivs.len());
    for iv in ivs {
        if let Some(last) = out.last_mut()
            && iv.lo <= last.hi.saturating_add(1)
        {
            last.hi = last.hi.max(iv.hi);
        } else {
            out.push(iv);
        }
    }
    out
}

fn extract_u16_field_groups(
    arena: &BddArena,
    root: BddId,
    base_var: BddVar,
    width: u16,
    branch_cap: usize,
) -> Vec<(Vec<(u16, u16)>, BddId)> {
    let ip_groups = extract_ip_field_groups(arena, root, base_var, width, branch_cap);
    let max_u16 = if width >= 16 {
        u16::MAX
    } else {
        (1u16 << width) - 1
    };
    ip_groups
        .into_iter()
        .map(|(ivs, cont)| {
            let ranges = ivs
                .into_iter()
                .map(|iv| {
                    let lo = u16::try_from(iv.lo).unwrap_or(max_u16).min(max_u16);
                    let hi = u16::try_from(iv.hi).unwrap_or(max_u16).min(max_u16);
                    (lo, hi)
                })
                .collect();
            (ranges, cont)
        })
        .collect()
}

struct TailWitness {
    icmp_summary: Option<String>,
    icmp_type: u8,
    icmp_code: u8,
    tcp_flags: u8,
    meta: PacketMeta,
}

fn extract_tail_witness_and_icmp(arena: &BddArena, tail: BddId) -> TailWitness {
    let after_sport = advance_past_unused(arena, tail, VAR_ICMP_TYPE_BASE);
    let icmp_groups = extract_u16_field_groups(arena, after_sport, VAR_ICMP_TYPE_BASE, 8, 8);
    let Some((icmp_ranges, after_type)) = icmp_groups.first() else {
        return TailWitness {
            icmp_summary: None,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::SYN,
            meta: PacketMeta::default(),
        };
    };
    let icmp_summary = if icmp_ranges.len() == 1 && icmp_ranges[0] == (0, 255) {
        Some("any".to_string())
    } else {
        Some(format_u16_ranges(icmp_ranges, 255))
    };
    let icmp_type = u8::try_from(icmp_ranges[0].0).unwrap_or(0);

    let code_groups = extract_u16_field_groups(arena, *after_type, VAR_ICMP_CODE_BASE, 8, 4);
    let (icmp_code, after_code) = code_groups.first().map_or((0u8, *after_type), |(r, c)| {
        (u8::try_from(r[0].0).unwrap_or(0), *c)
    });

    let flags_groups = extract_u16_field_groups(arena, after_code, VAR_TCP_FLAGS_BASE, 8, 4);
    let (tcp_flags, after_flags) =
        flags_groups
            .first()
            .map_or((TcpFlags::SYN, after_code), |(r, c)| {
                let mut chosen = u8::try_from(r[0].0).unwrap_or(0);
                for &(lo, hi) in r {
                    if u16::from(TcpFlags::SYN) >= lo && u16::from(TcpFlags::SYN) <= hi {
                        chosen = TcpFlags::SYN;
                        break;
                    }
                }
                (chosen, *c)
            });

    let dscp_groups = extract_u16_field_groups(arena, after_flags, VAR_DSCP_BASE, 6, 4);
    let (dscp, after_dscp) = dscp_groups.first().map_or((0u8, after_flags), |(r, c)| {
        (u8::try_from(r[0].0).unwrap_or(0) & 0x3f, *c)
    });

    let ttl_groups = extract_u16_field_groups(arena, after_dscp, VAR_TTL_BASE, 8, 4);
    let (ttl, after_ttl) = ttl_groups.first().map_or((None, after_dscp), |(r, c)| {
        let ttl_opt = if r.len() == 1 && r[0] == (0, 255) {
            None
        } else if r.iter().any(|&(lo, hi)| {
            u16::from(DEFAULT_PACKET_TTL) >= lo && u16::from(DEFAULT_PACKET_TTL) <= hi
        }) {
            Some(DEFAULT_PACKET_TTL)
        } else {
            Some(u8::try_from(r[0].0).unwrap_or(DEFAULT_PACKET_TTL))
        };
        (ttl_opt, *c)
    });

    let tracked = match arena.node(after_ttl) {
        Some((var, low, _high)) if var == VAR_TRACKED => low.is_false(),
        _ => false,
    };

    TailWitness {
        icmp_summary,
        icmp_type,
        icmp_code,
        tcp_flags,
        meta: PacketMeta {
            fwmark: 0,
            dscp,
            ttl,
            tracked,
            packet_length: None,
            pre_dnat_flow: None,
        },
    }
}

fn pick_representative_proto(ranges: &[(u16, u16)], is_v6: bool) -> u8 {
    let preferred: &[u8] = if is_v6 { &[6, 17, 58] } else { &[6, 17, 1] };
    for &p in preferred {
        let pu = u16::from(p);
        if ranges.iter().any(|&(lo, hi)| pu >= lo && pu <= hi) {
            return p;
        }
    }
    ranges
        .first()
        .and_then(|&(lo, _)| u8::try_from(lo).ok())
        .unwrap_or(6)
}

fn pick_representative_port(ranges: &[(u16, u16)], proto: u8, is_src: bool) -> u16 {
    if !matches!(proto, 6 | 17) {
        return 0;
    }
    let preferred: &[u16] = if is_src {
        &[49152, 1024, 80]
    } else {
        &[443, 80, 22, 53]
    };
    for &p in preferred {
        if ranges.iter().any(|&(lo, hi)| p >= lo && p <= hi) {
            return p;
        }
    }
    ranges.first().map_or(0, |&(lo, _)| lo)
}

fn pick_first_ip(ranges: &[IpInterval], is_v6: bool) -> IpAddr {
    let lo = ranges.first().map_or(0, |iv| iv.lo);
    if is_v6 {
        IpAddr::V6(Ipv6Addr::from_bits(lo))
    } else {
        let v4 = u32::try_from(lo).unwrap_or(u32::MAX);
        IpAddr::V4(Ipv4Addr::from_bits(v4))
    }
}

fn protocol_label(proto: u8) -> String {
    match proto {
        1 => "ICMP".to_string(),
        2 => "IGMP".to_string(),
        4 => "IPIP (4)".to_string(),
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        46 => "RSVP (46)".to_string(),
        47 => "GRE (47)".to_string(),
        50 => "ESP (50)".to_string(),
        51 => "AH (51)".to_string(),
        58 => "ICMPv6".to_string(),
        88 => "EIGRP (88)".to_string(),
        89 => "OSPF (89)".to_string(),
        103 => "PIM (103)".to_string(),
        112 => "VRRP (112)".to_string(),
        other => format!("PROTO-{other}"),
    }
}

#[doc(hidden)]
pub fn format_proto_ranges(ranges: &[(u16, u16)]) -> String {
    if ranges.len() == 1 && ranges[0] == (0, 255) {
        return "ANY".to_string();
    }
    let mut parts = Vec::new();
    for &(lo, hi) in ranges {
        if lo == hi {
            parts.push(protocol_label(u8::try_from(lo).unwrap_or(255)));
        } else if hi.saturating_sub(lo) <= 2 {
            for p in lo..=hi {
                parts.push(protocol_label(u8::try_from(p).unwrap_or(255)));
            }
        } else {
            parts.push(format!("proto {lo}-{hi}"));
        }
        if parts.len() >= 6 {
            parts.push("...".to_string());
            break;
        }
    }
    parts.join(", ")
}

#[doc(hidden)]
pub fn format_u16_ranges(ranges: &[(u16, u16)], full_max: u16) -> String {
    if ranges.len() == 1 && ranges[0] == (0, full_max) {
        return "any".to_string();
    }
    let mut parts = Vec::with_capacity(ranges.len().min(8));
    for &(lo, hi) in ranges {
        if lo == hi {
            parts.push(lo.to_string());
        } else {
            parts.push(format!("{lo}-{hi}"));
        }
        if parts.len() >= 8 {
            parts.push("...".to_string());
            break;
        }
    }
    parts.join(", ")
}

#[doc(hidden)]
pub fn format_ip_interval_pairs(ranges: &[(u128, u128)], is_v6: bool) -> String {
    let ivs: Vec<IpInterval> = ranges
        .iter()
        .map(|&(lo, hi)| IpInterval { lo, hi })
        .collect();
    format_ip_ranges(&ivs, is_v6)
}

fn format_ip_ranges(ranges: &[IpInterval], is_v6: bool) -> String {
    let full_hi = if is_v6 {
        u128::MAX
    } else {
        u128::from(u32::MAX)
    };
    if ranges.len() == 1 && ranges[0].lo == 0 && ranges[0].hi == full_hi {
        return "any".to_string();
    }
    let mut parts = Vec::new();
    for iv in ranges {
        parts.extend(interval_to_cidr_or_range(iv.lo, iv.hi, is_v6));
        if parts.len() >= 6 {
            parts.truncate(6);
            parts.push("...".to_string());
            break;
        }
    }
    parts.join(", ")
}

fn interval_to_cidr_or_range(lo: u128, hi: u128, is_v6: bool) -> Vec<String> {
    let width: u32 = if is_v6 { 128 } else { 32 };
    if lo == hi {
        return vec![if is_v6 {
            format!("{}/128", Ipv6Addr::from_bits(lo))
        } else {
            format!(
                "{}/32",
                Ipv4Addr::from_bits(u32::try_from(lo).unwrap_or(u32::MAX))
            )
        }];
    }
    // Check if [lo, hi] is an exact single CIDR block: span + 1 is a power of 2 and lo is aligned.
    let span = hi.wrapping_sub(lo);
    if span == u128::MAX {
        return vec![if is_v6 {
            "::/0".to_string()
        } else {
            "0.0.0.0/0".to_string()
        }];
    }
    let count = span.saturating_add(1);
    if count.is_power_of_two() {
        let host_bits = count.trailing_zeros();
        let mask = if host_bits >= 128 {
            0
        } else {
            !((1u128 << host_bits) - 1)
        };
        if (lo & !mask) == 0 && host_bits <= width {
            let plen = width - host_bits;
            return vec![if is_v6 {
                format!("{}/{plen}", Ipv6Addr::from_bits(lo))
            } else {
                format!(
                    "{}/{plen}",
                    Ipv4Addr::from_bits(u32::try_from(lo).unwrap_or(u32::MAX))
                )
            }];
        }
    }
    // Otherwise emit a clean range `start-end`.
    vec![if is_v6 {
        format!("{}-{}", Ipv6Addr::from_bits(lo), Ipv6Addr::from_bits(hi))
    } else {
        format!(
            "{}-{}",
            Ipv4Addr::from_bits(u32::try_from(lo).unwrap_or(0)),
            Ipv4Addr::from_bits(u32::try_from(hi).unwrap_or(u32::MAX))
        )
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_space::{HeaderSpace, Ipv4Prefix, Ipv6Prefix, PortRange};

    #[test]
    fn summarizes_dual_stack_prefixes_protocols_and_merged_ports() {
        let mut arena = BddArena::new();

        // IPv4: 10.42.10.0/24 -> 10.100.20.50/32 TCP {443, 8443}
        let v4_src = HeaderSpace::encode_src_ipv4_prefix(
            &mut arena,
            Ipv4Prefix::new(Ipv4Addr::new(10, 42, 10, 0), 24).expect("pfx"),
        )
        .expect("bdd");
        let v4_dst = HeaderSpace::encode_dst_ipv4_prefix(
            &mut arena,
            Ipv4Prefix::new(Ipv4Addr::new(10, 100, 20, 50), 32).expect("pfx"),
        )
        .expect("bdd");
        let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("bdd");
        let https_port =
            HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(443)).expect("bdd");
        let alt_https_port =
            HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(8443)).expect("bdd");
        let ports = arena.or(https_port, alt_https_port).expect("or");
        let mut v4_branch = arena.and(v4_src, v4_dst).expect("and");
        v4_branch = arena.and(v4_branch, tcp).expect("and");
        v4_branch = arena.and(v4_branch, ports).expect("and");

        // IPv6: 2001:db8:42::/48 -> 2001:db8:100::50/128 UDP 53
        let v6_src = HeaderSpace::encode_src_ipv6_prefix(
            &mut arena,
            Ipv6Prefix::new("2001:db8:42::".parse().expect("v6"), 48).expect("pfx"),
        )
        .expect("bdd");
        let v6_dst = HeaderSpace::encode_dst_ipv6_prefix(
            &mut arena,
            Ipv6Prefix::new("2001:db8:100::50".parse().expect("v6"), 128).expect("pfx"),
        )
        .expect("bdd");
        let udp = HeaderSpace::encode_ip_protocol(&mut arena, 17).expect("bdd");
        let p53 =
            HeaderSpace::encode_dst_port_range(&mut arena, PortRange::single(53)).expect("bdd");
        let mut v6_branch = arena.and(v6_src, v6_dst).expect("and");
        v6_branch = arena.and(v6_branch, udp).expect("and");
        v6_branch = arena.and(v6_branch, p53).expect("and");

        let combined = arena.or(v4_branch, v6_branch).expect("or");
        let cubes = summarize_header_space(&arena, combined, 16);

        assert_eq!(cubes.len(), 2);
        let c_v4 = cubes
            .iter()
            .find(|c| c.ip_version == "ipv4")
            .expect("v4 cube");
        assert_eq!(c_v4.protocol, "TCP");
        assert_eq!(c_v4.src_ips, "10.42.10.0/24");
        assert_eq!(c_v4.dst_ips, "10.100.20.50/32");
        assert_eq!(c_v4.dst_ports, "443, 8443");
        assert!(HeaderSpace::eval_flow(&arena, combined, c_v4.witness));

        let c_v6 = cubes
            .iter()
            .find(|c| c.ip_version == "ipv6")
            .expect("v6 cube");
        assert_eq!(c_v6.protocol, "UDP");
        assert_eq!(c_v6.src_ips, "2001:db8:42::/48");
        assert_eq!(c_v6.dst_ips, "2001:db8:100::50/128");
        assert_eq!(c_v6.dst_ports, "53");
        assert!(HeaderSpace::eval_flow(&arena, combined, c_v6.witness));
    }

    #[test]
    fn empty_or_zero_budget_returns_empty() {
        let arena = BddArena::new();
        assert_eq!(summarize_header_space(&arena, BddId::FALSE, 10).len(), 0);
        assert_eq!(summarize_header_space(&arena, BddId::TRUE, 0).len(), 0);
        let uni = summarize_header_space(&arena, BddId::TRUE, 4);
        assert_eq!(uni.len(), 2);
        assert!(
            uni.iter()
                .any(|c| c.ip_version == "ipv4" && c.protocol == "ANY")
        );
        assert!(
            uni.iter()
                .any(|c| c.ip_version == "ipv6" && c.protocol == "ANY")
        );
        for cube in &uni {
            assert_eq!(cube.witness_meta.effective_ttl(), DEFAULT_PACKET_TTL);
            assert!(HeaderSpace::eval_flow_with_meta(
                &arena,
                BddId::TRUE,
                cube.witness,
                cube.witness_meta,
            ));
        }
    }

    #[test]
    fn decodes_dscp_ttl_and_tracked_witness_metadata() {
        let mut arena = BddArena::new();
        let v4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
        let dscp_ef = HeaderSpace::encode_dscp(&mut arena, 46).expect("dscp");
        let ttl_255 = HeaderSpace::encode_ttl_match(&mut arena, hier_config_ir::TtlMatch::eq(255))
            .expect("ttl");
        let tracked = HeaderSpace::encode_tracked(&mut arena, true).expect("tracked");
        let mut bdd = arena.and(v4, dscp_ef).expect("and");
        bdd = arena.and(bdd, ttl_255).expect("and");
        bdd = arena.and(bdd, tracked).expect("and");

        let cubes = summarize_header_space(&arena, bdd, 4);
        assert_eq!(cubes.len(), 1);
        let cube = &cubes[0];
        assert_eq!(cube.witness_meta.dscp, 46);
        assert_eq!(cube.witness_meta.ttl, Some(255));
        assert!(cube.witness_meta.tracked);
        let witness = cube.witness_with_meta();
        assert!(HeaderSpace::eval_flow_with_meta(
            &arena,
            bdd,
            witness.flow,
            witness.meta,
        ));
    }
}
