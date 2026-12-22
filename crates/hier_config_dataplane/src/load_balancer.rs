//! Concrete and symbolic VIP / Pool load-balancing evaluation for
//! [`crate::TracerouteEngine`] and [`crate::SymbolicReachabilityEngine`].

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::IpAddr;

use hier_config_ir::{
    AclAction, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, PoolMember, SnatMode, VirtualServer,
};

use crate::Dataplane;
use crate::acl::{
    compile_acl_to_bdds, compile_ipv6_acl_to_bdds, test_filter_full_with_resolutions,
    test_ipv6_filter_full_with_resolutions,
};
use crate::bdd::{BddArena, BddId, BddLimitError, BddVar};
use crate::fib::FibAction;
use crate::header_space::{
    Flow, HeaderSpace, PortRange, VAR_DST_IP_BASE, VAR_DST_PORT_BASE, VAR_SRC_IP_BASE,
};
use crate::linux_tc::PacketMeta;
use crate::nat_pbr::{expand_ipv6_object_groups, expand_object_groups};
use crate::rib::{TrackEvaluator, VrfRib};

/// Single concrete load-balanced forwarding branch for one healthy [`PoolMember`]
/// and one resolved [`FibAction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcreteLbBranch {
    /// Matching virtual server name.
    pub virtual_server: String,
    /// Target backend pool name.
    pub pool: String,
    /// Original virtual IP address.
    pub vip: IpAddr,
    /// Selected backend pool member IP address.
    pub member_ip: IpAddr,
    /// Selected backend pool member port (`0` preserves original destination port).
    pub member_port: u16,
    /// Translated source IP when SNAT (`Automap` or `Pool`) was applied.
    pub snat_ip: Option<IpAddr>,
    /// Flow after DNAT (and optional SNAT) rewrite.
    pub rewritten_flow: Flow,
    /// Resolved FIB action toward `member_ip`, or `None` if unroutable.
    pub fib_action: Option<FibAction>,
}

/// Outcome of evaluating virtual servers on `(node, vrf)` for a concrete [`Flow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConcreteLbDecision {
    /// Flow matched a virtual server but was denied by its `source_filter_acl`.
    DeniedBySourceAcl {
        /// ACL name that denied the flow.
        acl_name: String,
        /// Zero-based matching ACL line index, or `None` for implicit deny.
        matched_line: Option<usize>,
    },
    /// Flow matched a virtual server whose pool is missing or has zero healthy members.
    NoHealthyMembers,
    /// Flow matched a virtual server and fanned out across healthy backend members.
    FanOut(Vec<ConcreteLbBranch>),
}

/// Single symbolic load-balanced branch with its pre-LB `matched` BDD and
/// post-LB `transformed` BDD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicLbBranch {
    /// Pre-LB header-space BDD matched by the virtual server (after `source_filter_acl`).
    pub matched: BddId,
    /// Post-LB header-space BDD with DNAT (and optional SNAT) applied.
    pub transformed: BddId,
    /// Backend pool member IP address.
    pub member_ip: IpAddr,
    /// Backend destination port if rewritten (`None` when `member.port == 0`).
    pub rewrite_dst_port: Option<u16>,
    /// Translated source IP if SNAT was applied.
    pub snat_ip: Option<IpAddr>,
    /// Full set of SNAT pool candidate IPs when a multi-IP SNAT pool is attached (#3243).
    pub snat_pool_ips: Vec<IpAddr>,
    /// Resolved FIB action toward `member_ip`, or `None` if unroutable.
    pub fib_action: Option<FibAction>,
}

/// Result of partitioning a symbolic header-space BDD across all virtual servers
/// configured on `(node, vrf)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicLbPartition {
    /// Flows denied by a virtual server's `source_filter_acl` (`FlowDisposition::DeniedIn`).
    pub denied_in: BddId,
    /// Flows matching a virtual server with zero healthy members (`FlowDisposition::NoRoute`).
    pub no_route: BddId,
    /// Rewritten symbolic branches targeting healthy backend members.
    pub branches: Vec<SymbolicLbBranch>,
    /// Flows that did not match any enabled virtual server on `(node, vrf)`.
    pub unmatched: BddId,
}

/// Returns all enabled [`VirtualServer`]s on `config` in `vrf`, ordered deterministically
/// from most specific `(port, protocol)` to least specific, tie-broken by name.
#[must_use]
pub fn ordered_virtual_servers<'a>(config: &'a NeutralConfig, vrf: &str) -> Vec<&'a VirtualServer> {
    let mut servers: Vec<&VirtualServer> = config
        .virtual_servers()
        .into_iter()
        .flat_map(BTreeMap::values)
        .filter(|vs| vs.enabled && vs.vrf == vrf)
        .collect();
    servers.sort_by_key(|vs| {
        (
            Reverse(u8::from(vs.vip_port.is_some())),
            Reverse(u8::from(vs.protocol.is_some())),
            vs.name.as_str(),
        )
    });
    servers
}

/// Returns all enabled and tracker-healthy [`PoolMember`]s for `pool_name` on `config`.
#[must_use]
pub fn healthy_pool_members<'a>(
    config: &'a NeutralConfig,
    ribs: &BTreeMap<String, VrfRib>,
    tracks: &TrackEvaluator,
    pool_name: &str,
) -> Vec<&'a PoolMember> {
    let Some(pool) = config.lb_pools().and_then(|m| m.get(pool_name)) else {
        return Vec::new();
    };
    pool.members
        .iter()
        .filter(|member| {
            member.enabled
                && member
                    .track_id
                    .is_none_or(|tid| tracks.is_track_up(tid, config, ribs))
        })
        .collect()
}

/// Resolves the SNAT source IP for `snat` given the chosen egress `action` and
/// backend `member_ip` address family.
#[must_use]
pub fn resolve_snat_ip(
    config: &NeutralConfig,
    snat: SnatMode,
    action: &FibAction,
    member_ip: IpAddr,
) -> Option<IpAddr> {
    match snat {
        SnatMode::None => None,
        SnatMode::Pool(addr) => (addr.is_ipv6() == member_ip.is_ipv6()).then_some(addr),
        SnatMode::Automap => {
            let iface_name = match action {
                FibAction::Forward { egress_iface, .. } => egress_iface.as_str(),
                FibAction::DeliverToSubnet { iface } => iface.as_str(),
                FibAction::Accept | FibAction::DropNullRoute | FibAction::NextVrf(_) => {
                    return None;
                }
            };
            let iface = config.interfaces.get(iface_name)?;
            if member_ip.is_ipv6() {
                iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))
            } else {
                iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
            }
        }
    }
}

/// Evaluates virtual servers on `(node, vrf)` for a concrete [`Flow`].
///
/// Returns `None` if no enabled virtual server matches `flow`.
#[must_use]
pub fn eval_concrete_lb(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    flow: Flow,
) -> Option<ConcreteLbDecision> {
    eval_concrete_lb_with_meta(dataplane, node, vrf, flow, PacketMeta::default())
}

/// Evaluates virtual-server / pool load balancing on `(node, vrf)` for `flow` and `meta`,
/// honoring `PacketMeta` and snapshot [`hier_config_topology::RuntimeResolutions`] in
/// `source_filter_acl`.
#[allow(clippy::too_many_lines)]
pub fn eval_concrete_lb_with_meta(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    flow: Flow,
    meta: PacketMeta,
) -> Option<ConcreteLbDecision> {
    let snap = dataplane.snapshot();
    let device = snap.device(node)?;
    if device
        .neutral
        .virtual_servers()
        .is_none_or(BTreeMap::is_empty)
    {
        return None;
    }

    let vs = ordered_virtual_servers(&device.neutral, vrf)
        .into_iter()
        .find(|vs| vs_matches_concrete(vs, flow))?;

    if let Some(acl_name) = &vs.source_filter_acl {
        if flow.src_ip.is_ipv4()
            && let Some(acl) = device.neutral.ipv4_acls().and_then(|m| m.get(acl_name))
        {
            let res = test_filter_full_with_resolutions(
                Some(&device.neutral),
                Some(snap.resolutions()),
                acl,
                flow,
                meta,
                None,
                None,
            );
            if res.action == AclAction::Deny {
                return Some(ConcreteLbDecision::DeniedBySourceAcl {
                    acl_name: acl.name.clone(),
                    matched_line: res.matched_line,
                });
            }
        } else if flow.src_ip.is_ipv6()
            && let Some(acl) = device.neutral.ipv6_acls().and_then(|m| m.get(acl_name))
        {
            let res = test_ipv6_filter_full_with_resolutions(
                Some(&device.neutral),
                Some(snap.resolutions()),
                acl,
                flow,
                meta,
                None,
                None,
            );
            if res.action == AclAction::Deny {
                return Some(ConcreteLbDecision::DeniedBySourceAcl {
                    acl_name: acl.name.clone(),
                    matched_line: res.matched_line,
                });
            }
        }
    }

    let empty_ribs = BTreeMap::new();
    let device_ribs = dataplane.device_ribs(node).unwrap_or(&empty_ribs);
    let healthy = healthy_pool_members(
        &device.neutral,
        device_ribs,
        dataplane.tracks(),
        &vs.pool_name,
    );
    let family_members: Vec<&PoolMember> = healthy
        .into_iter()
        .filter(|m| m.address.is_ipv6() == flow.dst_ip.is_ipv6())
        .collect();

    if family_members.is_empty() {
        return Some(ConcreteLbDecision::NoHealthyMembers);
    }

    let eligible_members: Vec<&PoolMember> = if vs.deny_self_hairpin {
        family_members
            .into_iter()
            .filter(|m| m.address != flow.src_ip)
            .collect()
    } else {
        family_members
    };

    if eligible_members.is_empty() {
        return Some(ConcreteLbDecision::DeniedBySourceAcl {
            acl_name: format!("self_hairpin:{}", vs.name),
            matched_line: None,
        });
    }

    let fib = dataplane.vrf_fib(node, vrf);
    let mut branches = Vec::new();
    let make_branch =
        |member: &PoolMember, snat_ip: Option<IpAddr>, fib_action: Option<FibAction>| {
            let mut rewritten = flow;
            rewritten.dst_ip = member.address;
            if member.port != 0 {
                rewritten.dst_port = member.port;
            }
            if let Some(sip) = snat_ip {
                rewritten.src_ip = sip;
            }
            ConcreteLbBranch {
                virtual_server: vs.name.clone(),
                pool: vs.pool_name.clone(),
                vip: vs.vip,
                member_ip: member.address,
                member_port: member.port,
                snat_ip,
                rewritten_flow: rewritten,
                fib_action,
            }
        };
    for member in eligible_members {
        let Some(actions) = fib.and_then(|f| f.lookup(member.address)) else {
            branches.push(make_branch(member, None, None));
            continue;
        };
        for action in actions {
            let snat_ip = resolve_snat_ip(&device.neutral, vs.snat, action, member.address);
            branches.push(make_branch(member, snat_ip, Some(action.clone())));
        }
    }

    Some(ConcreteLbDecision::FanOut(branches))
}

/// Partitions symbolic `flows` across all enabled virtual servers on `(node, vrf)`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
#[allow(clippy::too_many_lines)]
pub fn partition_symbolic_lb(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    flows: BddId,
) -> Result<SymbolicLbPartition, BddLimitError> {
    let mut out = SymbolicLbPartition {
        denied_in: BddId::FALSE,
        no_route: BddId::FALSE,
        branches: Vec::new(),
        unmatched: flows,
    };
    if flows.is_false() {
        return Ok(out);
    }

    let Some(device) = dataplane.snapshot().device(node) else {
        return Ok(out);
    };
    if device
        .neutral
        .virtual_servers()
        .is_none_or(BTreeMap::is_empty)
    {
        return Ok(out);
    }

    let empty_ribs = BTreeMap::new();
    let device_ribs = dataplane.device_ribs(node).unwrap_or(&empty_ribs);
    let fib = dataplane.vrf_fib(node, vrf);
    let mut remaining = flows;

    for vs in ordered_virtual_servers(&device.neutral, vrf) {
        if remaining.is_false() {
            break;
        }
        let vs_bdd = compile_vs_match(arena, vs)?;
        if vs_bdd.is_false() {
            continue;
        }
        let mut matched = arena.and(remaining, vs_bdd)?;
        if matched.is_false() {
            continue;
        }
        remaining = arena.diff(remaining, vs_bdd)?;

        if let Some(acl_name) = &vs.source_filter_acl {
            let compiled_opt = if vs.vip.is_ipv4() {
                device
                    .neutral
                    .ipv4_acls()
                    .and_then(|m| m.get(acl_name))
                    .map(|acl| {
                        let expanded = expand_object_groups(&device.neutral, acl);
                        compile_acl_to_bdds(arena, &expanded)
                    })
                    .transpose()?
            } else {
                device
                    .neutral
                    .ipv6_acls()
                    .and_then(|m| m.get(acl_name))
                    .map(|acl| {
                        let expanded = expand_ipv6_object_groups(&device.neutral, acl);
                        compile_ipv6_acl_to_bdds(arena, &expanded)
                    })
                    .transpose()?
            };
            if let Some(compiled) = compiled_opt {
                let denied = arena.and(matched, compiled.deny_bdd)?;
                out.denied_in = arena.or(out.denied_in, denied)?;
                matched = arena.and(matched, compiled.permit_bdd)?;
                if matched.is_false() {
                    continue;
                }
            }
        }

        let healthy: Vec<&PoolMember> = healthy_pool_members(
            &device.neutral,
            device_ribs,
            dataplane.tracks(),
            &vs.pool_name,
        )
        .into_iter()
        .filter(|m| m.address.is_ipv6() == vs.vip.is_ipv6())
        .collect();

        if healthy.is_empty() {
            out.no_route = arena.or(out.no_route, matched)?;
            continue;
        }

        let mut any_member_matched = BddId::FALSE;
        for member in healthy {
            let branch_matched = if vs.deny_self_hairpin {
                let self_src_bdd = encode_host_ip(arena, member.address, true)?;
                arena.diff(matched, self_src_bdd)?
            } else {
                matched
            };
            if branch_matched.is_false() {
                continue;
            }
            any_member_matched = arena.or(any_member_matched, branch_matched)?;

            let rewrite_dst_port = (member.port != 0).then_some(member.port);
            let actions = fib.and_then(|f| f.lookup(member.address));
            let Some(actions) = actions else {
                out.branches.push(SymbolicLbBranch {
                    matched: branch_matched,
                    transformed: branch_matched,
                    member_ip: member.address,
                    rewrite_dst_port,
                    snat_ip: None,
                    snat_pool_ips: Vec::new(),
                    fib_action: None,
                });
                continue;
            };

            for action in actions {
                let snat_ip = resolve_snat_ip(&device.neutral, vs.snat, action, member.address);
                let snat_pool_ips: Vec<IpAddr> = if vs.snat_pool_ips.is_empty() {
                    snat_ip.into_iter().collect()
                } else {
                    vs.snat_pool_ips
                        .iter()
                        .copied()
                        .filter(|ip| ip.is_ipv6() == member.address.is_ipv6())
                        .collect()
                };
                let transformed = symbolic_lb_rewrite(
                    arena,
                    branch_matched,
                    member.address,
                    rewrite_dst_port,
                    &snat_pool_ips,
                )?;
                out.branches.push(SymbolicLbBranch {
                    matched: branch_matched,
                    transformed,
                    member_ip: member.address,
                    rewrite_dst_port,
                    snat_ip,
                    snat_pool_ips,
                    fib_action: Some(action.clone()),
                });
            }
        }

        if vs.deny_self_hairpin {
            let hairpin_denied = arena.diff(matched, any_member_matched)?;
            out.denied_in = arena.or(out.denied_in, hairpin_denied)?;
        }
    }

    out.unmatched = remaining;
    Ok(out)
}

/// Pulls a post-LB disposition BDD back to the pre-LB header space of `branch.matched`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn symbolic_lb_pullback(
    arena: &mut BddArena,
    branch: &SymbolicLbBranch,
    post_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    if branch.matched.is_false() || post_bdd.is_false() {
        return Ok(BddId::FALSE);
    }
    let effective_snat_ips: Vec<IpAddr> = if branch.snat_pool_ips.is_empty() {
        branch.snat_ip.into_iter().collect()
    } else {
        branch.snat_pool_ips.clone()
    };
    let vars = lb_rewrite_vars(
        branch.member_ip,
        branch.rewrite_dst_port,
        &effective_snat_ips,
    );
    let target_bdd = encode_lb_target(
        arena,
        branch.member_ip,
        branch.rewrite_dst_port,
        &effective_snat_ips,
    )?;
    let restricted = arena.and(post_bdd, target_bdd)?;
    let lifted = arena.exists(restricted, &vars)?;
    arena.and(branch.matched, lifted)
}

fn vs_matches_concrete(vs: &VirtualServer, flow: Flow) -> bool {
    if flow.dst_ip != vs.vip {
        return false;
    }
    if let Some(proto) = vs.protocol
        && flow.ip_protocol != proto
    {
        return false;
    }
    if let Some(port) = vs.vip_port
        && flow.dst_port != port
    {
        return false;
    }
    true
}

fn compile_vs_match(arena: &mut BddArena, vs: &VirtualServer) -> Result<BddId, BddLimitError> {
    let mut acc = encode_host_ip(arena, vs.vip, false)?;
    if let Some(proto) = vs.protocol {
        let p_bdd = HeaderSpace::encode_ip_protocol(arena, proto)?;
        acc = arena.and(acc, p_bdd)?;
    }
    if let Some(port) = vs.vip_port {
        let port_bdd = HeaderSpace::encode_dst_port_range(arena, PortRange::single(port))?;
        acc = arena.and(acc, port_bdd)?;
    }
    Ok(acc)
}

fn symbolic_lb_rewrite(
    arena: &mut BddArena,
    flows: BddId,
    member_ip: IpAddr,
    rewrite_dst_port: Option<u16>,
    snat_ips: &[IpAddr],
) -> Result<BddId, BddLimitError> {
    if flows.is_false() {
        return Ok(BddId::FALSE);
    }
    let family_bdd = if member_ip.is_ipv6() {
        HeaderSpace::encode_ipv6_only(arena)?
    } else {
        HeaderSpace::encode_ipv4_only(arena)?
    };
    let mut acc = arena.and(flows, family_bdd)?;
    if acc.is_false() {
        return Ok(BddId::FALSE);
    }
    let (dst_width, dst_bits) = match member_ip {
        IpAddr::V4(v4) => (32u8, u128::from(v4.to_bits())),
        IpAddr::V6(v6) => (128u8, v6.to_bits()),
    };
    acc = arena.replace_contiguous_prefix(acc, VAR_DST_IP_BASE, dst_width, dst_bits, dst_width)?;
    if let Some(port) = rewrite_dst_port {
        acc = arena.replace_contiguous_prefix(acc, VAR_DST_PORT_BASE, 16, u128::from(port), 16)?;
    }
    match snat_ips {
        [] => {}
        [sip] => {
            let (src_width, src_bits) = match *sip {
                IpAddr::V4(v4) => (32u8, u128::from(v4.to_bits())),
                IpAddr::V6(v6) => (128u8, v6.to_bits()),
            };
            acc = arena.replace_contiguous_prefix(
                acc,
                VAR_SRC_IP_BASE,
                src_width,
                src_bits,
                src_width,
            )?;
        }
        many => {
            let src_bits: u16 = if many[0].is_ipv6() { 128 } else { 32 };
            let quantified =
                arena.exists_range(acc, VAR_SRC_IP_BASE, VAR_SRC_IP_BASE + src_bits)?;
            let mut snat_union = BddId::FALSE;
            for &sip in many {
                let src_bdd = encode_host_ip(arena, sip, true)?;
                snat_union = arena.or(snat_union, src_bdd)?;
            }
            acc = arena.and(quantified, snat_union)?;
        }
    }
    Ok(acc)
}

fn lb_rewrite_vars(
    member_ip: IpAddr,
    rewrite_dst_port: Option<u16>,
    snat_ips: &[IpAddr],
) -> Vec<BddVar> {
    let ip_bits: u16 = if member_ip.is_ipv6() { 128 } else { 32 };
    let mut vars = Vec::with_capacity(usize::from(ip_bits) * 2 + 16);
    for bit_idx in 0..ip_bits {
        vars.push(HeaderSpace::dst_ip_var(bit_idx));
    }
    if rewrite_dst_port.is_some() {
        vars.extend(HeaderSpace::dst_port_vars());
    }
    if let Some(&sip) = snat_ips.first() {
        let src_bits: u16 = if sip.is_ipv6() { 128 } else { 32 };
        for bit_idx in 0..src_bits {
            vars.push(HeaderSpace::src_ip_var(bit_idx));
        }
    }
    vars
}

fn encode_lb_target(
    arena: &mut BddArena,
    member_ip: IpAddr,
    rewrite_dst_port: Option<u16>,
    snat_ips: &[IpAddr],
) -> Result<BddId, BddLimitError> {
    let mut acc = encode_host_ip(arena, member_ip, false)?;
    if let Some(port) = rewrite_dst_port {
        let port_bdd = HeaderSpace::encode_dst_port_range(arena, PortRange::single(port))?;
        acc = arena.and(acc, port_bdd)?;
    }
    if !snat_ips.is_empty() {
        let mut snat_union = BddId::FALSE;
        for &sip in snat_ips {
            let src_bdd = encode_host_ip(arena, sip, true)?;
            snat_union = arena.or(snat_union, src_bdd)?;
        }
        acc = arena.and(acc, snat_union)?;
    }
    Ok(acc)
}

fn encode_host_ip(arena: &mut BddArena, ip: IpAddr, is_src: bool) -> Result<BddId, BddLimitError> {
    let Ok(prefix) = (match ip {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).map(IpPrefix::V6),
    }) else {
        return Ok(BddId::FALSE);
    };
    crate::firewall::encode_ir_prefix(arena, prefix, is_src)
}
