//! Policy-Based Routing (PBR) evaluation helpers plus backward-compatible
//! re-exports of NAT and object-group helpers from [`hier_config_forwarding::nat`].

use std::net::IpAddr;

use hier_config_ir::{IpPrefix as IrIpPrefix, NeutralConfig, PbrEntry};
use hier_config_topology::NodeInterface;
use rustc_hash::FxHashMap;

use crate::Dataplane;
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::fib::FibAction;
use crate::header_space::{Flow, HeaderSpace};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};

pub(crate) use hier_config_forwarding::nat::{
    NatRuleCacheKey, PbrEntryCacheKey, SymbolicAnyNatMatch, acl_permits_flow_with_meta,
    any_prefix_list_permits_ip, bdd_ip_family_flags, compile_named_acl_permit_bdd,
    compile_prefix_list_ip_bdd, partition_symbolic_nat_all_cached,
};
pub use hier_config_forwarding::nat::{
    NatTransformResult, SymbolicNatMatch, apply_concrete_nat, expand_ipv6_object_groups,
    expand_ipv6_object_groups_cow, expand_ipv6_object_groups_with_resolutions,
    expand_object_groups, expand_object_groups_cow, expand_object_groups_with_resolutions,
    partition_symbolic_nat, resolve_network_object_group,
    resolve_network_object_group_v4_with_resolutions,
    resolve_network_object_group_v6_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_service_object_group,
    symbolic_preimage_dscp, symbolic_preimage_ipv4, symbolic_preimage_ipv6,
    symbolic_preimage_nat46, symbolic_preimage_nat64, symbolic_remark_dscp, symbolic_rewrite_ipv4,
    symbolic_rewrite_ipv6, symbolic_rewrite_nat46, symbolic_rewrite_nat64,
};
pub use hier_config_forwarding::trace_types::PbrRuleActionKind;

/// Default L3 probe packet length in bytes when `PacketMeta::packet_length` is unset.
const DEFAULT_PBR_PACKET_LENGTH: u16 = 64;

/// Resolved forwarding action from a matching Policy-Based Routing (PBR) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedPbrAction {
    /// Drop the packet (`set interface Null0`).
    Drop,
    /// Redirect lookup into another VRF (`set vrf <vrf>`).
    NextVrf(String),
    /// Forward via resolved FIB actions for `set ip next-hop <ip>` or `set interface <iface>`.
    Forward(Vec<FibAction>),
}

/// Detailed outcome of concrete ingress PBR evaluation for hop trace & policy-path enrichment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcretePbrDecision {
    /// Matched PBR policy name.
    pub policy_name: String,
    /// Matched PBR entry sequence number, if configured.
    pub sequence: Option<u32>,
    /// Matched PBR entry/term/class name, if configured.
    pub entry_name: Option<String>,
    /// High-level PBR action category.
    pub action_kind: PbrRuleActionKind,
    /// Resolved dataplane forwarding action (`None` when `bypass` or `fell_back_to_fib`).
    pub resolved_action: Option<ResolvedPbrAction>,
    /// Winning next-hop IP address when `action_kind` is `NextHop` or `DefaultNextHop`.
    pub selected_next_hop: Option<IpAddr>,
    /// Target VRF or outbound interface name when applicable.
    pub target: Option<String>,
    /// `true` when one or more higher-priority tracked/unreachable next-hops failed over.
    pub failover: bool,
    /// `true` when all configured PBR targets were down/unreachable and routing fell back to FIB.
    pub fell_back_to_fib: bool,
}

fn select_iface_pbr_policy(iface: &hier_config_ir::InterfaceConfig, is_v6: bool) -> Option<&str> {
    if is_v6 {
        iface.ipv6_pbr_policy().or_else(|| iface.pbr_policy())
    } else {
        iface.pbr_policy()
    }
}

fn has_explicit_fib_route(dataplane: &Dataplane, node: &str, vrf: &str, dst_ip: IpAddr) -> bool {
    dataplane
        .vrf_fib(node, vrf)
        .and_then(|fib| fib.lookup_with_prefix_len(dst_ip))
        .is_some_and(|(plen, _)| plen > 0)
}

/// Evaluates ingress PBR policy on `(node, vrf, ingress_iface)` for a concrete
/// [`Flow`] (using default [`crate::PacketMeta`]).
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
    eval_concrete_pbr_detailed(
        dataplane,
        node,
        vrf,
        ingress_iface,
        flow,
        crate::linux_tc::PacketMeta::default(),
    )
    .and_then(|d| d.resolved_action)
}

/// Evaluates ingress PBR policy on `(node, vrf, ingress_iface)` for `(flow, meta)`,
/// returning rich match, action, failover, and bypass metadata.
#[must_use]
pub fn eval_concrete_pbr_detailed(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    ingress_iface: &str,
    flow: Flow,
    meta: crate::linux_tc::PacketMeta,
) -> Option<ConcretePbrDecision> {
    let device = dataplane.snapshot().device(node)?;
    let iface = device.neutral.interfaces.get(ingress_iface)?;
    let policy_name = select_iface_pbr_policy(iface, flow.dst_ip.is_ipv6())?;
    let policy = device
        .neutral
        .pbr_policies()
        .and_then(|m| m.get(policy_name))?;

    for entry in &policy.entries {
        if !pbr_entry_matches_concrete_with_meta(&device.neutral, entry, flow, meta) {
            continue;
        }
        if entry.bypass {
            return Some(ConcretePbrDecision {
                policy_name: policy_name.to_string(),
                sequence: entry.sequence,
                entry_name: entry.name.clone(),
                action_kind: PbrRuleActionKind::Bypass,
                resolved_action: None,
                selected_next_hop: None,
                target: None,
                failover: false,
                fell_back_to_fib: false,
            });
        }
        if entry.default_next_hop && has_explicit_fib_route(dataplane, node, vrf, flow.dst_ip) {
            return None;
        }
        return Some(resolve_pbr_entry_decision(
            dataplane,
            node,
            vrf,
            policy_name,
            entry,
        ));
    }
    None
}

/// Partitions `flows` entering `(node, vrf, ingress_iface)` across the
/// interface's ingress PBR policy.
///
/// Returns `(pbr_actions, fallback_to_fib_flows)`. Unmatched flows, `bypass` flows,
/// `default_next_hop` flows with an explicit FIB route, and flows matching an entry
/// whose next-hop/VRF/interface is unreachable are returned in `fallback_to_fib_flows`.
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
    let Some(iface) = device.neutral.interfaces.get(ingress_iface) else {
        return Ok((Vec::new(), flows));
    };

    if let Some(p6_name) = iface.ipv6_pbr_policy() {
        let v4_only = HeaderSpace::encode_ipv4_only(arena)?;
        let v6_only = HeaderSpace::encode_ipv6_only(arena)?;
        let v4_flows = arena.and(flows, v4_only)?;
        let v6_flows = arena.and(flows, v6_only)?;

        let (mut actions, v4_fib) = if let Some(p4_name) = iface.pbr_policy() {
            partition_symbolic_single_policy(
                arena,
                dataplane,
                node,
                &device.neutral,
                vrf,
                p4_name,
                v4_flows,
                pbr_cache,
            )?
        } else {
            (Vec::new(), v4_flows)
        };
        let (v6_actions, v6_fib) = partition_symbolic_single_policy(
            arena,
            dataplane,
            node,
            &device.neutral,
            vrf,
            p6_name,
            v6_flows,
            pbr_cache,
        )?;
        actions.extend(v6_actions);
        let to_fib = arena.or(v4_fib, v6_fib)?;
        return Ok((actions, to_fib));
    }

    let Some(policy_name) = iface.pbr_policy() else {
        return Ok((Vec::new(), flows));
    };
    partition_symbolic_single_policy(
        arena,
        dataplane,
        node,
        &device.neutral,
        vrf,
        policy_name,
        flows,
        pbr_cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn partition_symbolic_single_policy(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    node: &str,
    config: &NeutralConfig,
    vrf: &str,
    policy_name: &str,
    flows: BddId,
    pbr_cache: &mut FxHashMap<PbrEntryCacheKey, BddId>,
) -> Result<(Vec<(ResolvedPbrAction, BddId)>, BddId), BddLimitError> {
    if flows.is_false() {
        return Ok((Vec::new(), BddId::FALSE));
    }
    let Some(policy) = config.pbr_policies().and_then(|m| m.get(policy_name)) else {
        return Ok((Vec::new(), flows));
    };

    let (may_have_v4, may_have_v6) = bdd_ip_family_flags(arena, flows);
    let mut remaining = flows;
    let mut fallback = BddId::FALSE;
    let mut actions = Vec::new();
    let mut explicit_dst_bdd: Option<BddId> = None;

    for (entry_idx, entry) in policy.entries.iter().enumerate() {
        if remaining.is_false() {
            break;
        }
        let entry_bdd = if entry.has_match_criteria() {
            let mut acc = BddId::FALSE;
            for (enabled, is_v6) in [(may_have_v4, false), (may_have_v6, true)] {
                if !enabled {
                    continue;
                }
                let key = (node.to_string(), policy_name.to_string(), entry_idx, is_v6);
                let compiled = if let Some(&cached) = pbr_cache.get(&key) {
                    cached
                } else {
                    let b = if is_v6 {
                        compile_pbr_entry_family_bdd::<Ipv6>(arena, config, entry)?
                    } else {
                        compile_pbr_entry_family_bdd::<Ipv4>(arena, config, entry)?
                    };
                    pbr_cache.insert(key, b);
                    b
                };
                acc = arena.or(acc, compiled)?;
            }
            acc
        } else {
            BddId::TRUE
        };
        if entry_bdd.is_false() {
            continue;
        }
        let matched = arena.and(remaining, entry_bdd)?;
        if matched.is_false() {
            continue;
        }
        remaining = arena.diff(remaining, entry_bdd)?;
        if entry.bypass {
            fallback = arena.or(fallback, matched)?;
            continue;
        }

        let effective_matched = if entry.default_next_hop {
            let exp_bdd = if let Some(b) = explicit_dst_bdd {
                b
            } else {
                let b = match dataplane.vrf_fib(node, vrf) {
                    Some(fib) => fib.compile_explicit_dst_bdd(arena, may_have_v4, may_have_v6)?,
                    None => BddId::FALSE,
                };
                explicit_dst_bdd = Some(b);
                b
            };
            let has_exp = arena.and(matched, exp_bdd)?;
            fallback = arena.or(fallback, has_exp)?;
            arena.diff(matched, exp_bdd)?
        } else {
            matched
        };

        if effective_matched.is_false() {
            continue;
        }
        if let Some(action) = resolve_pbr_entry_action(dataplane, node, vrf, entry) {
            actions.push((action, effective_matched));
        } else {
            fallback = arena.or(fallback, effective_matched)?;
        }
    }

    let to_fib = arena.or(remaining, fallback)?;
    Ok((actions, to_fib))
}

fn resolve_single_pbr_nh(
    dataplane: &Dataplane,
    node: &str,
    nh_vrf: &str,
    nh_ip: IpAddr,
) -> Vec<FibAction> {
    let Some(fib) = dataplane.vrf_fib(node, nh_vrf) else {
        return Vec::new();
    };
    let Some((plen, nh_actions)) = fib.lookup_with_prefix_len(nh_ip) else {
        return Vec::new();
    };
    if plen == 0 {
        return Vec::new();
    }
    let mut resolved = Vec::new();
    for action in nh_actions {
        let (egress_iface, target_arp) = match action {
            FibAction::DeliverToSubnet { iface } => (iface, nh_ip),
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => (egress_iface, arp_ip.unwrap_or(nh_ip)),
            FibAction::Accept | FibAction::DropNullRoute | FibAction::NextVrf(_) => continue,
        };
        let endpoint = NodeInterface::new(node.to_string(), egress_iface.clone());
        let has_peer = dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .any(|edge| edge.ip2 == target_arp)
            || dataplane
                .snapshot()
                .device(node)
                .and_then(|d| d.neutral.interfaces.get(egress_iface))
                .is_some_and(|iface| {
                    iface
                        .static_arp_entries()
                        .iter()
                        .any(|arp| arp.ip == target_arp)
                });
        if has_peer {
            resolved.push(FibAction::Forward {
                egress_iface: egress_iface.clone(),
                arp_ip: Some(target_arp),
            });
        }
    }
    resolved
}

/// Evaluates a [`PbrEntry`]'s action candidates on `(node, vrf)` against `dataplane`,
/// returning rich resolution, track failover, and fallback details.
#[must_use]
pub fn resolve_pbr_entry_decision(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    policy_name: &str,
    entry: &PbrEntry,
) -> ConcretePbrDecision {
    let mk_base = |action_kind| ConcretePbrDecision {
        policy_name: policy_name.to_string(),
        sequence: entry.sequence,
        entry_name: entry.name.clone(),
        action_kind,
        resolved_action: None,
        selected_next_hop: None,
        target: None,
        failover: false,
        fell_back_to_fib: false,
    };

    if entry.bypass {
        return mk_base(PbrRuleActionKind::Bypass);
    }
    if entry.drop {
        let mut d = mk_base(PbrRuleActionKind::Drop);
        d.resolved_action = Some(ResolvedPbrAction::Drop);
        return d;
    }

    let nh_candidates = entry.effective_next_hops();
    let mut prior_failed = false;
    if !nh_candidates.is_empty() {
        let empty_ribs = std::collections::BTreeMap::new();
        let device_opt = dataplane.snapshot().device(node);
        let device_ribs = dataplane.device_ribs(node).unwrap_or(&empty_ribs);
        let nh_kind = if entry.default_next_hop {
            PbrRuleActionKind::DefaultNextHop
        } else {
            PbrRuleActionKind::NextHop
        };

        for (idx, nh) in nh_candidates.iter().enumerate() {
            if let Some(tid) = nh.track_id
                && let Some(dev) = device_opt
                && !dataplane
                    .tracks()
                    .is_track_up(tid, &dev.neutral, device_ribs)
            {
                prior_failed = true;
                continue;
            }
            let nh_vrf = nh.vrf.as_deref().unwrap_or(vrf);
            let resolved = resolve_single_pbr_nh(dataplane, node, nh_vrf, nh.address);
            if !resolved.is_empty() {
                let mut d = mk_base(nh_kind);
                d.resolved_action = Some(ResolvedPbrAction::Forward(resolved));
                d.selected_next_hop = Some(nh.address);
                d.target.clone_from(&nh.vrf);
                d.failover = idx > 0 || prior_failed;
                return d;
            }
            prior_failed = true;
        }
    }

    if let Some(if_name) = &entry.set_interface {
        let iface_up = dataplane
            .snapshot()
            .device(node)
            .and_then(|d| d.neutral.interfaces.get(if_name))
            .is_some_and(hier_config_ir::InterfaceConfig::is_enabled);
        let endpoint = NodeInterface::new(node.to_string(), if_name.clone());
        let has_peer = iface_up
            && (!dataplane.topology().layer3.neighbors(&endpoint).is_empty()
                || dataplane
                    .topology()
                    .tunnel_edges
                    .iter()
                    .any(|te| te.node1 == endpoint));
        let mut d = mk_base(PbrRuleActionKind::Interface);
        d.target = Some(if_name.clone());
        d.failover = prior_failed;
        if has_peer {
            d.resolved_action = Some(ResolvedPbrAction::Forward(vec![FibAction::Forward {
                egress_iface: if_name.clone(),
                arp_ip: None,
            }]));
        } else {
            d.fell_back_to_fib = true;
        }
        return d;
    }

    if let Some(next_vrf) = &entry.set_next_vrf {
        let mut d = mk_base(PbrRuleActionKind::Vrf);
        d.target = Some(next_vrf.clone());
        d.failover = prior_failed;
        if dataplane.vrf_fib(node, next_vrf).is_some() {
            d.resolved_action = Some(ResolvedPbrAction::NextVrf(next_vrf.clone()));
        } else {
            d.fell_back_to_fib = true;
        }
        return d;
    }

    let kind = if entry.default_next_hop {
        PbrRuleActionKind::DefaultNextHop
    } else {
        PbrRuleActionKind::NextHop
    };
    let mut d = mk_base(kind);
    d.failover = prior_failed;
    d.fell_back_to_fib = true;
    d
}

fn resolve_pbr_entry_action(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    entry: &PbrEntry,
) -> Option<ResolvedPbrAction> {
    resolve_pbr_entry_decision(dataplane, node, vrf, "", entry).resolved_action
}

fn pbr_entry_matches_concrete_with_meta(
    config: &NeutralConfig,
    entry: &PbrEntry,
    flow: Flow,
    meta: crate::linux_tc::PacketMeta,
) -> bool {
    let pkt_len = meta.packet_length.unwrap_or(DEFAULT_PBR_PACKET_LENGTH);
    if !entry.matches_packet_length(pkt_len) {
        return false;
    }
    let acls = entry.effective_acls();
    if !acls.is_empty()
        && !acls
            .iter()
            .any(|acl_name| acl_permits_flow_with_meta(config, acl_name, flow, meta))
    {
        return false;
    }
    if !entry.match_prefix_lists.is_empty()
        && !any_prefix_list_permits_ip(config, &entry.match_prefix_lists, flow.dst_ip)
    {
        return false;
    }
    if !entry.src_prefixes.is_empty()
        && !entry
            .src_prefixes
            .iter()
            .any(|&p| crate::firewall::ip_prefix_contains(p, flow.src_ip))
    {
        return false;
    }
    if !entry.dst_prefixes.is_empty()
        && !entry
            .dst_prefixes
            .iter()
            .any(|&p| crate::firewall::ip_prefix_contains(p, flow.dst_ip))
    {
        return false;
    }
    if let Some(proto) = entry.protocol
        && let Some(proto_num) = proto.to_number()
        && flow.ip_protocol != proto_num
    {
        return false;
    }
    if !entry.src_ports.is_empty() && !entry.src_ports.iter().any(|r| r.contains(flow.src_port)) {
        return false;
    }
    if !entry.dst_ports.is_empty() && !entry.dst_ports.iter().any(|r| r.contains(flow.dst_port)) {
        return false;
    }
    if !entry.dscps.is_empty() && !entry.dscps.contains(&(meta.dscp & 0x3f)) {
        return false;
    }
    true
}

fn compile_pbr_entry_family_bdd<F: IpFamily>(
    arena: &mut BddArena,
    config: &NeutralConfig,
    entry: &PbrEntry,
) -> Result<BddId, BddLimitError> {
    if !entry.matches_packet_length(DEFAULT_PBR_PACKET_LENGTH) {
        return Ok(BddId::FALSE);
    }
    let mut acc = F::encode_family_bdd(arena)?;
    let acls = entry.effective_acls();
    if !acls.is_empty() {
        let mut acl_disj = BddId::FALSE;
        for acl_name in acls {
            if let Some(permit) = compile_named_acl_permit_bdd(arena, config, acl_name, F::IS_V6)? {
                acl_disj = arena.or(acl_disj, permit)?;
            }
        }
        acc = arena.and(acc, acl_disj)?;
        if acc.is_false() {
            return Ok(BddId::FALSE);
        }
    }
    if !entry.match_prefix_lists.is_empty() {
        let mut pl_disj = BddId::FALSE;
        for pl_name in &entry.match_prefix_lists {
            if let Some(pl) = config.policy.prefix_lists.get(pl_name) {
                let bdd = compile_prefix_list_ip_bdd(arena, pl, false, F::IS_V6)?;
                pl_disj = arena.or(pl_disj, bdd)?;
            }
        }
        acc = arena.and(acc, pl_disj)?;
        if acc.is_false() {
            return Ok(BddId::FALSE);
        }
    }
    compile_pbr_inline_predicates_bdd(arena, entry, F::IS_V6, acc)
}

fn compile_pbr_inline_predicates_bdd(
    arena: &mut BddArena,
    entry: &PbrEntry,
    is_v6: bool,
    mut acc: BddId,
) -> Result<BddId, BddLimitError> {
    for (pfxs, is_src) in [(&entry.src_prefixes, true), (&entry.dst_prefixes, false)] {
        if !pfxs.is_empty() {
            let mut pfx_disj = BddId::FALSE;
            for &pfx in pfxs {
                if matches!(pfx, IrIpPrefix::V6(_)) == is_v6 {
                    let b = crate::firewall::encode_ir_prefix(arena, pfx, is_src)?;
                    pfx_disj = arena.or(pfx_disj, b)?;
                }
            }
            acc = arena.and(acc, pfx_disj)?;
            if acc.is_false() {
                return Ok(BddId::FALSE);
            }
        }
    }
    if let Some(proto) = entry.protocol
        && let Some(proto_num) = proto.to_number()
    {
        let p_bdd = HeaderSpace::encode_ip_protocol(arena, proto_num)?;
        acc = arena.and(acc, p_bdd)?;
    }
    for (ports, is_src) in [(&entry.src_ports, true), (&entry.dst_ports, false)] {
        if !ports.is_empty() {
            let mut port_disj = BddId::FALSE;
            for r in ports {
                if let Ok(pr) = crate::header_space::PortRange::new(r.start(), r.end()) {
                    let b = if is_src {
                        HeaderSpace::encode_src_port_range(arena, pr)?
                    } else {
                        HeaderSpace::encode_dst_port_range(arena, pr)?
                    };
                    port_disj = arena.or(port_disj, b)?;
                }
            }
            acc = arena.and(acc, port_disj)?;
        }
    }
    if !entry.dscps.is_empty() {
        let mut dscp_disj = BddId::FALSE;
        for &dscp in &entry.dscps {
            if dscp <= 63 {
                let b = HeaderSpace::encode_dscp(arena, dscp)?;
                dscp_disj = arena.or(dscp_disj, b)?;
            }
        }
        acc = arena.and(acc, dscp_disj)?;
    }
    Ok(acc)
}
