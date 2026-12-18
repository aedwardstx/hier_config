//! Inline transparent NFV bump-in-the-wire evaluation (concrete & symbolic)
//! and SD-WAN SLA path selection ([`SlaEvaluator`]).

use std::collections::BTreeMap;
use std::net::IpAddr;

use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, LinkSlaMetrics, SdWanOverlayConfig, SdWanPathPolicy,
    SdWanSlaClass,
};
use hier_config_topology::{InlineNfvHop, SdWanOverlayEdge};
use serde::{Deserialize, Serialize};

use crate::Dataplane;
use crate::acl::{compile_acl_to_bdds, compile_ipv6_acl_to_bdds, test_filter, test_ipv6_filter};
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::firewall::{
    compile_zone_policy_to_bdds_with_resolutions, evaluate_zone_transition_with_context,
    interface_security_zone,
};
use crate::header_space::{Flow, HeaderSpace};
use crate::nat_pbr::expand_object_groups;
use crate::traceroute::{TraceHop, TraceHopStep};

/// Outcome of evaluating an ordered [`InlineNfvHop`] chain on a concrete [`Flow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineNfvEvalResult {
    /// Transparent NFV hops recorded along the chain (including the denying hop if dropped).
    pub hops: Vec<TraceHop>,
    /// `true` if every inline NFV hop permitted the flow; `false` if dropped with `DeniedIn`.
    pub permitted: bool,
}

/// Evaluates an ordered transparent [`InlineNfvHop`] chain on a concrete [`Flow`].
///
/// Each hop records `EnteredInterface`, optional inline ACL evaluation
/// (`PermittedByIngressAcl` / `DeniedByIngressAcl`), and `TransparentNfvBridge`
/// when permitted. If any hop denies the flow (or fails closed on a missing ACL),
/// traversal stops immediately with `permitted = false`.
pub fn eval_concrete_inline_nfv_chain(
    dataplane: &Dataplane,
    chain: &[InlineNfvHop],
    flow: Flow,
) -> InlineNfvEvalResult {
    let mut hops = Vec::with_capacity(chain.len());

    for nfv_hop in chain {
        let mut steps = vec![TraceHopStep::EnteredInterface {
            interface: nfv_hop.ingress_iface.clone(),
        }];

        if let Some(acl_name) = &nfv_hop.inline_acl {
            match eval_nfv_hop_acl(dataplane, &nfv_hop.node, acl_name, flow) {
                Some((AclAction::Deny, matched_line)) => {
                    steps.push(TraceHopStep::DeniedByIngressAcl {
                        acl_name: acl_name.clone(),
                        matched_line,
                    });
                    hops.push(TraceHop {
                        node: nfv_hop.node.clone(),
                        vrf: DEFAULT_VRF.to_string(),
                        steps,
                    });
                    return InlineNfvEvalResult {
                        hops,
                        permitted: false,
                    };
                }
                Some((AclAction::Permit, matched_line)) => {
                    steps.push(TraceHopStep::PermittedByIngressAcl {
                        acl_name: acl_name.clone(),
                        matched_line,
                    });
                }
                None if !nfv_hop.fail_open => {
                    steps.push(TraceHopStep::DeniedByIngressAcl {
                        acl_name: acl_name.clone(),
                        matched_line: None,
                    });
                    hops.push(TraceHop {
                        node: nfv_hop.node.clone(),
                        vrf: DEFAULT_VRF.to_string(),
                        steps,
                    });
                    return InlineNfvEvalResult {
                        hops,
                        permitted: false,
                    };
                }
                None => {}
            }
        }

        if let Some(device) = dataplane.snapshot().device(&nfv_hop.node)
            && let Some(decision) = evaluate_zone_transition_with_context(
                &nfv_hop.node,
                &device.neutral,
                Some(&nfv_hop.ingress_iface),
                &nfv_hop.egress_iface,
                flow,
                None,
                Some(dataplane.snapshot().resolutions()),
                None,
            )
        {
            if decision.action == AclAction::Deny {
                steps.push(TraceHopStep::DeniedByZonePolicy {
                    src_zone: decision.src_zone,
                    dst_zone: decision.dst_zone,
                    rule_name: decision.rule_name,
                });
                hops.push(TraceHop {
                    node: nfv_hop.node.clone(),
                    vrf: DEFAULT_VRF.to_string(),
                    steps,
                });
                return InlineNfvEvalResult {
                    hops,
                    permitted: false,
                };
            }
            steps.push(TraceHopStep::PermittedByZonePolicy {
                src_zone: decision.src_zone,
                dst_zone: decision.dst_zone,
                rule_name: decision.rule_name,
                matched_session: decision.matched_session,
            });
        }

        steps.push(TraceHopStep::TransparentNfvBridge {
            chain_name: nfv_hop.chain_name.clone(),
            ingress_iface: nfv_hop.ingress_iface.clone(),
            egress_iface: nfv_hop.egress_iface.clone(),
            rewrite_dscp: nfv_hop.rewrite_dscp,
        });
        hops.push(TraceHop {
            node: nfv_hop.node.clone(),
            vrf: DEFAULT_VRF.to_string(),
            steps,
        });
    }

    InlineNfvEvalResult {
        hops,
        permitted: true,
    }
}

fn eval_nfv_hop_acl(
    dataplane: &Dataplane,
    node: &str,
    acl_name: &str,
    flow: Flow,
) -> Option<(AclAction, Option<usize>)> {
    let device = dataplane.snapshot().device(node)?;
    if flow.dst_ip.is_ipv4() {
        let acl = device.neutral.ipv4_acls().and_then(|m| m.get(acl_name))?;
        let expanded = expand_object_groups(&device.neutral, acl);
        let res = test_filter(&expanded, flow);
        Some((res.action, res.matched_line))
    } else {
        let acl = device.neutral.ipv6_acls().and_then(|m| m.get(acl_name))?;
        let res = test_ipv6_filter(acl, flow);
        Some((res.action, res.matched_line))
    }
}

/// Applies an ordered transparent [`InlineNfvHop`] chain to a symbolic header-space
/// BDD, returning `(permitted_bdd, denied_bdd)`.
///
/// Preserves 1-to-1 semantic equivalence with [`eval_concrete_inline_nfv_chain`].
///
/// # Errors
/// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
pub fn apply_symbolic_inline_nfv_chain(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    chain: &[InlineNfvHop],
    flows: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    if chain.is_empty() || flows.is_false() {
        return Ok((flows, BddId::FALSE));
    }

    let ipv4_only = HeaderSpace::encode_ipv4_only(arena)?;
    let ipv6_only = HeaderSpace::encode_ipv6_only(arena)?;

    let mut remaining = flows;
    let mut total_denied = BddId::FALSE;

    for nfv_hop in chain {
        if remaining.is_false() {
            break;
        }
        if let Some(acl_name) = &nfv_hop.inline_acl {
            let v4_in = arena.and(remaining, ipv4_only)?;
            let v6_in = arena.and(remaining, ipv6_only)?;

            let (v4_perm, v4_deny) =
                apply_symbolic_nfv_v4_acl(arena, dataplane, nfv_hop, acl_name, v4_in)?;
            let (v6_perm, v6_deny) =
                apply_symbolic_nfv_v6_acl(arena, dataplane, nfv_hop, acl_name, v6_in)?;

            remaining = arena.or(v4_perm, v6_perm)?;
            let hop_denied = arena.or(v4_deny, v6_deny)?;
            total_denied = arena.or(total_denied, hop_denied)?;
        }

        if !remaining.is_false()
            && let Some(device) = dataplane.snapshot().device(&nfv_hop.node)
            && (!device
                .neutral
                .security_zones()
                .is_none_or(BTreeMap::is_empty)
                || !device.neutral.zone_policies().is_empty())
            && let (Some(src_zone), Some(dst_zone)) = (
                interface_security_zone(&device.neutral, &nfv_hop.ingress_iface),
                interface_security_zone(&device.neutral, &nfv_hop.egress_iface),
            )
        {
            let compiled = compile_zone_policy_to_bdds_with_resolutions(
                arena,
                &device.neutral,
                &src_zone.name,
                &dst_zone.name,
                Some(dataplane.snapshot().resolutions()),
            )?;
            let zone_perm = arena.and(remaining, compiled.permit_bdd)?;
            let zone_deny = arena.and(remaining, compiled.deny_bdd)?;
            remaining = zone_perm;
            total_denied = arena.or(total_denied, zone_deny)?;
        }
    }

    Ok((remaining, total_denied))
}

fn apply_symbolic_nfv_v4_acl(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    nfv_hop: &InlineNfvHop,
    acl_name: &str,
    v4_in: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    if v4_in.is_false() {
        return Ok((BddId::FALSE, BddId::FALSE));
    }
    let Some(device) = dataplane.snapshot().device(&nfv_hop.node) else {
        return Ok(if nfv_hop.fail_open {
            (v4_in, BddId::FALSE)
        } else {
            (BddId::FALSE, v4_in)
        });
    };
    let Some(acl) = device.neutral.ipv4_acls().and_then(|m| m.get(acl_name)) else {
        return Ok(if nfv_hop.fail_open {
            (v4_in, BddId::FALSE)
        } else {
            (BddId::FALSE, v4_in)
        });
    };
    let expanded = expand_object_groups(&device.neutral, acl);
    let compiled = compile_acl_to_bdds(arena, &expanded)?;
    Ok((
        arena.and(v4_in, compiled.permit_bdd)?,
        arena.and(v4_in, compiled.deny_bdd)?,
    ))
}

fn apply_symbolic_nfv_v6_acl(
    arena: &mut BddArena,
    dataplane: &Dataplane,
    nfv_hop: &InlineNfvHop,
    acl_name: &str,
    v6_in: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    if v6_in.is_false() {
        return Ok((BddId::FALSE, BddId::FALSE));
    }
    let Some(device) = dataplane.snapshot().device(&nfv_hop.node) else {
        return Ok(if nfv_hop.fail_open {
            (v6_in, BddId::FALSE)
        } else {
            (BddId::FALSE, v6_in)
        });
    };
    let Some(acl) = device.neutral.ipv6_acls().and_then(|m| m.get(acl_name)) else {
        return Ok(if nfv_hop.fail_open {
            (v6_in, BddId::FALSE)
        } else {
            (BddId::FALSE, v6_in)
        });
    };
    let compiled = compile_ipv6_acl_to_bdds(arena, acl)?;
    Ok((
        arena.and(v6_in, compiled.permit_bdd)?,
        arena.and(v6_in, compiled.deny_bdd)?,
    ))
}

/// Result of SD-WAN SLA path selection for a flow between `src_node` and `dst_node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdWanPathSelection {
    /// Source SD-WAN edge device.
    pub src_node: String,
    /// Destination SD-WAN edge device.
    pub dst_node: String,
    /// Matched [`SdWanPathPolicy`] name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    /// Referenced [`SdWanSlaClass`] name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla_class: Option<String>,
    /// Selected overlay tunnel color.
    pub selected_color: String,
    /// Local WAN transport interface corresponding to `selected_color`.
    pub selected_iface: String,
    /// Whether the selected path currently meets the SLA class thresholds.
    pub sla_compliant: bool,
    /// Whether selection fell back from a preferred color to a backup/fallback color.
    pub used_backup: bool,
    /// Observed SLA metrics on the selected path, if explicitly configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<LinkSlaMetrics>,
}

/// Evaluates [`LinkSlaMetrics`] against [`SdWanSlaClass`] thresholds and selects
/// preferred vs backup SD-WAN overlay tunnel colors for matched flows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaEvaluator {
    edge_metrics: BTreeMap<(String, String, String), LinkSlaMetrics>,
    color_defaults: BTreeMap<String, LinkSlaMetrics>,
}

impl SlaEvaluator {
    /// Creates an empty [`SlaEvaluator`] (paths with no recorded metrics default to 0ms/0%/0ms).
    pub const fn new() -> Self {
        Self {
            edge_metrics: BTreeMap::new(),
            color_defaults: BTreeMap::new(),
        }
    }

    /// Sets observed [`LinkSlaMetrics`] for the directed overlay path `(src_node, dst_node, color)`.
    pub fn set_edge_metrics(
        &mut self,
        src_node: impl Into<String>,
        dst_node: impl Into<String>,
        color: impl Into<String>,
        metrics: LinkSlaMetrics,
    ) {
        self.edge_metrics
            .insert((src_node.into(), dst_node.into(), color.into()), metrics);
    }

    /// Builder-style variant of [`Self::set_edge_metrics`].
    #[must_use]
    pub fn with_edge_metrics(
        mut self,
        src_node: impl Into<String>,
        dst_node: impl Into<String>,
        color: impl Into<String>,
        metrics: LinkSlaMetrics,
    ) -> Self {
        self.set_edge_metrics(src_node, dst_node, color, metrics);
        self
    }

    /// Sets default [`LinkSlaMetrics`] for all overlay tunnels using `color` when no
    /// per-edge override is present.
    pub fn set_color_metrics(&mut self, color: impl Into<String>, metrics: LinkSlaMetrics) {
        self.color_defaults.insert(color.into(), metrics);
    }

    /// Builder-style variant of [`Self::set_color_metrics`].
    #[must_use]
    pub fn with_color_metrics(mut self, color: impl Into<String>, metrics: LinkSlaMetrics) -> Self {
        self.set_color_metrics(color, metrics);
        self
    }

    /// Returns the observed [`LinkSlaMetrics`] for `(src_node, dst_node, color)`,
    /// preferring per-edge overrides over color defaults.
    pub fn metrics_for(
        &self,
        src_node: &str,
        dst_node: &str,
        color: &str,
    ) -> Option<LinkSlaMetrics> {
        self.edge_metrics
            .get(&(
                src_node.to_string(),
                dst_node.to_string(),
                color.to_string(),
            ))
            .or_else(|| self.color_defaults.get(color))
            .copied()
    }

    /// Returns `true` if `metrics` satisfy all thresholds of `sla`.
    pub const fn meets_sla(sla: &SdWanSlaClass, metrics: LinkSlaMetrics) -> bool {
        sla.is_satisfied_by(metrics)
    }

    /// Returns the first [`SdWanPathPolicy`] on `overlay` matching `(dst_ip, dscp)`.
    pub fn match_policy(
        overlay: &SdWanOverlayConfig,
        dst_ip: IpAddr,
        dscp: Option<u8>,
    ) -> Option<&SdWanPathPolicy> {
        overlay.path_policies.iter().find(|policy| {
            let dscp_ok = policy.match_dscp.is_none_or(|d| Some(d) == dscp);
            let prefix_ok = policy
                .match_dst_prefix
                .is_none_or(|p| prefix_contains_ip(p, dst_ip));
            dscp_ok && prefix_ok
        })
    }

    /// Selects the active SD-WAN overlay tunnel color from `src_node` to `dst_node`
    /// for traffic destined to `dst_ip` with optional `dscp`.
    ///
    /// Returns `None` if `src_node` has no SD-WAN overlay configuration or no
    /// synthesized [`SdWanOverlayEdge`] reaches `dst_node`.
    pub fn select_path(
        &self,
        dataplane: &Dataplane,
        src_node: &str,
        dst_node: &str,
        dst_ip: IpAddr,
        dscp: Option<u8>,
    ) -> Option<SdWanPathSelection> {
        let overlay = dataplane
            .snapshot()
            .device(src_node)?
            .neutral
            .overlays
            .as_deref()?
            .sdwan_overlay
            .as_ref()?;

        let available: Vec<&SdWanOverlayEdge> = dataplane
            .topology()
            .sdwan_overlay_edges
            .iter()
            .filter(|e| e.node1 == src_node && e.node2 == dst_node)
            .collect();
        if available.is_empty() {
            return None;
        }

        let Some(policy) = Self::match_policy(overlay, dst_ip, dscp) else {
            let first = available[0];
            let metrics = self.metrics_for(src_node, dst_node, &first.color);
            return Some(SdWanPathSelection {
                src_node: src_node.to_string(),
                dst_node: dst_node.to_string(),
                policy_name: None,
                sla_class: None,
                selected_color: first.color.clone(),
                selected_iface: first.iface1.clone(),
                sla_compliant: true,
                used_backup: false,
                metrics,
            });
        };

        let sla = overlay.sla_classes.get(&policy.sla_class);

        let edge_for_color = |color: &str| -> Option<&SdWanOverlayEdge> {
            available.iter().copied().find(|e| e.color == color)
        };
        let is_compliant = |color: &str| -> (bool, Option<LinkSlaMetrics>) {
            let observed = self.metrics_for(src_node, dst_node, color);
            let effective = observed.unwrap_or_default();
            let ok = sla.is_none_or(|s| Self::meets_sla(s, effective));
            (ok, observed)
        };

        // 1. Preferred colors meeting SLA.
        for color in &policy.preferred_colors {
            if let Some(edge) = edge_for_color(color) {
                let (ok, metrics) = is_compliant(color);
                if ok {
                    return Some(build_selection(
                        src_node, dst_node, policy, edge, true, false, metrics,
                    ));
                }
            }
        }

        // 2. Backup colors meeting SLA.
        for color in &policy.backup_colors {
            if let Some(edge) = edge_for_color(color) {
                let (ok, metrics) = is_compliant(color);
                if ok {
                    return Some(build_selection(
                        src_node, dst_node, policy, edge, true, true, metrics,
                    ));
                }
            }
        }

        // 3. Best-effort fallback when all preferred & backup colors violate SLA.
        for color in &policy.preferred_colors {
            if let Some(edge) = edge_for_color(color) {
                let (ok, metrics) = is_compliant(color);
                return Some(build_selection(
                    src_node, dst_node, policy, edge, ok, false, metrics,
                ));
            }
        }
        for color in &policy.backup_colors {
            if let Some(edge) = edge_for_color(color) {
                let (ok, metrics) = is_compliant(color);
                return Some(build_selection(
                    src_node, dst_node, policy, edge, ok, true, metrics,
                ));
            }
        }

        let first = available[0];
        let (ok, metrics) = is_compliant(&first.color);
        Some(build_selection(
            src_node, dst_node, policy, first, ok, true, metrics,
        ))
    }
}

fn build_selection(
    src_node: &str,
    dst_node: &str,
    policy: &SdWanPathPolicy,
    edge: &SdWanOverlayEdge,
    sla_compliant: bool,
    used_backup: bool,
    metrics: Option<LinkSlaMetrics>,
) -> SdWanPathSelection {
    SdWanPathSelection {
        src_node: src_node.to_string(),
        dst_node: dst_node.to_string(),
        policy_name: Some(policy.name.clone()),
        sla_class: Some(policy.sla_class.clone()),
        selected_color: edge.color.clone(),
        selected_iface: edge.iface1.clone(),
        sla_compliant,
        used_backup,
        metrics,
    }
}

const fn prefix_contains_ip(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(p4), IpAddr::V4(v4)) => p4.contains(v4),
        (IpPrefix::V6(p6), IpAddr::V6(v6)) => p6.contains(v6),
        _ => false,
    }
}
