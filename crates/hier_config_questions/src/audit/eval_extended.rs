//! Extended audit assertion evaluators: pybatfish-parity assertions
//! (`NoDuplicateRouterIds`, `FilterHasNoUnreachableLines`, `HasRoute`, `HasNoRoute`)
//! and beyond-Batfish assertions (`ZoneSegmentation`, `NoNewExposure`,
//! `RouteStability`, `FhrpConsistency`, `ManagementBaseline`, `MtuConsistency`,
//! `NMinusOneResilience`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use hier_config_auditors::{ResiliencyIssueKind, ResiliencyScannerQuestion};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{AclAction, DEFAULT_VRF, IpPrefix, infer_ospf_router_id_for_process};
use hier_config_questions_core::answer::AnswerValue;
use hier_config_questions_core::{
    DifferentialRoutesQuestion, FilterLineReachabilityQuestion, RoutesQuestion,
};
use hier_config_topology::NetworkSnapshot;

use super::{
    AuditFinding, EndpointSelector, HeaderConstraint, NetworkAuditSuite, SnapshotQueryIndex,
};
use crate::evpn::VrrpHsrpPropertiesQuestion;
use crate::firewall::ZonePoliciesQuestion;
use crate::introspection_questions::{InterfaceMtuQuestion, MtuComparator};
use crate::management_questions::ManagementPostureQuestion;

fn node_matches(nodes: &[String], candidate: &str) -> bool {
    nodes.is_empty() || nodes.iter().any(|n| n.eq_ignore_ascii_case(candidate))
}

fn cell_str<'a>(row: &'a hier_config_questions_core::AnswerRow, col: &str) -> &'a str {
    match row.get(col) {
        Some(AnswerValue::String(s)) => s.as_str(),
        _ => "",
    }
}

pub(super) fn eval_no_duplicate_router_ids(
    name: &str,
    nodes: &[String],
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    // Key: (protocol, vrf, router_id) -> list of device names.
    let mut owners: BTreeMap<(&'static str, String, Ipv4Addr), BTreeSet<String>> = BTreeMap::new();

    for (dev_name, dev) in snapshot.devices() {
        if !node_matches(nodes, dev_name) {
            continue;
        }
        for ospf in &dev.neutral.routing.ospf_processes {
            let rid = ospf
                .router_id
                .or_else(|| infer_ospf_router_id_for_process(&dev.neutral, ospf));
            if let Some(ip) = rid {
                owners
                    .entry(("ospf", ospf.vrf.clone(), ip))
                    .or_default()
                    .insert(dev_name.clone());
            }
        }
        for bgp in &dev.neutral.routing.bgp_processes {
            if let Some(ip) = bgp.router_id {
                owners
                    .entry(("bgp", bgp.vrf.clone(), ip))
                    .or_default()
                    .insert(dev_name.clone());
            }
        }
    }

    let duplicates: Vec<String> = owners
        .into_iter()
        .filter(|(_, devs)| devs.len() > 1)
        .map(|((proto, vrf, ip), devs)| {
            let list: Vec<&str> = devs.iter().map(String::as_str).collect();
            format!(
                "{proto} vrf={vrf} router-id={ip} shared by [{}]",
                list.join(", ")
            )
        })
        .collect();

    if duplicates.is_empty() {
        AuditFinding::pass(name, "zero duplicate OSPF/BGP router IDs detected")
    } else {
        AuditFinding::fail(
            name,
            format!(
                "{} duplicate router ID(s): {}",
                duplicates.len(),
                duplicates.join("; ")
            ),
        )
    }
}

pub(super) fn eval_filter_has_no_unreachable_lines(
    name: &str,
    filters: &[String],
    nodes: &[String],
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    let mut question = FilterLineReachabilityQuestion::new();
    if !nodes.is_empty() {
        question = question.with_nodes(nodes.to_vec());
    }
    if !filters.is_empty() {
        question = question.with_filters(filters.to_vec());
    }
    let table = match question.execute(snapshot) {
        Ok(t) => t,
        Err(err) => {
            return AuditFinding::fail(
                name,
                format!("filter line reachability evaluation failed: {err}"),
            );
        }
    };
    let count = table.rows().len();
    if count == 0 {
        AuditFinding::pass(name, "zero unreachable or shadowed filter lines detected")
    } else {
        let preview: Vec<String> = table
            .rows()
            .iter()
            .take(3)
            .map(|r| {
                format!(
                    "{}:{} line {}",
                    cell_str(r, "node"),
                    cell_str(r, "filter"),
                    r.get("unreachable_line")
                        .map_or_else(String::new, ToString::to_string)
                )
            })
            .collect();
        AuditFinding::fail(
            name,
            format!("{count} unreachable filter line(s): {}", preview.join("; ")),
        )
    }
}

pub(super) fn eval_has_route(
    name: &str,
    node: &str,
    vrf: Option<&str>,
    prefix: IpPrefix,
    expect_present: bool,
    dataplane: &Dataplane,
) -> AuditFinding {
    let mut question = RoutesQuestion::new()
        .with_nodes(vec![node.to_string()])
        .with_prefix(prefix);
    if let Some(v) = vrf {
        question = question.with_vrfs(vec![v.to_string()]);
    }
    let table = question.execute(dataplane);
    let found = !table.rows().is_empty();
    let vrf_label = vrf.unwrap_or("*");

    match (expect_present, found) {
        (true, true) => AuditFinding::pass(
            name,
            format!(
                "node '{node}' (vrf={vrf_label}) has {} route(s) for {prefix}",
                table.rows().len()
            ),
        ),
        (true, false) => AuditFinding::fail(
            name,
            format!("node '{node}' (vrf={vrf_label}) has no route for {prefix}"),
        ),
        (false, false) => AuditFinding::pass(
            name,
            format!("node '{node}' (vrf={vrf_label}) has no route for {prefix}"),
        ),
        (false, true) => AuditFinding::fail(
            name,
            format!(
                "node '{node}' (vrf={vrf_label}) unexpectedly has {} route(s) for {prefix}",
                table.rows().len()
            ),
        ),
    }
}

pub(super) fn eval_zone_segmentation(
    name: &str,
    src_zone: &str,
    dst_zone: &str,
    nodes: &[String],
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    let mut question = ZonePoliciesQuestion::new()
        .with_src_zone(src_zone)
        .with_dst_zone(dst_zone)
        .with_action(AclAction::Permit);
    for node in nodes {
        question = question.with_node(node);
    }
    let table = question.execute(snapshot);
    let count = table.rows().len();
    if count == 0 {
        AuditFinding::pass(
            name,
            format!("zone segmentation holds: zero permit rules from '{src_zone}' to '{dst_zone}'"),
        )
    } else {
        let preview: Vec<String> = table
            .rows()
            .iter()
            .take(3)
            .map(|r| format!("{}:{}", cell_str(r, "node"), cell_str(r, "rule_name")))
            .collect();
        AuditFinding::fail(
            name,
            format!(
                "zone segmentation violated: {count} permit rule(s) allow '{src_zone}' -> '{dst_zone}' ({})",
                preview.join(", ")
            ),
        )
    }
}

pub(super) fn eval_route_stability(
    name: &str,
    nodes: &[String],
    vrfs: &[String],
    max_changes: Option<usize>,
    reference_dp: &Dataplane,
    candidate_dp: &Dataplane,
) -> AuditFinding {
    let mut question = DifferentialRoutesQuestion::new();
    if !nodes.is_empty() {
        question = question.with_nodes(nodes.to_vec());
    }
    if !vrfs.is_empty() {
        question = question.with_vrfs(vrfs.to_vec());
    }
    let table = question.execute(candidate_dp, reference_dp);
    let changes = table.rows().len();
    let limit = max_changes.unwrap_or(0);
    if changes <= limit {
        AuditFinding::pass(
            name,
            format!("route table stability holds: {changes} change(s) (limit {limit})"),
        )
    } else {
        let preview: Vec<String> = table
            .rows()
            .iter()
            .take(3)
            .map(|r| {
                format!(
                    "{}:{} {} ({})",
                    cell_str(r, "node"),
                    cell_str(r, "vrf"),
                    cell_str(r, "network"),
                    cell_str(r, "entry_presence")
                )
            })
            .collect();
        AuditFinding::fail(
            name,
            format!(
                "route table stability violated: {changes} route change(s) exceed limit {limit} ({})",
                preview.join("; ")
            ),
        )
    }
}

pub(super) fn eval_fhrp_consistency(
    name: &str,
    nodes: &[String],
    dataplane: &Dataplane,
) -> AuditFinding {
    type FhrpGroupKey = (String, String, String);
    type FhrpGroupState = (BTreeSet<String>, usize, usize);

    let mut question = VrrpHsrpPropertiesQuestion::new();
    if !nodes.is_empty() {
        question = question.with_nodes(nodes.to_vec());
    }
    let table = question.execute(dataplane);

    // Group by (vrf, protocol, group_id) -> (vips, active_count, member_count).
    let mut groups: BTreeMap<FhrpGroupKey, FhrpGroupState> = BTreeMap::new();
    for row in table.rows() {
        let key = (
            cell_str(row, "vrf").to_string(),
            cell_str(row, "protocol").to_string(),
            row.get("group_id")
                .map_or_else(String::new, ToString::to_string),
        );
        let entry = groups.entry(key).or_default();
        entry.0.insert(cell_str(row, "virtual_ip").to_string());
        if matches!(row.get("is_active"), Some(AnswerValue::Bool(true))) {
            entry.1 += 1;
        }
        entry.2 += 1;
    }

    let mut issues = Vec::new();
    for ((vrf, proto, gid), (vips, active_count, members)) in groups {
        if vips.len() > 1 {
            let vip_list: Vec<&str> = vips.iter().map(String::as_str).collect();
            issues.push(format!(
                "{proto} group {gid} (vrf={vrf}) virtual IP mismatch: [{}]",
                vip_list.join(", ")
            ));
        }
        if active_count != 1 {
            issues.push(format!(
                "{proto} group {gid} (vrf={vrf}) has {active_count} active gateway(s) across {members} member(s)"
            ));
        }
    }

    if issues.is_empty() {
        AuditFinding::pass(name, "all FHRP (VRRP/HSRP) groups are consistent")
    } else {
        AuditFinding::fail(
            name,
            format!(
                "{} FHRP consistency issue(s): {}",
                issues.len(),
                issues.join("; ")
            ),
        )
    }
}

pub(super) fn eval_management_baseline(
    name: &str,
    nodes: &[String],
    required_checks: &[String],
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    let question = ManagementPostureQuestion {
        nodes: nodes.to_vec(),
        failures_only: true,
    };
    let table = question.evaluate(snapshot);
    let failures: Vec<String> = table
        .rows()
        .iter()
        .filter(|r| {
            required_checks.is_empty()
                || required_checks
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(cell_str(r, "check")))
        })
        .map(|r| {
            format!(
                "{}:{}: {}",
                cell_str(r, "node"),
                cell_str(r, "check"),
                cell_str(r, "detail")
            )
        })
        .collect();

    if failures.is_empty() {
        AuditFinding::pass(name, "management-plane hardening baseline passed")
    } else {
        let preview: Vec<&str> = failures.iter().take(3).map(String::as_str).collect();
        AuditFinding::fail(
            name,
            format!(
                "{} management baseline violation(s): {}",
                failures.len(),
                preview.join("; ")
            ),
        )
    }
}

pub(super) fn eval_mtu_consistency(
    name: &str,
    nodes: &[String],
    min_mtu: Option<u32>,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> AuditFinding {
    let mut issues = Vec::new();

    for edge in dataplane.topology().layer3.edges() {
        if !node_matches(nodes, &edge.node1.node) && !node_matches(nodes, &edge.node2.node) {
            continue;
        }
        let mtu1 = snapshot
            .device(&edge.node1.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node1.interface))
            .and_then(|i| i.mtu)
            .unwrap_or(1500);
        let mtu2 = snapshot
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
            .and_then(|i| i.mtu)
            .unwrap_or(1500);
        if mtu1 != mtu2 {
            issues.push(format!(
                "{}:{} (mtu={mtu1}) <-> {}:{} (mtu={mtu2})",
                edge.node1.node, edge.node1.interface, edge.node2.node, edge.node2.interface
            ));
        }
    }

    if let Some(floor) = min_mtu {
        let mut q = InterfaceMtuQuestion::new(floor, MtuComparator::Lt);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        let below = q.execute(snapshot);
        for row in below.rows() {
            issues.push(format!(
                "{} below min_mtu {floor} (mtu={})",
                cell_str(row, "interface"),
                row.get("mtu").map_or_else(String::new, ToString::to_string)
            ));
        }
    }

    if issues.is_empty() {
        AuditFinding::pass(name, "all Layer 3 link MTUs are consistent")
    } else {
        let preview: Vec<&str> = issues.iter().take(4).map(String::as_str).collect();
        AuditFinding::fail(
            name,
            format!("{} MTU issue(s): {}", issues.len(), preview.join("; ")),
        )
    }
}

pub(super) fn eval_n_minus_one_resilience(
    name: &str,
    nodes: &[String],
    dataplane: &Dataplane,
) -> AuditFinding {
    let mut question = ResiliencyScannerQuestion::new()
        .with_kinds(vec![ResiliencyIssueKind::SinglePointOfFailure]);
    if !nodes.is_empty() {
        question = question.with_nodes(nodes.to_vec());
    }
    let issues = question.execute(dataplane);
    let count = issues.len();
    if count == 0 {
        AuditFinding::pass(
            name,
            "N-1 resilience holds: zero single-point-of-failure links or single-homed nodes",
        )
    } else {
        let preview: Vec<String> = issues
            .iter()
            .take(3)
            .map(|r| format!("{}: {}", r.node, r.summary))
            .collect();
        AuditFinding::fail(
            name,
            format!(
                "N-1 resilience violated: {count} single-point-of-failure issue(s) ({})",
                preview.join("; ")
            ),
        )
    }
}

impl NetworkAuditSuite {
    pub(crate) fn eval_no_new_exposure(
        &self,
        name: &str,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        if std::ptr::eq(reference_dp, candidate_dp) {
            return AuditFinding::pass(
                name,
                format!(
                    "single-snapshot evaluation: {} flow(s) checked with zero new exposure",
                    protected_flows.len()
                ),
            );
        }

        let ref_snap = reference_dp.snapshot();
        let cand_snap = candidate_dp.snapshot();
        let ref_index = SnapshotQueryIndex::build(ref_snap, Some(reference_dp));
        for (src, dst, headers) in protected_flows {
            let ref_finding = self.eval_can_reach(
                name,
                src,
                dst,
                headers.as_ref(),
                false,
                ref_snap,
                reference_dp,
                &ref_index,
            );
            let cand_finding = self.eval_can_reach(
                name,
                src,
                dst,
                headers.as_ref(),
                false,
                cand_snap,
                candidate_dp,
                query_index,
            );
            if !ref_finding.passed && cand_finding.passed {
                return AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "new exposure detected: {src} -> {dst} was unreachable in reference but is reachable in candidate"
                    ),
                    cand_finding.witness_flow,
                    cand_finding.witness_trace,
                );
            }
        }

        AuditFinding::pass(
            name,
            format!(
                "zero new exposure across {} monitored flow(s) (default vrf={DEFAULT_VRF})",
                protected_flows.len()
            ),
        )
    }
}
