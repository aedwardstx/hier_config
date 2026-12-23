//! Zero-config resiliency scanner, control-plane security assertions, and
//! accidental route-leak fault injection for `hier_config`.
//!
//! This module implements three complementary verification capabilities:
//!
//! 1. **Zero-Config Resiliency Scanner** ([`ResiliencyScannerQuestion`] /
//!    [`find_resiliency_issues`]): automatically sweeps a converged [`Dataplane`]
//!    for structural resiliency anti-patterns (`min_cut == 1` single points of
//!    failure, MLAG orphan ports, untracked static routes, FHRP/STP root
//!    tromboning, post-failure asymmetric stateful firewall bypass, failure-detection
//!    timer SLO violations via [`RecoverySloPolicy`], and post-failover capacity
//!    degradation via `min_bandwidth_bps`).
//! 2. **Control-Plane Security Assertions** ([`ControlPlaneSecurityQuestion`]):
//!    audits BGP peers for missing `max-prefix` limits, missing or mismatched
//!    session authentication (preserving `$HC_HMAC$` redacted-token equality),
//!    missing eBGP import/export filtering policies, and missing `CoPP` /
//!    control-plane protection filters.
//! 3. **Route-Leak Fault Injection** ([`RouteLeakSimulationQuestion`]): injects
//!    synthetic external/accidental BGP announcements (`RFC 1918` leaks,
//!    `0.0.0.0/0` default-route leaks, or more-specific `/24` hijacks) onto a
//!    cloned [`NetworkSnapshot`], re-converges a candidate [`Dataplane`], and
//!    computes the exact blast radius and quarantine containment verdict.

use hier_config_questions_core::{
    answer_columns, answer_row, define_question, impl_question_builders, impl_str_enum,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{Dataplane, StartLocation, Trace, TraceHopStep, TracerouteEngine};
use hier_config_ir::{
    BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_OSPF_HELLO_INTERVAL_SECS, DEFAULT_VRF, DeviceRole,
    IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfAdvancedConfig,
    SecretValue, StaticRouteNextHop, SwitchportMode, is_loopback_interface_name,
};
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::{ExternalBgpAnnouncement, NetworkSnapshot};
use serde::{Deserialize, Serialize};

use hier_config_questions_core::answer::AnswerTable;
use hier_config_questions_core::questions::disposition_name;

/// Default BGP hold time in milliseconds (RFC 4271: 180 seconds).
const DEFAULT_BGP_HOLD_MS: u64 = 180_000;

/// Default IS-IS hold time in milliseconds (ISO 10589: 10s hello x 3 multiplier = 30s).
const DEFAULT_ISIS_HOLD_MS: u64 = 30_000;

/// Default BFD detection time in milliseconds when BFD is enabled without explicit timers (300ms x 3).
const DEFAULT_BFD_DETECTION_MS: u64 = 900;

/// Conservative baseline propagation + FIB programming overhead in milliseconds.
const DEFAULT_PROPAGATION_OVERHEAD_MS: u64 = 500;

/// Default RFC 1918 prefix (`10.0.0.0/8`) used by [`RouteLeakScenario::rfc1918_default`].
const DEFAULT_RFC1918_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 0);

const fn default_ipv4_prefix() -> Ipv4Prefix {
    match Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    }
}

// ===========================================================================
// 1. Zero-Config Resiliency Scanner
// ===========================================================================

/// Severity rank assigned to a resiliency or security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    /// Immediate outage risk or critical control-plane exposure.
    Critical,
    /// High-impact structural weakness or missing security guard.
    High,
    /// Moderate resiliency or operational hygiene issue.
    Medium,
    /// Low-severity advisory finding.
    Low,
}

impl_str_enum!(FindingSeverity {
    Critical => "critical", High => "high", Medium => "medium", Low => "low",
});

/// Classification of structural resiliency anti-patterns detected by
/// [`ResiliencyScannerQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResiliencyIssueKind {
    /// Bridge/articulation link (`min_cut == 1`) or single-homed non-host device.
    SinglePointOfFailure,
    /// Single-homed L2 access/trunk interface (or missing peer-link/keepalive) on an MLAG peer.
    MlagOrphanPort,
    /// Static route with an IP next-hop lacking `track_id` (`track` / IP SLA / BFD).
    UntrackedStaticRoute,
    /// Elected FHRP (HSRP/VRRP) active gateway does not match the STP root bridge for its VLAN.
    FhrpStpTrombone,
    /// Single-link failure causes forward and reverse paths to traverse asymmetric stateful firewalls.
    AsymmetricStatefulFailover,
    /// Configured or default routing failure-detection timer violates a [`RecoverySloPolicy`].
    RecoveryTimerViolation,
    /// Surviving path or degraded LAG drops below `min_bandwidth_bps` after a single-link failure.
    PostFailoverCapacityViolation,
}

impl_str_enum!(ResiliencyIssueKind {
    SinglePointOfFailure => "single_point_of_failure",
    MlagOrphanPort => "mlag_orphan_port",
    UntrackedStaticRoute => "untracked_static_route",
    FhrpStpTrombone => "fhrp_stp_trombone",
    AsymmetricStatefulFailover => "asymmetric_stateful_failover",
    RecoveryTimerViolation => "recovery_timer_violation",
    PostFailoverCapacityViolation => "post_failover_capacity_violation",
});

/// Declarative failure-detection and recovery-time SLO budget evaluated by
/// [`ResiliencyScannerQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RecoverySloPolicy {
    /// Human-readable policy name (e.g. `"payment-and-voice-failover"`).
    pub name: String,
    /// Maximum allowable failure-detection latency in milliseconds (e.g. `900` for BFD 300ms x 3).
    pub max_detection_ms: u64,
    /// Maximum allowable end-to-end recovery latency in milliseconds (detection + propagation/FIB).
    pub max_recovery_ms: u64,
    /// Optional device name scope (empty applies to all devices in the snapshot).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
}

impl RecoverySloPolicy {
    /// Creates a new [`RecoverySloPolicy`] applying to all devices.
    #[must_use]
    pub fn new(name: impl Into<String>, max_detection_ms: u64, max_recovery_ms: u64) -> Self {
        Self {
            name: name.into(),
            max_detection_ms,
            max_recovery_ms,
            nodes: Vec::new(),
        }
    }

    /// Restricts this recovery SLO policy to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    fn applies_to(&self, node: &str) -> bool {
        hier_config_questions_core::dsl::matches_filter(&self.nodes, node)
    }
}

/// Single structural resiliency finding emitted by [`ResiliencyScannerQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResiliencyIssue {
    /// Structural anti-pattern category.
    pub kind: ResiliencyIssueKind,
    /// Severity ranking.
    pub severity: FindingSeverity,
    /// Primary affected device name.
    pub node: String,
    /// Optional interface, VRF, or peer identifier associated with the finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Estimated blast radius (number of affected nodes or links; `1` minimum).
    pub blast_radius: usize,
    /// Human-readable diagnostic summary explaining the hazard and evidence.
    pub summary: String,
}

impl ResiliencyIssue {
    fn new(
        kind: ResiliencyIssueKind,
        severity: FindingSeverity,
        node: impl Into<String>,
        resource: Option<String>,
        blast_radius: usize,
        summary: String,
    ) -> Self {
        Self {
            kind,
            severity,
            node: node.into(),
            resource,
            blast_radius,
            summary,
        }
    }
}

/// Explicit probe flow used for post-failure stateful firewall symmetry and
/// capacity degradation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResiliencyProbeFlow {
    /// Originating start location.
    pub start: StartLocation,
    /// Concrete probe packet header.
    pub flow: Flow,
}

impl ResiliencyProbeFlow {
    /// Creates a new [`ResiliencyProbeFlow`].
    #[must_use]
    pub const fn new(start: StartLocation, flow: Flow) -> Self {
        Self { start, flow }
    }
}

define_question! {
    /// Zero-config resiliency scanner sweeping a converged [`Dataplane`] for
    /// single points of failure, MLAG orphans, untracked statics, FHRP/STP
    /// tromboning, asymmetric stateful failover, recovery-timer SLO violations,
    /// and post-failover bandwidth degradation.
    pub struct ResiliencyScannerQuestion {
        /// Optional device name filter (empty scans all devices).
        nodes: Vec<String> => set with_nodes,
        /// Declarative failure-detection and recovery-time SLO policies to verify.
        recovery_policies: Vec<RecoverySloPolicy> => push(RecoverySloPolicy) with_recovery_policy,
        /// Optional minimum surviving bandwidth requirement in bits per second
        /// under single-link failure (`min_bandwidth_bps`).
        min_bandwidth_bps: Option<u64> => const_some(u64) with_min_bandwidth_bps,
        /// Optional explicit probe flows for asymmetric stateful failover and
        /// post-failover capacity checks (auto-discovered when empty).
        probe_flows: Vec<ResiliencyProbeFlow> => push(ResiliencyProbeFlow) with_probe_flow,
        /// Optional issue-kind filter (empty scans all [`ResiliencyIssueKind`] variants).
        kinds: Vec<ResiliencyIssueKind> => set with_kinds,
    }
}

impl ResiliencyScannerQuestion {
    fn wants_kind(&self, kind: ResiliencyIssueKind) -> bool {
        self.kinds.is_empty() || self.kinds.contains(&kind)
    }

    /// Runs only the default-probe (`probe_flows` empty, all nodes)
    /// [`ResiliencyIssueKind::AsymmetricStatefulFailover`] scan so callers running
    /// multiple resiliency checks on the same [`Dataplane`] can compute it once
    /// and pass the slice to [`Self::execute_with_cached_default_failover`].
    #[must_use]
    pub fn scan_default_asymmetric_stateful_failover(
        dataplane: &Dataplane,
    ) -> Vec<ResiliencyIssue> {
        let mut issues = Vec::new();
        Self::new().scan_asymmetric_stateful_failover(dataplane, &mut issues);
        issues
    }

    /// [`ResiliencyIssue`] findings sorted deterministically by severity
    /// (highest first), blast radius (largest first), kind, node, and resource.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> Vec<ResiliencyIssue> {
        self.execute_with_cached_default_failover(dataplane, None)
    }

    /// Like [`Self::execute`], but when `self.probe_flows` is empty and
    /// `cached_default_failover` was produced by
    /// [`Self::scan_default_asymmetric_stateful_failover`] on the same [`Dataplane`],
    /// reuses those findings filtered to `self.nodes` instead of re-simulating
    /// every failed link.
    #[must_use]
    pub fn execute_with_cached_default_failover(
        &self,
        dataplane: &Dataplane,
        cached_default_failover: Option<&[ResiliencyIssue]>,
    ) -> Vec<ResiliencyIssue> {
        let mut issues = Vec::new();
        if self.wants_kind(ResiliencyIssueKind::SinglePointOfFailure) {
            self.scan_single_points_of_failure(dataplane, &mut issues);
        }
        if self.wants_kind(ResiliencyIssueKind::MlagOrphanPort) {
            self.scan_mlag_orphan_ports(dataplane, &mut issues);
        }
        if self.wants_kind(ResiliencyIssueKind::UntrackedStaticRoute) {
            self.scan_untracked_static_routes(dataplane, &mut issues);
        }
        if self.wants_kind(ResiliencyIssueKind::FhrpStpTrombone) {
            self.scan_fhrp_stp_trombones(dataplane, &mut issues);
        }
        if self.wants_kind(ResiliencyIssueKind::AsymmetricStatefulFailover) {
            if self.probe_flows.is_empty()
                && let Some(cached) = cached_default_failover
            {
                for issue in cached {
                    if self.cached_failover_matches_nodes(issue) {
                        issues.push(issue.clone());
                    }
                }
            } else {
                self.scan_asymmetric_stateful_failover(dataplane, &mut issues);
            }
        }
        if self.wants_kind(ResiliencyIssueKind::RecoveryTimerViolation) {
            self.scan_recovery_timer_violations(dataplane, &mut issues);
        }
        if self.wants_kind(ResiliencyIssueKind::PostFailoverCapacityViolation) {
            self.scan_post_failover_capacity(dataplane, &mut issues);
        }

        issues.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| b.blast_radius.cmp(&a.blast_radius))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.node.cmp(&b.node))
                .then_with(|| a.resource.cmp(&b.resource))
                .then_with(|| a.summary.cmp(&b.summary))
        });
        issues.dedup();
        issues
    }

    /// Executes the resiliency scan and renders findings as a deterministic
    /// [`AnswerTable`].
    #[must_use]
    pub fn execute_table(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_table_with_cached_default_failover(dataplane, None)
    }

    /// Like [`Self::execute_table`], reusing `cached_default_failover` when applicable.
    #[must_use]
    pub fn execute_table_with_cached_default_failover(
        &self,
        dataplane: &Dataplane,
        cached_default_failover: Option<&[ResiliencyIssue]>,
    ) -> AnswerTable {
        let columns = answer_columns! {
            "kind": Str, "severity": Str, "node": Str, "resource": Str,
            "blast_radius": Int, "summary": Str,
        };

        let rows = self
            .execute_with_cached_default_failover(dataplane, cached_default_failover)
            .into_iter()
            .map(|issue| {
                answer_row! {
                    "kind" => issue.kind.as_str(),
                    "severity" => issue.severity.as_str(), "node" => issue.node,
                    "resource" => issue.resource,
                    "blast_radius" => issue.blast_radius, "summary" => issue.summary,
                }
            })
            .collect();

        AnswerTable::new("resiliency_issues", columns).with_rows(rows)
    }

    fn cached_failover_matches_nodes(&self, issue: &ResiliencyIssue) -> bool {
        if self.nodes.is_empty() {
            return true;
        }
        if let Some(res) = issue.resource.as_deref()
            && let Some((lhs, rhs)) = res.split_once(" <-> ")
        {
            let n1 = lhs.split('[').next().unwrap_or(lhs);
            let n2 = rhs.split('[').next().unwrap_or(rhs);
            return self.matches_node(n1) || self.matches_node(n2);
        }
        self.matches_node(&issue.node)
    }

    fn matches_node(&self, node: &str) -> bool {
        hier_config_questions_core::dsl::matches_filter(&self.nodes, node)
    }

    /// Detects `min_cut == 1` bridges/articulation links in the undirected
    /// device-level Layer 3 adjacency graph using Tarjan's bridge algorithm.
    fn scan_single_points_of_failure(
        &self,
        dataplane: &Dataplane,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        let snapshot = dataplane.snapshot();
        let devices = snapshot.devices();
        if devices.len() < 2 {
            return;
        }

        // Build undirected device graph with parallel-edge multiplicity.
        // Only consider devices (not hosts or explicit LinuxHost roles).
        let eligible_nodes: Vec<String> = devices
            .iter()
            .filter(|(_, dev)| dev.neutral.system.device_role != Some(DeviceRole::LinuxHost))
            .map(|(name, _)| name.clone())
            .collect();
        let node_to_idx: BTreeMap<&str, usize> = eligible_nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), i))
            .collect();

        // Track canonical undirected physical/L3 links between distinct devices:
        // (u_idx, v_idx) -> set of unique link descriptors ("u_iface <-> v_iface").
        let mut pair_links: BTreeMap<(usize, usize), BTreeSet<(String, String)>> = BTreeMap::new();
        for edge in dataplane.topology().layer3.edges() {
            let (Some(&u), Some(&v)) = (
                node_to_idx.get(edge.node1.node.as_str()),
                node_to_idx.get(edge.node2.node.as_str()),
            ) else {
                continue;
            };
            if u == v {
                continue;
            }
            let (lo, hi, lo_if, hi_if) = if u < v {
                (
                    u,
                    v,
                    edge.node1.interface.clone(),
                    edge.node2.interface.clone(),
                )
            } else {
                (
                    v,
                    u,
                    edge.node2.interface.clone(),
                    edge.node1.interface.clone(),
                )
            };
            pair_links
                .entry((lo, hi))
                .or_default()
                .insert((lo_if, hi_if));
        }

        if pair_links.is_empty() {
            return;
        }

        let n = eligible_nodes.len();
        let mut adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
        let mut edge_list: Vec<(usize, usize, usize)> = Vec::new();
        for (&(u, v), links) in &pair_links {
            let eid = edge_list.len();
            edge_list.push((u, v, links.len()));
            adj[u].push((v, eid));
            adj[v].push((u, eid));
        }

        let bridges = find_graph_bridges(n, &adj, &edge_list);
        for (u, v, comp_smaller_side) in bridges {
            let u_name = &eligible_nodes[u];
            let v_name = &eligible_nodes[v];
            if !self.matches_node(u_name) && !self.matches_node(v_name) {
                continue;
            }
            let link_desc = pair_links
                .get(&(u.min(v), u.max(v)))
                .and_then(|s| s.iter().next())
                .map_or_else(
                    || format!("{u_name} <-> {v_name}"),
                    |(a, b)| {
                        if u < v {
                            format!("{u_name}[{a}] <-> {v_name}[{b}]")
                        } else {
                            format!("{v_name}[{a}] <-> {u_name}[{b}]")
                        }
                    },
                );
            let severity = if comp_smaller_side >= 2 {
                FindingSeverity::Critical
            } else {
                FindingSeverity::High
            };
            issues.push(ResiliencyIssue::new(
                ResiliencyIssueKind::SinglePointOfFailure,
                severity,
                u_name,
                Some(link_desc.clone()),
                comp_smaller_side.max(1),
                format!(
                    "Single point of failure (min_cut == 1) on bridge link {link_desc}: \
                     losing this link partitions {comp_smaller_side} device(s) from the rest of the topology"
                ),
            ));
        }
    }

    /// Detects MLAG / vPC orphan ports (single-homed L2 access/trunk ports on an
    /// MLAG switch) as well as missing `peer_link` / `peer_address` keepalives.
    fn scan_mlag_orphan_ports(&self, dataplane: &Dataplane, issues: &mut Vec<ResiliencyIssue>) {
        for (node_name, dev) in
            hier_config_questions_core::dsl::filtered_devices(dataplane.snapshot(), &self.nodes)
        {
            let Some(mlag) = dev.neutral.mlag() else {
                continue;
            };

            let mlag_resource = format!("mlag:{}", mlag.domain_id);
            for (missing, severity, desc) in [
                (
                    mlag.peer_link.is_none(),
                    FindingSeverity::Critical,
                    "has no configured peer-link",
                ),
                (
                    mlag.peer_address.is_none(),
                    FindingSeverity::High,
                    "has no configured peer keepalive address",
                ),
            ] {
                if missing {
                    issues.push(ResiliencyIssue::new(
                        ResiliencyIssueKind::MlagOrphanPort,
                        severity,
                        node_name,
                        Some(mlag_resource.clone()),
                        1,
                        format!("MLAG domain '{}' on {node_name} {desc}", mlag.domain_id),
                    ));
                }
            }

            let protected_lags: BTreeSet<String> = mlag
                .member_lags
                .values()
                .map(|s| s.to_ascii_lowercase())
                .chain(mlag.peer_link.iter().map(|s| s.to_ascii_lowercase()))
                .collect();

            for iface in dev.neutral.interfaces.values() {
                if !iface.is_enabled()
                    || !matches!(
                        iface.switchport_mode(),
                        Some(SwitchportMode::Access | SwitchportMode::Trunk)
                    )
                    || protected_lags.contains(&iface.name.to_ascii_lowercase())
                    || iface
                        .bundle_id
                        .as_deref()
                        .is_some_and(|b| protected_lags.contains(&b.to_ascii_lowercase()))
                {
                    continue;
                }
                issues.push(ResiliencyIssue::new(
                    ResiliencyIssueKind::MlagOrphanPort,
                    FindingSeverity::High,
                    node_name,
                    Some(iface.name.to_string()),
                    1,
                    format!(
                        "MLAG orphan port {node_name}[{}] (MLAG domain '{}'): single-homed L2 \
                         interface is not bound to any MLAG member LAG",
                        iface.name, mlag.domain_id
                    ),
                ));
            }
        }
    }

    /// Detects static routes with IP next-hops that lack `track_id` (BFD / IP SLA
    /// object tracking).
    fn scan_untracked_static_routes(
        &self,
        dataplane: &Dataplane,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        for (node_name, dev) in
            hier_config_questions_core::dsl::filtered_devices(dataplane.snapshot(), &self.nodes)
        {
            for route in &dev.neutral.routing.static_routes {
                if route.track_id.is_some() {
                    continue;
                }
                let next_hop_desc = match &route.next_hop {
                    StaticRouteNextHop::Ip { address } => Some(address.to_string()),
                    StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                        Some(format!("{interface} {address}"))
                    }
                    StaticRouteNextHop::Interface { .. }
                    | StaticRouteNextHop::Discard
                    | StaticRouteNextHop::NextVrf { .. } => None,
                };
                if let Some(nh) = next_hop_desc {
                    issues.push(ResiliencyIssue::new(
                        ResiliencyIssueKind::UntrackedStaticRoute,
                        FindingSeverity::Medium,
                        node_name,
                        Some(format!("vrf={} prefix={}", route.vrf, route.prefix)),
                        1,
                        format!(
                            "Untracked static route {} -> {} in VRF '{}' on {node_name} has no \
                             track object (IP SLA / BFD) and may blackhole traffic on upstream failure",
                            route.prefix, nh, route.vrf
                        ),
                    ));
                }
            }
        }
    }

    /// Detects FHRP (HSRP/VRRP) active gateway vs. STP root bridge misalignment
    /// causing L2 tromboning across inter-switch links.
    fn scan_fhrp_stp_trombones(&self, dataplane: &Dataplane, issues: &mut Vec<ResiliencyIssue>) {
        let topo = dataplane.topology();
        let stp_vlans = topo.stp.vlans();
        if stp_vlans.is_empty() {
            return;
        }
        for owner in &topo.ip_owners.fhrp_active {
            if !self.matches_node(&owner.active_node) {
                continue;
            }
            let Some(vlan_id) = extract_vlan_id(
                &owner.active_interface,
                dataplane.snapshot(),
                &owner.active_node,
            ) else {
                continue;
            };
            let Some(vlan_stp) = stp_vlans.get(&vlan_id) else {
                continue;
            };
            if vlan_stp.root_bridge != owner.active_node {
                issues.push(ResiliencyIssue::new(
                    ResiliencyIssueKind::FhrpStpTrombone,
                    FindingSeverity::High,
                    &owner.active_node,
                    Some(format!("vlan={vlan_id} iface={}", owner.active_interface)),
                    1,
                    format!(
                        "FHRP/STP trombone on VLAN {vlan_id}: {} group {} (VIP {}) is active on \
                         '{}', but STP root bridge for VLAN {vlan_id} is '{}'",
                        owner.protocol.as_str().to_uppercase(),
                        owner.group_id,
                        owner.virtual_ip,
                        owner.active_node,
                        vlan_stp.root_bridge
                    ),
                ));
            }
        }
    }

    fn for_each_failed_link_issues(
        &self,
        dataplane: &Dataplane,
        relevant_nodes: Option<&BTreeSet<String>>,
        traversed_ifaces: Option<&BTreeSet<(String, String)>>,
        f: impl Fn(&str, &str, &NetworkSnapshot, &TracerouteEngine<'_>, &mut Vec<ResiliencyIssue>)
        + Sync,
        out: &mut Vec<ResiliencyIssue>,
    ) {
        let snapshot = dataplane.snapshot();
        let all_links = collect_unique_device_links(dataplane);
        let mut node_link_count: BTreeMap<&str, usize> = BTreeMap::new();
        for (n1, _, n2, _) in &all_links {
            *node_link_count.entry(n1.as_str()).or_default() += 1;
            *node_link_count.entry(n2.as_str()).or_default() += 1;
        }
        let links: Vec<(String, String, String, String)> = all_links
            .iter()
            .filter(|(n1, _, n2, _)| self.matches_node(n1) || self.matches_node(n2))
            .filter(|(n1, _, n2, _)| {
                relevant_nodes.is_none_or(|rel| rel.contains(n1) && rel.contains(n2))
            })
            .filter(|(n1, if1, n2, if2)| {
                // Skip single-homed leaf/stub links that cannot have backup paths unless
                // the link carries a direct BGP peering whose withdrawal can shift transit routes.
                let is_single_homed_stub = node_link_count.get(n1.as_str()).copied().unwrap_or(0)
                    <= 1
                    || node_link_count.get(n2.as_str()).copied().unwrap_or(0) <= 1;
                let has_bgp = link_carries_bgp_peering(snapshot, n1, if1, n2, if2);
                if is_single_homed_stub && !has_bgp {
                    return false;
                }
                traversed_ifaces.is_none_or(|trav| {
                    trav.contains(&(n1.clone(), if1.clone()))
                        || trav.contains(&(n2.clone(), if2.clone()))
                        || has_bgp
                })
            })
            .cloned()
            .collect();
        if links.is_empty() {
            return;
        }
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .min(8)
            .min(links.len());
        if workers <= 1 {
            for (n1, if1, n2, if2) in &links {
                let Some(failed_dp) = dataplane.fork_with_link_down_lazy(n1, if1, n2, if2) else {
                    continue;
                };
                let failed_engine = TracerouteEngine::new(&failed_dp);
                let link_label = format!("{n1}[{if1}] <-> {n2}[{if2}]");
                f(n1, &link_label, failed_dp.snapshot(), &failed_engine, out);
            }
            return;
        }
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let slots: Vec<std::sync::Mutex<Vec<ResiliencyIssue>>> = (0..links.len())
            .map(|_| std::sync::Mutex::new(Vec::new()))
            .collect();
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= links.len() {
                            break;
                        }
                        let (n1, if1, n2, if2) = &links[idx];
                        let Some(failed_dp) = dataplane.fork_with_link_down_lazy(n1, if1, n2, if2)
                        else {
                            continue;
                        };
                        let failed_engine = TracerouteEngine::new(&failed_dp);
                        let link_label = format!("{n1}[{if1}] <-> {n2}[{if2}]");
                        let mut local = Vec::new();
                        f(
                            n1,
                            &link_label,
                            failed_dp.snapshot(),
                            &failed_engine,
                            &mut local,
                        );
                        if !local.is_empty()
                            && let Ok(mut guard) = slots[idx].lock()
                        {
                            *guard = local;
                        }
                    }
                });
            }
        });
        for slot in slots {
            if let Ok(mut local) = slot.into_inner() {
                out.append(&mut local);
            }
        }
    }

    /// Simulates single-link failures when stateful firewalls exist and flags
    /// flows whose post-failure return path bypasses or fails on an asymmetric
    /// stateful firewall.
    fn scan_asymmetric_stateful_failover(
        &self,
        dataplane: &Dataplane,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        let snapshot = dataplane.snapshot();
        let firewalls: BTreeSet<String> = snapshot
            .devices()
            .iter()
            .filter(|(_, dev)| is_stateful_firewall(&dev.neutral))
            .map(|(name, _)| name.clone())
            .collect();
        if firewalls.is_empty() {
            return;
        }
        let probes = if self.probe_flows.is_empty() {
            discover_default_probes(snapshot, &firewalls)
        } else {
            self.probe_flows.clone()
        };
        let healthy_engine = TracerouteEngine::new(dataplane);
        let mut relevant_nodes: BTreeSet<String> = firewalls.clone();
        let mut traversed_ifaces: BTreeSet<(String, String)> = BTreeSet::new();
        let mut healthy_probes: Vec<&ResiliencyProbeFlow> = Vec::new();
        for p in &probes {
            let res = healthy_engine.trace_bidirectional(&p.start, p.flow);
            let ok = !res.is_empty()
                && res.iter().all(|bt| {
                    bt.forward_trace.disposition.is_successful()
                        && !bt.reverse_traces.is_empty()
                        && bt
                            .reverse_traces
                            .iter()
                            .all(|rt| rt.disposition.is_successful())
                });
            if ok {
                for bt in &res {
                    record_trace_nodes_and_ifaces(
                        &bt.forward_trace.hops,
                        &mut relevant_nodes,
                        &mut traversed_ifaces,
                    );
                    for rt in &bt.reverse_traces {
                        record_trace_nodes_and_ifaces(
                            &rt.hops,
                            &mut relevant_nodes,
                            &mut traversed_ifaces,
                        );
                    }
                }
                healthy_probes.push(p);
            }
        }
        if healthy_probes.is_empty() {
            return;
        }

        self.for_each_failed_link_issues(
            dataplane,
            Some(&relevant_nodes),
            Some(&traversed_ifaces),
            |n1, link_label, _, failed_engine, local_issues| {
                for probe in &healthy_probes {
                    for bt in failed_engine.trace_bidirectional(&probe.start, probe.flow) {
                        if !bt.forward_trace.disposition.is_successful() {
                            continue;
                        }
                        let fwd_fws = firewalls_on_trace(&bt.forward_trace, &firewalls);
                        if fwd_fws.is_empty() {
                            continue;
                        }
                        for rev in &bt.reverse_traces {
                            let rev_fws = firewalls_on_trace(rev, &firewalls);
                            if fwd_fws != rev_fws || !rev.disposition.is_successful() {
                                let primary_fw = fwd_fws.iter().next().map_or(n1, String::as_str);
                                local_issues.push(ResiliencyIssue::new(
                                    ResiliencyIssueKind::AsymmetricStatefulFailover,
                                    FindingSeverity::Critical,
                                    primary_fw,
                                    Some(link_label.to_string()),
                                    2,
                                    format!(
                                        "Post-failure asymmetric stateful firewall path when link \
                                         {link_label} fails for flow {} -> {}: forward crossed {:?}, \
                                         reverse crossed {:?} (reverse disposition: {})",
                                        probe.flow.src_ip,
                                        probe.flow.dst_ip,
                                        fwd_fws,
                                        rev_fws,
                                        disposition_name(rev.disposition)
                                    ),
                                ));
                                break;
                            }
                        }
                    }
                }
            },
            issues,
        );
    }

    /// Evaluates configured and platform-default failure-detection timers across
    /// OSPF, BGP, and IS-IS against every configured [`RecoverySloPolicy`].
    fn scan_recovery_timer_violations(
        &self,
        dataplane: &Dataplane,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        if self.recovery_policies.is_empty() {
            return;
        }
        for (node_name, dev) in dataplane.snapshot().devices() {
            if !self.matches_node(node_name) {
                continue;
            }
            let matching_policies: Vec<&RecoverySloPolicy> = self
                .recovery_policies
                .iter()
                .filter(|p| p.applies_to(node_name))
                .collect();
            if matching_policies.is_empty() {
                continue;
            }
            let residual_lines = dev.residual.leaf_lineages();
            check_ospf_timers(node_name, dev, &residual_lines, &matching_policies, issues);
            check_bgp_timers(node_name, dev, &residual_lines, &matching_policies, issues);
            check_isis_timers(node_name, dev, &residual_lines, &matching_policies, issues);
        }
    }

    /// Checks LAG degradation and post-failover path bottleneck bandwidth against
    /// `self.min_bandwidth_bps`.
    fn scan_post_failover_capacity(
        &self,
        dataplane: &Dataplane,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        let Some(min_bps) = self.min_bandwidth_bps else {
            return;
        };
        self.scan_lag_degradation(dataplane.snapshot(), min_bps, issues);
        self.scan_failover_path_bandwidth(dataplane, min_bps, issues);
    }

    fn scan_lag_degradation(
        &self,
        snapshot: &NetworkSnapshot,
        min_bps: u64,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        for (node_name, dev) in snapshot.devices() {
            if !self.matches_node(node_name) {
                continue;
            }
            let mut lag_members: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for iface in dev.neutral.interfaces.values() {
                if !iface.is_enabled() {
                    continue;
                }
                if let Some(bundle) = iface.bundle_id() {
                    lag_members
                        .entry(bundle.to_string())
                        .or_default()
                        .push(effective_interface_bandwidth_bps(iface, &dev.neutral));
                }
            }
            for (lag_name, mut speeds) in lag_members {
                if speeds.len() < 2 {
                    continue;
                }
                speeds.sort_unstable();
                let total_bps: u64 = speeds.iter().copied().sum();
                let worst_member = speeds.last().copied().unwrap_or(0);
                let degraded_bps = total_bps.saturating_sub(worst_member);
                if degraded_bps < min_bps {
                    issues.push(ResiliencyIssue::new(
                        ResiliencyIssueKind::PostFailoverCapacityViolation,
                        FindingSeverity::High,
                        node_name,
                        Some(lag_name.clone()),
                        1,
                        format!(
                            "LAG {node_name}[{lag_name}] degrades to {degraded_bps} bps after \
                             single-member failure (healthy: {total_bps} bps, required: {min_bps} bps)"
                        ),
                    ));
                }
            }
        }
    }

    fn scan_failover_path_bandwidth(
        &self,
        dataplane: &Dataplane,
        min_bps: u64,
        issues: &mut Vec<ResiliencyIssue>,
    ) {
        let probes = if self.probe_flows.is_empty() {
            discover_default_probes(dataplane.snapshot(), &BTreeSet::new())
        } else {
            self.probe_flows.clone()
        };
        if probes.is_empty() {
            return;
        }
        let healthy_engine = TracerouteEngine::new(dataplane);
        let mut relevant_nodes: BTreeSet<String> = BTreeSet::new();
        let mut traversed_ifaces: BTreeSet<(String, String)> = BTreeSet::new();
        let mut healthy_probes: Vec<&ResiliencyProbeFlow> = Vec::new();
        for p in &probes {
            let traces = healthy_engine.trace(&p.start, p.flow);
            let mut had_success = false;
            for trace in &traces {
                if trace.disposition.is_successful() {
                    had_success = true;
                    record_trace_nodes_and_ifaces(
                        &trace.hops,
                        &mut relevant_nodes,
                        &mut traversed_ifaces,
                    );
                }
            }
            if had_success {
                healthy_probes.push(p);
            }
        }
        if healthy_probes.is_empty() {
            return;
        }
        self.for_each_failed_link_issues(
            dataplane,
            Some(&relevant_nodes),
            Some(&traversed_ifaces),
            |n1, link_label, failed_snap, failed_engine, local_issues| {
                for probe in &healthy_probes {
                    for trace in failed_engine.trace(&probe.start, probe.flow) {
                        if !trace.disposition.is_successful() {
                            continue;
                        }
                        if let Some(bottleneck) =
                            trace_bottleneck_bandwidth_bps(failed_snap, &trace)
                            && bottleneck < min_bps
                        {
                            local_issues.push(ResiliencyIssue::new(
                                ResiliencyIssueKind::PostFailoverCapacityViolation,
                                FindingSeverity::High,
                                n1,
                                Some(link_label.to_string()),
                                1,
                                format!(
                                    "Post-failover capacity violation when link {link_label} fails \
                                     for flow {} -> {}: surviving path bottleneck is {bottleneck} bps \
                                     (below min_bandwidth_bps={min_bps} bps)",
                                    probe.flow.src_ip, probe.flow.dst_ip
                                ),
                            ));
                            break;
                        }
                    }
                }
            },
            issues,
        );
    }
}

/// Zero-config convenience entry point running [`ResiliencyScannerQuestion::new`]
/// over `dataplane`.
#[must_use]
pub fn find_resiliency_issues(dataplane: &Dataplane) -> Vec<ResiliencyIssue> {
    ResiliencyScannerQuestion::new().execute(dataplane)
}

// ===========================================================================
// 2. Control-Plane Security Assertions
// ===========================================================================

/// Category of control-plane security finding emitted by
/// [`ControlPlaneSecurityQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPlaneSecurityKind {
    /// Enabled BGP neighbor lacks a configured `maximum-prefix` / `prefix-limit` guard.
    MissingBgpMaxPrefix,
    /// Enabled BGP neighbor lacks TCP MD5 / TCP-AO session authentication.
    MissingBgpAuth,
    /// Reciprocal BGP peers have mismatched session authentication credentials.
    MismatchedBgpAuth,
    /// Enabled eBGP peer lacks an inbound import filter (route-map / prefix-list / filter-list).
    MissingEbgpImportPolicy,
    /// Enabled eBGP peer lacks an outbound export filter (route-map / prefix-list / filter-list).
    MissingEbgpExportPolicy,
    /// Router / L3 device lacks Control Plane Policing (`CoPP`) or loopback protect-RE filter.
    MissingControlPlanePolicy,
}

impl_str_enum!(ControlPlaneSecurityKind {
    MissingBgpMaxPrefix => "missing_bgp_max_prefix",
    MissingBgpAuth => "missing_bgp_auth",
    MismatchedBgpAuth => "mismatched_bgp_auth",
    MissingEbgpImportPolicy => "missing_ebgp_import_policy",
    MissingEbgpExportPolicy => "missing_ebgp_export_policy",
    MissingControlPlanePolicy => "missing_control_plane_policy",
});

/// Single control-plane security finding emitted by [`ControlPlaneSecurityQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ControlPlaneSecurityFinding {
    /// Security assertion category.
    pub kind: ControlPlaneSecurityKind,
    /// Severity ranking.
    pub severity: FindingSeverity,
    /// Device name where the finding was detected.
    pub node: String,
    /// VRF name (defaults to `"default"` for device-level `CoPP` checks).
    pub vrf: String,
    /// Optional peer IP address or interface associated with the finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Human-readable diagnostic explanation.
    pub summary: String,
}

/// Declarative control-plane security auditor checking BGP `max-prefix` limits,
/// BGP peer authentication presence and reciprocal equality (compatible with
/// `$HC_HMAC$` redacted tokens), eBGP import/export policy hygiene, and `CoPP` /
/// control-plane filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneSecurityQuestion {
    /// Optional device name filter (empty audits all devices).
    pub nodes: Vec<String>,
    /// Whether to require `maximum-prefix` on iBGP peers in addition to eBGP peers (default: `true`).
    pub require_max_prefix_on_ibgp: bool,
    /// Whether to require authentication on iBGP peers in addition to eBGP peers (default: `true`).
    pub require_auth_on_ibgp: bool,
    /// Whether to audit `CoPP` / control-plane filter presence on L3 routers (default: `true`).
    pub check_copp: bool,
}

impl Default for ControlPlaneSecurityQuestion {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            require_max_prefix_on_ibgp: true,
            require_auth_on_ibgp: true,
            check_copp: true,
        }
    }
}

impl_question_builders!(ControlPlaneSecurityQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    const_set require_max_prefix_on_ibgp: bool => with_require_max_prefix_on_ibgp,
    const_set require_auth_on_ibgp: bool => with_require_auth_on_ibgp,
    const_set check_copp: bool => with_check_copp,
});

impl ControlPlaneSecurityQuestion {
    /// deterministically ordered [`ControlPlaneSecurityFinding`] items.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Vec<ControlPlaneSecurityFinding> {
        let mut findings = Vec::new();
        let ip_owners = build_snapshot_ip_owners(snapshot);

        for (node_name, dev) in
            hier_config_questions_core::dsl::filtered_devices(snapshot, &self.nodes)
        {
            let residual_lines = dev.residual.leaf_lineages();

            for bgp in &dev.neutral.routing.bgp_processes {
                for raw_nbr in bgp.neighbors.values() {
                    let nbr = bgp.effective_neighbor(raw_nbr);
                    if !nbr.is_enabled() {
                        continue;
                    }
                    self.audit_bgp_neighbor_security(
                        snapshot,
                        &ip_owners,
                        node_name,
                        &dev.neutral,
                        bgp,
                        &nbr,
                        &residual_lines,
                        &mut findings,
                    );
                }
            }

            if self.check_copp
                && is_l3_routing_device(&dev.neutral)
                && !has_control_plane_policy(&dev.neutral, &residual_lines)
            {
                findings.push(ControlPlaneSecurityFinding {
                    kind: ControlPlaneSecurityKind::MissingControlPlanePolicy,
                    severity: FindingSeverity::Medium,
                    node: node_name.clone(),
                    vrf: DEFAULT_VRF.to_string(),
                    peer: None,
                    summary: format!(
                        "L3 device {node_name} lacks Control Plane Policing (CoPP) or loopback \
                         protect-RE ingress filter"
                    ),
                });
            }
        }

        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.node.cmp(&b.node))
                .then_with(|| a.vrf.cmp(&b.vrf))
                .then_with(|| a.peer.cmp(&b.peer))
                .then_with(|| a.summary.cmp(&b.summary))
        });
        findings.dedup();
        findings
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_bgp_neighbor_security(
        &self,
        snapshot: &NetworkSnapshot,
        ip_owners: &BTreeMap<(String, IpAddr), String>,
        node_name: &str,
        model: &NeutralConfig,
        bgp: &BgpProcess,
        nbr: &BgpNeighbor,
        residual_lines: &[Vec<String>],
        findings: &mut Vec<ControlPlaneSecurityFinding>,
    ) {
        let is_ebgp = nbr.remote_as.is_some_and(|ras| ras != bgp.local_as);
        let peer_str = nbr.peer_ip.to_string();
        let peer_sev = if is_ebgp {
            FindingSeverity::High
        } else {
            FindingSeverity::Medium
        };
        let mut push_finding = |kind, severity, summary| {
            findings.push(ControlPlaneSecurityFinding {
                kind,
                severity,
                node: node_name.to_string(),
                vrf: bgp.vrf.clone(),
                peer: Some(peer_str.clone()),
                summary,
            });
        };

        if (is_ebgp || self.require_max_prefix_on_ibgp)
            && !has_bgp_max_prefix(residual_lines, bgp, nbr)
        {
            push_finding(
                ControlPlaneSecurityKind::MissingBgpMaxPrefix,
                peer_sev,
                format!(
                    "BGP neighbor {peer_str} (VRF '{}') on {node_name} has no \
                     maximum-prefix / prefix-limit configured",
                    bgp.vrf
                ),
            );
        }

        let local_pw = effective_bgp_password(bgp, nbr);
        if (is_ebgp || self.require_auth_on_ibgp) && local_pw.is_none() {
            push_finding(
                ControlPlaneSecurityKind::MissingBgpAuth,
                peer_sev,
                format!(
                    "BGP neighbor {peer_str} (VRF '{}') on {node_name} has no \
                     session authentication password configured",
                    bgp.vrf
                ),
            );
        }

        if is_ebgp {
            let has_import = nbr.import_policy.is_some()
                || !nbr.import_policy_chain.is_empty()
                || nbr.distribute_list_in.is_some()
                || nbr.filter_list_in.is_some();
            if !has_import {
                push_finding(
                    ControlPlaneSecurityKind::MissingEbgpImportPolicy,
                    FindingSeverity::Critical,
                    format!(
                        "eBGP neighbor {peer_str} (AS {}, VRF '{}') on {node_name} \
                         lacks an inbound import policy / prefix-list / filter-list \
                         (exposed to bogon/default/hijack leaks)",
                        nbr.remote_as.unwrap_or(0),
                        bgp.vrf
                    ),
                );
            }

            let has_export = nbr.export_policy.is_some()
                || !nbr.export_policy_chain.is_empty()
                || nbr.distribute_list_out.is_some()
                || nbr.filter_list_out.is_some();
            if !has_export {
                push_finding(
                    ControlPlaneSecurityKind::MissingEbgpExportPolicy,
                    FindingSeverity::High,
                    format!(
                        "eBGP neighbor {peer_str} (AS {}, VRF '{}') on {node_name} \
                         lacks an outbound export policy / prefix-list / filter-list \
                         (risk of accidental transit or internal prefix leak)",
                        nbr.remote_as.unwrap_or(0),
                        bgp.vrf
                    ),
                );
            }
        }

        check_reciprocal_bgp_auth(
            snapshot, ip_owners, node_name, model, bgp, nbr, local_pw, findings,
        );
    }

    /// Executes control-plane security checks and returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute_table(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "kind": Str, "severity": Str, "node": Str, "vrf": Str, "peer": Str,
            "summary": Str,
        };

        let rows = self
            .execute(snapshot)
            .into_iter()
            .map(|f| {
                answer_row! {
                    "kind" => f.kind.as_str(), "severity" => f.severity.as_str(),
                    "node" => f.node, "vrf" => f.vrf, "peer" => f.peer,
                    "summary" => f.summary,
                }
            })
            .collect();

        AnswerTable::new("control_plane_security", columns).with_rows(rows)
    }
}

// ===========================================================================
// 3. Route-Leak Fault Injection
// ===========================================================================

/// Fault-injection scenario simulated by [`RouteLeakSimulationQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RouteLeakScenario {
    /// Accidental internal `RFC 1918` prefix leak (e.g. `10.0.0.0/8` or `192.168.0.0/16`).
    Rfc1918Leak {
        /// Leaked private prefix.
        prefix: IpPrefix,
    },
    /// Accidental `0.0.0.0/0` default-route origination/leak.
    DefaultRouteLeak,
    /// Accidental more-specific prefix hijack (e.g. branch `/24` hijacking a DC `/16` summary).
    MoreSpecificHijack {
        /// Hijacked more-specific prefix.
        prefix: IpPrefix,
    },
    /// Arbitrary caller-supplied list of synthetic leaked prefixes.
    CustomPrefixes {
        /// Synthetic prefixes to inject.
        prefixes: Vec<IpPrefix>,
    },
}

impl RouteLeakScenario {
    /// Creates an [`Self::Rfc1918Leak`] using `10.0.0.0/8`.
    #[must_use]
    pub fn rfc1918_default() -> Self {
        let prefix = Ipv4Prefix::new(DEFAULT_RFC1918_IPV4, 8)
            .map_or(IpPrefix::V4(default_ipv4_prefix()), IpPrefix::V4);
        Self::Rfc1918Leak { prefix }
    }

    /// Returns the canonical scenario name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rfc1918Leak { .. } => "rfc1918_leak",
            Self::DefaultRouteLeak => "default_route_leak",
            Self::MoreSpecificHijack { .. } => "more_specific_hijack",
            Self::CustomPrefixes { .. } => "custom_prefixes",
        }
    }

    /// Expands this scenario into its concrete injected [`IpPrefix`] list.
    #[must_use]
    pub fn prefixes(&self) -> Vec<IpPrefix> {
        match self {
            Self::Rfc1918Leak { prefix } | Self::MoreSpecificHijack { prefix } => vec![*prefix],
            Self::DefaultRouteLeak => vec![IpPrefix::V4(default_ipv4_prefix())],
            Self::CustomPrefixes { prefixes } => prefixes.clone(),
        }
    }
}

/// Single affected `(node, vrf, prefix)` entry in a [`RouteLeakBlastRadius`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LeakedRouteImpact {
    /// Device name that installed the leaked prefix.
    pub node: String,
    /// VRF name on `node`.
    pub vrf: String,
    /// Leaked prefix installed.
    pub prefix: IpPrefix,
    /// Whether the leaked prefix entered the main VRF RIB.
    pub installed_in_rib: bool,
    /// Whether the leaked prefix entered the BGP Loc-RIB.
    pub installed_in_bgp: bool,
}

/// Blast-radius report returned by [`RouteLeakSimulationQuestion::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteLeakBlastRadius {
    /// Scenario name (`"rfc1918_leak"`, `"default_route_leak"`, `"more_specific_hijack"`, `"custom_prefixes"`).
    pub scenario: String,
    /// Target device receiving the synthetic announcement.
    pub target_node: String,
    /// Target VRF on `target_node`.
    pub target_vrf: String,
    /// Prefixes injected during the simulation.
    pub injected_prefixes: Vec<IpPrefix>,
    /// Sorted unique device names that newly installed at least one leaked prefix.
    pub affected_devices: Vec<String>,
    /// Exact newly installed `(node, vrf, prefix)` entries across the converged candidate dataplane.
    pub leaked_routes: Vec<LeakedRouteImpact>,
    /// `true` when inbound/edge filters contained the leak within the allowed quarantine boundary
    /// (zero unauthorized devices installed any leaked prefix).
    pub contained: bool,
}

/// One-call route-leak fault injection question.
///
/// Clones the base [`NetworkSnapshot`], injects synthetic
/// [`ExternalBgpAnnouncement`] entries onto `target_node` / `target_vrf`,
/// re-converges a candidate [`Dataplane`] via [`Dataplane::fork_with_snapshot`],
/// and computes the exact blast radius and quarantine containment verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteLeakSimulationQuestion {
    /// Device receiving the synthetic external/accidental BGP announcement.
    pub target_node: String,
    /// VRF on `target_node` (defaults to [`DEFAULT_VRF`]).
    pub target_vrf: String,
    /// Optional configured BGP peer IP on `target_node` so that neighbor's
    /// inbound import filter is evaluated during convergence.
    pub peer_ip: Option<IpAddr>,
    /// Optional explicit BGP next-hop IP (defaults to `peer_ip` when `None`).
    pub next_hop_ip: Option<IpAddr>,
    /// Originating ASN placed in the synthetic announcement's `AS_PATH`.
    pub origin_as: u32,
    /// Leak scenario to simulate.
    pub scenario: RouteLeakScenario,
    /// Optional BGP standard communities attached to the injected announcement.
    pub communities: BTreeSet<String>,
    /// Optional quarantine boundary: devices permitted to receive the route before
    /// downstream filtering. Empty means the target device itself must reject the leak.
    pub quarantine_nodes: BTreeSet<String>,
}

impl_question_builders!(RouteLeakSimulationQuestion {
    into_set target_vrf => with_vrf,
    const_some peer_ip: IpAddr => with_peer_ip,
    const_some next_hop_ip: IpAddr => with_next_hop_ip,
    const_set origin_as: u32 => with_origin_as,
    set communities: BTreeSet<String> => with_communities,
    set quarantine_nodes: BTreeSet<String> => with_quarantine_nodes,
});

impl RouteLeakSimulationQuestion {
    /// Creates a new [`RouteLeakSimulationQuestion`] targeting `target_node` in [`DEFAULT_VRF`].
    #[must_use]
    pub fn new(target_node: impl Into<String>, scenario: RouteLeakScenario) -> Self {
        Self {
            target_node: target_node.into(),
            target_vrf: DEFAULT_VRF.to_string(),
            peer_ip: None,
            next_hop_ip: None,
            origin_as: 65_500,
            scenario,
            communities: BTreeSet::new(),
            quarantine_nodes: BTreeSet::new(),
        }
    }

    /// Sets the source BGP peer IP on `target_node` (matched against configured
    /// Overrides the BGP next-hop IP for the injected announcement.
    /// Sets the originating ASN in the injected announcement's `AS_PATH`.
    /// Attaches BGP standard community strings to the injected announcement.
    /// Sets the allowed quarantine node set (devices permitted to hold the route
    /// Executes the route-leak fault injection against `base_dataplane` and
    /// returns the computed [`RouteLeakBlastRadius`].
    #[must_use]
    pub fn execute(&self, base_dataplane: &Dataplane) -> RouteLeakBlastRadius {
        let prefixes = self.scenario.prefixes();
        let base_snap = base_dataplane.snapshot();

        let (resolved_peer_ip, resolved_nh_ip, resolved_asn) =
            self.resolve_injection_endpoints(base_snap);

        let mut candidate_snap = base_snap.clone();
        for &prefix in &prefixes {
            let announcement = ExternalBgpAnnouncement {
                dst_node: self.target_node.clone(),
                dst_vrf: self.target_vrf.clone(),
                network: prefix,
                next_hop_ip: resolved_nh_ip,
                src_ip: resolved_peer_ip,
                is_ebgp: true,
                local_preference: 0,
                med: 0,
                as_path: vec![resolved_asn],
                origin: BgpOrigin::Igp,
                communities: self.communities.clone(),
                originator_ip: Ipv4Addr::UNSPECIFIED,
                tag: None,
            };
            candidate_snap = candidate_snap.with_external_bgp_announcement(announcement);
        }

        let candidate_dp = base_dataplane.fork_with_snapshot_unicast_lazy(&candidate_snap);
        let injected_set: BTreeSet<IpPrefix> = prefixes.iter().copied().collect();

        let mut leaked_routes = Vec::new();
        let mut affected_set = BTreeSet::new();

        for (node_name, dev) in candidate_snap.devices() {
            let mut vrfs: BTreeSet<&str> = BTreeSet::new();
            vrfs.insert(DEFAULT_VRF);
            for vrf_name in dev.neutral.vrfs.keys() {
                vrfs.insert(vrf_name.as_str());
            }
            for bgp in &dev.neutral.routing.bgp_processes {
                vrfs.insert(bgp.vrf.as_str());
            }

            for vrf in vrfs {
                let base_rib = base_dataplane.vrf_rib(node_name, vrf);
                let cand_rib = candidate_dp.vrf_rib(node_name, vrf);
                let base_bgp = base_dataplane.bgp_routes(node_name, vrf);
                let cand_bgp = candidate_dp.bgp_routes(node_name, vrf);

                for &prefix in &injected_set {
                    let base_has_rib = base_rib.is_some_and(|r| r.routes().contains_key(&prefix));
                    let cand_has_rib = cand_rib.is_some_and(|r| r.routes().contains_key(&prefix));
                    let base_has_bgp = base_bgp.is_some_and(|b| b.contains_key(&prefix));
                    let cand_has_bgp = cand_bgp.is_some_and(|b| b.contains_key(&prefix));

                    let newly_in_rib = cand_has_rib && !base_has_rib;
                    let newly_in_bgp = cand_has_bgp && !base_has_bgp;

                    if newly_in_rib || newly_in_bgp {
                        affected_set.insert(node_name.clone());
                        leaked_routes.push(LeakedRouteImpact {
                            node: node_name.clone(),
                            vrf: vrf.to_string(),
                            prefix,
                            installed_in_rib: newly_in_rib,
                            installed_in_bgp: newly_in_bgp,
                        });
                    }
                }
            }
        }

        leaked_routes.sort();
        let affected_devices: Vec<String> = affected_set.into_iter().collect();
        let contained = affected_devices
            .iter()
            .all(|dev| self.quarantine_nodes.contains(dev));

        RouteLeakBlastRadius {
            scenario: self.scenario.as_str().to_string(),
            target_node: self.target_node.clone(),
            target_vrf: self.target_vrf.clone(),
            injected_prefixes: prefixes,
            affected_devices,
            leaked_routes,
            contained,
        }
    }

    /// Executes the route-leak fault injection and renders the blast radius as a
    /// deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute_table(&self, base_dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "scenario": Str, "target_node": Str, "target_vrf": Str,
            "affected_node": Str, "affected_vrf": Str, "prefix": Str,
            "installed_in_rib": Bool, "installed_in_bgp": Bool, "contained": Bool,
        };

        let radius = self.execute(base_dataplane);
        let rows = radius
            .leaked_routes
            .into_iter()
            .map(|impact| {
                answer_row! {
                    "scenario" => radius.scenario.as_str(),
                    "target_node" => radius.target_node.as_str(),
                    "target_vrf" => radius.target_vrf.as_str(),
                    "affected_node" => impact.node, "affected_vrf" => impact.vrf,
                    "prefix" => impact.prefix.to_string(),
                    "installed_in_rib" => impact.installed_in_rib,
                    "installed_in_bgp" => impact.installed_in_bgp,
                    "contained" => radius.contained,
                }
            })
            .collect();

        AnswerTable::new("route_leak_simulation", columns).with_rows(rows)
    }

    fn resolve_injection_endpoints(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> (Option<IpAddr>, IpAddr, u32) {
        let fallback_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254));
        let Some(dev) = snapshot.device(&self.target_node) else {
            let nh = self.next_hop_ip.or(self.peer_ip).unwrap_or(fallback_ip);
            return (self.peer_ip, nh, self.origin_as);
        };
        let bgp = dev
            .neutral
            .routing
            .bgp_processes
            .iter()
            .find(|p| p.vrf == self.target_vrf);

        if let Some(peer) = self.peer_ip {
            let asn = bgp
                .and_then(|p| {
                    p.neighbors
                        .get(&peer)
                        .and_then(|n| p.effective_neighbor(n).remote_as)
                })
                .unwrap_or(self.origin_as);
            let nh = self.next_hop_ip.unwrap_or(peer);
            return (Some(peer), nh, asn);
        }

        if let Some(bgp) = bgp {
            // Prefer first enabled eBGP neighbor, then any enabled neighbor.
            let chosen = bgp
                .neighbors
                .values()
                .map(|n| bgp.effective_neighbor(n))
                .find(|n| n.is_enabled() && n.remote_as.is_some_and(|ras| ras != bgp.local_as))
                .or_else(|| {
                    bgp.neighbors
                        .values()
                        .map(|n| bgp.effective_neighbor(n))
                        .find(BgpNeighbor::is_enabled)
                });
            if let Some(nbr) = chosen {
                let asn = nbr.remote_as.unwrap_or(self.origin_as);
                let nh = self.next_hop_ip.unwrap_or(nbr.peer_ip);
                return (Some(nbr.peer_ip), nh, asn);
            }
        }

        let nh = self.next_hop_ip.unwrap_or(fallback_ip);
        (None, nh, self.origin_as)
    }
}

// ===========================================================================
// Helper Functions
// ===========================================================================

/// Runs Tarjan's bridge-finding algorithm on an undirected multigraph, returning
/// `(u, v, smaller_component_size)` for every bridge edge with multiplicity `1`.
fn find_graph_bridges(
    n: usize,
    adj: &[Vec<(usize, usize)>],
    edge_list: &[(usize, usize, usize)],
) -> Vec<(usize, usize, usize)> {
    let mut disc = vec![0usize; n];
    let mut low = vec![0usize; n];
    let mut sub_size = vec![0usize; n];
    let mut comp_id = vec![0usize; n];
    let mut comp_sizes: Vec<usize> = Vec::new();
    let mut timer = 0usize;
    let mut raw_bridges: Vec<(usize, usize, usize, usize)> = Vec::new();

    for start in 0..n {
        if disc[start] != 0 {
            continue;
        }
        let cid = comp_sizes.len();
        let mut comp_count = 0usize;
        tarjan_dfs(
            start,
            usize::MAX,
            cid,
            adj,
            edge_list,
            &mut disc,
            &mut low,
            &mut sub_size,
            &mut comp_id,
            &mut comp_count,
            &mut timer,
            &mut raw_bridges,
        );
        comp_sizes.push(comp_count);
    }

    raw_bridges
        .into_iter()
        .map(|(u, v, child_sub, cid)| {
            let total = comp_sizes[cid];
            let other = total.saturating_sub(child_sub);
            (u, v, child_sub.min(other))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn tarjan_dfs(
    u: usize,
    parent_edge: usize,
    cid: usize,
    adj: &[Vec<(usize, usize)>],
    edge_list: &[(usize, usize, usize)],
    disc: &mut [usize],
    low: &mut [usize],
    sub_size: &mut [usize],
    comp_id: &mut [usize],
    comp_count: &mut usize,
    timer: &mut usize,
    bridges: &mut Vec<(usize, usize, usize, usize)>,
) {
    *timer += 1;
    disc[u] = *timer;
    low[u] = *timer;
    sub_size[u] = 1;
    comp_id[u] = cid;
    *comp_count += 1;

    for &(v, eid) in &adj[u] {
        if eid == parent_edge {
            continue;
        }
        if disc[v] == 0 {
            tarjan_dfs(
                v, eid, cid, adj, edge_list, disc, low, sub_size, comp_id, comp_count, timer,
                bridges,
            );
            sub_size[u] += sub_size[v];
            if low[v] < low[u] {
                low[u] = low[v];
            }
            if low[v] > disc[u] && edge_list[eid].2 == 1 {
                bridges.push((u, v, sub_size[v], cid));
            }
        } else if disc[v] < low[u] {
            low[u] = disc[v];
        }
    }
}

/// Extracts a VLAN ID from an SVI interface name (`Vlan10`, `vlan.10`, `irb.10`)
/// or an access interface's `access_vlan`.
fn extract_vlan_id(iface_name: &str, snapshot: &NetworkSnapshot, node: &str) -> Option<u16> {
    let lower = iface_name.to_ascii_lowercase();
    for prefix in ["vlan.", "vlan", "irb.", "bvi"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && let Ok(vid) = rest.parse::<u16>()
        {
            return Some(vid);
        }
    }
    snapshot
        .device(node)
        .and_then(|d| d.neutral.interfaces.get(iface_name))
        .and_then(hier_config_ir::InterfaceConfig::access_vlan)
}

fn is_stateful_firewall(model: &NeutralConfig) -> bool {
    model.system.device_role == Some(DeviceRole::Firewall)
        || model.zone_policies().iter().any(|r| r.stateful)
}

fn firewalls_on_trace(trace: &Trace, firewalls: &BTreeSet<String>) -> BTreeSet<String> {
    trace
        .hops
        .iter()
        .filter(|h| firewalls.contains(&h.node))
        .map(|h| h.node.clone())
        .collect()
}

/// Collects deduplicated undirected device-to-device Layer 3 links
/// `(node1, iface1, node2, iface2)`.
fn record_trace_nodes_and_ifaces(
    hops: &[hier_config_dataplane::TraceHop],
    relevant_nodes: &mut BTreeSet<String>,
    traversed_ifaces: &mut BTreeSet<(String, String)>,
) {
    for hop in hops {
        relevant_nodes.insert(hop.node.clone());
        for step in &hop.steps {
            match step {
                TraceHopStep::EnteredInterface { interface } => {
                    traversed_ifaces.insert((hop.node.clone(), interface.clone()));
                }
                TraceHopStep::Transmitted {
                    egress_iface,
                    next_hop_node,
                    next_hop_iface,
                } => {
                    traversed_ifaces.insert((hop.node.clone(), egress_iface.clone()));
                    traversed_ifaces.insert((next_hop_node.clone(), next_hop_iface.clone()));
                }
                _ => {}
            }
        }
    }
}

/// Returns `true` if either endpoint of `(n1, if1) <-> (n2, if2)` carries a
/// directly connected BGP peering subnet.
///
/// Untraversed IGP-only links (OSPF/IS-IS/EIGRP/RIP) cannot alter shortest-path
/// forwarding for probes that did not traverse them, whereas a direct BGP peer
/// link can withdraw routes whose next-hop lies elsewhere.
fn link_carries_bgp_peering(
    snapshot: &NetworkSnapshot,
    n1: &str,
    if1: &str,
    n2: &str,
    if2: &str,
) -> bool {
    let iface_has_bgp_peer = |node: &str, iface_name: &str| -> bool {
        let Some(dev) = snapshot.device(node) else {
            return false;
        };
        let cfg = &dev.neutral;
        let Some(iface) = cfg.interfaces.get(iface_name) else {
            return false;
        };
        for bgp in &cfg.routing.bgp_processes {
            for &peer_ip in bgp.neighbors.keys() {
                let in_subnet = match peer_ip {
                    IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.contains(v4)),
                    IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.contains(v6)),
                };
                if in_subnet {
                    return true;
                }
            }
        }
        false
    };
    iface_has_bgp_peer(n1, if1) || iface_has_bgp_peer(n2, if2)
}

fn collect_unique_device_links(dataplane: &Dataplane) -> Vec<(String, String, String, String)> {
    let snapshot = dataplane.snapshot();
    let mut seen: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for edge in dataplane.topology().layer3.edges() {
        if snapshot.device(&edge.node1.node).is_none()
            || snapshot.device(&edge.node2.node).is_none()
        {
            continue;
        }
        let a = (edge.node1.node.clone(), edge.node1.interface.clone());
        let b = (edge.node2.node.clone(), edge.node2.interface.clone());
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        seen.insert((lo.0, lo.1, hi.0, hi.1));
    }
    seen.into_iter().collect()
}

/// Auto-discovers representative TCP probe flows between hosts (or non-firewall
/// device loopback/interface IPs) for automated post-failure checks.
fn discover_default_probes(
    snapshot: &NetworkSnapshot,
    firewalls: &BTreeSet<String>,
) -> Vec<ResiliencyProbeFlow> {
    const MAX_AUTO_PROBES: usize = 16;
    let mut endpoints: Vec<(String, String, IpAddr)> = Vec::new();
    for (host_name, host) in snapshot.hosts() {
        if !host.enabled {
            continue;
        }
        if let Some(p) = host.ipv4_addresses.first() {
            endpoints.push((
                host_name.clone(),
                host.effective_vrf().to_string(),
                IpAddr::V4(p.addr()),
            ));
        }
    }
    if endpoints.len() < 2 {
        for (dev_name, dev) in snapshot.devices() {
            if firewalls.contains(dev_name) {
                continue;
            }
            let chosen = dev
                .neutral
                .interfaces
                .values()
                .filter(|i| i.is_enabled() && !i.ipv4_addresses().is_empty())
                .min_by_key(|i| (!is_loopback_interface_name(&i.name), i.name.clone()));
            if let Some(iface) = chosen
                && let Some(p) = iface.ipv4_addresses().first()
            {
                endpoints.push((
                    dev_name.clone(),
                    iface.vrf().unwrap_or(DEFAULT_VRF).to_string(),
                    IpAddr::V4(p.addr()),
                ));
            }
        }
    }

    let mut probes = Vec::new();
    for (i, (src_node, src_vrf, src_ip)) in endpoints.iter().enumerate() {
        for (j, (_, _, dst_ip)) in endpoints.iter().enumerate() {
            if i == j || probes.len() >= MAX_AUTO_PROBES {
                continue;
            }
            let flow = Flow {
                src_ip: *src_ip,
                dst_ip: *dst_ip,
                ip_protocol: 6,
                src_port: 49_152,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(0x02),
            };
            probes.push(ResiliencyProbeFlow::new(
                StartLocation::node_vrf(src_node.clone(), src_vrf.clone()),
                flow,
            ));
        }
    }
    probes
}

fn has_ti_lfa_repair(iface: &NeutralInterface) -> bool {
    iface
        .isis()
        .is_some_and(|ic| ic.frr_ti_lfa || ic.ti_lfa.as_ref().is_some_and(|t| t.enabled))
        || iface
            .mpls()
            .and_then(|m| m.ti_lfa.as_ref())
            .is_some_and(|t| t.enabled)
}

#[allow(clippy::too_many_arguments)]
fn emit_timer_slo_violations(
    policies: &[&RecoverySloPolicy],
    issues: &mut Vec<ResiliencyIssue>,
    node_name: &str,
    resource: &str,
    subject: &str,
    detection_ms: u64,
    recovery_ms: u64,
    has_bfd: bool,
) {
    for policy in policies {
        if detection_ms > policy.max_detection_ms || recovery_ms > policy.max_recovery_ms {
            issues.push(ResiliencyIssue::new(
                ResiliencyIssueKind::RecoveryTimerViolation,
                FindingSeverity::High,
                node_name,
                Some(resource.to_string()),
                1,
                format!(
                    "{subject} violates RecoverySloPolicy '{}' \
                     (detection={detection_ms}ms > max {}ms, est_recovery={recovery_ms}ms \
                     > max {}ms; bfd={has_bfd})",
                    policy.name, policy.max_detection_ms, policy.max_recovery_ms
                ),
            ));
        }
    }
}

fn igp_interface_detection_and_recovery_ms(
    iface: &NeutralInterface,
    structured_bfd_timers: Option<hier_config_ir::bfd::BfdTimers>,
    has_bfd: bool,
    residual_lines: &[Vec<String>],
    fallback_detection_ms: u64,
) -> (u64, u64) {
    let detection_ms = if let Some(timers) = structured_bfd_timers {
        u64::from(timers.required_min_rx_ms) * u64::from(timers.detect_multiplier)
    } else if has_bfd {
        extract_bfd_detection_ms(residual_lines, Some(&iface.name))
            .unwrap_or(DEFAULT_BFD_DETECTION_MS)
    } else {
        fallback_detection_ms
    };
    let repair_overhead_ms = if has_ti_lfa_repair(iface) {
        20
    } else {
        DEFAULT_PROPAGATION_OVERHEAD_MS
    };
    (detection_ms, detection_ms + repair_overhead_ms)
}

fn check_ospf_timers(
    node_name: &str,
    dev: &NeutralDeviceConfig,
    residual_lines: &[Vec<String>],
    policies: &[&RecoverySloPolicy],
    issues: &mut Vec<ResiliencyIssue>,
) {
    let global_ospf_bfd = residual_has_ospf_bfd(residual_lines, None);
    for ospf in &dev.neutral.routing.ospf_processes {
        let adv = ospf.advanced.as_deref();
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id().is_some()
                || is_loopback_interface_name(&iface.name)
                || iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf
            {
                continue;
            }
            if ospf
                .area_for_interface(&iface.name, iface.ipv4_addresses())
                .is_none()
                || ospf.is_interface_passive(&iface.name)
            {
                continue;
            }
            let structured_ospf_bfd =
                hier_config_control_plane::ospf_advanced::resolve_ospf_bfd_endpoint(
                    &dev.neutral,
                    adv,
                    iface,
                );
            let has_bfd = structured_ospf_bfd.is_some()
                || global_ospf_bfd
                || residual_has_ospf_bfd(residual_lines, Some(&iface.name));
            let dead_secs = adv.map_or_else(
                || u64::from(DEFAULT_OSPF_HELLO_INTERVAL_SECS) * 4,
                |a: &OspfAdvancedConfig| u64::from(a.effective_dead_interval(&iface.name)),
            );
            let (detection_ms, recovery_ms) = igp_interface_detection_and_recovery_ms(
                iface,
                structured_ospf_bfd.map(|(t, _)| t),
                has_bfd,
                residual_lines,
                dead_secs * 1_000,
            );
            emit_timer_slo_violations(
                policies,
                issues,
                node_name,
                &format!("ospf:{}", iface.name),
                &format!("OSPF interface {node_name}[{}]", iface.name),
                detection_ms,
                recovery_ms,
                has_bfd,
            );
        }
    }
}

fn check_bgp_timers(
    node_name: &str,
    dev: &NeutralDeviceConfig,
    residual_lines: &[Vec<String>],
    policies: &[&RecoverySloPolicy],
    issues: &mut Vec<ResiliencyIssue>,
) {
    let global_bgp_bfd = residual_has_bgp_bfd(residual_lines, None);
    let global_hold_ms = extract_bgp_hold_ms(residual_lines, None);
    for bgp in &dev.neutral.routing.bgp_processes {
        for raw_nbr in bgp.neighbors.values() {
            let nbr = bgp.effective_neighbor(raw_nbr);
            if !nbr.is_enabled() {
                continue;
            }
            let peer_str = nbr.peer_ip.to_string();
            let has_bfd = global_bgp_bfd
                || residual_has_bgp_bfd(residual_lines, Some(&peer_str))
                || nbr
                    .peer_group
                    .as_deref()
                    .is_some_and(|pg| residual_has_bgp_bfd(residual_lines, Some(pg)));
            let detection_ms = if has_bfd {
                extract_bfd_detection_ms(residual_lines, None)
                    .or_else(|| resolve_model_bgp_bfd_detection_ms(&dev.neutral, nbr.peer_ip))
                    .unwrap_or(DEFAULT_BFD_DETECTION_MS)
            } else {
                extract_bgp_hold_ms(residual_lines, Some(&peer_str))
                    .or_else(|| {
                        nbr.peer_group
                            .as_deref()
                            .and_then(|pg| extract_bgp_hold_ms(residual_lines, Some(pg)))
                    })
                    .or(global_hold_ms)
                    .unwrap_or(DEFAULT_BGP_HOLD_MS)
            };
            let recovery_ms = detection_ms + DEFAULT_PROPAGATION_OVERHEAD_MS;
            emit_timer_slo_violations(
                policies,
                issues,
                node_name,
                &format!("bgp:{peer_str}"),
                &format!("BGP peer {peer_str} (VRF '{}') on {node_name}", bgp.vrf),
                detection_ms,
                recovery_ms,
                has_bfd,
            );
        }
    }
}

fn check_isis_timers(
    node_name: &str,
    dev: &NeutralDeviceConfig,
    residual_lines: &[Vec<String>],
    policies: &[&RecoverySloPolicy],
    issues: &mut Vec<ResiliencyIssue>,
) {
    if dev.neutral.routing.isis_processes.is_empty() {
        return;
    }
    for iface in dev.neutral.interfaces.values() {
        if !iface.is_enabled() || is_loopback_interface_name(&iface.name) {
            continue;
        }
        let Some(isis_cfg) = iface.isis() else {
            continue;
        };
        if isis_cfg.passive {
            continue;
        }
        let structured_isis_bfd =
            hier_config_control_plane::resolve_isis_interface_binding(&dev.neutral, &iface.name)
                .and_then(|b| {
                    hier_config_control_plane::resolve_isis_bfd_endpoint(&dev.neutral, &b)
                });
        let has_bfd = structured_isis_bfd.is_some()
            || residual_has_interface_bfd(residual_lines, &iface.name);
        let (detection_ms, recovery_ms) = igp_interface_detection_and_recovery_ms(
            iface,
            structured_isis_bfd.map(|(t, _)| t),
            has_bfd,
            residual_lines,
            DEFAULT_ISIS_HOLD_MS,
        );
        emit_timer_slo_violations(
            policies,
            issues,
            node_name,
            &format!("isis:{}", iface.name),
            &format!("IS-IS interface {node_name}[{}]", iface.name),
            detection_ms,
            recovery_ms,
            has_bfd,
        );
    }
}

fn resolve_model_bgp_bfd_detection_ms(model: &NeutralConfig, peer_ip: IpAddr) -> Option<u64> {
    for iface in model.interfaces.values() {
        let owns_subnet = match peer_ip {
            IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.contains(v4)),
            IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.contains(v6)),
        };
        if owns_subnet
            && let Some(bfd) = iface.bfd()
            && bfd.enabled
        {
            let prof = bfd
                .profile
                .as_deref()
                .and_then(|name| model.routing.bfd_profiles.get(name));
            let timers = hier_config_ir::bfd::resolve_bfd_timers(bfd.timers, prof);
            return Some(
                u64::from(timers.required_min_rx_ms) * u64::from(timers.detect_multiplier),
            );
        }
    }
    None
}

fn residual_has_ospf_bfd(lineages: &[Vec<String>], iface_name: Option<&str>) -> bool {
    lineages.iter().any(|lineage| {
        let joined = lineage.join(" ").to_ascii_lowercase();
        let has_bfd = joined.contains("bfd");
        if !has_bfd {
            return false;
        }
        match iface_name {
            None => joined.contains("router ospf") && joined.contains("bfd all-interfaces"),
            Some(name) => {
                let lower = name.to_ascii_lowercase();
                joined.contains(&format!("interface {lower}")) && joined.contains("ospf bfd")
            }
        }
    })
}

fn residual_has_interface_bfd(lineages: &[Vec<String>], iface_name: &str) -> bool {
    let lower = iface_name.to_ascii_lowercase();
    lineages.iter().any(|lineage| {
        let joined = lineage.join(" ").to_ascii_lowercase();
        joined.contains(&format!("interface {lower}")) && joined.contains("bfd")
    })
}

fn residual_has_bgp_bfd(lineages: &[Vec<String>], peer_token: Option<&str>) -> bool {
    lineages.iter().any(|lineage| {
        let joined = lineage.join(" ").to_ascii_lowercase();
        if !joined.contains("bgp") || !joined.contains("bfd") {
            return false;
        }
        match peer_token {
            None => joined.contains("bfd") && !joined.contains("neighbor "),
            Some(tok) => joined.contains(&tok.to_ascii_lowercase()),
        }
    })
}

/// Attempts to parse `bfd interval <ms> min_rx <ms> multiplier <n>` from
/// residual lineages, returning `min_rx * multiplier` in milliseconds.
fn extract_bfd_detection_ms(lineages: &[Vec<String>], iface_name: Option<&str>) -> Option<u64> {
    for lineage in lineages {
        let joined = lineage.join(" ").to_ascii_lowercase();
        if !joined.contains("bfd") {
            continue;
        }
        if let Some(name) = iface_name
            && !joined.contains(&name.to_ascii_lowercase())
        {
            continue;
        }
        let tokens: Vec<&str> = joined.split_whitespace().collect();
        let mut min_rx: Option<u64> = None;
        let mut mult: Option<u64> = None;
        for pair in tokens.windows(2) {
            if (pair[0] == "min_rx" || pair[0] == "min-rx" || pair[0] == "interval")
                && let Ok(v) = pair[1].parse::<u64>()
            {
                min_rx = Some(v);
            }
            if (pair[0] == "multiplier" || pair[0] == "detect-multiplier")
                && let Ok(v) = pair[1].parse::<u64>()
            {
                mult = Some(v);
            }
        }
        if let (Some(rx), Some(m)) = (min_rx, mult) {
            return Some(rx.saturating_mul(m));
        }
    }
    None
}

/// Attempts to parse `timers <keepalive> <hold>` (in seconds) from residual BGP
/// lineages, returning hold time in milliseconds.
fn extract_bgp_hold_ms(lineages: &[Vec<String>], peer_token: Option<&str>) -> Option<u64> {
    for lineage in lineages {
        let joined = lineage.join(" ").to_ascii_lowercase();
        if !joined.contains("bgp") || !joined.contains("timers") {
            continue;
        }
        if let Some(tok) = peer_token
            && !joined.contains(&tok.to_ascii_lowercase())
        {
            continue;
        }
        let tokens: Vec<&str> = joined.split_whitespace().collect();
        for (idx, &tok) in tokens.iter().enumerate() {
            if tok == "timers"
                && let Some(hold_str) = tokens.get(idx + 2)
                && let Ok(hold_secs) = hold_str.parse::<u64>()
            {
                return Some(hold_secs.saturating_mul(1_000));
            }
            if (tok == "bgp" || tok == "hold-time")
                && let Some(next) = tokens.get(idx + 1)
                && tok == "hold-time"
                && let Ok(hold_secs) = next.parse::<u64>()
            {
                return Some(hold_secs.saturating_mul(1_000));
            }
        }
    }
    None
}

/// Derives effective interface bandwidth in bits per second from explicit
/// `bandwidth_kbps` configuration, LAG member aggregation, or canonical interface
/// naming conventions.
#[must_use]
pub fn effective_interface_bandwidth_bps(iface: &NeutralInterface, model: &NeutralConfig) -> u64 {
    if let Some(kbps) = iface.eigrp().and_then(|e| e.bandwidth_kbps) {
        return u64::from(kbps).saturating_mul(1_000);
    }

    // Aggregate enabled member interfaces if this interface is a LAG / Port-Channel.
    let member_sum: u64 = model
        .interfaces
        .values()
        .filter(|m| {
            m.is_enabled()
                && m.bundle_id
                    .as_deref()
                    .is_some_and(|b| b.eq_ignore_ascii_case(&iface.name))
        })
        .map(|m| effective_interface_bandwidth_bps(m, model))
        .sum();
    if member_sum > 0 {
        return member_sum;
    }

    infer_bandwidth_bps_from_name(&iface.name)
}

fn infer_bandwidth_bps_from_name(name: &str) -> u64 {
    const TABLE: &[(&[&str], u64)] = &[
        (&["fourhundredgig", "400g"], 400_000_000_000),
        (&["hundredgig", "100g", "et-"], 100_000_000_000),
        (&["fortygig", "40g"], 40_000_000_000),
        (&["twentyfivegig", "25g"], 25_000_000_000),
        (&["tengig", "xe-", "10g"], 10_000_000_000),
        (&["fastethernet", "fe-"], 100_000_000),
        (&["serial"], 1_544_000),
    ];
    let lower = name.to_ascii_lowercase();
    TABLE
        .iter()
        .find_map(|(prefixes, bps)| {
            prefixes
                .iter()
                .any(|p| lower.starts_with(p))
                .then_some(*bps)
        })
        .unwrap_or(1_000_000_000)
}

fn trace_bottleneck_bandwidth_bps(snapshot: &NetworkSnapshot, trace: &Trace) -> Option<u64> {
    let mut min_bps: Option<u64> = None;
    for hop in &trace.hops {
        let Some(dev) = snapshot.device(&hop.node) else {
            continue;
        };
        for step in &hop.steps {
            if let TraceHopStep::Transmitted { egress_iface, .. } = step
                && let Some(iface) = dev.neutral.interfaces.get(egress_iface)
            {
                let bw = effective_interface_bandwidth_bps(iface, &dev.neutral);
                min_bps = Some(min_bps.map_or(bw, |cur| cur.min(bw)));
            }
        }
    }
    min_bps
}

fn build_snapshot_ip_owners(snapshot: &NetworkSnapshot) -> BTreeMap<(String, IpAddr), String> {
    let mut owners = BTreeMap::new();
    for (name, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            for p in iface.ipv4_addresses() {
                owners.insert((vrf.to_string(), IpAddr::V4(p.addr())), name.clone());
            }
            for p in iface.ipv6_addresses() {
                owners.insert((vrf.to_string(), IpAddr::V6(p.addr())), name.clone());
            }
        }
    }
    owners
}

use hier_config_questions_core::dsl::effective_bgp_password;

#[allow(clippy::too_many_arguments)]
fn check_reciprocal_bgp_auth(
    snapshot: &NetworkSnapshot,
    ip_owners: &BTreeMap<(String, IpAddr), String>,
    node_name: &str,
    model: &NeutralConfig,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    local_pw: Option<&SecretValue>,
    findings: &mut Vec<ControlPlaneSecurityFinding>,
) {
    let session_vrf = nbr.session_vrf.as_deref().unwrap_or(&bgp.vrf);
    let Some(remote_node) = ip_owners.get(&(session_vrf.to_string(), nbr.peer_ip)) else {
        return;
    };
    let Some(remote_dev) = snapshot.device(remote_node) else {
        return;
    };
    let Some(remote_bgp) = remote_dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == bgp.vrf)
    else {
        return;
    };

    // Find reciprocal neighbor pointing back to any local IP on `node_name` in `session_vrf`.
    let local_ips: BTreeSet<IpAddr> = model
        .interfaces
        .values()
        .filter(|i| i.is_enabled() && i.vrf().unwrap_or(DEFAULT_VRF) == session_vrf)
        .flat_map(|i| {
            i.ipv4_addresses()
                .iter()
                .map(|p| IpAddr::V4(p.addr()))
                .chain(i.ipv6_addresses().iter().map(|p| IpAddr::V6(p.addr())))
        })
        .collect();

    let Some(remote_raw_nbr) = remote_bgp
        .neighbors
        .values()
        .find(|rn| local_ips.contains(&rn.peer_ip))
    else {
        return;
    };
    let remote_nbr = remote_bgp.effective_neighbor(remote_raw_nbr);
    if !remote_nbr.is_enabled() {
        return;
    }
    let remote_pw = effective_bgp_password(remote_bgp, &remote_nbr);
    if local_pw != remote_pw {
        findings.push(ControlPlaneSecurityFinding {
            kind: ControlPlaneSecurityKind::MismatchedBgpAuth,
            severity: FindingSeverity::Critical,
            node: node_name.to_string(),
            vrf: bgp.vrf.clone(),
            peer: Some(nbr.peer_ip.to_string()),
            summary: format!(
                "BGP session authentication mismatch between {node_name} and {remote_node} \
                 (peer {}, VRF '{}'): local_auth_present={}, remote_auth_present={}",
                nbr.peer_ip,
                bgp.vrf,
                local_pw.is_some(),
                remote_pw.is_some()
            ),
        });
    }
}

fn has_bgp_max_prefix(lineages: &[Vec<String>], bgp: &BgpProcess, nbr: &BgpNeighbor) -> bool {
    if nbr.maximum_prefix.is_some()
        || nbr
            .peer_group
            .as_deref()
            .and_then(|pg| bgp.peer_groups.get(pg))
            .is_some_and(|g| g.maximum_prefix.is_some())
    {
        return true;
    }
    let peer_str = nbr.peer_ip.to_string();
    let pg_lower = nbr.peer_group.as_deref().map(str::to_ascii_lowercase);
    lineages.iter().any(|lineage| {
        let joined = lineage.join(" ").to_ascii_lowercase();
        let has_limit = joined.contains("maximum-prefix")
            || joined.contains("prefix-limit")
            || joined.contains("max-prefix");
        if !has_limit {
            return false;
        }
        joined.contains(&peer_str) || pg_lower.as_deref().is_some_and(|pg| joined.contains(pg))
    })
}

fn is_l3_routing_device(model: &NeutralConfig) -> bool {
    if matches!(
        model.system.device_role,
        Some(DeviceRole::LinuxHost | DeviceRole::L2Switch)
    ) {
        return false;
    }
    !model.routing.bgp_processes.is_empty()
        || !model.routing.ospf_processes.is_empty()
        || !model.routing.isis_processes.is_empty()
        || !model.routing.eigrp_processes.is_empty()
        || !model.routing.static_routes.is_empty()
        || model.interfaces.values().any(|i| {
            i.is_enabled() && (!i.ipv4_addresses().is_empty() || !i.ipv6_addresses().is_empty())
        })
}

fn has_control_plane_policy(model: &NeutralConfig, lineages: &[Vec<String>]) -> bool {
    if model.management.as_deref().is_some_and(|m| {
        m.copp.service_policy_in.is_some()
            || m.copp.service_policy_out.is_some()
            || m.copp.host_protect_acl_v4.is_some()
            || m.copp.host_protect_acl_v6.is_some()
    }) {
        return true;
    }
    let loopback_filtered = model.interfaces.values().any(|iface| {
        iface.is_enabled()
            && is_loopback_interface_name(&iface.name)
            && (iface.ingress_ipv4_acl().is_some() || iface.ingress_ipv6_acl().is_some())
    });
    if loopback_filtered {
        return true;
    }
    lineages.iter().any(|lineage| {
        let joined = lineage.join(" ").to_ascii_lowercase();
        (joined.contains("control-plane")
            && (joined.contains("service-policy")
                || joined.contains("access-group")
                || joined.contains("copp")
                || joined.contains("policy")))
            || joined.contains("system-cpp")
            || joined.contains("protect-re")
            || joined.contains("policy-map type control-plane")
    })
}

// ===========================================================================
// Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        AclAction, BgpProcess, EigrpInterfaceConfig, FhrpProtocol, FirstHopRedundancyGroup,
        MlagDomain, OspfProcess, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
        RoutePolicyStatement, StpConfig, ZonePolicyRule,
    };
    use hier_config_questions_core::test_support::{
        add_v4_iface, dev, push_static_discard, push_static_ip, static_route, v4_ip,
    };
    use hier_config_topology::{Layer1Topology, NodeInterface};
    use std::sync::Arc;

    fn issues_of_kind(
        issues: &[ResiliencyIssue],
        kind: ResiliencyIssueKind,
    ) -> Vec<&ResiliencyIssue> {
        issues.iter().filter(|i| i.kind == kind).collect()
    }

    #[test]
    fn spof_detects_bridge_link_and_clears_on_redundant_ring() {
        let mut r1 = dev("r1");
        add_v4_iface(&mut r1.neutral, "Ethernet1", "10.0.12.1/30");
        let mut r2 = dev("r2");
        add_v4_iface(&mut r2.neutral, "Ethernet1", "10.0.12.2/30");
        add_v4_iface(&mut r2.neutral, "Ethernet2", "10.0.23.1/30");
        let mut r3 = dev("r3");
        add_v4_iface(&mut r3.neutral, "Ethernet1", "10.0.23.2/30");

        let dp_chain = Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("r1", r1.clone())
                .with_device("r2", r2.clone())
                .with_device("r3", r3.clone()),
        );
        let issues = find_resiliency_issues(&dp_chain);
        let spofs = issues_of_kind(&issues, ResiliencyIssueKind::SinglePointOfFailure);
        assert_eq!(spofs.len(), 2, "expected 2 bridges in chain: {spofs:?}");

        add_v4_iface(&mut r1.neutral, "Ethernet2", "10.0.13.1/30");
        add_v4_iface(&mut r3.neutral, "Ethernet2", "10.0.13.2/30");
        let dp_ring = Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("r1", r1)
                .with_device("r2", r2)
                .with_device("r3", r3),
        );
        let ring_issues = find_resiliency_issues(&dp_ring);
        let ring_spofs = issues_of_kind(&ring_issues, ResiliencyIssueKind::SinglePointOfFailure);
        assert!(
            ring_spofs.is_empty(),
            "ring should have zero SPOFs: {ring_spofs:?}"
        );
    }

    #[test]
    fn mlag_orphan_port_detected_and_cleared_when_bound_to_mlag() {
        let mut leaf = dev("leaf1");
        let mut mlag = MlagDomain {
            domain_id: "MLAG-1".to_string(),
            local_interface: Some("Vlan4094".to_string()),
            peer_address: Some(v4_ip("10.255.0.2")),
            peer_link: Some("Port-Channel1000".to_string()),
            member_lags: BTreeMap::from([(10, "Port-Channel10".to_string())]),
            ..MlagDomain::default()
        };
        leaf.neutral.switching_mut().mlag = Some(std::mem::take(&mut mlag));

        let mut orphan = NeutralInterface::new("Ethernet5");
        orphan.l2_mut().mode = Some(SwitchportMode::Access);
        orphan.l2_mut().access_vlan = Some(10);
        leaf.neutral
            .interfaces
            .insert("Ethernet5".to_string(), orphan);

        let mut mlag_member = NeutralInterface::new("Ethernet1");
        mlag_member.l2_mut().mode = Some(SwitchportMode::Trunk);
        mlag_member.set_bundle_id("Port-Channel10");
        leaf.neutral
            .interfaces
            .insert("Ethernet1".to_string(), mlag_member);

        let dp = Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("leaf1", leaf));
        let issues = find_resiliency_issues(&dp);
        let orphans = issues_of_kind(&issues, ResiliencyIssueKind::MlagOrphanPort);
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].resource.as_deref(), Some("Ethernet5"));
    }

    #[test]
    fn untracked_static_route_detected_while_tracked_and_discard_pass() {
        let mut r1 = dev("r1");
        push_static_ip(&mut r1.neutral, "198.51.100.0/24", "192.0.2.2");
        let mut tracked = static_route(
            "203.0.113.0/24",
            StaticRouteNextHop::Ip {
                address: v4_ip("192.0.2.2"),
            },
        );
        tracked.track_id = Some(10);
        r1.neutral.routing_mut().static_routes.push(tracked);
        push_static_discard(&mut r1.neutral, "192.0.2.0/24");

        let dp = Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("r1", r1));
        let issues = find_resiliency_issues(&dp);
        let untracked = issues_of_kind(&issues, ResiliencyIssueKind::UntrackedStaticRoute);
        assert_eq!(untracked.len(), 1);
        assert!(untracked[0].summary.contains("198.51.100.0/24"));
    }

    #[test]
    fn fhrp_stp_trombone_detected_when_root_and_active_gateway_differ() {
        let make_sw = |name: &str, stp_prio: u16, svi_ip: &str, hsrp_prio: u16| {
            let mut sw = dev(name);
            sw.neutral.switching_mut().stp = Some(StpConfig {
                bridge_priority: Some(stp_prio),
                ..StpConfig::default()
            });
            let mut trunk = NeutralInterface::new("Ethernet1");
            trunk.l2_mut().mode = Some(SwitchportMode::Trunk);
            trunk.l2_mut().allowed_vlans.insert(10);
            sw.neutral.interfaces.insert("Ethernet1".to_string(), trunk);
            let svi = add_v4_iface(&mut sw.neutral, "Vlan10", svi_ip);
            svi.protocols_mut()
                .fhrp_groups
                .push(FirstHopRedundancyGroup {
                    protocol: FhrpProtocol::Hsrp,
                    group_id: 10,
                    virtual_ip: v4_ip("10.10.0.1"),
                    priority: hsrp_prio,
                    preempt: true,
                    auth: None,
                    virtual_mac: None,
                });
            sw
        };

        let l1 = Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        );
        let snap = NetworkSnapshot::new()
            .with_device("sw1", make_sw("sw1", 4096, "10.10.0.2/24", 100))
            .with_device("sw2", make_sw("sw2", 32_768, "10.10.0.3/24", 150))
            .with_layer1(l1);
        let issues = find_resiliency_issues(&Dataplane::from_snapshot(&snap));
        let trombones = issues_of_kind(&issues, ResiliencyIssueKind::FhrpStpTrombone);
        assert_eq!(
            trombones.len(),
            1,
            "expected FHRP/STP trombone: {trombones:?}"
        );
        assert_eq!(trombones[0].node, "sw2");
    }

    #[test]
    fn recovery_timer_violation_flags_default_ospf_and_bgp_timers() {
        let mut r1 = dev("r1");
        add_v4_iface(&mut r1.neutral, "Ethernet1", "10.0.0.1/30");
        let mut ospf = OspfProcess::new("1");
        ospf.interface_areas.insert("Ethernet1".to_string(), 0);
        r1.neutral.routing_mut().ospf_processes.push(ospf);

        let mut bgp = BgpProcess::new(65_001);
        let mut nbr = BgpNeighbor::new(v4_ip("10.0.0.2"));
        nbr.remote_as = Some(65_002);
        bgp.neighbors.insert(nbr.peer_ip, nbr);
        r1.neutral.routing_mut().bgp_processes.push(bgp);

        let dp = Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("r1", r1));
        let issues = ResiliencyScannerQuestion::new()
            .with_recovery_policy(RecoverySloPolicy::new("sub-second-slo", 1_000, 2_000))
            .execute(&dp);
        let timer_issues = issues_of_kind(&issues, ResiliencyIssueKind::RecoveryTimerViolation);
        assert_eq!(
            timer_issues.len(),
            2,
            "expected OSPF + BGP violations: {timer_issues:?}"
        );
    }

    #[test]
    fn post_failover_capacity_violation_detects_lag_degradation() {
        let mut r1 = dev("r1");
        for i in 1..=2 {
            let mut m = NeutralInterface::new(format!("TenGigabitEthernet0/{i}"));
            m.set_bundle_id("Port-Channel1");
            m.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
                bandwidth_kbps: Some(10_000_000),
                ..EigrpInterfaceConfig::default()
            });
            r1.neutral.interfaces.insert(m.name.to_string(), m);
        }
        let dp = Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("r1", r1));
        let issues = ResiliencyScannerQuestion::new()
            .with_min_bandwidth_bps(15_000_000_000)
            .execute(&dp);
        let cap_issues =
            issues_of_kind(&issues, ResiliencyIssueKind::PostFailoverCapacityViolation);
        assert_eq!(cap_issues.len(), 1);
        assert_eq!(cap_issues[0].resource.as_deref(), Some("Port-Channel1"));
    }

    #[test]
    fn control_plane_security_flags_missing_guards_and_mismatched_auth() {
        let make_bgp_dev = |name: &str, ip: &str, asn: u32, peer: &str, remote: u32, pw: &str| {
            let mut d = dev(name);
            add_v4_iface(&mut d.neutral, "Ethernet1", ip);
            let mut bgp = BgpProcess::new(asn);
            let mut n = BgpNeighbor::new(v4_ip(peer));
            n.remote_as = Some(remote);
            n.password = Some(SecretValue::new(pw));
            bgp.neighbors.insert(n.peer_ip, n);
            d.neutral.routing_mut().bgp_processes.push(bgp);
            d
        };
        let snap = NetworkSnapshot::new()
            .with_device(
                "r1",
                make_bgp_dev(
                    "r1",
                    "192.0.2.1/30",
                    65_001,
                    "192.0.2.2",
                    65_002,
                    "$HC_HMAC$aaaa1111bbbb2222",
                ),
            )
            .with_device(
                "r2",
                make_bgp_dev(
                    "r2",
                    "192.0.2.2/30",
                    65_002,
                    "192.0.2.1",
                    65_001,
                    "$HC_HMAC$cccc3333dddd4444",
                ),
            );
        let kinds: BTreeSet<_> = ControlPlaneSecurityQuestion::new()
            .execute(&snap)
            .iter()
            .map(|f| f.kind)
            .collect();
        for expected in [
            ControlPlaneSecurityKind::MissingBgpMaxPrefix,
            ControlPlaneSecurityKind::MismatchedBgpAuth,
            ControlPlaneSecurityKind::MissingEbgpImportPolicy,
            ControlPlaneSecurityKind::MissingEbgpExportPolicy,
            ControlPlaneSecurityKind::MissingControlPlanePolicy,
        ] {
            assert!(kinds.contains(&expected));
        }
    }

    #[test]
    fn route_leak_simulation_measures_contained_vs_uncontained_blast_radius() {
        let mut edge = dev("edge");
        add_v4_iface(&mut edge.neutral, "Ethernet1", "198.51.100.1/30");
        let mut bgp = BgpProcess::new(65_001);
        let mut nbr = BgpNeighbor::new(v4_ip("198.51.100.2"));
        nbr.remote_as = Some(65_500);
        bgp.neighbors.insert(nbr.peer_ip, nbr);
        edge.neutral.routing_mut().bgp_processes.push(bgp);

        let dp_open =
            Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("edge", edge.clone()));
        let sim = RouteLeakSimulationQuestion::new("edge", RouteLeakScenario::DefaultRouteLeak)
            .with_peer_ip(v4_ip("198.51.100.2"));
        let radius_open = sim.execute(&dp_open);
        assert!(!radius_open.contained);
        assert_eq!(radius_open.affected_devices, vec!["edge".to_string()]);

        edge.neutral.policy_mut().prefix_lists.insert(
            "DENY_DEFAULT".to_string(),
            PrefixList {
                name: "DENY_DEFAULT".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Deny,
                    prefix: IpPrefix::V4(default_ipv4_prefix()),
                    min_prefix_len: None,
                    max_prefix_len: None,
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.sequence = Some(10);
        stmt.match_prefix_lists = vec!["DENY_DEFAULT".to_string()];
        edge.neutral.policy_mut().route_policies.insert(
            "EBGP_IN".to_string(),
            RoutePolicy {
                name: "EBGP_IN".to_string(),
                statements: vec![stmt],
            },
        );
        edge.neutral.routing_mut().bgp_processes[0]
            .neighbors
            .get_mut(&v4_ip("198.51.100.2"))
            .expect("nbr")
            .import_policy = Some("EBGP_IN".to_string());

        let dp_filtered =
            Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("edge", edge));
        let radius_filtered = sim.execute(&dp_filtered);
        assert!(radius_filtered.contained);
        assert_eq!(radius_filtered.affected_devices.len(), 0);
        assert_eq!(radius_filtered.leaked_routes.len(), 0);
    }

    #[test]
    fn zone_policy_helper_recognizes_stateful_firewall() {
        let mut fw = dev("fw1");
        fw.neutral.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-web", AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust"),
        ));
        assert!(is_stateful_firewall(&fw.neutral));
    }

    #[test]
    fn cached_default_failover_matches_direct_execute() {
        let mut r1 = dev("r1");
        add_v4_iface(&mut r1.neutral, "GigabitEthernet0/0", "10.0.12.1/30");
        let mut r2 = dev("r2");
        add_v4_iface(&mut r2.neutral, "GigabitEthernet0/0", "10.0.12.2/30");
        let dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("r1", r1)
                .with_device("r2", r2),
        );
        let cached = ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover(&dp);
        let q = ResiliencyScannerQuestion::new().with_nodes(vec!["r1".to_string()]);
        assert_eq!(
            q.execute(&dp),
            q.execute_with_cached_default_failover(&dp, Some(&cached))
        );
    }
}
