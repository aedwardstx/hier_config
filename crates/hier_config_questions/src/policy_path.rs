//! Virtual traceroute and firewall policy-placement awareness question
//! ([`PolicyPathQuestion`]).
//!
//! Analyzes concrete forward (and optional bidirectional return) packet paths across
//! ECMP branches, identifying every firewall/ACL/NAT enforcement point, security-zone
//! transition, pre-/post-NAT 5-tuple, stateful asymmetric return-path risk, minimal
//! enforcement cut set, and path-scoped [`EpistemicVerdict`].

use hier_config_questions_core::{
    answer_columns, answer_row, impl_question_builders, impl_str_enum,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, Trace, TraceHop, TraceHopStep,
    TracerouteEngine,
};
use hier_config_forwarding::{FirewallSessionTable, interface_security_zone};
use hier_config_ir::NatDirection;
use hier_config_route_arena::FibAction;
use hier_config_symbolic::Flow;
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::questions::disposition_name;
use crate::unknowns::{EpistemicVerdict, UnknownsLedger};

/// Concrete packet 5-tuple (`src_ip`, `dst_ip`, `ip_protocol`, `src_port`, `dst_port`)
/// captured before or after NAT / load-balancer translation at a hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyFlowTuple {
    /// Source IP address (IPv4 or IPv6).
    pub src_ip: IpAddr,
    /// Destination IP address (IPv4 or IPv6).
    pub dst_ip: IpAddr,
    /// IP protocol number (e.g. `1` = ICMP, `6` = TCP, `17` = UDP, `58` = `ICMPv6`).
    pub ip_protocol: u8,
    /// Source L4 port (TCP/UDP, `0` when not applicable).
    pub src_port: u16,
    /// Destination L4 port (TCP/UDP, `0` when not applicable).
    pub dst_port: u16,
}

impl From<Flow> for PolicyFlowTuple {
    fn from(flow: Flow) -> Self {
        Self {
            src_ip: flow.src_ip,
            dst_ip: flow.dst_ip,
            ip_protocol: flow.ip_protocol,
            src_port: flow.src_port,
            dst_port: flow.dst_port,
        }
    }
}

impl PolicyFlowTuple {
    /// Formats `src_ip:src_port` (or `src_ip` for non-TCP/UDP protocols).
    #[must_use]
    pub fn format_src(&self) -> String {
        format_endpoint(self.src_ip, self.ip_protocol, self.src_port)
    }

    /// Formats `dst_ip:dst_port` (or `dst_ip` for non-TCP/UDP protocols).
    #[must_use]
    pub fn format_dst(&self) -> String {
        format_endpoint(self.dst_ip, self.ip_protocol, self.dst_port)
    }
}

impl fmt::Display for PolicyFlowTuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} -> {} (proto={})",
            self.format_src(),
            self.format_dst(),
            self.ip_protocol
        )
    }
}

fn format_endpoint(ip: IpAddr, ip_protocol: u8, port: u16) -> String {
    if matches!(ip_protocol, 6 | 17) {
        match ip {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        }
    } else {
        ip.to_string()
    }
}

/// Decisive policy evaluation action taken at a [`PolicyPathHop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHopAction {
    /// Traffic was permitted by an ACL or security-zone policy rule.
    Permit,
    /// Traffic was permitted by an active stateful firewall return session.
    SessionPermit,
    /// Traffic was denied by an ACL, security-zone policy, uRPF check, or `tc` filter.
    Deny,
    /// Filter evaluation was bypassed (`ignore_filters` enabled).
    Skipped,
}

impl_str_enum!(PolicyHopAction {
    Permit => "permit",
    SessionPermit => "session_permit",
    Deny => "deny",
    Skipped => "skipped",
});

/// A single router or firewall hop along a concrete policy-path trace, annotated
/// with VRF, ingress/egress interfaces and security zones, pre-/post-NAT 5-tuples,
/// and matched ACL / zone-policy rule details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPathHop {
    /// Device or host name at this hop.
    pub device: String,
    /// VRF name evaluated at this hop.
    pub vrf: String,
    /// Ingress interface name, if the packet entered via a specific interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_interface: Option<String>,
    /// Egress interface name, if routed or transmitted out an interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_interface: Option<String>,
    /// Security zone of `ingress_interface`, if configured on `device`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_zone: Option<String>,
    /// Security zone of `egress_interface`, if configured on `device`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_zone: Option<String>,
    /// Packet 5-tuple entering this hop before any NAT or VIP translation.
    pub pre_nat_flow: PolicyFlowTuple,
    /// Packet 5-tuple leaving this hop after any NAT or VIP translation.
    pub post_nat_flow: PolicyFlowTuple,
    /// Decisive matched ACL or zone-policy rule label, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_policy: Option<String>,
    /// Action taken by the decisive matched policy, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_action: Option<PolicyHopAction>,
    /// NAT or load-balancer translation rules applied at this hop.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nat_rules: Vec<String>,
    /// Matched PBR policy name at this hop, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pbr_policy: Option<String>,
    /// Matched PBR entry sequence number at this hop, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pbr_sequence: Option<u32>,
    /// PBR rule action (`next-hop`, `default-next-hop`, `vrf`, `interface`, `bypass`, `drop`), if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pbr_action: Option<String>,
    /// `true` when PBR failed over to a backup next-hop or fell back to FIB.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pbr_failover: bool,
    /// `true` if this hop enforced a security policy, ACL, uRPF, `tc` drop, PBR, or NAT boundary.
    pub is_enforcement_point: bool,
    /// `true` if this hop evaluated stateful firewall zone policy or session state.
    pub is_stateful_firewall: bool,
}

impl PolicyPathHop {
    /// Returns `true` if a NAT or load-balancer rewrite occurred at this hop.
    #[must_use]
    pub fn nat_applied(&self) -> bool {
        self.pre_nat_flow != self.post_nat_flow || !self.nat_rules.is_empty()
    }
}

/// A single concrete ECMP path (forward or reverse) annotated with per-hop
/// policy-placement metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTracePath {
    /// Final packet fate for this trace branch.
    pub disposition: FlowDisposition,
    /// Initial packet 5-tuple at the origin of this path.
    pub initial_flow: PolicyFlowTuple,
    /// Final packet 5-tuple at the termination of this path (post-NAT).
    pub final_flow: PolicyFlowTuple,
    /// Ordered hops traversed along this path.
    pub hops: Vec<PolicyPathHop>,
}

impl PolicyTracePath {
    /// Returns references to all enforcement-point hops along this path.
    #[must_use]
    pub fn enforcement_points(&self) -> Vec<&PolicyPathHop> {
        self.hops
            .iter()
            .filter(|h| h.is_enforcement_point)
            .collect()
    }

    /// Returns the sorted set of enforcement-point device names along this path.
    #[must_use]
    pub fn enforcement_devices(&self) -> BTreeSet<String> {
        self.hops
            .iter()
            .filter(|h| h.is_enforcement_point)
            .map(|h| h.device.clone())
            .collect()
    }

    /// Returns the sorted set of stateful firewall device names along this path.
    #[must_use]
    pub fn stateful_firewall_devices(&self) -> BTreeSet<String> {
        self.hops
            .iter()
            .filter(|h| h.is_stateful_firewall)
            .map(|h| h.device.clone())
            .collect()
    }
}

/// Complete policy-placement and virtual-traceroute analysis report returned by
/// [`PolicyPathQuestion::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPathReport {
    /// Origin location of the analyzed flow.
    pub start_location: StartLocation,
    /// Initial forward packet 5-tuple.
    pub flow: PolicyFlowTuple,
    /// All concrete forward ECMP paths.
    pub forward_paths: Vec<PolicyTracePath>,
    /// All concrete reverse ECMP paths (populated when bidirectional mode is enabled).
    pub reverse_paths: Vec<PolicyTracePath>,
    /// Deduplicated enforcement-point hops encountered across all forward paths.
    pub enforcement_points: Vec<PolicyPathHop>,
    /// `true` when one or more stateful firewalls traversed on a forward path are
    /// bypassed on a corresponding reverse path (stateful asymmetric return risk).
    pub asymmetric_return_risk: bool,
    /// Sorted list of stateful firewall devices bypassed on at least one reverse path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypassed_stateful_firewalls: Vec<String>,
    /// Minimal set of enforcement-point devices forming a complete cut across every
    /// forward path (empty if no forward paths exist or if any forward path has zero
    /// enforcement points).
    pub minimal_enforcement_cut_set: Vec<String>,
    /// Path-scoped epistemic confidence verdict from [`UnknownsLedger`].
    pub epistemic_verdict: EpistemicVerdict,
    /// Human-readable triggering residual reasons when `epistemic_verdict` is not `Proven`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub epistemic_reasons: Vec<String>,
}

impl PolicyPathReport {
    /// Renders this report into a deterministic tabular [`AnswerTable`].
    #[must_use]
    pub fn to_answer_table(&self) -> AnswerTable {
        let columns = answer_columns! {
            "direction": Str, "path_index": Int, "hop_index": Int, "disposition": Str,
            "device": Str, "vrf": Str, "ingress_interface": Str,
            "egress_interface": Str, "ingress_zone": Str, "egress_zone": Str,
            "pre_nat_src": Str, "pre_nat_dst": Str, "post_nat_src": Str,
            "post_nat_dst": Str, "nat_applied": Bool, "matched_policy": Str,
            "policy_action": Str, "is_enforcement_point": Bool,
            "asymmetric_return_risk": Bool, "minimal_enforcement_cut_set": List,
            "epistemic_verdict": Str,
        };

        let cut_set_val = crate::dsl::str_list(self.minimal_enforcement_cut_set.iter().cloned());
        let verdict_str = self.epistemic_verdict.as_str();

        let mut rows = Vec::new();
        self.append_path_rows(
            "forward",
            &self.forward_paths,
            &cut_set_val,
            verdict_str,
            &mut rows,
        );
        self.append_path_rows(
            "reverse",
            &self.reverse_paths,
            &cut_set_val,
            verdict_str,
            &mut rows,
        );

        AnswerTable::new("policy_path", columns).with_rows(rows)
    }

    fn append_path_rows(
        &self,
        direction: &str,
        paths: &[PolicyTracePath],
        cut_set_val: &AnswerValue,
        verdict_str: &str,
        rows: &mut Vec<AnswerRow>,
    ) {
        for (path_idx, path) in paths.iter().enumerate() {
            let disp = disposition_name(path.disposition);
            let mut push_row = |hop_idx: usize,
                                device: &str,
                                vrf: &str,
                                in_if: Option<&str>,
                                out_if: Option<&str>,
                                in_z: Option<&str>,
                                out_z: Option<&str>,
                                pre: &PolicyFlowTuple,
                                post: &PolicyFlowTuple,
                                nat_applied: bool,
                                matched_policy: Option<&str>,
                                policy_action: Option<&str>,
                                is_ep: bool| {
                rows.push(answer_row! {
                    "direction" => direction, "path_index" => path_idx,
                    "hop_index" => hop_idx, "disposition" => disp,
                    "device" => device, "vrf" => vrf,
                    "ingress_interface" => in_if, "egress_interface" => out_if,
                    "ingress_zone" => in_z, "egress_zone" => out_z,
                    "pre_nat_src" => pre.format_src(), "pre_nat_dst" => pre.format_dst(),
                    "post_nat_src" => post.format_src(), "post_nat_dst" => post.format_dst(),
                    "nat_applied" => nat_applied, "matched_policy" => matched_policy,
                    "policy_action" => policy_action, "is_enforcement_point" => is_ep,
                    "asymmetric_return_risk" => self.asymmetric_return_risk,
                    "minimal_enforcement_cut_set" => cut_set_val.clone(),
                    "epistemic_verdict" => verdict_str,
                });
            };
            if path.hops.is_empty() {
                push_row(
                    0,
                    "",
                    "",
                    None,
                    None,
                    None,
                    None,
                    &path.initial_flow,
                    &path.final_flow,
                    false,
                    None,
                    None,
                    false,
                );
                continue;
            }
            for (hop_idx, hop) in path.hops.iter().enumerate() {
                push_row(
                    hop_idx,
                    &hop.device,
                    &hop.vrf,
                    hop.ingress_interface.as_deref(),
                    hop.egress_interface.as_deref(),
                    hop.ingress_zone.as_deref(),
                    hop.egress_zone.as_deref(),
                    &hop.pre_nat_flow,
                    &hop.post_nat_flow,
                    hop.nat_applied(),
                    hop.matched_policy.as_deref(),
                    hop.policy_action.map(PolicyHopAction::as_str),
                    hop.is_enforcement_point,
                );
            }
        }
    }
}

/// Virtual traceroute and firewall policy-placement awareness question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPathQuestion {
    /// Origin location for the forward packet.
    pub start_location: StartLocation,
    /// Concrete forward packet header to trace.
    pub flow: Flow,
    /// When `true`, also traces stateful return paths and checks asymmetric return risk.
    pub bidirectional: bool,
    /// Optional hop-count cap override (defaults to [`MAX_TRACEROUTE_HOPS`]).
    pub max_hops: Option<usize>,
    /// When `true`, skips ACL/zone-policy filtering and records skipped enforcement hops.
    pub ignore_filters: bool,
}

impl_question_builders!(PolicyPathQuestion {
    set start_location: StartLocation => with_start_location,
    const_set flow: Flow => with_flow,
    const_set bidirectional: bool => with_bidirectional,
    const_some max_hops: usize => with_max_hops,
    const_set ignore_filters: bool => with_ignore_filters,
});

impl PolicyPathQuestion {
    /// Creates a new [`PolicyPathQuestion`] for `flow` starting at `start_location`.
    #[must_use]
    pub const fn new(start_location: StartLocation, flow: Flow) -> Self {
        Self {
            start_location,
            flow,
            bidirectional: false,
            max_hops: None,
            ignore_filters: false,
        }
    }

    /// Replaces the concrete [`Flow`].
    /// Enables or disables bidirectional return-path tracing and stateful asymmetry checks.
    /// Overrides the maximum hop count per trace branch.
    /// Configures whether ACLs and zone policies are bypassed during tracing.
    /// Executes the policy-path analysis against `dataplane`, returning a structured
    /// [`PolicyPathReport`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> PolicyPathReport {
        let engine = TracerouteEngine::new(dataplane)
            .with_max_hops(self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS))
            .with_ignore_filters(self.ignore_filters);
        let snapshot = dataplane.snapshot();

        let mut forward_paths = Vec::new();
        let mut reverse_paths = Vec::new();
        let mut all_raw_traces = Vec::new();
        let mut bypassed_stateful: BTreeSet<String> = BTreeSet::new();

        if self.bidirectional {
            let bi_results = engine.trace_bidirectional(&self.start_location, self.flow);
            for bt in bi_results {
                let fwd_path =
                    build_policy_path(snapshot, bt.forward_flow, &bt.forward_trace, &bt.sessions);
                let fwd_stateful = fwd_path.stateful_firewall_devices();

                all_raw_traces.push(bt.forward_trace);

                if let Some(rev_flow) = bt.reverse_flow {
                    for rev_trace in bt.reverse_traces {
                        let rev_path =
                            build_policy_path(snapshot, rev_flow, &rev_trace, &bt.sessions);
                        if !fwd_stateful.is_empty() {
                            let rev_devices: BTreeSet<&str> =
                                rev_path.hops.iter().map(|h| h.device.as_str()).collect();
                            for fw in &fwd_stateful {
                                if !rev_devices.iter().any(|rev| {
                                    hier_config_dataplane::firewall_nodes_share_state(
                                        snapshot,
                                        fw.as_str(),
                                        rev,
                                    )
                                }) {
                                    bypassed_stateful.insert(fw.clone());
                                }
                            }
                        }
                        reverse_paths.push(rev_path);
                        all_raw_traces.push(rev_trace);
                    }
                }
                forward_paths.push(fwd_path);
            }
        } else {
            let mut sessions = FirewallSessionTable::new();
            let traces = engine.trace_with_sessions(&self.start_location, self.flow, &mut sessions);
            for trace in traces {
                let path = build_policy_path(snapshot, self.flow, &trace, &sessions);
                forward_paths.push(path);
                all_raw_traces.push(trace);
            }
        }

        let enforcement_points = collect_unique_enforcement_points(&forward_paths);
        let minimal_enforcement_cut_set = compute_minimal_enforcement_cut_set(&forward_paths);
        let ledger = UnknownsLedger::for_traces(snapshot, &all_raw_traces);
        let epistemic_verdict = ledger.verdict;
        let epistemic_reasons = ledger.triggering_reasons();

        PolicyPathReport {
            start_location: self.start_location.clone(),
            flow: PolicyFlowTuple::from(self.flow),
            forward_paths,
            reverse_paths,
            enforcement_points,
            asymmetric_return_risk: !bypassed_stateful.is_empty(),
            bypassed_stateful_firewalls: bypassed_stateful.into_iter().collect(),
            minimal_enforcement_cut_set,
            epistemic_verdict,
            epistemic_reasons,
        }
    }

    /// Executes the policy-path analysis and returns its tabular [`AnswerTable`].
    #[must_use]
    pub fn execute_table(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute(dataplane).to_answer_table()
    }
}

fn build_policy_path(
    snapshot: &NetworkSnapshot,
    initial_flow: Flow,
    trace: &Trace,
    sessions: &FirewallSessionTable,
) -> PolicyTracePath {
    let mut current_flow = PolicyFlowTuple::from(initial_flow);
    let mut hops = Vec::with_capacity(trace.hops.len());

    for hop in &trace.hops {
        let policy_hop = build_policy_hop(snapshot, hop, &mut current_flow, sessions);
        hops.push(policy_hop);
    }

    PolicyTracePath {
        disposition: trace.disposition,
        initial_flow: PolicyFlowTuple::from(initial_flow),
        final_flow: current_flow,
        hops,
    }
}

#[derive(Default)]
struct HopAccumulator {
    ingress_interface: Option<String>,
    egress_interface: Option<String>,
    ingress_zone: Option<String>,
    egress_zone: Option<String>,
    nat_rules: Vec<String>,
    pbr_policy: Option<String>,
    pbr_sequence: Option<u32>,
    pbr_action: Option<String>,
    pbr_failover: bool,
    deny_policy: Option<String>,
    zone_permit: Option<(String, bool)>,
    acl_permit: Option<String>,
    skipped_filter: Option<String>,
    is_enforcement_point: bool,
    is_stateful_firewall: bool,
}

impl HopAccumulator {
    fn record_step(
        &mut self,
        snapshot: &NetworkSnapshot,
        node: &str,
        step: &TraceHopStep,
        current_flow: &mut PolicyFlowTuple,
        sessions: &FirewallSessionTable,
    ) {
        match step {
            TraceHopStep::EnteredInterface { interface } => {
                self.ingress_interface = Some(interface.clone());
            }
            TraceHopStep::TransparentNfvBridge {
                ingress_iface,
                egress_iface,
                ..
            } => {
                if self.ingress_interface.is_none() {
                    self.ingress_interface = Some(ingress_iface.clone());
                }
                self.egress_interface = Some(egress_iface.clone());
            }
            TraceHopStep::Routed { action, .. } => self.record_fib_action(action),
            TraceHopStep::Transmitted { egress_iface, .. }
            | TraceHopStep::DeliveredToSubnet { egress_iface }
            | TraceHopStep::ExitsNetwork { egress_iface }
            | TraceHopStep::NeighborUnreachable { egress_iface, .. } => {
                self.egress_interface = Some(egress_iface.clone());
            }
            TraceHopStep::PermittedByIngressAcl { .. }
            | TraceHopStep::PermittedByEgressAcl { .. }
            | TraceHopStep::DeniedByIngressAcl { .. }
            | TraceHopStep::DeniedByEgressAcl { .. }
            | TraceHopStep::PermittedByZonePolicy { .. }
            | TraceHopStep::DeniedByZonePolicy { .. }
            | TraceHopStep::DeniedByUrpf { .. }
            | TraceHopStep::TcDropped { .. }
            | TraceHopStep::FilterSkipped { .. }
            | TraceHopStep::CoppOrLo0Evaluated { .. }
            | TraceHopStep::StatefulReturnDecision { .. }
            | TraceHopStep::ConditionalL7Match { .. }
            | TraceHopStep::Ipv6NeighborDiscoveryChecked { .. } => {
                self.record_policy_step(snapshot, node, step);
            }
            TraceHopStep::Transformed { .. }
            | TraceHopStep::LoadBalanced { .. }
            | TraceHopStep::Nat64Translated { .. } => {
                self.record_nat_step(node, step, current_flow, sessions);
            }
            TraceHopStep::PbrMatched {
                policy_name,
                sequence,
                action,
                failover,
                fell_back_to_fib,
                ..
            } => {
                self.pbr_policy = Some(policy_name.clone());
                self.pbr_sequence = *sequence;
                self.pbr_action = Some(action.as_str().to_string());
                self.pbr_failover = *failover || *fell_back_to_fib;
                self.is_enforcement_point = true;
                if *action == hier_config_dataplane::PbrRuleActionKind::Drop {
                    let label = match sequence {
                        Some(seq) => format!("pbr:{policy_name}[seq {seq}]"),
                        None => format!("pbr:{policy_name}"),
                    };
                    self.deny_policy = Some(label);
                }
            }
            TraceHopStep::Accepted { .. }
            | TraceHopStep::NullRouted { .. }
            | TraceHopStep::NoRoute { .. }
            | TraceHopStep::TcRedirected { .. }
            | TraceHopStep::TcClassified { .. }
            | TraceHopStep::LinuxPolicyRuleMatched { .. }
            | TraceHopStep::MplsLabelPushed { .. }
            | TraceHopStep::MplsLabelSwapped { .. }
            | TraceHopStep::MplsLabelPopped { .. }
            | TraceHopStep::MplsFastRerouted { .. }
            | TraceHopStep::MplsBypassedL3Acl { .. }
            | TraceHopStep::MplsLspBroken { .. }
            | TraceHopStep::MtuExceeded { .. }
            | TraceHopStep::TtlExceeded { .. }
            | TraceHopStep::Srv6Encapsulated { .. }
            | TraceHopStep::Srv6SidExecuted { .. }
            | TraceHopStep::Srv6Decapsulated { .. }
            | TraceHopStep::Srv6FastRerouted { .. }
            | TraceHopStep::LoopDetected => {}
        }
    }

    fn record_fib_action(&mut self, action: &FibAction) {
        match action {
            FibAction::Forward { egress_iface, .. } => {
                self.egress_interface = Some(egress_iface.clone());
            }
            FibAction::DeliverToSubnet { iface } => {
                self.egress_interface = Some(iface.clone());
            }
            FibAction::Accept | FibAction::DropNullRoute | FibAction::NextVrf(_) => {}
        }
    }

    fn record_zone_policy_step(
        &mut self,
        snapshot: &NetworkSnapshot,
        node: &str,
        src_zone: &str,
        dst_zone: &str,
        rule_name: Option<&str>,
        matched_session: Option<bool>,
    ) {
        self.ingress_zone = Some(src_zone.to_string());
        self.egress_zone = Some(dst_zone.to_string());
        if let Some(ms) = matched_session {
            let label = rule_name.map_or_else(
                || {
                    if ms {
                        "stateful_session".to_string()
                    } else {
                        "implicit_intrazone_permit".to_string()
                    }
                },
                str::to_string,
            );
            if ms || is_rule_stateful(snapshot, node, rule_name) {
                self.is_stateful_firewall = true;
            }
            self.zone_permit = Some((label, ms));
        } else {
            if device_has_stateful_zone_policies(snapshot, node) {
                self.is_stateful_firewall = true;
            }
            self.deny_policy =
                Some(rule_name.map_or_else(|| "implicit_zone_deny".to_string(), str::to_string));
        }
    }

    fn record_policy_step(&mut self, snapshot: &NetworkSnapshot, node: &str, step: &TraceHopStep) {
        self.is_enforcement_point = true;
        match step {
            TraceHopStep::PermittedByIngressAcl {
                acl_name,
                matched_line,
            }
            | TraceHopStep::PermittedByEgressAcl {
                acl_name,
                matched_line,
            } => self.acl_permit = Some(format_acl_match(acl_name, *matched_line)),
            TraceHopStep::DeniedByIngressAcl {
                acl_name,
                matched_line,
            }
            | TraceHopStep::DeniedByEgressAcl {
                acl_name,
                matched_line,
            } => self.deny_policy = Some(format_acl_match(acl_name, *matched_line)),
            TraceHopStep::PermittedByZonePolicy {
                src_zone,
                dst_zone,
                rule_name,
                matched_session,
            } => self.record_zone_policy_step(
                snapshot,
                node,
                src_zone,
                dst_zone,
                rule_name.as_deref(),
                Some(*matched_session),
            ),
            TraceHopStep::DeniedByZonePolicy {
                src_zone,
                dst_zone,
                rule_name,
            } => self.record_zone_policy_step(
                snapshot,
                node,
                src_zone,
                dst_zone,
                rule_name.as_deref(),
                None,
            ),
            TraceHopStep::DeniedByUrpf { interface, .. } => {
                self.deny_policy = Some(format!("urpf:{interface}"));
            }
            TraceHopStep::TcDropped {
                interface,
                priority,
                ..
            } => self.deny_policy = Some(format!("tc:{interface}[prio {priority}]")),
            TraceHopStep::FilterSkipped { filter_name, .. } => {
                self.skipped_filter = Some(filter_name.clone());
            }
            TraceHopStep::CoppOrLo0Evaluated {
                filter_name,
                permitted,
                matched_line,
            } => {
                let formatted = format_acl_match(filter_name, *matched_line);
                if *permitted {
                    self.acl_permit = Some(formatted);
                } else {
                    self.deny_policy = Some(formatted);
                }
            }
            TraceHopStep::StatefulReturnDecision {
                outcome,
                firewall_node,
                ..
            } => {
                self.is_stateful_firewall = true;
                if matches!(
                    outcome,
                    hier_config_dataplane::ReturnSessionOutcome::AsymmetricFirewallDrop
                ) {
                    self.deny_policy = Some(format!("asymmetric_firewall_drop:{firewall_node}"));
                }
            }
            TraceHopStep::Ipv6NeighborDiscoveryChecked {
                interface,
                permitted: false,
                blocking_acl,
            } => {
                self.deny_policy = Some(format!(
                    "ipv6_nd_blocked:{interface}:{}",
                    blocking_acl.as_deref().unwrap_or("acl")
                ));
            }
            _ => {}
        }
    }

    fn record_nat_step(
        &mut self,
        node: &str,
        step: &TraceHopStep,
        current_flow: &mut PolicyFlowTuple,
        sessions: &FirewallSessionTable,
    ) {
        self.is_enforcement_point = true;
        match step {
            TraceHopStep::Transformed {
                rule_name,
                direction,
                original_ip,
                translated_ip,
            } => {
                self.nat_rules.push(rule_name.clone());
                apply_nat_to_tuple(
                    current_flow,
                    node,
                    rule_name,
                    *direction,
                    *original_ip,
                    *translated_ip,
                    sessions,
                );
            }
            TraceHopStep::LoadBalanced {
                virtual_server,
                member_ip,
                member_port,
                snat_ip,
                ..
            } => {
                self.nat_rules.push(virtual_server.clone());
                current_flow.dst_ip = *member_ip;
                current_flow.dst_port = *member_port;
                if let Some(snat) = snat_ip {
                    current_flow.src_ip = *snat;
                }
            }
            TraceHopStep::Nat64Translated {
                rule_name,
                translated_src,
                translated_dst,
                ..
            } => {
                self.nat_rules.push(rule_name.clone());
                current_flow.src_ip = *translated_src;
                current_flow.dst_ip = *translated_dst;
            }
            _ => {}
        }
    }

    fn resolve_missing_zones(&mut self, snapshot: &NetworkSnapshot, node: &str) {
        let Some(device) = snapshot.device(node) else {
            return;
        };
        if self.ingress_zone.is_none()
            && let Some(iface) = self.ingress_interface.as_deref()
        {
            self.ingress_zone =
                interface_security_zone(&device.neutral, iface).map(|z| z.name.clone());
        }
        if self.egress_zone.is_none()
            && let Some(iface) = self.egress_interface.as_deref()
        {
            self.egress_zone =
                interface_security_zone(&device.neutral, iface).map(|z| z.name.clone());
        }
    }

    fn decisive_policy(&self) -> (Option<String>, Option<PolicyHopAction>) {
        if let Some(rule) = &self.deny_policy {
            (Some(rule.clone()), Some(PolicyHopAction::Deny))
        } else if let Some((rule, matched_session)) = &self.zone_permit {
            let action = if *matched_session {
                PolicyHopAction::SessionPermit
            } else {
                PolicyHopAction::Permit
            };
            (Some(rule.clone()), Some(action))
        } else if let Some(acl) = &self.acl_permit {
            (Some(acl.clone()), Some(PolicyHopAction::Permit))
        } else if let Some(filter) = &self.skipped_filter {
            (Some(filter.clone()), Some(PolicyHopAction::Skipped))
        } else {
            (None, None)
        }
    }
}

fn build_policy_hop(
    snapshot: &NetworkSnapshot,
    hop: &TraceHop,
    current_flow: &mut PolicyFlowTuple,
    sessions: &FirewallSessionTable,
) -> PolicyPathHop {
    let pre_nat_flow = *current_flow;
    let mut acc = HopAccumulator::default();
    for step in &hop.steps {
        acc.record_step(snapshot, &hop.node, step, current_flow, sessions);
    }
    acc.resolve_missing_zones(snapshot, &hop.node);
    let (matched_policy, policy_action) = acc.decisive_policy();

    PolicyPathHop {
        device: hop.node.clone(),
        vrf: hop.vrf.clone(),
        ingress_interface: acc.ingress_interface,
        egress_interface: acc.egress_interface,
        ingress_zone: acc.ingress_zone,
        egress_zone: acc.egress_zone,
        pre_nat_flow,
        post_nat_flow: *current_flow,
        matched_policy,
        policy_action,
        nat_rules: acc.nat_rules,
        pbr_policy: acc.pbr_policy,
        pbr_sequence: acc.pbr_sequence,
        pbr_action: acc.pbr_action,
        pbr_failover: acc.pbr_failover,
        is_enforcement_point: acc.is_enforcement_point,
        is_stateful_firewall: acc.is_stateful_firewall,
    }
}

fn format_acl_match(acl_name: &str, matched_line: Option<usize>) -> String {
    match matched_line {
        Some(line) => format!("{acl_name}[line {line}]"),
        None => format!("{acl_name}[implicit]"),
    }
}

fn is_rule_stateful(snapshot: &NetworkSnapshot, node: &str, rule_name: Option<&str>) -> bool {
    let Some(name) = rule_name else {
        return false;
    };
    snapshot.device(node).is_some_and(|dev| {
        dev.neutral
            .zone_policies()
            .iter()
            .any(|rule| rule.name == name && rule.stateful)
    })
}

fn device_has_stateful_zone_policies(snapshot: &NetworkSnapshot, node: &str) -> bool {
    snapshot
        .device(node)
        .is_some_and(|dev| dev.neutral.zone_policies().iter().any(|rule| rule.stateful))
}

fn apply_nat_to_tuple(
    tuple: &mut PolicyFlowTuple,
    node: &str,
    rule_name: &str,
    direction: NatDirection,
    original_ip: IpAddr,
    translated_ip: IpAddr,
    sessions: &FirewallSessionTable,
) {
    let new_port = if let Some(orig_rule_name) = rule_name.strip_prefix("reverse_nat:") {
        matches!(tuple.ip_protocol, 6 | 17)
            .then(|| {
                sessions.nat_entries().iter().find_map(|e| {
                    (e.node == node
                        && e.rule_name == orig_rule_name
                        && e.translated_ip == original_ip
                        && e.original_ip == translated_ip)
                        .then_some(e.original_port)
                })
            })
            .flatten()
    } else {
        sessions.nat_entries().iter().find_map(|e| {
            (e.node == node
                && e.rule_name == rule_name
                && e.forward_direction == direction
                && e.original_ip == original_ip
                && e.translated_ip == translated_ip)
                .then_some(e.translated_port)
        })
    };
    match direction {
        NatDirection::Source => {
            tuple.src_ip = translated_ip;
            if let Some(p) = new_port {
                tuple.src_port = p;
            }
        }
        NatDirection::Destination => {
            tuple.dst_ip = translated_ip;
            if let Some(p) = new_port {
                tuple.dst_port = p;
            }
        }
    }
}

type EnforcementPointKey = (
    String,
    String,
    Option<String>,
    Option<String>,
    PolicyFlowTuple,
);

fn collect_unique_enforcement_points(paths: &[PolicyTracePath]) -> Vec<PolicyPathHop> {
    let mut seen: BTreeSet<EnforcementPointKey> = BTreeSet::new();
    let mut out = Vec::new();
    for path in paths {
        for hop in &path.hops {
            if !hop.is_enforcement_point {
                continue;
            }
            let key = (
                hop.device.clone(),
                hop.vrf.clone(),
                hop.ingress_interface.clone(),
                hop.egress_interface.clone(),
                hop.pre_nat_flow,
            );
            if seen.insert(key) {
                out.push(hop.clone());
            }
        }
    }
    out
}

/// Computes the minimum-cardinality, lexicographically smallest hitting set of
/// enforcement-point devices that covers every forward path.
///
/// Returns an empty `Vec` if `forward_paths` is empty or if any forward path has
/// zero enforcement points (no complete cut exists).
fn compute_minimal_enforcement_cut_set(forward_paths: &[PolicyTracePath]) -> Vec<String> {
    if forward_paths.is_empty() {
        return Vec::new();
    }

    let mut path_sets: Vec<BTreeSet<String>> = Vec::with_capacity(forward_paths.len());
    for path in forward_paths {
        let devs = path.enforcement_devices();
        if devs.is_empty() {
            return Vec::new();
        }
        path_sets.push(devs);
    }

    // Remove duplicate and superset path sets to shrink the hitting-set instance.
    let reduced = reduce_hitting_sets(path_sets);

    // Collect sorted universe of candidate devices.
    let universe: Vec<String> = reduced
        .iter()
        .flat_map(|set| set.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let index_by_dev: BTreeMap<&str, usize> = universe
        .iter()
        .enumerate()
        .map(|(i, d)| (d.as_str(), i))
        .collect();

    let indexed_sets: Vec<Vec<usize>> = reduced
        .iter()
        .map(|set| {
            set.iter()
                .filter_map(|d| index_by_dev.get(d.as_str()).copied())
                .collect()
        })
        .collect();

    // Exact iterative-deepening search for small candidate universes (typical traceroutes).
    if universe.len() <= 24 {
        let mut chosen = Vec::new();
        for target_size in 1..=universe.len() {
            chosen.clear();
            if search_hitting_set(&indexed_sets, universe.len(), 0, target_size, &mut chosen) {
                return chosen.into_iter().map(|i| universe[i].clone()).collect();
            }
        }
    }

    // Deterministic greedy fallback for unusually large universes.
    greedy_hitting_set(&indexed_sets, &universe)
}

fn reduce_hitting_sets(mut sets: Vec<BTreeSet<String>>) -> Vec<BTreeSet<String>> {
    sets.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    sets.dedup();
    let mut minimal: Vec<BTreeSet<String>> = Vec::new();
    for set in sets {
        if !minimal.iter().any(|existing| existing.is_subset(&set)) {
            minimal.push(set);
        }
    }
    minimal
}

fn search_hitting_set(
    sets: &[Vec<usize>],
    universe_len: usize,
    start_idx: usize,
    remaining: usize,
    chosen: &mut Vec<usize>,
) -> bool {
    if remaining == 0 {
        return sets
            .iter()
            .all(|set| set.iter().any(|elem| chosen.contains(elem)));
    }
    if universe_len - start_idx < remaining {
        return false;
    }
    for idx in start_idx..=(universe_len - remaining) {
        chosen.push(idx);
        if search_hitting_set(sets, universe_len, idx + 1, remaining - 1, chosen) {
            return true;
        }
        chosen.pop();
    }
    false
}

fn greedy_hitting_set(sets: &[Vec<usize>], universe: &[String]) -> Vec<String> {
    let mut uncovered: Vec<bool> = vec![true; sets.len()];
    let mut chosen: BTreeSet<String> = BTreeSet::new();

    while uncovered.iter().any(|&u| u) {
        let mut best_elem: Option<usize> = None;
        let mut best_count = 0usize;
        for elem in 0..universe.len() {
            let count = sets
                .iter()
                .enumerate()
                .filter(|(i, s)| uncovered[*i] && s.contains(&elem))
                .count();
            if count > best_count {
                best_count = count;
                best_elem = Some(elem);
            }
        }
        let Some(elem) = best_elem else {
            break;
        };
        chosen.insert(universe[elem].clone());
        for (i, s) in sets.iter().enumerate() {
            if s.contains(&elem) {
                uncovered[i] = false;
            }
        }
    }

    chosen.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{ip_pfx, tcp_flow, v4_ip};
    use hier_config_ir::{NatKind, NatRule};
    use hier_config_symbolic::TcpFlags;

    #[test]
    fn minimal_cut_set_finds_single_choke_point_and_multi_fw_cut() {
        let tuple = PolicyFlowTuple {
            src_ip: v4_ip("192.0.2.10"),
            dst_ip: v4_ip("198.51.100.10"),
            ip_protocol: 6,
            src_port: 50000,
            dst_port: 443,
        };
        let make_hop = |dev: &str| PolicyPathHop {
            device: dev.to_string(),
            vrf: "default".to_string(),
            ingress_interface: None,
            egress_interface: None,
            ingress_zone: None,
            egress_zone: None,
            pre_nat_flow: tuple,
            post_nat_flow: tuple,
            matched_policy: Some("allow".to_string()),
            policy_action: Some(PolicyHopAction::Permit),
            nat_rules: Vec::new(),
            pbr_policy: None,
            pbr_sequence: None,
            pbr_action: None,
            pbr_failover: false,
            is_enforcement_point: true,
            is_stateful_firewall: true,
        };
        let make_path = |devs: &[&str]| PolicyTracePath {
            disposition: FlowDisposition::Accepted,
            initial_flow: tuple,
            final_flow: tuple,
            hops: devs.iter().map(|d| make_hop(d)).collect(),
        };

        assert_eq!(
            compute_minimal_enforcement_cut_set(&[
                make_path(&["fw-hub", "fw-a"]),
                make_path(&["fw-hub", "fw-b"]),
            ]),
            vec!["fw-hub".to_string()]
        );
        assert_eq!(
            compute_minimal_enforcement_cut_set(&[make_path(&["fw-a"]), make_path(&["fw-b"])]),
            vec!["fw-a".to_string(), "fw-b".to_string()]
        );
        let mut bypass = make_path(&["r-bypass"]);
        bypass.hops[0].is_enforcement_point = false;
        assert_eq!(
            compute_minimal_enforcement_cut_set(&[make_path(&["fw-a"]), bypass]).len(),
            0
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn zone_firewall_with_snat_records_zones_and_pre_post_nat_tuples() {
        let mut fw = crate::test_support::zone_firewall_base(false);
        fw.security_mut().nat_rules.push(NatRule {
            name: "snat-egress".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(ip_pfx("192.0.2.0/24")),
            translated_prefix: Some(ip_pfx("203.0.113.250/32")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("port2".to_string()),
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        });

        let dp = Dataplane::from_snapshot(&crate::test_support::wrap_fw_client_server(fw));

        let flow = tcp_flow(
            "192.0.2.10",
            "198.51.100.10",
            50_000,
            443,
            TcpFlags::from_bits(TcpFlags::SYN),
        );
        let report = PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
            .with_bidirectional(true)
            .with_max_hops(16)
            .execute(&dp);

        assert_eq!(report.forward_paths.len(), 1);
        assert_eq!(
            report.forward_paths[0].disposition,
            FlowDisposition::Accepted
        );
        assert!(!report.asymmetric_return_risk);
        assert_eq!(report.minimal_enforcement_cut_set, vec!["fw1".to_string()]);
        assert_eq!(report.epistemic_verdict, EpistemicVerdict::Proven);

        let fw_hop = report.forward_paths[0]
            .hops
            .iter()
            .find(|h| h.device == "fw1")
            .expect("fw1 hop present");
        assert!(fw_hop.is_enforcement_point);
        assert!(fw_hop.is_stateful_firewall);
        assert_eq!(fw_hop.ingress_zone.as_deref(), Some("trust"));
        assert_eq!(fw_hop.egress_zone.as_deref(), Some("untrust"));
        assert_eq!(fw_hop.pre_nat_flow.src_ip, v4_ip("192.0.2.10"));
        assert_eq!(fw_hop.post_nat_flow.src_ip, v4_ip("203.0.113.250"));
        assert_eq!(fw_hop.matched_policy.as_deref(), Some("allow-https"));
        assert_eq!(fw_hop.policy_action, Some(PolicyHopAction::Permit));
        assert!(fw_hop.nat_applied());

        let srv_hop = report.forward_paths[0]
            .hops
            .iter()
            .find(|h| h.device == "server")
            .expect("server hop present");
        assert_eq!(srv_hop.pre_nat_flow.src_ip, v4_ip("203.0.113.250"));

        let table = report.to_answer_table();
        assert_eq!(table.question(), "policy_path");
        assert!(!table.is_empty());
    }

    #[test]
    fn builder_mutators_override_start_location_and_flow() {
        let syn = TcpFlags::from_bits(TcpFlags::SYN);
        let initial = tcp_flow("192.0.2.10", "198.51.100.10", 12_345, 80, syn);
        let updated = tcp_flow("192.0.2.20", "198.51.100.20", 54_321, 443, syn);
        let q = PolicyPathQuestion::new(StartLocation::node_vrf("r1", "default"), initial)
            .with_start_location(StartLocation::interface("r2", "eth0"))
            .with_flow(updated)
            .with_bidirectional(true)
            .with_max_hops(12)
            .with_ignore_filters(true);

        assert_eq!(q.start_location, StartLocation::interface("r2", "eth0"));
        assert_eq!(q.flow, updated);
        assert!(q.bidirectional);
        assert_eq!(q.max_hops, Some(12));
        assert!(q.ignore_filters);
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn synced_ha_firewall_pair_does_not_flag_asymmetric_return_risk() {
        use hier_config_ir::{
            AclAction, FirewallSessionConfig, IpPrefix, IpProtocol, Ipv4Prefix, NeutralConfig,
            NeutralDeviceConfig, NeutralInterface, PortRange, ResidualConfig, SecurityConfig,
            SecurityZone, StaticRoute, StaticRouteNextHop, VendorExtension, ZonePolicyRule,
        };
        use hier_config_topology::NetworkSnapshot;
        use std::sync::Arc;

        let make_fw = |trust_ip: &str, untrust_ip: &str, ha_group: Option<&str>| {
            let mut cfg = NeutralConfig::new();
            cfg.interfaces.insert(
                "port1".to_string(),
                NeutralInterface::new("port1")
                    .with_ipv4_address(trust_ip.parse::<Ipv4Prefix>().expect("v4")),
            );
            cfg.interfaces.insert(
                "port2".to_string(),
                NeutralInterface::new("port2")
                    .with_ipv4_address(untrust_ip.parse::<Ipv4Prefix>().expect("v4")),
            );
            let mut sec = SecurityConfig {
                firewall_sessions: FirewallSessionConfig {
                    enabled: true,
                    match_return_flows: true,
                    ..FirewallSessionConfig::default()
                },
                ..SecurityConfig::default()
            };
            let mut trust = SecurityZone::new("trust");
            trust.interfaces.insert("port1".to_string());
            let mut untrust = SecurityZone::new("untrust");
            untrust.interfaces.insert("port2".to_string());
            sec.security_zones.insert("trust".to_string(), trust);
            sec.security_zones.insert("untrust".to_string(), untrust);
            let mut rule = ZonePolicyRule::new("allow-https", AclAction::Permit);
            rule.src_zones.insert("trust".to_string());
            rule.dst_zones.insert("untrust".to_string());
            rule.extras_mut().ip_protocols.push(IpProtocol::Tcp);
            rule.extras_mut().dst_ports.push(PortRange::single(443));
            rule.stateful = true;
            sec.zone_policies.push(Arc::new(rule));
            cfg.security = Some(Arc::new(sec));

            let mut dev = NeutralDeviceConfig::new(cfg, ResidualConfig::default());
            if let Some(group) = ha_group {
                let mut ext =
                    VendorExtension::for_platform(hier_config_core::Platform::FortinetFortios);
                ext.data_mut()
                    .extra_attributes
                    .insert("ha_group".to_string(), group.to_string());
                dev.vendor_ext = Some(Arc::new(ext));
            }
            dev
        };

        let make_endpoint =
            |if1: &str, ip1: &str, if2: &str, ip2: &str, route_pfx: &str, nh: &str| {
                let mut cfg = NeutralConfig::new();
                cfg.interfaces.insert(
                    if1.to_string(),
                    NeutralInterface::new(if1)
                        .with_ipv4_address(ip1.parse::<Ipv4Prefix>().expect("v4")),
                );
                cfg.interfaces.insert(
                    if2.to_string(),
                    NeutralInterface::new(if2)
                        .with_ipv4_address(ip2.parse::<Ipv4Prefix>().expect("v4")),
                );
                cfg.routing_mut().static_routes.push(StaticRoute {
                    vrf: "default".to_string(),
                    prefix: route_pfx.parse::<IpPrefix>().expect("pfx"),
                    next_hop: StaticRouteNextHop::Ip {
                        address: nh.parse().expect("ip"),
                    },
                    admin_distance: Some(1),
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
                NeutralDeviceConfig::new(cfg, ResidualConfig::default())
            };

        // Forward: client -> fw1 -> server; Return: server -> fw2 -> client.
        let build_snap = |ha_group: Option<&str>| {
            NetworkSnapshot::new()
                .with_device(
                    "client",
                    make_endpoint(
                        "eth0",
                        "10.1.0.10/24",
                        "eth1",
                        "10.3.0.10/24",
                        "10.2.0.0/24",
                        "10.1.0.1",
                    ),
                )
                .with_device("fw1", make_fw("10.1.0.1/24", "10.2.0.1/24", ha_group))
                .with_device("fw2", make_fw("10.3.0.1/24", "10.4.0.1/24", ha_group))
                .with_device(
                    "server",
                    make_endpoint(
                        "eth0",
                        "10.2.0.20/24",
                        "eth1",
                        "10.4.0.20/24",
                        "10.1.0.0/24",
                        "10.4.0.1",
                    ),
                )
        };

        let flow = tcp_flow(
            "10.1.0.10",
            "10.2.0.20",
            50_000,
            443,
            TcpFlags::from_bits(TcpFlags::SYN),
        );

        let synced_dp = Dataplane::from_snapshot(&build_snap(Some("ha-cluster-1")));
        let synced_report =
            PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
                .with_bidirectional(true)
                .execute(&synced_dp);
        assert!(
            !synced_report.asymmetric_return_risk,
            "synced HA pair must not flag asymmetric_return_risk"
        );
        assert!(synced_report.bypassed_stateful_firewalls.is_empty());

        let unsynced_dp = Dataplane::from_snapshot(&build_snap(None));
        let unsynced_report =
            PolicyPathQuestion::new(StartLocation::node_vrf("client", "default"), flow)
                .with_bidirectional(true)
                .execute(&unsynced_dp);
        assert!(
            unsynced_report.asymmetric_return_risk,
            "unsynced asymmetric firewall pair must flag asymmetric_return_risk"
        );
        assert_eq!(
            unsynced_report.bypassed_stateful_firewalls,
            vec!["fw1".to_string()]
        );
    }
}
