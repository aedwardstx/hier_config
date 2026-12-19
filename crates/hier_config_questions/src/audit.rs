//! Declarative Network Audit & Assertion DSL over [`NetworkSnapshot`] and [`Dataplane`].
//!
//! Provides high-level intent assertions that resolve CIDR prefixes, devices, VRFs,
//! and interfaces directly against a [`NetworkSnapshot`], verify all-packets
//! reachability/isolation/multipath consistency via [`SymbolicReachabilityEngine`],
//! validate BGP/OSPF/IS-IS/L3 adjacencies, detect forwarding loops, shadowed ACL lines,
//! undefined references, and differential connectivity regressions across candidate
//! configuration changes.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use hier_config_dataplane::{
    BddArena, BddId, BddLimitError, DEFAULT_MAX_BDD_NODES, Dataplane, Flow, FlowDisposition,
    HeaderSpace, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    MAX_TRACEROUTE_HOPS, StartLocation, SymbolicReachabilityEngine, Trace, TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, IsisLevel, PrefixError, SwitchportMode};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize, Serializer};

use crate::answer::AnswerValue;
use crate::isis::{IsisEdgesQuestion, IsisSessionCompatibilityQuestion, IsisSessionStatus};
use crate::questions::{
    FilterLineReachabilityQuestion, HeaderConstraint, QuestionError, UndefinedReferencesQuestion,
    disposition_name,
};
use crate::routing_sessions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatus, OspfSessionCompatibilityQuestion,
    OspfSessionStatus,
};
use crate::unknowns::{EpistemicVerdict, UnknownsLedger};

const SUCCESS_DISPOSITIONS: [FlowDisposition; 3] = [
    FlowDisposition::Accepted,
    FlowDisposition::DeliveredToSubnet,
    FlowDisposition::ExitsNetwork,
];

const FAILURE_DISPOSITIONS: [FlowDisposition; 7] = [
    FlowDisposition::DeniedIn,
    FlowDisposition::DeniedOut,
    FlowDisposition::NoRoute,
    FlowDisposition::NullRouted,
    FlowDisposition::NeighborUnreachable,
    FlowDisposition::Loop,
    FlowDisposition::InsufficientInfo,
];

/// Flexible target selector for network audit assertions.
///
/// Automatically resolves CIDR prefixes, devices, VRFs, and interfaces against
/// a [`NetworkSnapshot`] into concrete [`StartLocation`]s and IP prefix constraints.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum EndpointSelector {
    /// Any device/host interface or subnet matching this CIDR prefix (e.g. `192.0.2.0/24`).
    Network(IpPrefix),
    /// Device or host by name (all active VRFs/interfaces).
    Device(String),
    /// Specific device or host VRF (`(node, vrf)`).
    DeviceVrf(String, String),
    /// Specific device or host interface (`(node, interface)`).
    Interface(String, String),
}

impl EndpointSelector {
    /// Creates an [`EndpointSelector::Network`] from an [`IpPrefix`].
    pub const fn network(prefix: IpPrefix) -> Self {
        Self::Network(prefix)
    }

    /// Parses a CIDR string (e.g. `"192.0.2.0/24"`) into an [`EndpointSelector::Network`].
    ///
    /// # Errors
    /// Returns [`PrefixError`] if `cidr` is not a valid IPv4 or IPv6 CIDR prefix.
    pub fn parse_network(cidr: &str) -> Result<Self, PrefixError> {
        cidr.parse::<IpPrefix>().map(Self::Network)
    }

    /// Creates an [`EndpointSelector::Device`] targeting `name`.
    pub fn device(name: impl Into<String>) -> Self {
        Self::Device(name.into())
    }

    /// Creates an [`EndpointSelector::DeviceVrf`] targeting `(node, vrf)`.
    pub fn device_vrf(node: impl Into<String>, vrf: impl Into<String>) -> Self {
        Self::DeviceVrf(node.into(), vrf.into())
    }

    /// Creates an [`EndpointSelector::Interface`] targeting `(node, interface)`.
    pub fn interface(node: impl Into<String>, interface: impl Into<String>) -> Self {
        Self::Interface(node.into(), interface.into())
    }

    /// Resolves this selector into originating [`StartLocation`]s in `snapshot`.
    pub fn resolve_start_locations(&self, snapshot: &NetworkSnapshot) -> Vec<StartLocation> {
        let mut locs = BTreeSet::new();
        match self {
            Self::Network(prefix) => resolve_network_starts(snapshot, *prefix, &mut locs),
            Self::Device(name) => resolve_device_starts(snapshot, name, &mut locs),
            Self::DeviceVrf(node, vrf) => {
                if snapshot.device(node).is_some() || snapshot.host(node).is_some() {
                    locs.insert(StartLocation::node_vrf(node.clone(), vrf.clone()));
                }
            }
            Self::Interface(node, iface) => {
                if let Some(dev) = snapshot.device(node)
                    && let Some(cfg) = dev.neutral.interfaces.get(iface)
                    && cfg.enabled
                {
                    locs.insert(StartLocation::interface(node.clone(), iface.clone()));
                } else if let Some(host) = snapshot.host(node)
                    && host.enabled
                    && host.interface == *iface
                {
                    locs.insert(StartLocation::node_vrf(node.clone(), host.effective_vrf()));
                }
            }
        }
        locs.into_iter().collect()
    }

    /// Resolves this selector into source IP prefix constraints for BDD compilation.
    ///
    /// Only [`EndpointSelector::Network`] restricts `src_ip`; device/VRF/interface
    /// selectors leave `src_ip` unconstrained unless restricted by [`HeaderConstraint`].
    pub fn resolve_src_prefixes(&self) -> Vec<HsIpPrefix> {
        match self {
            Self::Network(prefix) => to_hs_prefix(*prefix).into_iter().collect(),
            Self::Device(_) | Self::DeviceVrf(_, _) | Self::Interface(_, _) => Vec::new(),
        }
    }

    /// Resolves this selector into destination IP prefix constraints in `snapshot`.
    pub fn resolve_dst_prefixes(&self, snapshot: &NetworkSnapshot) -> Vec<HsIpPrefix> {
        let mut prefixes = BTreeSet::new();
        match self {
            Self::Network(prefix) => {
                if let Some(hs) = to_hs_prefix(*prefix) {
                    prefixes.insert(hs);
                }
            }
            Self::Device(name) => collect_device_or_host_ips(snapshot, name, None, &mut prefixes),
            Self::DeviceVrf(node, vrf) => {
                collect_device_or_host_ips(snapshot, node, Some(vrf.as_str()), &mut prefixes);
            }
            Self::Interface(node, iface) => {
                collect_interface_ips(snapshot, node, iface, &mut prefixes);
            }
        }
        prefixes.into_iter().collect()
    }
}

impl fmt::Display for EndpointSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(prefix) => write!(f, "{prefix}"),
            Self::Device(name) => f.write_str(name),
            Self::DeviceVrf(node, vrf) => write!(f, "{node}[vrf={vrf}]"),
            Self::Interface(node, iface) => write!(f, "{node}[{iface}]"),
        }
    }
}

/// Protocol identifier for [`NetworkAssertion::NoProtocolAdjacency`].
///
/// Marked `#[non_exhaustive]` to allow seamless addition of protocols such as IS-IS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdjacencyProtocol {
    /// BGP peering session compatibility.
    Bgp,
    /// OSPF interface adjacency compatibility.
    Ospf,
    /// IS-IS L1/L2 interface adjacency compatibility.
    Isis,
    /// Synthesized Layer 3 IPv4/IPv6 adjacency.
    L3,
}

impl fmt::Display for AdjacencyProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bgp => f.write_str("bgp"),
            Self::Ospf => f.write_str("ospf"),
            Self::Isis => f.write_str("isis"),
            Self::L3 => f.write_str("l3"),
        }
    }
}

/// First-class declarative network intent assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetworkAssertion {
    /// Asserts that `src` has connectivity to `dst` under optional `headers`.
    ///
    /// When `require_all_headers` is `false`, passes if at least one matching packet
    /// succeeds. When `true`, passes only if every matching packet succeeds across
    /// all resolved start locations and ECMP paths.
    NetworkCanReach {
        /// Source endpoint selector.
        src: EndpointSelector,
        /// Destination endpoint selector.
        dst: EndpointSelector,
        /// Optional packet header constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HeaderConstraint>,
        /// Require every header in the constrained space to succeed.
        #[serde(default)]
        require_all_headers: bool,
    },
    /// Asserts that `src` has zero connectivity to `dst` under optional `headers`.
    ///
    /// Fails with a concrete violating counterexample [`Flow`] and [`Trace`] if any
    /// packet can reach `dst`.
    NetworkCannotReach {
        /// Source endpoint selector.
        src: EndpointSelector,
        /// Destination endpoint selector.
        dst: EndpointSelector,
        /// Optional packet header constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HeaderConstraint>,
    },
    /// Asserts that `device_a` and `device_b` have a compatible (`UNIQUE_MATCH`)
    /// BGP session, optionally verifying their `(as_a, as_b)` autonomous system pair.
    BgpAdjacency {
        /// First BGP speaker device name.
        device_a: String,
        /// Second BGP speaker device name.
        device_b: String,
        /// Optional expected `(as_of_device_a, as_of_device_b)` pair.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_as_pair: Option<(u32, u32)>,
    },
    /// Asserts that `device_a` and `device_b` have a compatible (`UNIQUE_MATCH`)
    /// OSPF adjacency, optionally verifying the shared OSPF area.
    OspfAdjacency {
        /// First OSPF router device name.
        device_a: String,
        /// Second OSPF router device name.
        device_b: String,
        /// Optional expected OSPF area ID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_area: Option<u32>,
    },
    /// Asserts that `device_a` and `device_b` have an established IS-IS adjacency,
    /// optionally verifying the negotiated [`IsisLevel`].
    IsisAdjacency {
        /// First IS-IS router device name.
        device_a: String,
        /// Second IS-IS router device name.
        device_b: String,
        /// Optional expected IS-IS adjacency level (`Level1`, `Level2`, or `Level1_2`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_level: Option<IsisLevel>,
    },
    /// Asserts that `device_a` and `device_b` share at least one synthesized Layer 3 edge.
    L3Adjacency {
        /// First device or host name.
        device_a: String,
        /// Second device or host name.
        device_b: String,
    },
    /// Asserts that no compatible adjacency exists between `device_a` and `device_b`
    /// for `protocol`.
    NoProtocolAdjacency {
        /// Protocol layer to verify absence on.
        protocol: AdjacencyProtocol,
        /// First device or host name.
        device_a: String,
        /// Second device or host name.
        device_b: String,
    },
    /// Asserts that zero reachable paths across the network end in [`FlowDisposition::Loop`].
    NoForwardingLoops,
    /// Asserts that all ECMP trace branches from `src` to `dst` agree on success/failure.
    MultipathConsistency {
        /// Source endpoint selector.
        src: EndpointSelector,
        /// Destination endpoint selector.
        dst: EndpointSelector,
        /// Optional packet header constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HeaderConstraint>,
    },
    /// Asserts that zero shadowed or unreachable ACL lines exist (wraps [`FilterLineReachabilityQuestion`]).
    NoShadowedAcls,
    /// Asserts that zero undefined structure references exist (wraps [`UndefinedReferencesQuestion`]).
    ZeroUndefinedReferences,
    /// Differential audit asserting that none of `protected_flows` lose reachability
    /// between a reference dataplane and a candidate dataplane.
    NoConnectivityRegression {
        /// Protected `(src, dst, headers)` tuples that must not lose reachability.
        protected_flows: Vec<(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)>,
    },
}

/// Named assertion entry stored inside a [`NetworkAuditSuite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NamedAssertion {
    name: String,
    #[serde(flatten)]
    assertion: NetworkAssertion,
}

/// Single assertion evaluation outcome inside an [`AuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditFinding {
    /// Human-readable assertion name.
    pub name: String,
    /// `true` if the assertion passed.
    pub passed: bool,
    /// Concise diagnostic explanation of the outcome.
    pub summary: String,
    /// Optional concrete packet witness (reachability proof or counterexample).
    #[serde(
        serialize_with = "serialize_opt_flow",
        skip_serializing_if = "Option::is_none"
    )]
    pub witness_flow: Option<Flow>,
    /// Optional concrete hop-by-hop trace for `witness_flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_trace: Option<Trace>,
    /// Path-scoped or assertion-scoped epistemic confidence verdict.
    pub epistemic_verdict: EpistemicVerdict,
}

impl AuditFinding {
    fn pass(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed: true,
            summary: summary.into(),
            witness_flow: None,
            witness_trace: None,
            epistemic_verdict: EpistemicVerdict::Proven,
        }
    }

    fn pass_with_witness(
        name: impl Into<String>,
        summary: impl Into<String>,
        flow: Option<Flow>,
        trace: Option<Trace>,
    ) -> Self {
        Self {
            name: name.into(),
            passed: true,
            summary: summary.into(),
            witness_flow: flow,
            witness_trace: trace,
            epistemic_verdict: EpistemicVerdict::Proven,
        }
    }

    fn fail(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed: false,
            summary: summary.into(),
            witness_flow: None,
            witness_trace: None,
            epistemic_verdict: EpistemicVerdict::Proven,
        }
    }

    fn fail_with_witness(
        name: impl Into<String>,
        summary: impl Into<String>,
        flow: Option<Flow>,
        trace: Option<Trace>,
    ) -> Self {
        Self {
            name: name.into(),
            passed: false,
            summary: summary.into(),
            witness_flow: flow,
            witness_trace: trace,
            epistemic_verdict: EpistemicVerdict::Proven,
        }
    }

    const fn with_epistemic_verdict(mut self, verdict: EpistemicVerdict) -> Self {
        self.epistemic_verdict = verdict;
        self
    }

    /// Serializes this finding to pretty-printed JSON.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

impl fmt::Display for AuditFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.passed { "PASS" } else { "FAIL" };
        write!(f, "[{status}] {}: {}", self.name, self.summary)?;
        if let Some(flow) = self.witness_flow {
            write!(
                f,
                " (witness: {}:{} -> {}:{} proto={})",
                flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.ip_protocol
            )?;
        }
        Ok(())
    }
}

/// Deterministic summary report returned by [`NetworkAuditSuite::evaluate`] and
/// [`NetworkAuditSuite::evaluate_differential`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    /// Count of passing assertions.
    pub passed_count: usize,
    /// Count of failing assertions.
    pub failed_count: usize,
    /// Worst-case epistemic confidence verdict across all findings in this report.
    pub epistemic_verdict: EpistemicVerdict,
    /// Ordered per-assertion findings.
    pub findings: Vec<AuditFinding>,
}

impl AuditReport {
    fn from_findings(findings: Vec<AuditFinding>) -> Self {
        let passed_count = findings.iter().filter(|f| f.passed).count();
        let failed_count = findings.len() - passed_count;
        let epistemic_verdict = findings
            .iter()
            .map(|f| f.epistemic_verdict)
            .max()
            .unwrap_or(EpistemicVerdict::Proven);
        Self {
            passed_count,
            failed_count,
            epistemic_verdict,
            findings,
        }
    }

    /// Returns `true` if every assertion in the suite passed.
    pub const fn all_passed(&self) -> bool {
        self.failed_count == 0
    }

    /// Looks up a finding by assertion name.
    pub fn finding(&self, name: &str) -> Option<&AuditFinding> {
        self.findings.iter().find(|f| f.name == name)
    }

    /// Serializes this report to pretty-printed JSON.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

impl fmt::Display for AuditReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Audit Report: {} passed, {} failed ({} total)",
            self.passed_count,
            self.failed_count,
            self.findings.len()
        )?;
        for finding in &self.findings {
            writeln!(f, "  {finding}")?;
        }
        Ok(())
    }
}

/// Composable suite of declarative [`NetworkAssertion`]s evaluated deterministically
/// against a [`NetworkSnapshot`] and [`Dataplane`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkAuditSuite {
    assertions: Vec<NamedAssertion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_hops: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bdd_nodes: Option<usize>,
}

impl NetworkAuditSuite {
    /// Creates an empty [`NetworkAuditSuite`].
    pub const fn new() -> Self {
        Self {
            assertions: Vec::new(),
            max_hops: None,
            max_bdd_nodes: None,
        }
    }

    /// Deserializes a [`NetworkAuditSuite`] from a JSON policy document.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if `json` is malformed or contains invalid
    /// CIDR prefixes, port ranges, or assertion variants.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serializes this [`NetworkAuditSuite`] to pretty-printed JSON.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Overrides the maximum hop count used for symbolic and concrete traces.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget per assertion.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    pub(crate) fn assertion_refs(&self) -> impl Iterator<Item = &NetworkAssertion> {
        self.assertions.iter().map(|named| &named.assertion)
    }

    /// Appends a named [`NetworkAssertion`] to this suite.
    #[must_use]
    pub fn with_assertion(mut self, name: impl Into<String>, assertion: NetworkAssertion) -> Self {
        self.assertions.push(NamedAssertion {
            name: name.into(),
            assertion,
        });
        self
    }

    /// Returns the number of assertions configured in this suite.
    pub const fn len(&self) -> usize {
        self.assertions.len()
    }

    /// Returns `true` if this suite contains no assertions.
    pub const fn is_empty(&self) -> bool {
        self.assertions.is_empty()
    }

    /// Asserts that `src` can reach `dst` under optional `headers`.
    #[must_use]
    pub fn assert_network_can_reach(
        self,
        name: impl Into<String>,
        src: EndpointSelector,
        dst: EndpointSelector,
        headers: Option<HeaderConstraint>,
        require_all_headers: bool,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NetworkCanReach {
                src,
                dst,
                headers,
                require_all_headers,
            },
        )
    }

    /// Asserts that `src` cannot reach `dst` under optional `headers`.
    #[must_use]
    pub fn assert_network_cannot_reach(
        self,
        name: impl Into<String>,
        src: EndpointSelector,
        dst: EndpointSelector,
        headers: Option<HeaderConstraint>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NetworkCannotReach { src, dst, headers },
        )
    }

    /// Asserts that `device_a` and `device_b` have a compatible BGP session.
    #[must_use]
    pub fn assert_bgp_adjacency(
        self,
        name: impl Into<String>,
        device_a: impl Into<String>,
        device_b: impl Into<String>,
        expected_as_pair: Option<(u32, u32)>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::BgpAdjacency {
                device_a: device_a.into(),
                device_b: device_b.into(),
                expected_as_pair,
            },
        )
    }

    /// Asserts that `device_a` and `device_b` have a compatible OSPF adjacency.
    #[must_use]
    pub fn assert_ospf_adjacency(
        self,
        name: impl Into<String>,
        device_a: impl Into<String>,
        device_b: impl Into<String>,
        expected_area: Option<u32>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::OspfAdjacency {
                device_a: device_a.into(),
                device_b: device_b.into(),
                expected_area,
            },
        )
    }

    /// Asserts that `device_a` and `device_b` have an established IS-IS adjacency.
    #[must_use]
    pub fn assert_isis_adjacency(
        self,
        name: impl Into<String>,
        device_a: impl Into<String>,
        device_b: impl Into<String>,
        expected_level: Option<IsisLevel>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::IsisAdjacency {
                device_a: device_a.into(),
                device_b: device_b.into(),
                expected_level,
            },
        )
    }

    /// Asserts that `device_a` and `device_b` share a Layer 3 adjacency.
    #[must_use]
    pub fn assert_l3_adjacency(
        self,
        name: impl Into<String>,
        device_a: impl Into<String>,
        device_b: impl Into<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::L3Adjacency {
                device_a: device_a.into(),
                device_b: device_b.into(),
            },
        )
    }

    /// Asserts that `device_a` and `device_b` have no compatible adjacency on `protocol`.
    #[must_use]
    pub fn assert_no_protocol_adjacency(
        self,
        name: impl Into<String>,
        protocol: AdjacencyProtocol,
        device_a: impl Into<String>,
        device_b: impl Into<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NoProtocolAdjacency {
                protocol,
                device_a: device_a.into(),
                device_b: device_b.into(),
            },
        )
    }

    /// Asserts that zero forwarding loops exist across the network.
    #[must_use]
    pub fn assert_no_forwarding_loops(self, name: impl Into<String>) -> Self {
        self.with_assertion(name, NetworkAssertion::NoForwardingLoops)
    }

    /// Asserts that all ECMP paths between `src` and `dst` agree on success/failure.
    #[must_use]
    pub fn assert_multipath_consistency(
        self,
        name: impl Into<String>,
        src: EndpointSelector,
        dst: EndpointSelector,
        headers: Option<HeaderConstraint>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::MultipathConsistency { src, dst, headers },
        )
    }

    /// Asserts that zero shadowed or unreachable ACL lines exist.
    #[must_use]
    pub fn assert_no_shadowed_acls(self, name: impl Into<String>) -> Self {
        self.with_assertion(name, NetworkAssertion::NoShadowedAcls)
    }

    /// Asserts that zero undefined structure references exist.
    #[must_use]
    pub fn assert_zero_undefined_references(self, name: impl Into<String>) -> Self {
        self.with_assertion(name, NetworkAssertion::ZeroUndefinedReferences)
    }

    /// Asserts that none of `protected_flows` lose reachability in a differential audit.
    #[must_use]
    pub fn assert_no_connectivity_regression(
        self,
        name: impl Into<String>,
        protected_flows: Vec<(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NoConnectivityRegression { protected_flows },
        )
    }

    /// Evaluates every assertion in this suite against `snapshot` and `dataplane`.
    pub fn evaluate(&self, snapshot: &NetworkSnapshot, dataplane: &Dataplane) -> AuditReport {
        let findings = self
            .assertions
            .iter()
            .map(|entry| self.evaluate_single(&entry.name, &entry.assertion, snapshot, dataplane))
            .collect();
        AuditReport::from_findings(findings)
    }

    /// Evaluates this suite differentially against `reference_dp` and `candidate_dp`.
    ///
    /// [`NetworkAssertion::NoConnectivityRegression`] checks that protected flows do not
    /// lose reachability from `reference_dp` to `candidate_dp`. All other assertions
    /// are evaluated against `candidate_dp`.
    pub fn evaluate_differential(
        &self,
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
    ) -> AuditReport {
        let cand_snap = candidate_dp.snapshot();
        let findings = self
            .assertions
            .iter()
            .map(|entry| match &entry.assertion {
                NetworkAssertion::NoConnectivityRegression { protected_flows } => self
                    .eval_no_regression(&entry.name, protected_flows, reference_dp, candidate_dp),
                other => self.evaluate_single(&entry.name, other, cand_snap, candidate_dp),
            })
            .collect();
        AuditReport::from_findings(findings)
    }

    fn effective_max_hops(&self) -> usize {
        self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS)
    }

    fn effective_max_bdd_nodes(&self) -> usize {
        self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES)
    }

    fn evaluate_single(
        &self,
        name: &str,
        assertion: &NetworkAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        match assertion {
            NetworkAssertion::NetworkCanReach {
                src,
                dst,
                headers,
                require_all_headers,
            } => self.eval_can_reach(
                name,
                src,
                dst,
                headers.as_ref(),
                *require_all_headers,
                snapshot,
                dataplane,
            ),
            NetworkAssertion::NetworkCannotReach { src, dst, headers } => {
                self.eval_cannot_reach(name, src, dst, headers.as_ref(), snapshot, dataplane)
            }
            NetworkAssertion::BgpAdjacency {
                device_a,
                device_b,
                expected_as_pair,
            } => eval_bgp_adjacency(name, device_a, device_b, *expected_as_pair, dataplane)
                .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
            NetworkAssertion::OspfAdjacency {
                device_a,
                device_b,
                expected_area,
            } => eval_ospf_adjacency(name, device_a, device_b, *expected_area, dataplane)
                .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
            NetworkAssertion::IsisAdjacency {
                device_a,
                device_b,
                expected_level,
            } => eval_isis_adjacency(name, device_a, device_b, *expected_level, dataplane)
                .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
            NetworkAssertion::L3Adjacency { device_a, device_b } => {
                eval_l3_adjacency(name, device_a, device_b, dataplane)
                    .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b))
            }
            NetworkAssertion::NoProtocolAdjacency {
                protocol,
                device_a,
                device_b,
            } => eval_no_protocol_adjacency(name, *protocol, device_a, device_b, dataplane)
                .with_epistemic_verdict(verdict_for_pair(snapshot, device_a, device_b)),
            NetworkAssertion::NoForwardingLoops => {
                let finding = self.eval_no_forwarding_loops(name, snapshot, dataplane);
                let verdict = finding.witness_trace.as_ref().map_or_else(
                    || UnknownsLedger::for_snapshot(snapshot).verdict,
                    |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
                );
                finding.with_epistemic_verdict(verdict)
            }
            NetworkAssertion::MultipathConsistency { src, dst, headers } => self
                .eval_multipath_consistency(name, src, dst, headers.as_ref(), snapshot, dataplane),
            NetworkAssertion::NoShadowedAcls => self
                .eval_no_shadowed_acls(name, snapshot)
                .with_epistemic_verdict(UnknownsLedger::for_snapshot(snapshot).verdict),
            NetworkAssertion::ZeroUndefinedReferences => {
                eval_zero_undefined_references(name, snapshot)
                    .with_epistemic_verdict(UnknownsLedger::for_snapshot(snapshot).verdict)
            }
            NetworkAssertion::NoConnectivityRegression { protected_flows } => {
                self.eval_no_regression(name, protected_flows, dataplane, dataplane)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_can_reach(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        require_all_headers: bool,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        let starts = src.resolve_start_locations(snapshot);
        if starts.is_empty() {
            return AuditFinding::fail(
                name,
                format!("source selector '{src}' resolved to 0 locations in snapshot"),
            );
        }
        let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
        if dst_prefixes.is_empty() {
            return AuditFinding::fail(
                name,
                format!("destination selector '{dst}' resolved to 0 IP prefixes in snapshot"),
            );
        }

        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let query_bdd = match build_query_bdd(
            &mut arena,
            headers,
            &src.resolve_src_prefixes(),
            &dst_prefixes,
        ) {
            Ok(bdd) => bdd,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }

        let max_hops = self.effective_max_hops();
        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

        let finding = if require_all_headers {
            eval_can_reach_all_headers(
                name,
                src,
                dst,
                &starts,
                query_bdd,
                &mut arena,
                sym_engine,
                trace_engine,
            )
        } else {
            eval_can_reach_any_header(
                name,
                src,
                dst,
                &starts,
                query_bdd,
                &mut arena,
                sym_engine,
                trace_engine,
            )
        };
        attach_trace_or_starts_verdict(snapshot, finding, &starts)
    }

    fn eval_cannot_reach(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        let starts = src.resolve_start_locations(snapshot);
        if starts.is_empty() {
            return AuditFinding::fail(
                name,
                format!("source selector '{src}' resolved to 0 locations in snapshot"),
            );
        }
        let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
        if dst_prefixes.is_empty() {
            return AuditFinding::fail(
                name,
                format!("destination selector '{dst}' resolved to 0 IP prefixes in snapshot"),
            );
        }

        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let query_bdd = match build_query_bdd(
            &mut arena,
            headers,
            &src.resolve_src_prefixes(),
            &dst_prefixes,
        ) {
            Ok(bdd) => bdd,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        if query_bdd.is_false() {
            return AuditFinding::pass(
                name,
                format!("header space from '{src}' to '{dst}' is empty (0 reachable packets)"),
            );
        }

        let max_hops = self.effective_max_hops();
        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

        let mut sample_traces = Vec::new();
        for start in &starts {
            let res = match sym_engine.reachability(&mut arena, start, query_bdd) {
                Ok(r) => r,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            let leaked_bdd = match res.union_for(&mut arena, &SUCCESS_DISPOSITIONS) {
                Ok(b) => b,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            if !leaked_bdd.is_false() {
                let witness = HeaderSpace::sat_flow(&arena, leaked_bdd);
                let trace = witness.and_then(|flow| {
                    trace_engine
                        .trace(start, flow)
                        .into_iter()
                        .find(|t| t.disposition.is_successful())
                });
                let disp = trace
                    .as_ref()
                    .map_or("reachable", |t| disposition_name(t.disposition));
                let finding = AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "isolation violated: traffic from '{}' ({src}) reached '{dst}' with disposition '{disp}'",
                        format_start(start)
                    ),
                    witness,
                    trace,
                );
                return attach_trace_or_starts_verdict(snapshot, finding, &starts);
            }
            if let Some(sample_flow) = HeaderSpace::sat_flow(&arena, query_bdd) {
                sample_traces.extend(trace_engine.trace(start, sample_flow));
            }
        }

        let verdict = verdict_for_traces_or_starts(snapshot, &sample_traces, &starts);
        AuditFinding::pass(
            name,
            format!(
                "no packets from '{src}' can reach '{dst}' across {} start location(s)",
                starts.len()
            ),
        )
        .with_epistemic_verdict(verdict)
    }

    fn eval_no_forwarding_loops(
        &self,
        name: &str,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        let starts = all_vrf_start_locations(snapshot, dataplane);
        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let max_hops = self.effective_max_hops();
        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

        for start in &starts {
            let res = match sym_engine.reachability(&mut arena, start, BddId::TRUE) {
                Ok(r) => r,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            let loop_bdd = res.bdd_for(FlowDisposition::Loop);
            if !loop_bdd.is_false() {
                let witness = HeaderSpace::sat_flow(&arena, loop_bdd);
                let trace = witness.and_then(|flow| {
                    trace_engine
                        .trace(start, flow)
                        .into_iter()
                        .find(|t| t.disposition == FlowDisposition::Loop)
                });
                return AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "forwarding loop detected starting from '{}'",
                        format_start(start)
                    ),
                    witness,
                    trace,
                );
            }
        }

        AuditFinding::pass(
            name,
            format!(
                "0 forwarding loops detected across {} start location(s)",
                starts.len()
            ),
        )
    }

    fn eval_multipath_consistency(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        let starts = src.resolve_start_locations(snapshot);
        if starts.is_empty() {
            return AuditFinding::fail(
                name,
                format!("source selector '{src}' resolved to 0 locations in snapshot"),
            );
        }
        let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
        if dst_prefixes.is_empty() {
            return AuditFinding::fail(
                name,
                format!("destination selector '{dst}' resolved to 0 IP prefixes in snapshot"),
            );
        }

        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let query_bdd = match build_query_bdd(
            &mut arena,
            headers,
            &src.resolve_src_prefixes(),
            &dst_prefixes,
        ) {
            Ok(bdd) => bdd,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        if query_bdd.is_false() {
            return AuditFinding::pass(
                name,
                format!("header space from '{src}' to '{dst}' is empty"),
            );
        }

        let max_hops = self.effective_max_hops();
        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

        let mut sample_traces = Vec::new();
        for start in &starts {
            let res = match sym_engine.reachability(&mut arena, start, query_bdd) {
                Ok(r) => r,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            let inconsistent_bdd = match compute_multipath_inconsistency(&mut arena, &res) {
                Ok(b) => b,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            if !inconsistent_bdd.is_false() {
                let witness = HeaderSpace::sat_flow(&arena, inconsistent_bdd);
                let traces = witness.map_or_default(|flow| trace_engine.trace(start, flow));
                let disps: Vec<&str> = traces
                    .iter()
                    .map(|t| disposition_name(t.disposition))
                    .collect();
                let verdict = verdict_for_traces_or_starts(snapshot, &traces, &starts);
                let failing_trace = traces.into_iter().find(|t| !t.disposition.is_successful());
                return AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "ECMP multipath inconsistency from '{}' ({src}) to '{dst}': branches produced [{}]",
                        format_start(start),
                        disps.join(", ")
                    ),
                    witness,
                    failing_trace,
                )
                .with_epistemic_verdict(verdict);
            }
            if let Some(sample_flow) = HeaderSpace::sat_flow(&arena, query_bdd) {
                sample_traces.extend(trace_engine.trace(start, sample_flow));
            }
        }

        let verdict = verdict_for_traces_or_starts(snapshot, &sample_traces, &starts);
        AuditFinding::pass(
            name,
            format!(
                "all ECMP paths from '{src}' to '{dst}' agree on disposition across {} start location(s)",
                starts.len()
            ),
        )
        .with_epistemic_verdict(verdict)
    }

    fn eval_no_shadowed_acls(&self, name: &str, snapshot: &NetworkSnapshot) -> AuditFinding {
        let mut question = FilterLineReachabilityQuestion::new();
        if let Some(limit) = self.max_bdd_nodes {
            question = question.with_max_bdd_nodes(limit);
        }
        match question.execute(snapshot) {
            Ok(table) if table.is_empty() => {
                AuditFinding::pass(name, "0 shadowed or unreachable ACL lines detected")
            }
            Ok(table) => {
                let sample = table.rows().first().map_or_else(String::new, |row| {
                    let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
                    let acl = row
                        .get("filter_name")
                        .and_then(AnswerValue::as_str)
                        .unwrap_or("?");
                    let idx = row
                        .get("unreachable_line_index")
                        .and_then(AnswerValue::as_u64)
                        .unwrap_or(0);
                    format!(" (e.g. {node} ACL '{acl}' line {idx})")
                });
                AuditFinding::fail(
                    name,
                    format!(
                        "detected {} shadowed or unreachable ACL line(s){sample}",
                        table.len()
                    ),
                )
            }
            Err(err) => AuditFinding::fail(name, format!("evaluation error: {err}")),
        }
    }

    fn eval_no_regression(
        &self,
        name: &str,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
    ) -> AuditFinding {
        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let max_hops = self.effective_max_hops();
        let cand_trace = TracerouteEngine::new(candidate_dp).with_max_hops(max_hops);
        let cand_snap = candidate_dp.snapshot();
        let mut sample_traces = Vec::new();
        let mut all_starts = Vec::new();

        for (src, dst, headers) in protected_flows {
            let starts = src.resolve_start_locations(reference_dp.snapshot());
            if starts.is_empty() {
                return AuditFinding::fail(
                    name,
                    format!(
                        "protected source '{src}' resolved to 0 locations in reference snapshot"
                    ),
                );
            }
            all_starts.extend(starts.iter().cloned());
            let dst_prefixes = dst.resolve_dst_prefixes(reference_dp.snapshot());
            if dst_prefixes.is_empty() {
                return AuditFinding::fail(
                    name,
                    format!(
                        "protected destination '{dst}' resolved to 0 IP prefixes in reference snapshot"
                    ),
                );
            }
            let query_bdd = match build_query_bdd(
                &mut arena,
                headers.as_ref(),
                &src.resolve_src_prefixes(),
                &dst_prefixes,
            ) {
                Ok(bdd) => bdd,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            if query_bdd.is_false() {
                continue;
            }

            for start in &starts {
                let diff = match SymbolicReachabilityEngine::differential_reachability(
                    &mut arena,
                    reference_dp,
                    candidate_dp,
                    start,
                    query_bdd,
                    &SUCCESS_DISPOSITIONS,
                ) {
                    Ok(d) => d,
                    Err(err) => {
                        return AuditFinding::fail(name, format!("evaluation error: {err}"));
                    }
                };
                if !diff.decreased_reachability.is_false() {
                    let witness = diff.decreased_witness(&arena);
                    let trace = witness.and_then(|flow| {
                        let traces = cand_trace.trace(start, flow);
                        traces
                            .iter()
                            .find(|t| !t.disposition.is_successful())
                            .or_else(|| traces.first())
                            .cloned()
                    });
                    let disp = trace
                        .as_ref()
                        .map_or("unreachable", |t| disposition_name(t.disposition));
                    let finding = AuditFinding::fail_with_witness(
                        name,
                        format!(
                            "connectivity regression from '{}' ({src}) to '{dst}': candidate disposition is '{disp}'",
                            format_start(start)
                        ),
                        witness,
                        trace,
                    );
                    return attach_trace_or_starts_verdict(cand_snap, finding, &starts);
                }
                if let Some(sample_flow) = HeaderSpace::sat_flow(&arena, query_bdd) {
                    sample_traces.extend(cand_trace.trace(start, sample_flow));
                }
            }
        }

        let verdict = verdict_for_traces_or_starts(cand_snap, &sample_traces, &all_starts);
        AuditFinding::pass(
            name,
            format!(
                "0 connectivity regressions across {} protected flow specification(s)",
                protected_flows.len()
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

fn start_location_devices(starts: &[StartLocation]) -> BTreeSet<String> {
    starts
        .iter()
        .map(|s| match s {
            StartLocation::NodeVrf { node, .. } | StartLocation::Interface { node, .. } => {
                node.clone()
            }
        })
        .collect()
}

fn verdict_for_pair(
    snapshot: &NetworkSnapshot,
    device_a: &str,
    device_b: &str,
) -> EpistemicVerdict {
    let devices = BTreeSet::from([device_a.to_owned(), device_b.to_owned()]);
    UnknownsLedger::for_devices(snapshot, &devices).verdict
}

fn verdict_for_traces_or_starts(
    snapshot: &NetworkSnapshot,
    traces: &[Trace],
    starts: &[StartLocation],
) -> EpistemicVerdict {
    if traces.is_empty() {
        let devices = start_location_devices(starts);
        if devices.is_empty() {
            EpistemicVerdict::Proven
        } else {
            UnknownsLedger::for_devices(snapshot, &devices).verdict
        }
    } else {
        UnknownsLedger::for_traces(snapshot, traces).verdict
    }
}

fn attach_trace_or_starts_verdict(
    snapshot: &NetworkSnapshot,
    finding: AuditFinding,
    starts: &[StartLocation],
) -> AuditFinding {
    let verdict = finding.witness_trace.as_ref().map_or_else(
        || verdict_for_traces_or_starts(snapshot, &[], starts),
        |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
    );
    finding.with_epistemic_verdict(verdict)
}

#[allow(clippy::too_many_arguments)]
fn eval_can_reach_any_header(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    sym_engine: SymbolicReachabilityEngine<'_>,
    trace_engine: TracerouteEngine<'_>,
) -> AuditFinding {
    let mut sample_failure: Option<(StartLocation, Flow, Option<Trace>)> = None;

    for start in starts {
        let res = match sym_engine.reachability(arena, start, query_bdd) {
            Ok(r) => r,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        let success_bdd = match res.union_for(arena, &SUCCESS_DISPOSITIONS) {
            Ok(b) => b,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        if !success_bdd.is_false() {
            let witness = HeaderSpace::sat_flow(arena, success_bdd);
            let trace = witness.and_then(|flow| {
                trace_engine
                    .trace(start, flow)
                    .into_iter()
                    .find(|t| t.disposition.is_successful())
            });
            let disp = trace
                .as_ref()
                .map_or("reachable", |t| disposition_name(t.disposition));
            return AuditFinding::pass_with_witness(
                name,
                format!(
                    "'{src}' can reach '{dst}' from '{}' ({disp})",
                    format_start(start)
                ),
                witness,
                trace,
            );
        }

        if sample_failure.is_none()
            && let Some(flow) = HeaderSpace::sat_flow(arena, query_bdd)
        {
            let trace = trace_engine.trace(start, flow).into_iter().next();
            sample_failure = Some((start.clone(), flow, trace));
        }
    }

    if let Some((start, flow, trace)) = sample_failure {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        AuditFinding::fail_with_witness(
            name,
            format!(
                "'{src}' cannot reach '{dst}' (e.g. from '{}' -> '{disp}')",
                format_start(&start)
            ),
            Some(flow),
            trace,
        )
    } else {
        AuditFinding::fail(name, format!("'{src}' cannot reach '{dst}'"))
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_can_reach_all_headers(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    sym_engine: SymbolicReachabilityEngine<'_>,
    trace_engine: TracerouteEngine<'_>,
) -> AuditFinding {
    let mut proof: Option<(Flow, Option<Trace>)> = None;

    for start in starts {
        let res = match sym_engine.reachability(arena, start, query_bdd) {
            Ok(r) => r,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        let success_bdd = match res.union_for(arena, &SUCCESS_DISPOSITIONS) {
            Ok(b) => b,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        let non_success_bdd = match res.union_for(arena, &FAILURE_DISPOSITIONS) {
            Ok(b) => b,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        let uncovered_bdd = match arena.diff(query_bdd, success_bdd) {
            Ok(b) => b,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };
        let failed_bdd = match arena.or(non_success_bdd, uncovered_bdd) {
            Ok(b) => b,
            Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
        };

        if !failed_bdd.is_false() {
            let witness = HeaderSpace::sat_flow(arena, failed_bdd);
            let trace = witness.and_then(|flow| {
                let traces = trace_engine.trace(start, flow);
                traces
                    .iter()
                    .find(|t| !t.disposition.is_successful())
                    .or_else(|| traces.first())
                    .cloned()
            });
            let disp = trace
                .as_ref()
                .map_or("unreachable", |t| disposition_name(t.disposition));
            return AuditFinding::fail_with_witness(
                name,
                format!(
                    "not all headers from '{}' ({src}) reach '{dst}' (counterexample disposition: '{disp}')",
                    format_start(start)
                ),
                witness,
                trace,
            );
        }

        if proof.is_none()
            && let Some(flow) = HeaderSpace::sat_flow(arena, success_bdd)
        {
            let trace = trace_engine
                .trace(start, flow)
                .into_iter()
                .find(|t| t.disposition.is_successful());
            proof = Some((flow, trace));
        }
    }

    let (flow, trace) = proof.map_or((None, None), |(f, t)| (Some(f), t));
    AuditFinding::pass_with_witness(
        name,
        format!(
            "all matching headers from '{src}' reach '{dst}' across {} start location(s)",
            starts.len()
        ),
        flow,
        trace,
    )
}

fn eval_bgp_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_as_pair: Option<(u32, u32)>,
    dataplane: &Dataplane,
) -> AuditFinding {
    let table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(vec![device_a.to_string(), device_b.to_string()])
        .execute(dataplane);

    let mut matched_as_pairs = Vec::new();
    let mut diagnostics = Vec::new();

    for row in table.rows() {
        let node = row.get("node").and_then(AnswerValue::as_str);
        let remote = row.get("remote_node").and_then(AnswerValue::as_str);
        let forward = node == Some(device_a) && remote == Some(device_b);
        let reverse = node == Some(device_b) && remote == Some(device_a);
        if !forward && !reverse {
            continue;
        }

        let status = row
            .get("status")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let reason = row
            .get("reason")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let local_as = row
            .get("local_as")
            .and_then(AnswerValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let remote_as = row
            .get("remote_as")
            .and_then(AnswerValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());

        if status == BgpSessionStatus::UniqueMatch.as_str() {
            if let (Some(l_as), Some(r_as)) = (local_as, remote_as) {
                let pair = if forward { (l_as, r_as) } else { (r_as, l_as) };
                matched_as_pairs.push(pair);
            }
        } else {
            diagnostics.push(format!("{status} ({reason})"));
        }
    }

    if let Some(&(as_a, as_b)) = matched_as_pairs.first() {
        if let Some((exp_a, exp_b)) = expected_as_pair {
            if matched_as_pairs.contains(&(exp_a, exp_b)) {
                return AuditFinding::pass(
                    name,
                    format!(
                        "compatible BGP adjacency between '{device_a}' (AS {exp_a}) and '{device_b}' (AS {exp_b})"
                    ),
                );
            }
            return AuditFinding::fail(
                name,
                format!(
                    "BGP adjacency between '{device_a}' and '{device_b}' has AS pair ({as_a}, {as_b}), expected ({exp_a}, {exp_b})"
                ),
            );
        }
        return AuditFinding::pass(
            name,
            format!(
                "compatible BGP adjacency between '{device_a}' (AS {as_a}) and '{device_b}' (AS {as_b})"
            ),
        );
    }

    if diagnostics.is_empty() {
        AuditFinding::fail(
            name,
            format!("no BGP session configured between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail(
            name,
            format!(
                "BGP session between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

fn eval_ospf_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_area: Option<u32>,
    dataplane: &Dataplane,
) -> AuditFinding {
    let table = OspfSessionCompatibilityQuestion::new()
        .with_nodes(vec![device_a.to_string(), device_b.to_string()])
        .execute(dataplane);

    let mut matched_areas = Vec::new();
    let mut diagnostics = Vec::new();

    for row in table.rows() {
        let node = row.get("node").and_then(AnswerValue::as_str);
        let remote = row.get("remote_node").and_then(AnswerValue::as_str);
        let is_pair = (node == Some(device_a) && remote == Some(device_b))
            || (node == Some(device_b) && remote == Some(device_a));
        if !is_pair {
            continue;
        }

        let status = row
            .get("status")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let reason = row
            .get("reason")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let area = row
            .get("area")
            .and_then(AnswerValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());

        if status == OspfSessionStatus::UniqueMatch.as_str() {
            if let Some(a) = area {
                matched_areas.push(a);
            }
        } else {
            diagnostics.push(format!("{status} ({reason})"));
        }
    }

    if let Some(&actual_area) = matched_areas.first() {
        if let Some(exp_area) = expected_area {
            if matched_areas.contains(&exp_area) {
                return AuditFinding::pass(
                    name,
                    format!(
                        "compatible OSPF adjacency between '{device_a}' and '{device_b}' in area {exp_area}"
                    ),
                );
            }
            return AuditFinding::fail(
                name,
                format!(
                    "OSPF adjacency between '{device_a}' and '{device_b}' is in area {actual_area}, expected area {exp_area}"
                ),
            );
        }
        return AuditFinding::pass(
            name,
            format!(
                "compatible OSPF adjacency between '{device_a}' and '{device_b}' in area {actual_area}"
            ),
        );
    }

    if diagnostics.is_empty() {
        AuditFinding::fail(
            name,
            format!("no OSPF adjacency found between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail(
            name,
            format!(
                "OSPF adjacency between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

fn eval_isis_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_level: Option<IsisLevel>,
    dataplane: &Dataplane,
) -> AuditFinding {
    let nodes = vec![device_a.to_string(), device_b.to_string()];
    let edges_table = IsisEdgesQuestion::new()
        .with_nodes(nodes.clone())
        .execute(dataplane);

    let mut matched_levels = Vec::new();
    for row in edges_table.rows() {
        let node = row.get("node").and_then(AnswerValue::as_str);
        let remote = row.get("remote_node").and_then(AnswerValue::as_str);
        let is_pair = (node == Some(device_a) && remote == Some(device_b))
            || (node == Some(device_b) && remote == Some(device_a));
        if !is_pair {
            continue;
        }
        if let Some(level) = row.get("level").and_then(AnswerValue::as_str) {
            matched_levels.push(level);
        }
    }

    if let Some(&actual_level) = matched_levels.first() {
        if let Some(exp_level) = expected_level {
            let exp_str = exp_level.as_str();
            if matched_levels.contains(&exp_str) {
                return AuditFinding::pass(
                    name,
                    format!(
                        "compatible IS-IS adjacency between '{device_a}' and '{device_b}' at level '{exp_str}'"
                    ),
                );
            }
            return AuditFinding::fail(
                name,
                format!(
                    "IS-IS adjacency between '{device_a}' and '{device_b}' is at level '{actual_level}', expected level '{exp_str}'"
                ),
            );
        }
        return AuditFinding::pass(
            name,
            format!(
                "compatible IS-IS adjacency between '{device_a}' and '{device_b}' at level '{actual_level}'"
            ),
        );
    }

    let compat_table = IsisSessionCompatibilityQuestion::new()
        .with_nodes(nodes)
        .execute(dataplane);
    let mut diagnostics = Vec::new();
    for row in compat_table.rows() {
        let node = row.get("node").and_then(AnswerValue::as_str);
        let remote = row.get("remote_node").and_then(AnswerValue::as_str);
        let is_pair = (node == Some(device_a) && remote == Some(device_b))
            || (node == Some(device_b) && remote == Some(device_a));
        if !is_pair {
            continue;
        }
        let status = row
            .get("status")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let reason = row
            .get("reason")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        if status != IsisSessionStatus::UniqueMatch.as_str() {
            diagnostics.push(format!("{status} ({reason})"));
        }
    }

    if diagnostics.is_empty() {
        AuditFinding::fail(
            name,
            format!("no IS-IS adjacency found between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail(
            name,
            format!(
                "IS-IS adjacency between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

fn eval_l3_adjacency(
    name: &str,
    device_a: &str,
    device_b: &str,
    dataplane: &Dataplane,
) -> AuditFinding {
    let edge = dataplane.topology().layer3.edges().iter().find(|e| {
        (e.node1.node == device_a && e.node2.node == device_b)
            || (e.node1.node == device_b && e.node2.node == device_a)
    });

    if let Some(e) = edge {
        AuditFinding::pass(
            name,
            format!(
                "Layer 3 adjacency between {} ({}) and {} ({}) in VRF '{}'",
                e.node1, e.ip1, e.node2, e.ip2, e.vrf
            ),
        )
    } else {
        AuditFinding::fail(
            name,
            format!("no Layer 3 adjacency between '{device_a}' and '{device_b}'"),
        )
    }
}

fn eval_no_protocol_adjacency(
    name: &str,
    protocol: AdjacencyProtocol,
    device_a: &str,
    device_b: &str,
    dataplane: &Dataplane,
) -> AuditFinding {
    let probe = match protocol {
        AdjacencyProtocol::Bgp => eval_bgp_adjacency(name, device_a, device_b, None, dataplane),
        AdjacencyProtocol::Ospf => eval_ospf_adjacency(name, device_a, device_b, None, dataplane),
        AdjacencyProtocol::Isis => eval_isis_adjacency(name, device_a, device_b, None, dataplane),
        AdjacencyProtocol::L3 => eval_l3_adjacency(name, device_a, device_b, dataplane),
    };

    if probe.passed {
        AuditFinding::fail(
            name,
            format!(
                "unexpected {protocol} adjacency exists between '{device_a}' and '{device_b}': {}",
                probe.summary
            ),
        )
    } else {
        AuditFinding::pass(
            name,
            format!("no {protocol} adjacency exists between '{device_a}' and '{device_b}'"),
        )
    }
}

fn eval_zero_undefined_references(name: &str, snapshot: &NetworkSnapshot) -> AuditFinding {
    let table = UndefinedReferencesQuestion::new().execute(snapshot);
    if table.is_empty() {
        AuditFinding::pass(name, "0 undefined structure references detected")
    } else {
        let sample = table.rows().first().map_or_else(String::new, |row| {
            let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let kind = row
                .get("structure_kind")
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            let sname = row
                .get("structure_name")
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            format!(" (e.g. {node} {kind} '{sname}')")
        });
        AuditFinding::fail(
            name,
            format!(
                "detected {} undefined structure reference(s){sample}",
                table.len()
            ),
        )
    }
}

fn compute_multipath_inconsistency(
    arena: &mut BddArena,
    res: &hier_config_dataplane::ReachabilityResult,
) -> Result<BddId, BddLimitError> {
    let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
    let failure_bdd = res.union_for(arena, &FAILURE_DISPOSITIONS)?;
    arena.and(success_bdd, failure_bdd)
}

fn build_query_bdd(
    arena: &mut BddArena,
    headers: Option<&HeaderConstraint>,
    src_prefixes: &[HsIpPrefix],
    dst_prefixes: &[HsIpPrefix],
) -> Result<BddId, QuestionError> {
    let mut bdd = match headers {
        Some(hc) => hc.encode(arena)?,
        None => BddId::TRUE,
    };

    if !src_prefixes.is_empty() {
        let mut disj = BddId::FALSE;
        for &p in src_prefixes {
            let p_bdd = HeaderSpace::encode_src_prefix(arena, p)?;
            disj = arena.or(disj, p_bdd)?;
        }
        bdd = arena.and(bdd, disj)?;
    }

    if !dst_prefixes.is_empty() {
        let mut disj = BddId::FALSE;
        for &p in dst_prefixes {
            let p_bdd = HeaderSpace::encode_dst_prefix(arena, p)?;
            disj = arena.or(disj, p_bdd)?;
        }
        bdd = arena.and(bdd, disj)?;
    }

    Ok(bdd)
}

fn resolve_network_starts(
    snapshot: &NetworkSnapshot,
    target: IpPrefix,
    out: &mut BTreeSet<StartLocation>,
) {
    // Pass 1: interfaces/hosts whose configured IP address lies inside `target`.
    collect_network_starts(snapshot, out, |p| prefix_contains_ip(target, p.addr()));
    if !out.is_empty() {
        return;
    }
    // Pass 2 fallback: target is a more-specific host/sub-prefix inside a configured subnet.
    collect_network_starts(snapshot, out, |p| prefix_contains_ip(p, target.addr()));
}

fn collect_network_starts<F>(
    snapshot: &NetworkSnapshot,
    out: &mut BTreeSet<StartLocation>,
    predicate: F,
) where
    F: Fn(IpPrefix) -> bool,
{
    for (host_name, host) in snapshot.hosts() {
        if !host.enabled {
            continue;
        }
        let matches = host
            .ipv4_addresses
            .iter()
            .any(|&p| predicate(IpPrefix::V4(p)))
            || host
                .ipv6_addresses
                .iter()
                .any(|&p| predicate(IpPrefix::V6(p)));
        if matches {
            out.insert(StartLocation::node_vrf(
                host_name.clone(),
                host.effective_vrf(),
            ));
        }
    }

    for (dev_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.enabled || iface.bundle_id().is_some() {
                continue;
            }
            if matches!(
                iface.switchport_mode(),
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let matches = iface
                .ipv4_addresses()
                .iter()
                .any(|&p| predicate(IpPrefix::V4(p)))
                || iface
                    .ipv6_addresses()
                    .iter()
                    .any(|&p| predicate(IpPrefix::V6(p)));
            if matches {
                out.insert(StartLocation::interface(
                    dev_name.clone(),
                    iface.name.clone(),
                ));
            }
        }
    }
}

fn resolve_device_starts(
    snapshot: &NetworkSnapshot,
    name: &str,
    out: &mut BTreeSet<StartLocation>,
) {
    if let Some(dev) = snapshot.device(name) {
        out.insert(StartLocation::node_vrf(name, DEFAULT_VRF));
        for vrf in dev.neutral.vrfs.keys() {
            out.insert(StartLocation::node_vrf(name, vrf.clone()));
        }
        for iface in dev.neutral.interfaces.values() {
            if let Some(vrf) = iface.vrf() {
                out.insert(StartLocation::node_vrf(name, vrf.to_string()));
            }
        }
    }
    if let Some(host) = snapshot.host(name)
        && host.enabled
    {
        out.insert(StartLocation::node_vrf(name, host.effective_vrf()));
    }
}

fn collect_device_or_host_ips(
    snapshot: &NetworkSnapshot,
    name: &str,
    vrf_filter: Option<&str>,
    out: &mut BTreeSet<HsIpPrefix>,
) {
    if let Some(dev) = snapshot.device(name) {
        for iface in dev.neutral.interfaces.values() {
            if !iface.enabled || iface.bundle_id().is_some() {
                continue;
            }
            let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            if vrf_filter.is_some_and(|v| v != iface_vrf) {
                continue;
            }
            for p in iface.ipv4_addresses() {
                if let Ok(host) = HsIpv4Prefix::new(p.addr(), 32) {
                    out.insert(HsIpPrefix::V4(host));
                }
            }
            for p in iface.ipv6_addresses() {
                if let Ok(host) = HsIpv6Prefix::new(p.addr(), 128) {
                    out.insert(HsIpPrefix::V6(host));
                }
            }
        }
    }
    if let Some(host) = snapshot.host(name)
        && host.enabled
        && vrf_filter.is_none_or(|v| v == host.effective_vrf())
    {
        for p in &host.ipv4_addresses {
            if let Ok(hp) = HsIpv4Prefix::new(p.addr(), 32) {
                out.insert(HsIpPrefix::V4(hp));
            }
        }
        for p in &host.ipv6_addresses {
            if let Ok(hp) = HsIpv6Prefix::new(p.addr(), 128) {
                out.insert(HsIpPrefix::V6(hp));
            }
        }
    }
}

fn collect_interface_ips(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: &str,
    out: &mut BTreeSet<HsIpPrefix>,
) {
    if let Some(dev) = snapshot.device(node)
        && let Some(iface) = dev.neutral.interfaces.get(iface_name)
        && iface.enabled
    {
        for p in iface.ipv4_addresses() {
            if let Ok(hp) = HsIpv4Prefix::new(p.addr(), 32) {
                out.insert(HsIpPrefix::V4(hp));
            }
        }
        for p in iface.ipv6_addresses() {
            if let Ok(hp) = HsIpv6Prefix::new(p.addr(), 128) {
                out.insert(HsIpPrefix::V6(hp));
            }
        }
    }
    if let Some(host) = snapshot.host(node)
        && host.enabled
        && host.interface == iface_name
    {
        for p in &host.ipv4_addresses {
            if let Ok(hp) = HsIpv4Prefix::new(p.addr(), 32) {
                out.insert(HsIpPrefix::V4(hp));
            }
        }
        for p in &host.ipv6_addresses {
            if let Ok(hp) = HsIpv6Prefix::new(p.addr(), 128) {
                out.insert(HsIpPrefix::V6(hp));
            }
        }
    }
}

fn all_vrf_start_locations(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> Vec<StartLocation> {
    let mut locs = BTreeSet::new();
    for (node, vrf_fibs) in dataplane.fibs() {
        for vrf in vrf_fibs.keys() {
            locs.insert(StartLocation::node_vrf(node.clone(), vrf.clone()));
        }
    }
    for (host_name, host) in snapshot.hosts() {
        if host.enabled {
            locs.insert(StartLocation::node_vrf(
                host_name.clone(),
                host.effective_vrf(),
            ));
        }
    }
    locs.into_iter().collect()
}

const fn prefix_contains_ip(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(p), IpAddr::V4(addr)) => p.contains(addr),
        (IpPrefix::V6(p), IpAddr::V6(addr)) => p.contains(addr),
        _ => false,
    }
}

fn to_hs_prefix(prefix: IpPrefix) -> Option<HsIpPrefix> {
    match prefix {
        IpPrefix::V4(p) => HsIpv4Prefix::new(p.addr(), p.prefix_len())
            .ok()
            .map(HsIpPrefix::V4),
        IpPrefix::V6(p) => HsIpv6Prefix::new(p.addr(), p.prefix_len())
            .ok()
            .map(HsIpPrefix::V6),
    }
}

fn format_start(start: &StartLocation) -> String {
    match start {
        StartLocation::NodeVrf { node, vrf } => format!("{node}[vrf={vrf}]"),
        StartLocation::Interface { node, interface } => format!("{node}[{interface}]"),
    }
}

#[derive(Serialize)]
struct SerializableFlow {
    src_ip: String,
    dst_ip: String,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    tcp_flags: u8,
}

#[allow(clippy::ref_option)]
fn serialize_opt_flow<S>(flow: &Option<Flow>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match flow {
        Some(f) => {
            let repr = SerializableFlow {
                src_ip: f.src_ip.to_string(),
                dst_ip: f.dst_ip.to_string(),
                ip_protocol: f.ip_protocol,
                src_port: f.src_port,
                dst_port: f.dst_port,
                icmp_type: f.icmp_type,
                icmp_code: f.icmp_code,
                tcp_flags: f.tcp_flags.bits(),
            };
            repr.serialize(serializer)
        }
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod serde_tests {
    use super::*;

    #[test]
    fn audit_suite_json_roundtrip_all_variants() {
        let json = r#"{
            "max_hops": 32,
            "assertions": [
                {
                    "name": "https_reach",
                    "type": "network_can_reach",
                    "src": { "type": "network", "value": "10.10.0.0/24" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" },
                    "headers": {
                        "ip_version": "v4",
                        "ip_protocols": [6],
                        "dst_ports": [443, [8443, 8444]],
                        "tcp_flags": { "mask": 2, "value": 2 }
                    },
                    "require_all_headers": true
                },
                {
                    "name": "block_telnet",
                    "type": "network_cannot_reach",
                    "src": { "type": "device", "value": "leaf-1" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" },
                    "headers": { "ip_protocols": [6], "dst_ports": [{"start": 23, "end": 23}] }
                },
                {
                    "name": "bgp_peer",
                    "type": "bgp_adjacency",
                    "device_a": "leaf-1",
                    "device_b": "spine-1",
                    "expected_as_pair": [65001, 65000]
                },
                {
                    "name": "ospf_peer",
                    "type": "ospf_adjacency",
                    "device_a": "leaf-1",
                    "device_b": "spine-1",
                    "expected_area": 0
                },
                {
                    "name": "isis_peer",
                    "type": "isis_adjacency",
                    "device_a": "core-1",
                    "device_b": "core-2",
                    "expected_level": "level2"
                },
                {
                    "name": "l3_peer",
                    "type": "l3_adjacency",
                    "device_a": "leaf-1",
                    "device_b": "spine-1"
                },
                {
                    "name": "no_rogue_bgp",
                    "type": "no_protocol_adjacency",
                    "protocol": "bgp",
                    "device_a": "leaf-1",
                    "device_b": "dmz-1"
                },
                { "name": "loop_free", "type": "no_forwarding_loops" },
                {
                    "name": "ecmp_consistent",
                    "type": "multipath_consistency",
                    "src": { "type": "network", "value": "10.10.0.0/24" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" }
                },
                { "name": "clean_acls", "type": "no_shadowed_acls" },
                { "name": "clean_refs", "type": "zero_undefined_references" },
                {
                    "name": "no_regression",
                    "type": "no_connectivity_regression",
                    "protected_flows": [
                        [
                            { "type": "network", "value": "10.10.0.0/24" },
                            { "type": "network", "value": "10.20.0.0/24" },
                            { "ip_protocols": [6], "dst_ports": [443] }
                        ]
                    ]
                }
            ]
        }"#;

        let suite = NetworkAuditSuite::from_json(json).expect("valid JSON policy");
        assert_eq!(suite.len(), 12);
        let serialized = suite.to_json().expect("serialize suite");
        let reparsed = NetworkAuditSuite::from_json(&serialized).expect("reparse suite");
        assert_eq!(suite, reparsed);
    }
}
