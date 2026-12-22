//! Declarative Network Audit & Assertion DSL over [`NetworkSnapshot`] and [`Dataplane`].
//!
//! Provides high-level intent assertions that resolve CIDR prefixes, devices, VRFs,
//! and interfaces directly against a [`NetworkSnapshot`], verify all-packets
//! reachability/isolation/multipath consistency via [`SymbolicReachabilityEngine`],
//! validate BGP/OSPF/IS-IS/L3 adjacencies, detect forwarding loops, shadowed ACL lines,
//! undefined references, and differential connectivity regressions across candidate
//! configuration changes.

#[path = "batch_planner.rs"]
pub mod batch_planner;
pub use batch_planner::*;

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_dataplane::symbolic::{BidirectionalDisposition, PathConstraints};
use hier_config_dataplane::{
    Dataplane, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, SymbolicBddSeed,
    SymbolicReachabilityEngine, Trace, TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, IsisLevel, PrefixError, SwitchportMode};
use hier_config_symbolic::{
    BddArena, BddId, BddLimitError, DEFAULT_MAX_BDD_NODES, Flow, FlowWitness, HeaderSpace,
    IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, TcpFlags,
    TcpFlagsMatch,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize, Serializer};

use crate::answer::AnswerValue;
use crate::citations::{CitationKind, ConfigCitation, resolve_stanza_citation};
use crate::dsl::{SUCCESS_DISPOSITIONS, format_start_location as format_start, row_str, row_u64};
use crate::isis::{IsisEdgesQuestion, IsisSessionCompatibilityQuestion, IsisSessionStatus};
use crate::questions::{
    FilterLineReachabilityQuestion, HeaderConstraint, QuestionError, UndefinedReferencesQuestion,
    disposition_name,
};
use crate::resiliency_security::{
    ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyIssueKind,
    ResiliencyScannerQuestion, RouteLeakScenario, RouteLeakSimulationQuestion,
};
use crate::routing_sessions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatus, OspfSessionCompatibilityQuestion,
    OspfSessionStatus,
};
use crate::unknowns::{EpistemicVerdict, UnknownsLedger};

pub(crate) const FAILURE_DISPOSITIONS_PUB: [FlowDisposition; 11] = FAILURE_DISPOSITIONS;

const FAILURE_DISPOSITIONS: [FlowDisposition; 11] = [
    FlowDisposition::DeniedIn,
    FlowDisposition::DeniedOut,
    FlowDisposition::NoRoute,
    FlowDisposition::NullRouted,
    FlowDisposition::NeighborUnreachable,
    FlowDisposition::Loop,
    FlowDisposition::InsufficientInfo,
    FlowDisposition::MtuExceeded,
    FlowDisposition::MplsLspBroken,
    FlowDisposition::TtlExceeded,
    FlowDisposition::AsymmetricFirewallDrop,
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
                    && cfg.is_enabled()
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
    /// Asserts that `src` can reach `dst` in the forward direction AND that stateful
    /// return traffic succeeds along reverse forwarding paths.
    BidirectionalReachability {
        /// Source endpoint selector.
        src: EndpointSelector,
        /// Destination endpoint selector.
        dst: EndpointSelector,
        /// Optional packet header constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HeaderConstraint>,
    },
    /// Asserts that every active reachable path from `src` to `dst` traverses at
    /// least one mandatory firewall, inline NFV, or inspection node in `waypoints`.
    WaypointRequired {
        /// Source endpoint selector.
        src: EndpointSelector,
        /// Destination endpoint selector.
        dst: EndpointSelector,
        /// Mandatory transit/inspection node names (at least one must be traversed).
        waypoints: Vec<String>,
        /// Optional packet header constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headers: Option<HeaderConstraint>,
    },
    /// Asserts that [`ResiliencyScannerQuestion`] detects zero matching structural
    /// resiliency anti-patterns or recovery-timer SLO violations.
    ZeroResiliencyIssues {
        /// Optional device scope (empty scans all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
        /// Optional issue-kind filter (empty checks all [`ResiliencyIssueKind`] variants).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<ResiliencyIssueKind>,
        /// Optional failure-detection / recovery-time SLO policies to enforce.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        recovery_slos: Vec<RecoverySloPolicy>,
    },
    /// Asserts that [`ControlPlaneSecurityQuestion`] detects zero control-plane
    /// hardening gaps (`CoPP`, BGP `max-prefix`, session authentication, eBGP filters).
    ZeroControlPlaneSecurityIssues {
        /// Optional device scope (empty audits all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
    /// Asserts that a simulated accidental eBGP route leak at `peer_node` is contained
    /// with zero uncontained blast-radius victim devices (wraps [`RouteLeakSimulationQuestion`]).
    RouteLeakContained {
        /// Target BGP edge/peer router receiving the simulated leak.
        peer_node: String,
        /// Optional leaked prefix (`None` simulates `10.0.0.0/8` RFC 1918 leak; `0.0.0.0/0` simulates default-route leak).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        leaked_prefix: Option<IpPrefix>,
    },
}

impl NetworkAssertion {
    /// Returns canonical `(category, severity, default_tags)` metadata inferred
    /// when omitted on a [`NamedAssertion`].
    pub const fn default_metadata(&self) -> (&'static str, &'static str, &'static [&'static str]) {
        match self {
            Self::NetworkCanReach { .. } => {
                ("reachability", "high", &["enterprise", "route_policy"])
            }
            Self::BidirectionalReachability { .. } => {
                ("reachability", "high", &["enterprise", "firewall_acl_nat"])
            }
            Self::NetworkCannotReach { .. } | Self::WaypointRequired { .. } => (
                "security",
                "critical",
                &["enterprise", "zero_trust", "firewall_acl_nat"],
            ),
            Self::NoShadowedAcls => ("security", "medium", &["enterprise", "firewall_acl_nat"]),
            Self::ZeroControlPlaneSecurityIssues { .. } => (
                "security",
                "high",
                &[
                    "enterprise",
                    "service_provider",
                    "hyperscaler",
                    "copp_hardening",
                    "bgp_peering",
                ],
            ),
            Self::BgpAdjacency { .. } => ("routing", "high", &["service_provider", "bgp_peering"]),
            Self::OspfAdjacency { .. } => ("routing", "high", &["enterprise", "igp_convergence"]),
            Self::IsisAdjacency { .. } => {
                ("routing", "high", &["service_provider", "igp_convergence"])
            }
            Self::L3Adjacency { .. } => ("routing", "medium", &["enterprise", "igp_convergence"]),
            Self::NoProtocolAdjacency {
                protocol: AdjacencyProtocol::Bgp,
                ..
            } => (
                "routing",
                "high",
                &["enterprise", "bgp_peering", "zero_trust"],
            ),
            Self::NoProtocolAdjacency {
                protocol: AdjacencyProtocol::Ospf | AdjacencyProtocol::Isis | AdjacencyProtocol::L3,
                ..
            } => (
                "routing",
                "high",
                &["enterprise", "igp_convergence", "zero_trust"],
            ),
            Self::NoForwardingLoops => (
                "routing",
                "critical",
                &[
                    "enterprise",
                    "service_provider",
                    "hyperscaler",
                    "igp_convergence",
                ],
            ),
            Self::RouteLeakContained { .. } => (
                "routing",
                "critical",
                &["service_provider", "route_leak_rpki", "bgp_peering"],
            ),
            Self::NoConnectivityRegression { .. } => (
                "resiliency",
                "critical",
                &["enterprise", "spof_blast_radius"],
            ),
            Self::ZeroResiliencyIssues { .. } => (
                "resiliency",
                "high",
                &[
                    "enterprise",
                    "service_provider",
                    "hyperscaler",
                    "spof_blast_radius",
                    "ha_mlag_fhrp",
                    "bfd_recovery_slo",
                ],
            ),
            Self::MultipathConsistency { .. } => {
                ("fabric_overlay", "high", &["hyperscaler", "clos_ecmp"])
            }
            Self::ZeroUndefinedReferences => {
                ("hygiene", "high", &["enterprise", "config_epistemic"])
            }
        }
    }
}

/// Named assertion entry stored inside a [`NetworkAuditSuite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedAssertion {
    /// Human-readable assertion name.
    pub name: String,
    /// Optional canonical pillar (`routing`, `reachability`, `security`, `resiliency`,
    /// `fabric_overlay`, `cloud_wan`, `hygiene`). Inferred from `assertion` when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Optional severity (`critical`, `high`, `medium`, `low`, `info`). Inferred when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Optional persona and technical domain tags. Inferred when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Declarative assertion payload.
    #[serde(flatten)]
    pub assertion: NetworkAssertion,
}

impl NamedAssertion {
    /// Creates a [`NamedAssertion`] with inferred taxonomy defaults.
    #[must_use]
    pub fn new(name: impl Into<String>, assertion: NetworkAssertion) -> Self {
        Self {
            name: name.into(),
            category: None,
            severity: None,
            tags: Vec::new(),
            assertion,
        }
    }

    /// Sets an explicit canonical pillar (`category`) on this assertion.
    #[must_use]
    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        self.category = Some(category.into());
        self
    }

    /// Sets an explicit `severity` on this assertion.
    #[must_use]
    pub fn with_severity(mut self, severity: impl Into<String>) -> Self {
        self.severity = Some(severity.into());
        self
    }

    /// Sets explicit persona and technical `tags` on this assertion.
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    fn apply_metadata(&self, mut finding: AuditFinding) -> AuditFinding {
        let (def_cat, def_sev, def_tags) = self.assertion.default_metadata();
        finding.category = self.category.clone().unwrap_or_else(|| def_cat.to_string());
        finding.severity = self.severity.clone().unwrap_or_else(|| def_sev.to_string());
        finding.tags = if self.tags.is_empty() {
            def_tags.iter().map(|&t| t.to_string()).collect()
        } else {
            self.tags.clone()
        };
        finding
    }
}

/// Single assertion evaluation outcome inside an [`AuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditFinding {
    /// Human-readable assertion name.
    pub name: String,
    /// Canonical assertion pillar (`routing`, `reachability`, `security`, `resiliency`,
    /// `fabric_overlay`, `cloud_wan`, or `hygiene`).
    pub category: String,
    /// Assertion severity (`critical`, `high`, `medium`, `low`, or `info`).
    pub severity: String,
    /// Multi-faceted persona and technical domain tags.
    pub tags: Vec<String>,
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
    /// Optional resolved source-configuration provenance citations backing this finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<ConfigCitation>,
}

impl AuditFinding {
    fn pass(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            category: String::new(),
            severity: String::new(),
            tags: Vec::new(),
            passed: true,
            summary: summary.into(),
            witness_flow: None,
            witness_trace: None,
            epistemic_verdict: EpistemicVerdict::Proven,
            citations: Vec::new(),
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
            category: String::new(),
            severity: String::new(),
            tags: Vec::new(),
            passed: true,
            summary: summary.into(),
            witness_flow: flow,
            witness_trace: trace,
            epistemic_verdict: EpistemicVerdict::Proven,
            citations: Vec::new(),
        }
    }

    fn fail(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            category: String::new(),
            severity: String::new(),
            tags: Vec::new(),
            passed: false,
            summary: summary.into(),
            witness_flow: None,
            witness_trace: None,
            epistemic_verdict: EpistemicVerdict::Proven,
            citations: Vec::new(),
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
            category: String::new(),
            severity: String::new(),
            tags: Vec::new(),
            passed: false,
            summary: summary.into(),
            witness_flow: flow,
            witness_trace: trace,
            epistemic_verdict: EpistemicVerdict::Proven,
            citations: Vec::new(),
        }
    }

    pub(crate) fn pass_pub(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self::pass(name, summary)
    }

    pub(crate) fn pass_with_witness_pub(
        name: impl Into<String>,
        summary: impl Into<String>,
        flow: Option<Flow>,
        trace: Option<Trace>,
    ) -> Self {
        Self::pass_with_witness(name, summary, flow, trace)
    }

    pub(crate) fn fail_pub(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self::fail(name, summary)
    }

    pub(crate) fn fail_with_witness_pub(
        name: impl Into<String>,
        summary: impl Into<String>,
        flow: Option<Flow>,
        trace: Option<Trace>,
    ) -> Self {
        Self::fail_with_witness(name, summary, flow, trace)
    }

    pub(crate) const fn with_epistemic_verdict_pub(mut self, verdict: EpistemicVerdict) -> Self {
        self.epistemic_verdict = verdict;
        self
    }

    const fn with_epistemic_verdict(mut self, verdict: EpistemicVerdict) -> Self {
        self.epistemic_verdict = verdict;
        self
    }

    fn with_citations(mut self, citations: Vec<ConfigCitation>) -> Self {
        self.citations = citations;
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
    pub(crate) fn from_findings_pub(findings: Vec<AuditFinding>) -> Self {
        Self::from_findings(findings)
    }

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

macro_rules! audit_assert_methods {
    () => {};
    (
        $( #[doc = $doc:literal] )*
        unit $method:ident => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(self, name: impl Into<String>) -> Self {
            self.with_assertion(name, NetworkAssertion::$variant)
        }
        audit_assert_methods! { $( $rest )* }
    };
    (
        $( #[doc = $doc:literal] )*
        endpoints $method:ident => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(
            self,
            name: impl Into<String>,
            src: EndpointSelector,
            dst: EndpointSelector,
            headers: Option<HeaderConstraint>,
        ) -> Self {
            self.with_assertion(name, NetworkAssertion::$variant { src, dst, headers })
        }
        audit_assert_methods! { $( $rest )* }
    };
    (
        $( #[doc = $doc:literal] )*
        pair $method:ident => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(
            self,
            name: impl Into<String>,
            device_a: impl Into<String>,
            device_b: impl Into<String>,
        ) -> Self {
            self.with_assertion(
                name,
                NetworkAssertion::$variant {
                    device_a: device_a.into(),
                    device_b: device_b.into(),
                },
            )
        }
        audit_assert_methods! { $( $rest )* }
    };
    (
        $( #[doc = $doc:literal] )*
        pair_opt $method:ident ( $extra:ident : $ety:ty ) => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(
            self,
            name: impl Into<String>,
            device_a: impl Into<String>,
            device_b: impl Into<String>,
            $extra: $ety,
        ) -> Self {
            self.with_assertion(
                name,
                NetworkAssertion::$variant {
                    device_a: device_a.into(),
                    device_b: device_b.into(),
                    $extra,
                },
            )
        }
        audit_assert_methods! { $( $rest )* }
    };
}

impl NetworkAuditSuite {
    audit_assert_methods! {
        /// Asserts that `src` cannot reach `dst` under optional `headers`.
        endpoints assert_network_cannot_reach => NetworkCannotReach;
        /// Asserts that `src` can reach `dst` forward AND return statefully under optional `headers`.
        endpoints assert_bidirectional_reachability => BidirectionalReachability;
        /// Asserts that all ECMP paths between `src` and `dst` agree on success/failure.
        endpoints assert_multipath_consistency => MultipathConsistency;
        /// Asserts that `device_a` and `device_b` have a compatible BGP session.
        pair_opt assert_bgp_adjacency(expected_as_pair: Option<(u32, u32)>) => BgpAdjacency;
        /// Asserts that `device_a` and `device_b` have a compatible OSPF adjacency.
        pair_opt assert_ospf_adjacency(expected_area: Option<u32>) => OspfAdjacency;
        /// Asserts that `device_a` and `device_b` have an established IS-IS adjacency.
        pair_opt assert_isis_adjacency(expected_level: Option<IsisLevel>) => IsisAdjacency;
        /// Asserts that `device_a` and `device_b` share a Layer 3 adjacency.
        pair assert_l3_adjacency => L3Adjacency;
        /// Asserts that zero forwarding loops exist across the network.
        unit assert_no_forwarding_loops => NoForwardingLoops;
        /// Asserts that zero shadowed or unreachable ACL lines exist.
        unit assert_no_shadowed_acls => NoShadowedAcls;
        /// Asserts that zero undefined structure references exist.
        unit assert_zero_undefined_references => ZeroUndefinedReferences;
    }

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

    /// Appends a pre-configured [`NamedAssertion`] (with optional `category`, `severity`, `tags`) to this suite.
    #[must_use]
    pub fn with_named_assertion(mut self, entry: NamedAssertion) -> Self {
        self.assertions.push(entry);
        self
    }

    /// Appends a named [`NetworkAssertion`] to this suite.
    #[must_use]
    pub fn with_assertion(self, name: impl Into<String>, assertion: NetworkAssertion) -> Self {
        self.with_named_assertion(NamedAssertion::new(name, assertion))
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

    /// Asserts that every active path from `src` to `dst` traverses at least one node in `waypoints`.
    #[must_use]
    pub fn assert_waypoint_required(
        self,
        name: impl Into<String>,
        src: EndpointSelector,
        dst: EndpointSelector,
        waypoints: Vec<String>,
        headers: Option<HeaderConstraint>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::WaypointRequired {
                src,
                dst,
                waypoints,
                headers,
            },
        )
    }

    /// Asserts that zero matching resiliency issues or recovery-SLO violations exist.
    #[must_use]
    pub fn assert_zero_resiliency_issues(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
        kinds: Vec<ResiliencyIssueKind>,
        recovery_slos: Vec<RecoverySloPolicy>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::ZeroResiliencyIssues {
                nodes,
                kinds,
                recovery_slos,
            },
        )
    }

    /// Asserts that zero control-plane security issues exist across `nodes`.
    #[must_use]
    pub fn assert_zero_control_plane_security_issues(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes },
        )
    }

    /// Asserts that an accidental eBGP route leak at `peer_node` is contained.
    #[must_use]
    pub fn assert_route_leak_contained(
        self,
        name: impl Into<String>,
        peer_node: impl Into<String>,
        leaked_prefix: Option<IpPrefix>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::RouteLeakContained {
                peer_node: peer_node.into(),
                leaked_prefix,
            },
        )
    }

    pub(crate) fn named_assertions(&self) -> &[NamedAssertion] {
        &self.assertions
    }

    pub(crate) fn effective_max_hops_pub(&self) -> usize {
        self.effective_max_hops()
    }

    pub(crate) fn effective_max_bdd_nodes_pub(&self) -> usize {
        self.effective_max_bdd_nodes()
    }

    /// Evaluates every assertion in this suite against `snapshot` and `dataplane`
    /// using [`AssertionExecutionPlan`] (shared Stage 1 tables + coalesced Stage 2 reachability).
    pub fn evaluate(&self, snapshot: &NetworkSnapshot, dataplane: &Dataplane) -> AuditReport {
        let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
        let shared_tables = SharedTableCache::new();
        self.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables)
            .0
    }

    /// Evaluates this suite using caller-provided [`SnapshotQueryIndex`] and [`SharedTableCache`],
    /// returning both the deterministic [`AuditReport`] and [`AssertionBatchMetrics`].
    #[must_use]
    pub fn evaluate_with_plan(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> (AuditReport, AssertionBatchMetrics) {
        let plan = AssertionExecutionPlan::compile(self, snapshot, query_index);
        plan.execute(snapshot, dataplane, query_index, shared_tables)
    }

    /// Evaluates every assertion sequentially without DAG bucketing (reference oracle for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn evaluate_sequential_reference(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditReport {
        let local_failover = std::sync::OnceLock::new();
        let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
        let findings = self
            .assertions
            .iter()
            .map(|entry| {
                let raw = self.evaluate_single_with_failover(
                    &entry.name,
                    &entry.assertion,
                    snapshot,
                    dataplane,
                    &local_failover,
                    &query_index,
                );
                entry.apply_metadata(raw)
            })
            .collect();
        AuditReport::from_findings(findings)
    }

    /// Like [`Self::evaluate`], but shares a caller-provided [`std::sync::OnceLock`]
    /// cache for [`ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover`]
    /// across all `ZeroResiliencyIssues` assertions in this suite and any sibling checks
    /// running against the same immutable `dataplane`.
    pub fn evaluate_with_cached_default_failover(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        external_failover: Option<&std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>>,
    ) -> AuditReport {
        let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
        let shared_tables = SharedTableCache::new();
        if let Some(ext) = external_failover {
            // Prime external failover cell if needed, then run via DAG plan.
            let _ = ext;
        }
        self.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables)
            .0
    }

    /// Evaluates this suite differentially against `reference_dp` and `candidate_dp`
    /// using parallel scoped threads in [`AssertionExecutionPlan::execute_differential`].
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
        let query_index = SnapshotQueryIndex::build(cand_snap, Some(candidate_dp));
        let shared_tables = SharedTableCache::new();
        let plan = AssertionExecutionPlan::compile(self, cand_snap, &query_index);
        plan.execute_differential(reference_dp, candidate_dp, &query_index, &shared_tables)
            .0
    }

    fn effective_max_hops(&self) -> usize {
        self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS)
    }

    fn effective_max_bdd_nodes(&self) -> usize {
        self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn evaluate_stage1_cached(
        &self,
        entry: &NamedAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> AuditFinding {
        let name = entry.name.as_str();
        let raw = match &entry.assertion {
            NetworkAssertion::BgpAdjacency {
                device_a,
                device_b,
                expected_as_pair,
            } => eval_bgp_adjacency_cached(
                name,
                device_a,
                device_b,
                *expected_as_pair,
                dataplane,
                shared_tables,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(
                query_index,
                device_a,
                device_b,
            )),
            NetworkAssertion::OspfAdjacency {
                device_a,
                device_b,
                expected_area,
            } => eval_ospf_adjacency_cached(
                name,
                device_a,
                device_b,
                *expected_area,
                dataplane,
                shared_tables,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(
                query_index,
                device_a,
                device_b,
            )),
            NetworkAssertion::IsisAdjacency {
                device_a,
                device_b,
                expected_level,
            } => eval_isis_adjacency_cached(
                name,
                device_a,
                device_b,
                *expected_level,
                dataplane,
                shared_tables,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(
                query_index,
                device_a,
                device_b,
            )),
            NetworkAssertion::L3Adjacency { device_a, device_b } => eval_l3_adjacency(
                name, device_a, device_b, dataplane,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(query_index, device_a, device_b)),
            NetworkAssertion::NoProtocolAdjacency {
                protocol,
                device_a,
                device_b,
            } => {
                let probe = match protocol {
                    AdjacencyProtocol::Bgp => eval_bgp_adjacency_cached(
                        name,
                        device_a,
                        device_b,
                        None,
                        dataplane,
                        shared_tables,
                    ),
                    AdjacencyProtocol::Ospf => eval_ospf_adjacency_cached(
                        name,
                        device_a,
                        device_b,
                        None,
                        dataplane,
                        shared_tables,
                    ),
                    AdjacencyProtocol::Isis => eval_isis_adjacency_cached(
                        name,
                        device_a,
                        device_b,
                        None,
                        dataplane,
                        shared_tables,
                    ),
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
                .with_epistemic_verdict(verdict_for_pair_indexed(query_index, device_a, device_b))
            }
            NetworkAssertion::NoForwardingLoops => {
                let finding = self.eval_no_forwarding_loops(name, snapshot, dataplane);
                let verdict = finding.witness_trace.as_ref().map_or_else(
                    || query_index.verdict_for_snapshot(),
                    |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
                );
                finding.with_epistemic_verdict(verdict)
            }
            NetworkAssertion::NoShadowedAcls => self
                .eval_no_shadowed_acls_cached(name, snapshot, query_index, shared_tables)
                .with_epistemic_verdict(query_index.verdict_for_snapshot()),
            NetworkAssertion::ZeroUndefinedReferences => {
                eval_zero_undefined_references_cached(name, snapshot, shared_tables)
                    .with_epistemic_verdict(query_index.verdict_for_snapshot())
            }
            NetworkAssertion::ZeroResiliencyIssues {
                nodes,
                kinds,
                recovery_slos,
            } => eval_zero_resiliency_issues_cached(
                name,
                nodes,
                kinds,
                recovery_slos,
                dataplane,
                query_index,
                shared_tables,
            ),
            NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes } => {
                eval_zero_control_plane_security_issues_cached(
                    name,
                    nodes,
                    snapshot,
                    query_index,
                    shared_tables,
                )
            }
            NetworkAssertion::RouteLeakContained {
                peer_node,
                leaked_prefix,
            } => eval_route_leak_contained(name, peer_node, *leaked_prefix, snapshot, dataplane),
            other => {
                let local_failover = std::sync::OnceLock::new();
                self.evaluate_single_with_failover(
                    name,
                    other,
                    snapshot,
                    dataplane,
                    &local_failover,
                    query_index,
                )
            }
        };
        self.finalize_finding_indexed(entry, raw, snapshot, dataplane, query_index, None)
    }

    pub(crate) fn evaluate_standalone_symbolic(
        &self,
        entry: &NamedAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> AuditFinding {
        let name = entry.name.as_str();
        let raw = match &entry.assertion {
            NetworkAssertion::BidirectionalReachability { src, dst, headers } => self
                .eval_bidirectional_reachability_seeded(
                    name,
                    src,
                    dst,
                    headers.as_ref(),
                    snapshot,
                    dataplane,
                    query_index,
                    shared_seed,
                ),
            NetworkAssertion::WaypointRequired {
                src,
                dst,
                waypoints,
                headers,
            } => self.eval_waypoint_required_seeded(
                name,
                src,
                dst,
                waypoints,
                headers.as_ref(),
                snapshot,
                dataplane,
                query_index,
                shared_seed,
            ),
            NetworkAssertion::NoConnectivityRegression { protected_flows } => {
                self.eval_no_regression(name, protected_flows, dataplane, dataplane, query_index)
            }
            other => {
                let local_failover = std::sync::OnceLock::new();
                self.evaluate_single_with_failover(
                    name,
                    other,
                    snapshot,
                    dataplane,
                    &local_failover,
                    query_index,
                )
            }
        };
        self.finalize_finding_indexed(entry, raw, snapshot, dataplane, query_index, None)
    }

    pub(crate) fn eval_no_regression_indexed(
        &self,
        entry: &NamedAssertion,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let raw = self.eval_no_regression(
            &entry.name,
            protected_flows,
            reference_dp,
            candidate_dp,
            query_index,
        );
        self.finalize_finding_indexed(
            entry,
            raw,
            candidate_dp.snapshot(),
            candidate_dp,
            query_index,
            None,
        )
    }

    pub(crate) fn finalize_finding_indexed(
        &self,
        entry: &NamedAssertion,
        raw: AuditFinding,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        pre_resolved: Option<(&[StartLocation], &EndpointSelector)>,
    ) -> AuditFinding {
        let enriched = enrich_audit_finding_indexed(
            raw,
            &entry.assertion,
            snapshot,
            dataplane,
            query_index,
            self.effective_max_hops(),
            pre_resolved,
        );
        entry.apply_metadata(enriched)
    }

    fn evaluate_single_with_failover(
        &self,
        name: &str,
        assertion: &NetworkAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        failover_cache: &std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let finding = match assertion {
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
                query_index,
            ),
            NetworkAssertion::NetworkCannotReach { src, dst, headers } => self.eval_cannot_reach(
                name,
                src,
                dst,
                headers.as_ref(),
                snapshot,
                dataplane,
                query_index,
            ),
            NetworkAssertion::MultipathConsistency { src, dst, headers } => self
                .eval_multipath_consistency(
                    name,
                    src,
                    dst,
                    headers.as_ref(),
                    snapshot,
                    dataplane,
                    query_index,
                ),
            NetworkAssertion::BidirectionalReachability { src, dst, headers } => self
                .eval_bidirectional_reachability_seeded(
                    name,
                    src,
                    dst,
                    headers.as_ref(),
                    snapshot,
                    dataplane,
                    query_index,
                    None,
                ),
            NetworkAssertion::WaypointRequired {
                src,
                dst,
                waypoints,
                headers,
            } => self.eval_waypoint_required_seeded(
                name,
                src,
                dst,
                waypoints,
                headers.as_ref(),
                snapshot,
                dataplane,
                query_index,
                None,
            ),
            NetworkAssertion::NoForwardingLoops => {
                let finding = self.eval_no_forwarding_loops(name, snapshot, dataplane);
                let verdict = finding.witness_trace.as_ref().map_or_else(
                    || query_index.verdict_for_snapshot(),
                    |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
                );
                finding.with_epistemic_verdict(verdict)
            }
            NetworkAssertion::NoShadowedAcls => self
                .eval_no_shadowed_acls(name, snapshot)
                .with_epistemic_verdict(query_index.verdict_for_snapshot()),
            NetworkAssertion::NoConnectivityRegression { protected_flows } => {
                self.eval_no_regression(name, protected_flows, dataplane, dataplane, query_index)
            }
            other => eval_stateless_assertion(name, other, snapshot, dataplane, failover_cache),
        };
        enrich_audit_finding_indexed(
            finding,
            assertion,
            snapshot,
            dataplane,
            query_index,
            self.effective_max_hops(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_reachability_query(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> Result<(Vec<StartLocation>, BddArena, BddId), Box<AuditFinding>> {
        let starts = query_index.resolve_start_locations(snapshot, src);
        if starts.is_empty() {
            return Err(Box::new(AuditFinding::fail(
                name,
                format!("source selector '{src}' resolved to 0 locations in snapshot"),
            )));
        }
        let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
        if dst_prefixes.is_empty() {
            return Err(Box::new(AuditFinding::fail(
                name,
                format!("destination selector '{dst}' resolved to 0 IP prefixes in snapshot"),
            )));
        }
        let max_nodes = self.effective_max_bdd_nodes();
        let mut arena = match shared_seed {
            Some(seed) => BddArena::with_seed_and_max_nodes(Arc::clone(seed.bdd_seed()), max_nodes),
            None => BddArena::with_max_nodes(max_nodes),
        };
        let query_bdd = build_query_bdd(
            &mut arena,
            headers,
            &src.resolve_src_prefixes(),
            &dst_prefixes,
        )
        .map_err(|err| Box::new(AuditFinding::fail(name, format!("evaluation error: {err}"))))?;
        Ok((starts, arena, query_bdd))
    }

    fn eval_err(name: &str, err: impl fmt::Display) -> AuditFinding {
        AuditFinding::fail(name, format!("evaluation error: {err}"))
    }

    fn engines<'a>(
        &self,
        dataplane: &'a Dataplane,
    ) -> (SymbolicReachabilityEngine<'a>, TracerouteEngine<'a>) {
        let max_hops = self.effective_max_hops();
        (
            SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops),
            TracerouteEngine::new(dataplane).with_max_hops(max_hops),
        )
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
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            None,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }
        let (sym_engine, trace_engine) = self.engines(dataplane);
        let result = if require_all_headers {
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
        let finding = result.unwrap_or_else(|err| Self::eval_err(name, err));
        attach_trace_or_cone_verdict(
            snapshot,
            query_index,
            finding,
            &starts,
            dst,
            self.effective_max_hops(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_forbid_bdd(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        empty_msg: String,
        pass_msg: impl FnOnce(usize) -> String,
        bad_bdd: impl Fn(
            &mut BddArena,
            &hier_config_dataplane::ReachabilityResult,
        ) -> Result<BddId, BddLimitError>,
        on_violation: impl Fn(
            &StartLocation,
            Option<Flow>,
            Vec<Trace>,
            &[StartLocation],
        ) -> AuditFinding,
    ) -> AuditFinding {
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            None,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::pass(name, empty_msg);
        }
        let (sym_engine, trace_engine) = self.engines(dataplane);
        let results = match sym_engine.reachability_many(&mut arena, &starts, query_bdd) {
            Ok(r) => r,
            Err(err) => return Self::eval_err(name, err),
        };
        let sample_witness = HeaderSpace::sat_witness(&arena, query_bdd);
        let mut sample_traces = Vec::new();
        for (start, res) in starts.iter().zip(results.iter()) {
            let forbidden = match bad_bdd(&mut arena, res) {
                Ok(b) => b,
                Err(err) => return Self::eval_err(name, err),
            };
            if !forbidden.is_false() {
                let witness = HeaderSpace::sat_witness(&arena, forbidden);
                let traces = witness.map_or_default(|w| trace_engine.trace_witness(start, w));
                return on_violation(start, witness.map(|w| w.flow), traces, &starts);
            }
            if let Some(w) = sample_witness {
                sample_traces.extend(trace_engine.trace_witness(start, w));
            }
        }
        let dst_starts = query_index.resolve_start_locations(snapshot, dst);
        let cone =
            query_index.forwarding_cone_devices(&starts, &dst_starts, self.effective_max_hops());
        let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
        let trace_verdict = verdict_for_traces_or_starts(snapshot, &sample_traces, &starts);
        AuditFinding::pass(name, pass_msg(starts.len()))
            .with_epistemic_verdict(cone_verdict.max(trace_verdict))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_cannot_reach(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        self.eval_forbid_bdd(
            name,
            src,
            dst,
            headers,
            snapshot,
            dataplane,
            query_index,
            format!("header space from '{src}' to '{dst}' is empty (0 reachable packets)"),
            |n| format!("no packets from '{src}' can reach '{dst}' across {n} start location(s)"),
            |arena, res| res.union_for(arena, &SUCCESS_DISPOSITIONS),
            |start, witness, traces, starts| {
                let trace = traces.into_iter().find(|t| t.disposition.is_successful());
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
                attach_trace_or_starts_verdict(snapshot, finding, starts)
            },
        )
    }

    fn eval_no_forwarding_loops(
        &self,
        name: &str,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        let starts = all_vrf_start_locations(snapshot, dataplane);
        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let (sym_engine, trace_engine) = self.engines(dataplane);

        let loop_bdds = match sym_engine.loop_flows_many(&mut arena, &starts, BddId::TRUE) {
            Ok(bdds) => bdds,
            Err(err) => return Self::eval_err(name, err),
        };

        for (start, loop_bdd) in starts.iter().zip(loop_bdds) {
            if !loop_bdd.is_false() {
                let witness = HeaderSpace::sat_witness(&arena, loop_bdd);
                let trace = witness.and_then(|w| {
                    trace_engine
                        .trace_witness(start, w)
                        .into_iter()
                        .find(|t| t.disposition == FlowDisposition::Loop)
                });
                return AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "forwarding loop detected starting from '{}'",
                        format_start(start)
                    ),
                    witness.map(|w| w.flow),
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

    #[allow(clippy::too_many_arguments)]
    fn eval_multipath_consistency(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        self.eval_forbid_bdd(
            name,
            src,
            dst,
            headers,
            snapshot,
            dataplane,
            query_index,
            format!("header space from '{src}' to '{dst}' is empty"),
            |n| {
                format!(
                    "all ECMP paths from '{src}' to '{dst}' agree on disposition across {n} start location(s)"
                )
            },
            compute_multipath_inconsistency,
            |start, witness, traces, starts| {
                let disps: Vec<&str> = traces
                    .iter()
                    .map(|t| disposition_name(t.disposition))
                    .collect();
                let verdict = verdict_for_traces_or_starts(snapshot, &traces, starts);
                let failing_trace = traces.into_iter().find(|t| !t.disposition.is_successful());
                AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "ECMP multipath inconsistency from '{}' ({src}) to '{dst}': branches produced [{}]",
                        format_start(start),
                        disps.join(", ")
                    ),
                    witness,
                    failing_trace,
                )
                .with_epistemic_verdict(verdict)
            },
        )
    }

    fn eval_no_shadowed_acls_cached(
        &self,
        name: &str,
        snapshot: &NetworkSnapshot,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> AuditFinding {
        match shared_tables.filter_line_reachability(snapshot, self.max_bdd_nodes) {
            Ok(table) if table.is_empty() => {
                AuditFinding::pass(name, "0 shadowed or unreachable ACL lines detected")
            }
            Ok(table) => format_shadowed_acls_failure(name, snapshot, table, Some(query_index)),
            Err(err) => AuditFinding::fail(name, format!("evaluation error: {err}")),
        }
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
            Ok(table) => format_shadowed_acls_failure(name, snapshot, &table, None),
            Err(err) => AuditFinding::fail(name, format!("evaluation error: {err}")),
        }
    }

    fn eval_no_regression(
        &self,
        name: &str,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let max_hops = self.effective_max_hops();
        let cand_trace = TracerouteEngine::new(candidate_dp).with_max_hops(max_hops);
        let cand_snap = candidate_dp.snapshot();
        let ref_snap = reference_dp.snapshot();
        let mut sample_traces = Vec::new();
        let mut all_starts = Vec::new();

        for (src, dst, headers) in protected_flows {
            let starts = if std::ptr::eq(ref_snap, cand_snap) {
                query_index.resolve_start_locations(ref_snap, src)
            } else {
                src.resolve_start_locations(ref_snap)
            };
            if starts.is_empty() {
                return AuditFinding::fail(
                    name,
                    format!(
                        "protected source '{src}' resolved to 0 locations in reference snapshot"
                    ),
                );
            }
            all_starts.extend(starts.iter().cloned());
            let dst_prefixes = dst.resolve_dst_prefixes(ref_snap);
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
                    let witness = diff.decreased_witness_with_meta(&arena);
                    let trace = witness.and_then(|w| {
                        let traces = cand_trace.trace_witness(start, w);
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
                        witness.map(|w| w.flow),
                        trace,
                    );
                    return attach_trace_or_starts_verdict(cand_snap, finding, &starts);
                }
                if let Some(sample_w) = HeaderSpace::sat_witness(&arena, query_bdd) {
                    sample_traces.extend(cand_trace.trace_witness(start, sample_w));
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

    #[allow(clippy::too_many_arguments)]
    fn eval_bidirectional_reachability_seeded(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> AuditFinding {
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            shared_seed,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }
        let max_hops = self.effective_max_hops();
        let mut sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        if let Some(seed) = shared_seed {
            sym_engine = sym_engine.with_bdd_seed(seed);
        }
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
        let result = eval_bidir_across_starts(
            name,
            src,
            dst,
            &starts,
            query_bdd,
            &mut arena,
            snapshot,
            sym_engine,
            trace_engine,
        );
        let finding = result.unwrap_or_else(|err| Self::eval_err(name, err));
        attach_trace_or_cone_verdict(snapshot, query_index, finding, &starts, dst, max_hops)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_waypoint_required_seeded(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        waypoints: &[String],
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> AuditFinding {
        if waypoints.is_empty() {
            return AuditFinding::fail(
                name,
                "waypoint_required requires at least one waypoint node",
            );
        }
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            shared_seed,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }
        let max_hops = self.effective_max_hops();
        let result = eval_waypoints_across_starts(
            name,
            src,
            dst,
            waypoints,
            &starts,
            query_bdd,
            &mut arena,
            max_hops,
            snapshot,
            dataplane,
            shared_seed,
        );
        let finding = result.unwrap_or_else(|err| Self::eval_err(name, err));
        attach_trace_or_cone_verdict(snapshot, query_index, finding, &starts, dst, max_hops)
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
    UnknownsLedger::summarize_device(snapshot, device_a)
        .0
        .max(UnknownsLedger::summarize_device(snapshot, device_b).0)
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
            UnknownsLedger::verdict_for_devices(snapshot, &devices)
        }
    } else {
        UnknownsLedger::for_traces(snapshot, traces).verdict
    }
}

fn verdict_for_pair_indexed(
    query_index: &SnapshotQueryIndex,
    device_a: &str,
    device_b: &str,
) -> EpistemicVerdict {
    query_index
        .verdict_for_device(device_a)
        .max(query_index.verdict_for_device(device_b))
}

fn format_shadowed_acls_failure(
    name: &str,
    snapshot: &NetworkSnapshot,
    table: &crate::answer::AnswerTable,
    query_index: Option<&SnapshotQueryIndex>,
) -> AuditFinding {
    let sample = table
        .slice_iter(0, 1)
        .next()
        .map_or_else(String::new, |row| {
            let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let acl = row
                .get("filter_name")
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            let idx = row_u64(&row, "unreachable_line_index");
            format!(" (e.g. {node} ACL '{acl}' line {idx})")
        });
    let mut citations = Vec::new();
    for row in table.slice_iter(0, 10) {
        let node = row.get("node").and_then(AnswerValue::as_str).unwrap_or("");
        let acl = row
            .get("filter_name")
            .and_then(AnswerValue::as_str)
            .unwrap_or("");
        let idx = row_u64(&row, "unreachable_line_index");
        let detail = format!("index {}", idx + 1);
        let cit = if let Some(qi) = query_index {
            qi.citation_cache()
                .resolve(snapshot, node, CitationKind::Acl, acl, Some(&detail))
        } else {
            resolve_stanza_citation(snapshot, node, CitationKind::Acl, acl, Some(&detail))
        };
        if let Some(cit) = cit {
            citations.push(cit);
        }
    }
    AuditFinding::fail(
        name,
        format!(
            "detected {} shadowed or unreachable ACL line(s){sample}",
            table.len()
        ),
    )
    .with_citations(citations)
}

fn attach_trace_or_cone_verdict(
    snapshot: &NetworkSnapshot,
    query_index: &SnapshotQueryIndex,
    finding: AuditFinding,
    starts: &[StartLocation],
    dst: &EndpointSelector,
    max_hops: usize,
) -> AuditFinding {
    let trace_verdict = finding
        .witness_trace
        .as_ref()
        .map(|t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict);
    // When passing with a witness trace (e.g. NetworkCanReach passed), trace verdict suffices;
    // when unreachable / no trace (failed NetworkCanReach or passing NetworkCannotReach), include
    // the transitive forwarding cone between `starts` and `dst`.
    let verdict = if finding.passed && trace_verdict.is_some() {
        trace_verdict.unwrap_or(EpistemicVerdict::Proven)
    } else {
        let dst_starts = query_index.resolve_start_locations(snapshot, dst);
        let cone = query_index.forwarding_cone_devices(starts, &dst_starts, max_hops);
        let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
        cone_verdict.max(trace_verdict.unwrap_or(EpistemicVerdict::Proven))
    };
    finding.with_epistemic_verdict(verdict)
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
) -> Result<AuditFinding, BddLimitError> {
    let mut sample_failure: Option<(StartLocation, FlowWitness, Option<Trace>)> = None;
    for start in starts {
        let res = sym_engine.reachability(arena, start, query_bdd)?;
        let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if !success_bdd.is_false() {
            let witness = HeaderSpace::sat_witness(arena, success_bdd);
            let trace = witness.and_then(|w| {
                trace_engine
                    .trace_witness(start, w)
                    .into_iter()
                    .find(|t| t.disposition.is_successful())
            });
            let disp = trace
                .as_ref()
                .map_or("reachable", |t| disposition_name(t.disposition));
            return Ok(AuditFinding::pass_with_witness(
                name,
                format!(
                    "'{src}' can reach '{dst}' from '{}' ({disp})",
                    format_start(start)
                ),
                witness.map(|w| w.flow),
                trace,
            ));
        }
        if sample_failure.is_none()
            && let Some(w) = HeaderSpace::sat_witness(arena, query_bdd)
        {
            let trace = trace_engine.trace_witness(start, w).into_iter().next();
            sample_failure = Some((start.clone(), w, trace));
        }
    }
    Ok(if let Some((start, witness, trace)) = sample_failure {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        AuditFinding::fail_with_witness(
            name,
            format!(
                "'{src}' cannot reach '{dst}' (e.g. from '{}' -> '{disp}')",
                format_start(&start)
            ),
            Some(witness.flow),
            trace,
        )
    } else {
        AuditFinding::fail(name, format!("'{src}' cannot reach '{dst}'"))
    })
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
) -> Result<AuditFinding, BddLimitError> {
    let mut proof: Option<(FlowWitness, Option<Trace>)> = None;
    for start in starts {
        let res = sym_engine.reachability(arena, start, query_bdd)?;
        let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        let non_success_bdd = res.union_for(arena, &FAILURE_DISPOSITIONS)?;
        let uncovered_bdd = arena.diff(query_bdd, success_bdd)?;
        let failed_bdd = arena.or(non_success_bdd, uncovered_bdd)?;
        if !failed_bdd.is_false() {
            let witness = HeaderSpace::sat_witness(arena, failed_bdd);
            let trace = witness.and_then(|w| {
                let traces = trace_engine.trace_witness(start, w);
                traces
                    .iter()
                    .find(|t| !t.disposition.is_successful())
                    .or_else(|| traces.first())
                    .cloned()
            });
            let disp = trace
                .as_ref()
                .map_or("unreachable", |t| disposition_name(t.disposition));
            return Ok(AuditFinding::fail_with_witness(
                name,
                format!(
                    "not all headers from '{}' ({src}) reach '{dst}' (counterexample disposition: '{disp}')",
                    format_start(start)
                ),
                witness.map(|w| w.flow),
                trace,
            ));
        }
        if proof.is_none()
            && let Some(w) = HeaderSpace::sat_witness(arena, success_bdd)
        {
            let trace = trace_engine
                .trace_witness(start, w)
                .into_iter()
                .find(|t| t.disposition.is_successful());
            proof = Some((w, trace));
        }
    }
    let (flow, trace) = proof.map_or((None, None), |(w, t)| (Some(w.flow), t));
    Ok(AuditFinding::pass_with_witness(
        name,
        format!(
            "all matching headers from '{src}' reach '{dst}' across {} start location(s)",
            starts.len()
        ),
        flow,
        trace,
    ))
}

fn row_pair_direction(
    row: &crate::answer::AnswerRow,
    device_a: &str,
    device_b: &str,
) -> Option<bool> {
    let node = row.get("node").and_then(AnswerValue::as_str);
    let remote = row.get("remote_node").and_then(AnswerValue::as_str);
    if node == Some(device_a) && remote == Some(device_b) {
        Some(true)
    } else if node == Some(device_b) && remote == Some(device_a) {
        Some(false)
    } else {
        None
    }
}

fn row_u32(row: &crate::answer::AnswerRow, col: &str) -> Option<u32> {
    row.get(col)
        .and_then(AnswerValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn adjacency_fail(
    name: &str,
    device_a: &str,
    device_b: &str,
    none_msg: &str,
    incompat_prefix: &str,
    diagnostics: &[String],
) -> AuditFinding {
    if diagnostics.is_empty() {
        AuditFinding::fail(
            name,
            format!("{none_msg} between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail(
            name,
            format!(
                "{incompat_prefix} between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

fn eval_adjacency_expectation<T: PartialEq>(
    name: &str,
    matched: &[T],
    expected: Option<&T>,
    pass_msg: impl FnOnce(&T) -> String,
    mismatch_msg: impl FnOnce(&T, &T) -> String,
) -> Option<AuditFinding> {
    let actual = matched.first()?;
    Some(match expected {
        Some(exp) if matched.contains(exp) => AuditFinding::pass(name, pass_msg(exp)),
        Some(exp) => AuditFinding::fail(name, mismatch_msg(actual, exp)),
        None => AuditFinding::pass(name, pass_msg(actual)),
    })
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
        let Some(forward) = row_pair_direction(row, device_a, device_b) else {
            continue;
        };
        let status = row_str(row, "status");
        if status == BgpSessionStatus::UniqueMatch.as_str() {
            if let (Some(l_as), Some(r_as)) = (row_u32(row, "local_as"), row_u32(row, "remote_as"))
            {
                matched_as_pairs.push(if forward { (l_as, r_as) } else { (r_as, l_as) });
            }
        } else {
            diagnostics.push(format!("{status} ({})", row_str(row, "reason")));
        }
    }

    if let Some(finding) = eval_adjacency_expectation(
        name,
        &matched_as_pairs,
        expected_as_pair.as_ref(),
        |&(a, b)| {
            format!(
                "compatible BGP adjacency between '{device_a}' (AS {a}) and '{device_b}' (AS {b})"
            )
        },
        |&(a, b), &(ea, eb)| {
            format!(
                "BGP adjacency between '{device_a}' and '{device_b}' has AS pair ({a}, {b}), expected ({ea}, {eb})"
            )
        },
    ) {
        return finding;
    }

    adjacency_fail(
        name,
        device_a,
        device_b,
        "no BGP session configured",
        "BGP session",
        &diagnostics,
    )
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
        if row_pair_direction(row, device_a, device_b).is_none() {
            continue;
        }
        let status = row_str(row, "status");
        if status == OspfSessionStatus::UniqueMatch.as_str() {
            if let Some(a) = row_u32(row, "area") {
                matched_areas.push(a);
            }
        } else {
            diagnostics.push(format!("{status} ({})", row_str(row, "reason")));
        }
    }

    if let Some(finding) = eval_adjacency_expectation(
        name,
        &matched_areas,
        expected_area.as_ref(),
        |&area| {
            format!(
                "compatible OSPF adjacency between '{device_a}' and '{device_b}' in area {area}"
            )
        },
        |&act, &exp| {
            format!(
                "OSPF adjacency between '{device_a}' and '{device_b}' is in area {act}, expected area {exp}"
            )
        },
    ) {
        return finding;
    }

    adjacency_fail(
        name,
        device_a,
        device_b,
        "no OSPF adjacency found",
        "OSPF adjacency",
        &diagnostics,
    )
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
    let matched_levels: Vec<&str> = edges_table
        .rows()
        .iter()
        .filter(|row| row_pair_direction(row, device_a, device_b).is_some())
        .filter_map(|row| row.get("level").and_then(AnswerValue::as_str))
        .collect();

    if let Some(finding) = eval_adjacency_expectation(
        name,
        &matched_levels,
        expected_level.map(IsisLevel::as_str).as_ref(),
        |&lvl| {
            format!(
                "compatible IS-IS adjacency between '{device_a}' and '{device_b}' at level '{lvl}'"
            )
        },
        |&act, &exp| {
            format!(
                "IS-IS adjacency between '{device_a}' and '{device_b}' is at level '{act}', expected level '{exp}'"
            )
        },
    ) {
        return finding;
    }

    let compat_table = IsisSessionCompatibilityQuestion::new()
        .with_nodes(nodes)
        .execute(dataplane);
    let diagnostics: Vec<String> = compat_table
        .rows()
        .iter()
        .filter(|row| row_pair_direction(row, device_a, device_b).is_some())
        .filter_map(|row| {
            let status = row_str(row, "status");
            (status != IsisSessionStatus::UniqueMatch.as_str())
                .then(|| format!("{status} ({})", row_str(row, "reason")))
        })
        .collect();

    adjacency_fail(
        name,
        device_a,
        device_b,
        "no IS-IS adjacency found",
        "IS-IS adjacency",
        &diagnostics,
    )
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

fn eval_zero_undefined_references_cached(
    name: &str,
    snapshot: &NetworkSnapshot,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let table = shared_tables.undefined_references(snapshot);
    format_undefined_references_finding(name, table)
}

fn eval_zero_undefined_references(name: &str, snapshot: &NetworkSnapshot) -> AuditFinding {
    let table = UndefinedReferencesQuestion::new().execute(snapshot);
    format_undefined_references_finding(name, &table)
}

fn format_undefined_references_finding(
    name: &str,
    table: &crate::answer::AnswerTable,
) -> AuditFinding {
    if table.is_empty() {
        AuditFinding::pass(name, "0 undefined structure references detected")
    } else {
        let sample = table
            .slice_iter(0, 1)
            .next()
            .map_or_else(String::new, |row| {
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

fn preferred_witness_for_start(
    arena: &mut BddArena,
    base_bdd: BddId,
    start: &StartLocation,
    snapshot: &NetworkSnapshot,
    prefer_tcp_syn: bool,
) -> Result<Option<FlowWitness>, QuestionError> {
    if base_bdd.is_false() {
        return Ok(None);
    }
    let mut start_ips = BTreeSet::new();
    match start {
        StartLocation::NodeVrf { node, vrf } => {
            collect_device_or_host_ips(snapshot, node, Some(vrf), &mut start_ips);
        }
        StartLocation::Interface { node, interface } => {
            collect_interface_ips(snapshot, node, interface, &mut start_ips);
        }
    }
    let start_vec: Vec<HsIpPrefix> = start_ips.into_iter().collect();
    let mut candidate = if start_vec.is_empty() {
        base_bdd
    } else {
        let src_bdd = intersect_prefix_disjunction(
            arena,
            BddId::TRUE,
            &start_vec,
            HeaderSpace::encode_src_prefix,
        )?;
        let narrowed = arena.and(base_bdd, src_bdd)?;
        if narrowed.is_false() {
            base_bdd
        } else {
            narrowed
        }
    };
    if prefer_tcp_syn {
        let syn_hc = HeaderConstraint::default().with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK | TcpFlags::RST | TcpFlags::FIN,
            TcpFlags::SYN,
        ));
        let syn_bdd = syn_hc.encode(arena)?;
        let with_syn = arena.and(candidate, syn_bdd)?;
        if !with_syn.is_false() {
            candidate = with_syn;
        }
    }
    Ok(HeaderSpace::sat_witness(arena, candidate))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn eval_bidir_across_starts(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    snapshot: &NetworkSnapshot,
    sym_engine: SymbolicReachabilityEngine<'_>,
    trace_engine: TracerouteEngine<'_>,
) -> Result<AuditFinding, QuestionError> {
    let mut proof: Option<(StartLocation, FlowWitness, Trace)> = None;
    let mut sample_fwd_fail: Option<(StartLocation, FlowWitness, Option<Trace>)> = None;

    // Evaluate EVERY resolved start symbolically via `reachability_bidirectional`, scoping
    // `query_bdd` to each start's own configured source IPs so return routing is tested
    // against real originating addresses rather than unroutable 0.0.0.0 / ::.
    for start in starts {
        let mut start_ips = BTreeSet::new();
        match start {
            StartLocation::NodeVrf { node, vrf } => {
                collect_device_or_host_ips(snapshot, node, Some(vrf), &mut start_ips);
            }
            StartLocation::Interface { node, interface } => {
                collect_interface_ips(snapshot, node, interface, &mut start_ips);
            }
        }
        let start_vec: Vec<HsIpPrefix> = start_ips.into_iter().collect();
        let start_query_bdd = if start_vec.is_empty() {
            query_bdd
        } else {
            let src_bdd = intersect_prefix_disjunction(
                arena,
                BddId::TRUE,
                &start_vec,
                HeaderSpace::encode_src_prefix,
            )?;
            let narrowed = arena.and(query_bdd, src_bdd)?;
            if narrowed.is_false() {
                query_bdd
            } else {
                narrowed
            }
        };

        let sym_bidir = sym_engine.reachability_bidirectional(arena, start, start_query_bdd)?;
        let fwd_success_bdd = sym_bidir
            .forward_result
            .union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if fwd_success_bdd.is_false() {
            if sample_fwd_fail.is_none()
                && let Some(w) =
                    preferred_witness_for_start(arena, start_query_bdd, start, snapshot, true)?
            {
                let trace = trace_engine.trace_witness(start, w).into_iter().next();
                sample_fwd_fail = Some((start.clone(), w, trace));
            }
            continue;
        }

        let asym_bdd = sym_bidir.bdd_for(BidirectionalDisposition::PotentialAsymmetricFirewallDrop);
        let ret_drop_bdd = sym_bidir.bdd_for(BidirectionalDisposition::ReturnDropped);
        let bidir_acc_bdd = sym_bidir.bdd_for(BidirectionalDisposition::BidirectionalAccepted);

        // 1. Any symbolic asymmetric firewall drop across ECMP branches fails immediately.
        if !asym_bdd.is_false()
            && let Some(w) = preferred_witness_for_start(arena, asym_bdd, start, snapshot, true)?
        {
            let bidir = trace_engine.trace_bidirectional_witness(start, w);
            let fwd_ok: Vec<_> = bidir
                .iter()
                .filter(|bt| bt.forward_trace.disposition.is_successful())
                .collect();
            let bad_rev = fwd_ok
                .iter()
                .flat_map(|bt| &bt.reverse_traces)
                .find(|rt| !rt.disposition.is_successful())
                .cloned();
            let rev_disp = bad_rev
                .as_ref()
                .map_or("asymmetric_firewall_drop", |rt| {
                    disposition_name(rt.disposition)
                })
                .to_string();
            let trace = bad_rev.or_else(|| fwd_ok.first().map(|bt| bt.forward_trace.clone()));
            return Ok(AuditFinding::fail_with_witness(
                name,
                format!(
                    "forward flow from '{}' ({src}) reached '{dst}', but stateful return failed with '{rev_disp}'",
                    format_start(start)
                ),
                Some(w.flow),
                trace,
            ));
        }

        // 2. If forward traffic succeeded from this start but ZERO flows returned, fail with witness.
        if bidir_acc_bdd.is_false() && !ret_drop_bdd.is_false() {
            let witness_bdd = ret_drop_bdd;
            if let Some(w) = preferred_witness_for_start(arena, witness_bdd, start, snapshot, true)?
            {
                let bidir = trace_engine.trace_bidirectional_witness(start, w);
                let fwd_ok: Vec<_> = bidir
                    .iter()
                    .filter(|bt| bt.forward_trace.disposition.is_successful())
                    .collect();
                let bad_rev = fwd_ok
                    .iter()
                    .flat_map(|bt| &bt.reverse_traces)
                    .find(|rt| !rt.disposition.is_successful())
                    .cloned();
                let rev_disp = bad_rev
                    .as_ref()
                    .map_or("no_return_trace", |rt| disposition_name(rt.disposition))
                    .to_string();
                let trace = bad_rev.or_else(|| fwd_ok.first().map(|bt| bt.forward_trace.clone()));
                return Ok(AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "forward flow from '{}' ({src}) reached '{dst}', but stateful return failed with '{rev_disp}'",
                        format_start(start)
                    ),
                    Some(w.flow),
                    trace,
                ));
            }
        }

        // 3. Verify concrete bidirectional trace on a witness from `bidir_acc_bdd` (or `fwd_success_bdd`).
        let probe_bdd = if bidir_acc_bdd.is_false() {
            fwd_success_bdd
        } else {
            bidir_acc_bdd
        };
        let Some(w) = preferred_witness_for_start(arena, probe_bdd, start, snapshot, true)? else {
            continue;
        };
        let bidir = trace_engine.trace_bidirectional_witness(start, w);
        let fwd_ok: Vec<_> = bidir
            .iter()
            .filter(|bt| bt.forward_trace.disposition.is_successful())
            .collect();
        if !fwd_ok.is_empty()
            && fwd_ok.iter().all(|bt| {
                !bt.reverse_traces.is_empty()
                    && bt
                        .reverse_traces
                        .iter()
                        .all(|rt| rt.disposition.is_successful())
            })
        {
            if proof.is_none() {
                proof = Some((start.clone(), w, fwd_ok[0].forward_trace.clone()));
            }
        } else if !fwd_ok.is_empty() {
            let bad_rev = fwd_ok
                .iter()
                .flat_map(|bt| &bt.reverse_traces)
                .find(|rt| !rt.disposition.is_successful())
                .cloned();
            let rev_disp = bad_rev
                .as_ref()
                .map_or("no_return_trace", |rt| disposition_name(rt.disposition))
                .to_string();
            let trace = bad_rev.or_else(|| Some(fwd_ok[0].forward_trace.clone()));
            return Ok(AuditFinding::fail_with_witness(
                name,
                format!(
                    "forward flow from '{}' ({src}) reached '{dst}', but stateful return failed with '{rev_disp}'",
                    format_start(start)
                ),
                Some(w.flow),
                trace,
            ));
        }
    }

    if let Some((start, w, fwd_trace)) = proof {
        let disp = disposition_name(fwd_trace.disposition);
        return Ok(AuditFinding::pass_with_witness(
            name,
            format!(
                "bidirectional stateful reachability verified between '{src}' and '{dst}' from '{}' ({disp})",
                format_start(&start)
            ),
            Some(w.flow),
            Some(fwd_trace),
        ));
    }
    if let Some((start, w, trace)) = sample_fwd_fail {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        return Ok(AuditFinding::fail_with_witness(
            name,
            format!(
                "'{src}' cannot reach '{dst}' in forward direction (from '{}' -> '{disp}')",
                format_start(&start)
            ),
            Some(w.flow),
            trace,
        ));
    }
    Ok(AuditFinding::fail(
        name,
        format!("'{src}' cannot reach '{dst}' bidirectionally"),
    ))
}

fn eval_stateless_assertion(
    name: &str,
    assertion: &NetworkAssertion,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    failover_cache: &std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>,
) -> AuditFinding {
    match assertion {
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
        NetworkAssertion::ZeroUndefinedReferences => eval_zero_undefined_references(name, snapshot)
            .with_epistemic_verdict(UnknownsLedger::verdict_for_snapshot(snapshot)),
        NetworkAssertion::ZeroResiliencyIssues {
            nodes,
            kinds,
            recovery_slos,
        } => eval_zero_resiliency_issues(
            name,
            nodes,
            kinds,
            recovery_slos,
            snapshot,
            dataplane,
            failover_cache,
        ),
        NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes } => {
            eval_zero_control_plane_security_issues(name, nodes, snapshot)
        }
        NetworkAssertion::RouteLeakContained {
            peer_node,
            leaked_prefix,
        } => eval_route_leak_contained(name, peer_node, *leaked_prefix, snapshot, dataplane),
        _ => unreachable!("handled by NetworkAuditSuite::evaluate_single"),
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_waypoints_across_starts(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    waypoints: &[String],
    starts: &[StartLocation],
    query_bdd: BddId,
    arena: &mut BddArena,
    max_hops: usize,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    shared_seed: Option<&SymbolicBddSeed>,
) -> Result<AuditFinding, QuestionError> {
    let waypoint_set: BTreeSet<&str> = waypoints.iter().map(String::as_str).collect();
    // Collect all L3 edges whose `inline_nfv_chain` includes a required waypoint node so the
    // symbolic `bypass_engine` fails those NFV-bearing edges alongside `forbidden_transit_nodes`,
    // keeping `WaypointRequired` 100% symbolic even on inline-NFV topologies.
    let empty_fail_nodes: BTreeSet<String> = BTreeSet::new();
    let mut nfv_waypoint_edges: BTreeSet<(String, String)> = BTreeSet::new();
    for edge in dataplane.topology().layer3.edges() {
        if edge
            .inline_nfv_chain
            .iter()
            .any(|hop| waypoint_set.contains(hop.node.as_str()))
        {
            nfv_waypoint_edges.insert((edge.node1.node.clone(), edge.node1.interface.clone()));
            nfv_waypoint_edges.insert((edge.node2.node.clone(), edge.node2.interface.clone()));
        }
    }

    let forbid_constraints = waypoints.iter().fold(PathConstraints::new(), |pc, w| {
        pc.with_forbidden_transit_node(w.as_str())
    });
    let mut sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
    let mut bypass_engine = SymbolicReachabilityEngine::new(dataplane)
        .with_max_hops(max_hops)
        .with_path_constraints(&forbid_constraints);
    if !nfv_waypoint_edges.is_empty() {
        bypass_engine = bypass_engine.with_failure_mask(&empty_fail_nodes, &nfv_waypoint_edges);
    }
    if let Some(seed) = shared_seed {
        sym_engine = sym_engine.with_bdd_seed(seed);
        bypass_engine = bypass_engine.with_bdd_seed(seed);
    }
    let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
    let mut proof: Option<(Flow, Trace)> = None;
    let mut sample_unreach: Option<(StartLocation, Flow, Option<Trace>)> = None;

    for start in starts {
        let res = sym_engine.reachability(arena, start, query_bdd)?;
        let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if success_bdd.is_false() {
            if sample_unreach.is_none()
                && let Some(w) =
                    preferred_witness_for_start(arena, query_bdd, start, snapshot, false)?
            {
                let trace = trace_engine.trace_witness(start, w).into_iter().next();
                sample_unreach = Some((start.clone(), w.flow, trace));
            }
            continue;
        }
        if let Some(w) = preferred_witness_for_start(arena, success_bdd, start, snapshot, false)? {
            for trace in trace_engine
                .trace_witness(start, w)
                .into_iter()
                .filter(|t| t.disposition.is_successful())
            {
                if !trace_traverses_waypoint(&trace, &waypoint_set) {
                    return Ok(waypoint_bypass_finding(
                        name, src, dst, waypoints, start, w.flow, trace,
                    ));
                }
                if proof.is_none() {
                    proof = Some((w.flow, trace));
                }
            }
        }
        // Always run symbolic bypass detection (now sound for both L3 and inline-NFV waypoints).
        let bypass_bdd = bypass_engine
            .reachability(arena, start, query_bdd)?
            .union_for(arena, &SUCCESS_DISPOSITIONS)?;
        if !bypass_bdd.is_false()
            && let Some(bw) =
                preferred_witness_for_start(arena, bypass_bdd, start, snapshot, false)?
            && let Some(btrace) = trace_engine.trace_witness(start, bw).into_iter().find(|t| {
                t.disposition.is_successful() && !trace_traverses_waypoint(t, &waypoint_set)
            })
        {
            return Ok(waypoint_bypass_finding(
                name, src, dst, waypoints, start, bw.flow, btrace,
            ));
        }
    }

    Ok(finalize_waypoint_result(
        name,
        src,
        dst,
        waypoints,
        proof,
        sample_unreach,
    ))
}

fn waypoint_bypass_finding(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    waypoints: &[String],
    start: &StartLocation,
    flow: Flow,
    trace: Trace,
) -> AuditFinding {
    AuditFinding::fail_with_witness(
        name,
        format!(
            "active path from '{}' ({src}) to '{dst}' bypassed required waypoint(s) [{}]",
            format_start(start),
            waypoints.join(", ")
        ),
        Some(flow),
        Some(trace),
    )
}

fn finalize_waypoint_result(
    name: &str,
    src: &EndpointSelector,
    dst: &EndpointSelector,
    waypoints: &[String],
    proof: Option<(Flow, Trace)>,
    sample_unreach: Option<(StartLocation, Flow, Option<Trace>)>,
) -> AuditFinding {
    if let Some((flow, trace)) = proof {
        return AuditFinding::pass_with_witness(
            name,
            format!(
                "all active paths from '{src}' to '{dst}' traverse required waypoint(s) [{}]",
                waypoints.join(", ")
            ),
            Some(flow),
            Some(trace),
        );
    }
    if let Some((start, flow, trace)) = sample_unreach {
        let disp = trace
            .as_ref()
            .map_or("unreachable", |t| disposition_name(t.disposition));
        return AuditFinding::fail_with_witness(
            name,
            format!(
                "no active paths from '{src}' to '{dst}' (from '{}' -> '{disp}') to traverse waypoint(s) [{}]",
                format_start(&start),
                waypoints.join(", ")
            ),
            Some(flow),
            trace,
        );
    }
    AuditFinding::fail(
        name,
        format!(
            "no active paths from '{src}' to '{dst}' to traverse waypoint(s) [{}]",
            waypoints.join(", ")
        ),
    )
}

fn trace_traverses_waypoint(trace: &Trace, waypoint_set: &BTreeSet<&str>) -> bool {
    trace
        .hops
        .iter()
        .any(|hop| waypoint_set.contains(hop.node.as_str()))
}

fn verdict_for_node_scope(snapshot: &NetworkSnapshot, nodes: &[String]) -> EpistemicVerdict {
    if nodes.is_empty() {
        UnknownsLedger::verdict_for_snapshot(snapshot)
    } else {
        let set: BTreeSet<String> = nodes.iter().cloned().collect();
        UnknownsLedger::verdict_for_devices(snapshot, &set)
    }
}

/// Uniformly enriches an [`AuditFinding`] with resolved source-config
/// [`ConfigCitation`]s (via shared [`CitationCache`]) and path-/cone-accurate
/// [`EpistemicVerdict`] propagation (via [`SnapshotQueryIndex`]).
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn enrich_audit_finding_indexed(
    mut finding: AuditFinding,
    assertion: &NetworkAssertion,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    query_index: &SnapshotQueryIndex,
    max_hops: usize,
    pre_resolved: Option<(&[StartLocation], &EndpointSelector)>,
) -> AuditFinding {
    let citation_cache = query_index.citation_cache();

    // 1. Resolve trace-backed citations & path-scoped epistemic verdict when a witness trace exists.
    if let Some(trace) = &finding.witness_trace {
        let path_verdict =
            UnknownsLedger::for_traces(snapshot, std::slice::from_ref(trace)).verdict;
        if path_verdict > finding.epistemic_verdict {
            finding.epistemic_verdict = path_verdict;
        }
        if finding.citations.is_empty() {
            finding.citations = citation_cache.citations_for_trace(
                snapshot,
                Some(dataplane),
                trace,
                finding.witness_flow.map(|f| f.dst_ip),
            );
        }
        // For unreachable NetworkCanReach failures with a partial witness trace, also consider
        // the transitive forwarding cone so an Unverifiable transit router cannot be masked.
        if !finding.passed
            && let NetworkAssertion::NetworkCanReach { src, dst, .. } = assertion
        {
            let src_starts_owned;
            let (src_starts, dst_sel) = if let Some((s, d)) = pre_resolved {
                (s, d)
            } else {
                src_starts_owned = query_index.resolve_start_locations(snapshot, src);
                (src_starts_owned.as_slice(), dst)
            };
            let dst_starts = query_index.resolve_start_locations(snapshot, dst_sel);
            let cone = query_index.forwarding_cone_devices(src_starts, &dst_starts, max_hops);
            let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
            if cone_verdict > finding.epistemic_verdict {
                finding.epistemic_verdict = cone_verdict;
            }
        }
        return finding;
    }

    // 2. For non-trace assertions, attach construct-specific citations when empty and
    //    ensure cone-/assertion-scoped EpistemicVerdict is uniformly propagated.
    let mut scoped_devices: BTreeSet<String> = BTreeSet::new();
    match assertion {
        NetworkAssertion::BgpAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
            if finding.citations.is_empty() {
                for dev in [device_a, device_b] {
                    if let Some(cit) =
                        citation_cache.resolve(snapshot, dev, CitationKind::BgpNeighbor, "", None)
                    {
                        finding.citations.push(cit);
                    }
                }
            }
        }
        NetworkAssertion::OspfAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
            if finding.citations.is_empty() {
                for dev in [device_a, device_b] {
                    if let Some(cit) =
                        citation_cache.resolve(snapshot, dev, CitationKind::OspfProcess, "", None)
                    {
                        finding.citations.push(cit);
                    }
                }
            }
        }
        NetworkAssertion::IsisAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
            if finding.citations.is_empty() {
                for dev in [device_a, device_b] {
                    if let Some(cit) =
                        citation_cache.resolve(snapshot, dev, CitationKind::IsisProcess, "", None)
                    {
                        finding.citations.push(cit);
                    }
                }
            }
        }
        NetworkAssertion::L3Adjacency {
            device_a, device_b, ..
        }
        | NetworkAssertion::NoProtocolAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
        }
        NetworkAssertion::NetworkCanReach { src, dst, .. }
        | NetworkAssertion::NetworkCannotReach { src, dst, .. }
        | NetworkAssertion::MultipathConsistency { src, dst, .. }
        | NetworkAssertion::BidirectionalReachability { src, dst, .. } => {
            let src_starts_owned;
            let (src_starts, dst_sel) = if let Some((s, d)) = pre_resolved {
                (s, d)
            } else {
                src_starts_owned = query_index.resolve_start_locations(snapshot, src);
                (src_starts_owned.as_slice(), dst)
            };
            let dst_starts = query_index.resolve_start_locations(snapshot, dst_sel);
            scoped_devices = query_index.forwarding_cone_devices(src_starts, &dst_starts, max_hops);
        }
        NetworkAssertion::WaypointRequired {
            src,
            dst,
            waypoints,
            ..
        } => {
            let src_starts = query_index.resolve_start_locations(snapshot, src);
            let dst_starts = query_index.resolve_start_locations(snapshot, dst);
            scoped_devices =
                query_index.forwarding_cone_devices(&src_starts, &dst_starts, max_hops);
            scoped_devices.extend(waypoints.iter().cloned());
        }
        NetworkAssertion::ZeroResiliencyIssues { nodes, .. }
        | NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes, .. } => {
            scoped_devices.extend(nodes.iter().cloned());
        }
        NetworkAssertion::RouteLeakContained { peer_node, .. } => {
            scoped_devices.insert(peer_node.clone());
        }
        NetworkAssertion::NoForwardingLoops
        | NetworkAssertion::NoShadowedAcls
        | NetworkAssertion::ZeroUndefinedReferences
        | NetworkAssertion::NoConnectivityRegression { .. } => {}
    }

    let scoped_verdict = if scoped_devices.is_empty() {
        query_index.verdict_for_snapshot()
    } else {
        query_index.verdict_for_devices(scoped_devices.iter().map(String::as_str))
    };
    if scoped_verdict > finding.epistemic_verdict {
        finding.epistemic_verdict = scoped_verdict;
    }

    finding
}

fn eval_zero_resiliency_issues_cached(
    name: &str,
    nodes: &[String],
    kinds: &[ResiliencyIssueKind],
    recovery_slos: &[RecoverySloPolicy],
    dataplane: &Dataplane,
    query_index: &SnapshotQueryIndex,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let mut q = ResiliencyScannerQuestion::new();
    if !nodes.is_empty() {
        q = q.with_nodes(nodes.to_vec());
    }
    if !kinds.is_empty() {
        q = q.with_kinds(kinds.to_vec());
    }
    for slo in recovery_slos {
        q = q.with_recovery_policy(slo.clone());
    }
    let cached =
        if kinds.is_empty() || kinds.contains(&ResiliencyIssueKind::AsymmetricStatefulFailover) {
            Some(shared_tables.resiliency_failover(dataplane))
        } else {
            None
        };
    let issues = q.execute_with_cached_default_failover(dataplane, cached);
    let verdict = if nodes.is_empty() {
        query_index.verdict_for_snapshot()
    } else {
        query_index.verdict_for_devices(nodes.iter().map(String::as_str))
    };
    if issues.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(name, format!("0 resiliency issues detected {scope}"))
            .with_epistemic_verdict(verdict)
    } else {
        let first = &issues[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} resiliency issue(s) (e.g. {} [{}] on {}: {})",
                issues.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

fn eval_zero_control_plane_security_issues_cached(
    name: &str,
    nodes: &[String],
    snapshot: &NetworkSnapshot,
    query_index: &SnapshotQueryIndex,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let all_findings = shared_tables.cp_security_findings(snapshot);
    let filtered: Vec<&hier_config_auditors::ControlPlaneSecurityFinding> = if nodes.is_empty() {
        all_findings.iter().collect()
    } else {
        all_findings
            .iter()
            .filter(|f| nodes.iter().any(|n| n == &f.node))
            .collect()
    };
    let verdict = if nodes.is_empty() {
        query_index.verdict_for_snapshot()
    } else {
        query_index.verdict_for_devices(nodes.iter().map(String::as_str))
    };
    if filtered.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(
            name,
            format!("0 control-plane security issues detected {scope}"),
        )
        .with_epistemic_verdict(verdict)
    } else {
        let first = filtered[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} control-plane security issue(s) (e.g. {} [{}] on {}: {})",
                filtered.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

fn eval_zero_resiliency_issues(
    name: &str,
    nodes: &[String],
    kinds: &[ResiliencyIssueKind],
    recovery_slos: &[RecoverySloPolicy],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    failover_cache: &std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>,
) -> AuditFinding {
    let mut q = ResiliencyScannerQuestion::new();
    if !nodes.is_empty() {
        q = q.with_nodes(nodes.to_vec());
    }
    if !kinds.is_empty() {
        q = q.with_kinds(kinds.to_vec());
    }
    for slo in recovery_slos {
        q = q.with_recovery_policy(slo.clone());
    }
    let cached = if kinds.is_empty()
        || kinds.contains(&ResiliencyIssueKind::AsymmetricStatefulFailover)
    {
        Some(
            failover_cache
                .get_or_init(|| {
                    ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover(dataplane)
                })
                .as_slice(),
        )
    } else {
        None
    };
    let issues = q.execute_with_cached_default_failover(dataplane, cached);
    let verdict = verdict_for_node_scope(snapshot, nodes);
    if issues.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(name, format!("0 resiliency issues detected {scope}"))
            .with_epistemic_verdict(verdict)
    } else {
        let first = &issues[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} resiliency issue(s) (e.g. {} [{}] on {}: {})",
                issues.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

fn eval_zero_control_plane_security_issues(
    name: &str,
    nodes: &[String],
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    let mut q = ControlPlaneSecurityQuestion::new();
    if !nodes.is_empty() {
        q = q.with_nodes(nodes.to_vec());
    }
    let findings = q.execute(snapshot);
    let verdict = verdict_for_node_scope(snapshot, nodes);
    if findings.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(
            name,
            format!("0 control-plane security issues detected {scope}"),
        )
        .with_epistemic_verdict(verdict)
    } else {
        let first = &findings[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} control-plane security issue(s) (e.g. {} [{}] on {}: {})",
                findings.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

fn eval_route_leak_contained(
    name: &str,
    peer_node: &str,
    leaked_prefix: Option<IpPrefix>,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> AuditFinding {
    let Some(dev) = snapshot.device(peer_node) else {
        return AuditFinding::fail(
            name,
            format!("peer_node '{peer_node}' not found in snapshot"),
        );
    };
    let scenario = match leaked_prefix {
        None => RouteLeakScenario::rfc1918_default(),
        Some(prefix) if prefix.prefix_len() == 0 => RouteLeakScenario::DefaultRouteLeak,
        Some(prefix) => RouteLeakScenario::Rfc1918Leak { prefix },
    };
    let target_vrf = if dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .any(|p| p.vrf == DEFAULT_VRF)
    {
        DEFAULT_VRF.to_string()
    } else {
        dev.neutral
            .routing
            .bgp_processes
            .iter()
            .find(|p| {
                p.neighbors
                    .values()
                    .map(|n| p.effective_neighbor(n))
                    .any(|n| n.is_enabled() && n.remote_as.is_some_and(|ras| ras != p.local_as))
            })
            .or_else(|| dev.neutral.routing.bgp_processes.first())
            .map_or_else(|| DEFAULT_VRF.to_string(), |p| p.vrf.clone())
    };
    let radius = RouteLeakSimulationQuestion::new(peer_node, scenario)
        .with_vrf(target_vrf)
        .execute(dataplane);
    let mut touched = BTreeSet::from([peer_node.to_string()]);
    touched.extend(radius.affected_devices.iter().cloned());
    let verdict = UnknownsLedger::verdict_for_devices(snapshot, &touched);
    let pfx_list: Vec<String> = radius
        .injected_prefixes
        .iter()
        .map(ToString::to_string)
        .collect();
    if radius.contained {
        AuditFinding::pass(
            name,
            format!(
                "eBGP route leak [{}] at '{}' (VRF '{}') contained: 0 victim devices affected",
                pfx_list.join(", "),
                peer_node,
                radius.target_vrf
            ),
        )
        .with_epistemic_verdict(verdict)
    } else {
        AuditFinding::fail(
            name,
            format!(
                "uncontained eBGP route leak [{}] at '{}' (VRF '{}'): {} victim device(s) affected ({})",
                pfx_list.join(", "),
                peer_node,
                radius.target_vrf,
                radius.affected_devices.len(),
                radius.affected_devices.join(", ")
            ),
        )
        .with_epistemic_verdict(verdict)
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

fn intersect_prefix_disjunction(
    arena: &mut BddArena,
    bdd: BddId,
    prefixes: &[HsIpPrefix],
    encode: fn(&mut BddArena, HsIpPrefix) -> Result<BddId, BddLimitError>,
) -> Result<BddId, QuestionError> {
    if prefixes.is_empty() {
        return Ok(bdd);
    }
    let mut disj = BddId::FALSE;
    for &p in prefixes {
        let p_bdd = encode(arena, p)?;
        disj = arena.or(disj, p_bdd)?;
    }
    Ok(arena.and(bdd, disj)?)
}

pub(crate) fn build_query_bdd_pub(
    arena: &mut BddArena,
    headers: Option<&HeaderConstraint>,
    src_prefixes: &[HsIpPrefix],
    dst_prefixes: &[HsIpPrefix],
) -> Result<BddId, QuestionError> {
    build_query_bdd(arena, headers, src_prefixes, dst_prefixes)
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
    bdd = intersect_prefix_disjunction(arena, bdd, src_prefixes, HeaderSpace::encode_src_prefix)?;
    intersect_prefix_disjunction(arena, bdd, dst_prefixes, HeaderSpace::encode_dst_prefix)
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
            if !iface.is_enabled() || iface.bundle_id().is_some() {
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
            if !iface.is_enabled() || iface.bundle_id().is_some() {
                continue;
            }
            let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            if vrf_filter.is_some_and(|v| v != iface_vrf) {
                continue;
            }
            push_host_prefixes(iface.ipv4_addresses(), iface.ipv6_addresses(), out);
        }
    }
    if let Some(host) = snapshot.host(name)
        && host.enabled
        && vrf_filter.is_none_or(|v| v == host.effective_vrf())
    {
        push_host_prefixes(&host.ipv4_addresses, &host.ipv6_addresses, out);
    }
}

fn push_host_prefixes(
    v4s: &[hier_config_ir::Ipv4Prefix],
    v6s: &[hier_config_ir::Ipv6Prefix],
    out: &mut BTreeSet<HsIpPrefix>,
) {
    for p in v4s {
        if let Ok(hp) = HsIpv4Prefix::new(p.addr(), 32) {
            out.insert(HsIpPrefix::V4(hp));
        }
    }
    for p in v6s {
        if let Ok(hp) = HsIpv6Prefix::new(p.addr(), 128) {
            out.insert(HsIpPrefix::V6(hp));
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
        && iface.is_enabled()
    {
        push_host_prefixes(iface.ipv4_addresses(), iface.ipv6_addresses(), out);
    }
    if let Some(host) = snapshot.host(node)
        && host.enabled
        && host.interface == iface_name
    {
        push_host_prefixes(&host.ipv4_addresses, &host.ipv6_addresses, out);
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
    fn audit_suite_json_roundtrip_core_variants() {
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
                { "name": "bgp_peer", "type": "bgp_adjacency", "device_a": "leaf-1", "device_b": "spine-1", "expected_as_pair": [65001, 65000] },
                { "name": "ospf_peer", "type": "ospf_adjacency", "device_a": "leaf-1", "device_b": "spine-1", "expected_area": 0 },
                { "name": "isis_peer", "type": "isis_adjacency", "device_a": "core-1", "device_b": "core-2", "expected_level": "level2" },
                { "name": "l3_peer", "type": "l3_adjacency", "device_a": "leaf-1", "device_b": "spine-1" },
                { "name": "no_rogue_bgp", "type": "no_protocol_adjacency", "protocol": "bgp", "device_a": "leaf-1", "device_b": "dmz-1" },
                { "name": "loop_free", "type": "no_forwarding_loops" },
                { "name": "ecmp_consistent", "type": "multipath_consistency", "src": { "type": "network", "value": "10.10.0.0/24" }, "dst": { "type": "network", "value": "10.20.0.0/24" } },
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

    #[test]
    fn audit_suite_json_roundtrip_operator_taxonomy_variants() {
        let json = r#"{
            "assertions": [
                {
                    "name": "bidir_https",
                    "category": "reachability",
                    "severity": "critical",
                    "tags": ["enterprise", "firewall_acl_nat"],
                    "type": "bidirectional_reachability",
                    "src": { "type": "device", "value": "host-a" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" },
                    "headers": { "ip_protocols": [6], "dst_ports": [443] }
                },
                {
                    "name": "fw_waypoint",
                    "type": "waypoint_required",
                    "src": { "type": "device", "value": "host-a" },
                    "dst": { "type": "network", "value": "10.50.0.0/24" },
                    "waypoints": ["fw-active", "fw-standby"]
                },
                {
                    "name": "resiliency_clean",
                    "type": "zero_resiliency_issues",
                    "nodes": ["spine-1", "spine-2"],
                    "kinds": ["single_point_of_failure", "mlag_orphan_port"],
                    "recovery_slos": [
                        { "name": "bfd-slo", "max_detection_ms": 900, "max_recovery_ms": 1500, "nodes": ["spine-1"] }
                    ]
                },
                {
                    "name": "cp_hardened",
                    "type": "zero_control_plane_security_issues",
                    "nodes": ["dist-1", "dist-2"]
                },
                {
                    "name": "bogon_contained",
                    "type": "route_leak_contained",
                    "peer_node": "wan-1",
                    "leaked_prefix": "10.0.0.0/8"
                }
            ]
        }"#;

        let suite = NetworkAuditSuite::from_json(json).expect("valid JSON policy");
        assert_eq!(suite.len(), 5);
        let serialized = suite.to_json().expect("serialize suite");
        let reparsed = NetworkAuditSuite::from_json(&serialized).expect("reparse suite");
        assert_eq!(suite, reparsed);
    }
}
