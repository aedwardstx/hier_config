//! Declarative Network Audit & Assertion DSL over [`NetworkSnapshot`] and [`Dataplane`].
//!
//! Provides high-level intent assertions that resolve CIDR prefixes, devices, VRFs,
//! and interfaces directly against a [`NetworkSnapshot`], verify all-packets
//! reachability/isolation/multipath consistency via [`SymbolicReachabilityEngine`],
//! validate BGP/OSPF/IS-IS/L3 adjacencies, detect forwarding loops, shadowed ACL lines,
//! undefined references, and differential connectivity regressions across candidate
//! configuration changes.

#[path = "../batch_planner.rs"]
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
    /// Asserts that zero duplicate OSPF or BGP router IDs exist across distinct devices
    /// in the same VRF (pybatfish `assert_no_duplicate_router_ids`).
    NoDuplicateRouterIds {
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
    /// Asserts that zero unreachable or shadowed ACL lines exist in matching filters
    /// (pybatfish `assert_filter_has_no_unreachable_lines`).
    FilterHasNoUnreachableLines {
        /// Optional filter name filter (empty checks all filters).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        filters: Vec<String>,
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
    /// Asserts that `node` has at least one RIB route for `prefix` (pybatfish `assert_has_route`).
    HasRoute {
        /// Target device name.
        node: String,
        /// Optional VRF name (`None` matches any VRF).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Required destination prefix.
        prefix: IpPrefix,
    },
    /// Asserts that `node` has zero RIB routes for `prefix` (pybatfish `assert_has_no_route`).
    HasNoRoute {
        /// Target device name.
        node: String,
        /// Optional VRF name (`None` matches any VRF).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vrf: Option<String>,
        /// Forbidden destination prefix.
        prefix: IpPrefix,
    },
    /// Asserts that zero firewall zone policies permit traffic from `src_zone` to `dst_zone`.
    ZoneSegmentation {
        /// Source security zone name.
        src_zone: String,
        /// Destination security zone name.
        dst_zone: String,
        /// Optional device scope (empty checks all firewalls).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
    /// Differential audit asserting that none of `protected_flows` become newly reachable
    /// in the candidate snapshot compared to the reference snapshot.
    NoNewExposure {
        /// Monitored `(src, dst, headers)` flows that must not gain new reachability.
        protected_flows: Vec<(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)>,
    },
    /// Differential audit asserting that route table churn between reference and candidate
    /// does not exceed `max_changes` (defaults to `0`).
    RouteStability {
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
        /// Optional VRF scope (empty checks all VRFs).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        vrfs: Vec<String>,
        /// Maximum allowed added/removed/changed routes (default `0`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_changes: Option<usize>,
    },
    /// Asserts that all VRRP/HSRP groups have consistent virtual IPs and a single active gateway.
    FhrpConsistency {
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
    /// Asserts that management-plane hardening checks (`SSHv2`, VTY ACLs, no Telnet/HTTP) pass.
    ManagementBaseline {
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
        /// Optional subset of `ManagementPostureQuestion` check names (empty enforces all).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        required_checks: Vec<String>,
    },
    /// Asserts that Layer 3 link endpoints agree on MTU and optionally meet a `min_mtu` floor.
    MtuConsistency {
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
        /// Optional minimum MTU floor in bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_mtu: Option<u32>,
    },
    /// Asserts N-1 topology resilience with zero single-point-of-failure links or nodes.
    NMinusOneResilience {
        /// Optional device scope (empty checks all devices).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
}

impl NetworkAssertion {
    /// Returns canonical `(category, severity, default_tags)` metadata inferred
    /// when omitted on a [`NamedAssertion`].
    // Exhaustive metadata lookup table over all NetworkAssertion variants.
    #[allow(clippy::too_many_lines)]
    pub const fn default_metadata(&self) -> (&'static str, &'static str, &'static [&'static str]) {
        match self {
            Self::NetworkCanReach { .. } => {
                ("reachability", "high", &["enterprise", "route_policy"])
            }
            Self::BidirectionalReachability { .. } => {
                ("reachability", "high", &["enterprise", "firewall_acl_nat"])
            }
            Self::NetworkCannotReach { .. }
            | Self::WaypointRequired { .. }
            | Self::ZoneSegmentation { .. }
            | Self::NoNewExposure { .. } => (
                "security",
                "critical",
                &["enterprise", "zero_trust", "firewall_acl_nat"],
            ),
            Self::NoShadowedAcls | Self::FilterHasNoUnreachableLines { .. } => {
                ("security", "medium", &["enterprise", "firewall_acl_nat"])
            }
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
            Self::NoConnectivityRegression { .. } | Self::NMinusOneResilience { .. } => (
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
            Self::NoDuplicateRouterIds { .. } => (
                "routing",
                "high",
                &["enterprise", "igp_convergence", "bgp_peering"],
            ),
            Self::HasRoute { .. } | Self::HasNoRoute { .. } | Self::RouteStability { .. } => {
                ("routing", "high", &["enterprise", "route_policy"])
            }
            Self::FhrpConsistency { .. } => ("resiliency", "high", &["enterprise", "ha_mlag_fhrp"]),
            Self::ManagementBaseline { .. } => {
                ("security", "high", &["enterprise", "management_plane"])
            }
            Self::MtuConsistency { .. } => {
                ("hygiene", "medium", &["enterprise", "igp_convergence"])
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

    pub(super) fn apply_metadata(&self, mut finding: AuditFinding) -> AuditFinding {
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
    pub(super) fn pass(name: impl Into<String>, summary: impl Into<String>) -> Self {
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

    pub(super) fn pass_with_witness(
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

    pub(super) fn fail(name: impl Into<String>, summary: impl Into<String>) -> Self {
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

    pub(super) fn fail_with_witness(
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

    pub(super) const fn with_epistemic_verdict(mut self, verdict: EpistemicVerdict) -> Self {
        self.epistemic_verdict = verdict;
        self
    }

    pub(super) fn with_citations(mut self, citations: Vec<ConfigCitation>) -> Self {
        self.citations = citations;
        self
    }

    /// Returns `true` when this finding's severity is soft/warn-only (`"soft"` or `"warn"`).
    ///
    /// Soft failures are recorded in [`AuditReport::soft_failed_count`] and emitted as
    /// warnings without causing [`AuditReport::all_passed`] to fail.
    #[must_use]
    pub fn is_soft(&self) -> bool {
        self.severity.eq_ignore_ascii_case("soft") || self.severity.eq_ignore_ascii_case("warn")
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
        let status = if self.passed {
            "PASS"
        } else if self.is_soft() {
            "WARN"
        } else {
            "FAIL"
        };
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
    /// Count of hard failing assertions (excludes soft/warn-only findings).
    pub failed_count: usize,
    /// Count of failed assertions marked with soft/warn-only severity.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub soft_failed_count: usize,
    /// Worst-case epistemic confidence verdict across all findings in this report.
    pub epistemic_verdict: EpistemicVerdict,
    /// Ordered per-assertion findings.
    pub findings: Vec<AuditFinding>,
}

// Required by serde `skip_serializing_if`, which passes `&T`.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl AuditReport {
    pub(crate) fn from_findings_pub(findings: Vec<AuditFinding>) -> Self {
        Self::from_findings(findings)
    }

    pub(super) fn from_findings(findings: Vec<AuditFinding>) -> Self {
        let passed_count = findings.iter().filter(|f| f.passed).count();
        let soft_failed_count = findings.iter().filter(|f| !f.passed && f.is_soft()).count();
        let failed_count = findings.len() - passed_count - soft_failed_count;
        let epistemic_verdict = findings
            .iter()
            .map(|f| f.epistemic_verdict)
            .max()
            .unwrap_or(EpistemicVerdict::Proven);
        Self {
            passed_count,
            failed_count,
            soft_failed_count,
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

mod eval_enrichment;
mod eval_extended;
mod eval_reachability;
mod suite;

#[allow(clippy::wildcard_imports)]
use eval_enrichment::*;
#[allow(clippy::wildcard_imports)]
use eval_extended::*;
#[allow(clippy::wildcard_imports)]
use eval_reachability::*;
pub use suite::NetworkAuditSuite;
