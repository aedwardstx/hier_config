//! Ergonomic, developer-focused Rust API for `hier_config` network verification.
//!
//! [`Network`] unifies demand-driven lazy loading ([`LazySnapshot`]) and eager
//! full-fleet preloading behind a single `Send + Sync` (`&self`) entrypoint with
//! four domain namespaces ([`Network::routing`], [`Network::security`],
//! [`Network::topology`], and [`Network::hygiene`]), glob [`NodeSelector`]s,
//! human-friendly [`Packet`] (concrete) and [`Traffic`] (symbolic) builders,
//! per-device [`DeviceHandle`] inspection, and true Copy-on-Write lazy staging
//! via [`Network::stage`] / [`Network::stage_cli`] → [`StagedNetwork`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, RangeFull};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hier_config_codecs::render_tree;
use hier_config_core::{Platform, Tree, WorkflowRemediation};
use hier_config_dataplane::{
    Flow, IpPrefix, Ipv4Prefix, Ipv6Prefix, PortRange, StartLocation, TcpFlags,
};
use hier_config_ir::{AclAction, DEFAULT_VRF, LoweringMode, NeutralDeviceConfig, RenderMode};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, OperationalFactBundle};

use crate::answer::{AnswerTable, AnswerValue};
use crate::audit::{AuditReport, NetworkAuditSuite};
use crate::lazy_snapshot::{LazySnapshot, LazySnapshotStats, TraceReport};
use crate::policy_path::PolicyPathReport;
use crate::questions::{HeaderConstraint, QuestionError};
use crate::resiliency_security::{ControlPlaneSecurityFinding, ResiliencyIssue};
use crate::site_symmetry::SiteSymmetryReport;
use crate::unknowns::EpistemicVerdict;

/// Conversion trait allowing [`Packet`] constructors to accept both typed
/// IP addresses (`IpAddr`, `Ipv4Addr`, `Ipv6Addr`) and string literals (`"10.1.1.1"`).
pub trait TryIntoIp {
    /// Converts `self` into an [`IpAddr`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if a string cannot be parsed.
    fn try_into_ip(self) -> Result<IpAddr, QuestionError>;
}

impl TryIntoIp for IpAddr {
    fn try_into_ip(self) -> Result<IpAddr, QuestionError> {
        Ok(self)
    }
}

impl TryIntoIp for Ipv4Addr {
    fn try_into_ip(self) -> Result<IpAddr, QuestionError> {
        Ok(IpAddr::V4(self))
    }
}

impl TryIntoIp for Ipv6Addr {
    fn try_into_ip(self) -> Result<IpAddr, QuestionError> {
        Ok(IpAddr::V6(self))
    }
}

impl TryIntoIp for &str {
    fn try_into_ip(self) -> Result<IpAddr, QuestionError> {
        self.parse::<IpAddr>().map_err(|err| {
            QuestionError::InvalidParameter(format!("invalid IP address '{self}': {err}"))
        })
    }
}

impl TryIntoIp for &String {
    fn try_into_ip(self) -> Result<IpAddr, QuestionError> {
        self.as_str().try_into_ip()
    }
}

/// Human-friendly concrete packet builder converting cleanly into a dataplane [`Flow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    flow: Flow,
}

impl Packet {
    /// Creates a TCP packet (`SYN` set by default, ephemeral source port `49152`).
    ///
    /// Accepts both typed IP addresses and string literals (e.g. `"10.10.1.1"`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if an IP string is invalid.
    pub fn tcp(
        src_ip: impl TryIntoIp,
        dst_ip: impl TryIntoIp,
        dst_port: u16,
    ) -> Result<Self, QuestionError> {
        Ok(Self {
            flow: Flow {
                src_ip: src_ip.try_into_ip()?,
                dst_ip: dst_ip.try_into_ip()?,
                ip_protocol: 6,
                src_port: 49_152,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        })
    }

    /// Creates a UDP packet (ephemeral source port `49152`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if an IP string is invalid.
    pub fn udp(
        src_ip: impl TryIntoIp,
        dst_ip: impl TryIntoIp,
        dst_port: u16,
    ) -> Result<Self, QuestionError> {
        Ok(Self {
            flow: Flow {
                src_ip: src_ip.try_into_ip()?,
                dst_ip: dst_ip.try_into_ip()?,
                ip_protocol: 17,
                src_port: 49_152,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::NONE,
            },
        })
    }

    /// Creates an ICMP echo-request packet (`type = 8, code = 0`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if an IP string is invalid.
    pub fn icmp(src_ip: impl TryIntoIp, dst_ip: impl TryIntoIp) -> Result<Self, QuestionError> {
        Ok(Self {
            flow: Flow {
                src_ip: src_ip.try_into_ip()?,
                dst_ip: dst_ip.try_into_ip()?,
                ip_protocol: 1,
                src_port: 0,
                dst_port: 0,
                icmp_type: 8,
                icmp_code: 0,
                tcp_flags: TcpFlags::NONE,
            },
        })
    }

    /// Overrides the L4 source port.
    #[must_use]
    pub const fn with_src_port(mut self, port: u16) -> Self {
        self.flow.src_port = port;
        self
    }

    /// Overrides the TCP flags bitmask.
    #[must_use]
    pub const fn with_tcp_flags(mut self, flags: TcpFlags) -> Self {
        self.flow.tcp_flags = flags;
        self
    }

    /// Returns the underlying concrete [`Flow`].
    #[must_use]
    pub const fn into_flow(self) -> Flow {
        self.flow
    }
}

impl From<Packet> for Flow {
    fn from(packet: Packet) -> Self {
        packet.flow
    }
}

/// Human-friendly symbolic traffic space builder converting into [`HeaderConstraint`].
///
/// Eliminates raw protocol numbers (`6`, `17`, `1`) and verbose struct literals:
///
/// ```ignore
/// let https = Traffic::tcp().dst("10.10.2.0/24")?.dport(443);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    inner: HeaderConstraint,
}

impl Traffic {
    /// Matches any IPv4 or IPv6 traffic.
    #[must_use]
    pub fn any() -> Self {
        Self {
            inner: HeaderConstraint::any(),
        }
    }

    /// Matches TCP traffic (`ip_protocol = 6`).
    #[must_use]
    pub fn tcp() -> Self {
        Self {
            inner: HeaderConstraint::any().with_ip_protocol(6),
        }
    }

    /// Matches UDP traffic (`ip_protocol = 17`).
    #[must_use]
    pub fn udp() -> Self {
        Self {
            inner: HeaderConstraint::any().with_ip_protocol(17),
        }
    }

    /// Matches ICMP traffic (`ip_protocol = 1`).
    #[must_use]
    pub fn icmp() -> Self {
        Self {
            inner: HeaderConstraint::any().with_ip_protocol(1),
        }
    }

    /// Restricts source IP address or CIDR prefix (e.g. `"10.1.0.0/16"` or `"10.1.1.1"`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `cidr_or_ip` cannot be parsed.
    pub fn src(mut self, cidr_or_ip: &str) -> Result<Self, QuestionError> {
        self.inner.src_prefixes.push(parse_hs_prefix(cidr_or_ip)?);
        Ok(self)
    }

    /// Restricts destination IP address or CIDR prefix (e.g. `"10.2.0.0/24"` or `"10.2.0.10"`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `cidr_or_ip` cannot be parsed.
    pub fn dst(mut self, cidr_or_ip: &str) -> Result<Self, QuestionError> {
        self.inner.dst_prefixes.push(parse_hs_prefix(cidr_or_ip)?);
        Ok(self)
    }

    /// Restricts destination L4 port to a single port.
    #[must_use]
    pub fn dport(mut self, port: u16) -> Self {
        self.inner.dst_ports.push(PortRange::single(port));
        self
    }

    /// Restricts destination L4 port to an inclusive range `[low, high]`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `low > high`.
    pub fn dport_range(mut self, low: u16, high: u16) -> Result<Self, QuestionError> {
        let range = PortRange::new(low, high)
            .map_err(|err| QuestionError::InvalidParameter(format!("invalid port range: {err}")))?;
        self.inner.dst_ports.push(range);
        Ok(self)
    }

    /// Restricts source L4 port to a single port.
    #[must_use]
    pub fn sport(mut self, port: u16) -> Self {
        self.inner.src_ports.push(PortRange::single(port));
        self
    }

    /// Consumes this builder and returns the underlying [`HeaderConstraint`].
    #[must_use]
    pub fn into_header_constraint(self) -> HeaderConstraint {
        self.inner
    }
}

impl From<Traffic> for HeaderConstraint {
    fn from(traffic: Traffic) -> Self {
        traffic.inner
    }
}

fn parse_hs_prefix(spec: &str) -> Result<IpPrefix, QuestionError> {
    if let Ok(v4) = spec.parse::<hier_config_ir::Ipv4Prefix>() {
        let hp = Ipv4Prefix::new(v4.network(), v4.prefix_len()).map_err(|err| {
            QuestionError::InvalidParameter(format!("invalid IPv4 prefix {spec}: {err}"))
        })?;
        return Ok(IpPrefix::V4(hp));
    }
    if let Ok(v6) = spec.parse::<hier_config_ir::Ipv6Prefix>() {
        let hp = Ipv6Prefix::new(v6.network(), v6.prefix_len()).map_err(|err| {
            QuestionError::InvalidParameter(format!("invalid IPv6 prefix {spec}: {err}"))
        })?;
        return Ok(IpPrefix::V6(hp));
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(addr) => Ipv4Prefix::new(addr, 32)
                .map(IpPrefix::V4)
                .map_err(|err| QuestionError::InvalidParameter(err.to_string())),
            IpAddr::V6(addr) => Ipv6Prefix::new(addr, 128)
                .map(IpPrefix::V6)
                .map_err(|err| QuestionError::InvalidParameter(err.to_string())),
        };
    }
    Err(QuestionError::InvalidParameter(format!(
        "invalid IP or CIDR prefix: {spec}"
    )))
}

/// Zero-boilerplate device selector supporting exact names, globs (`"fw-*"`),
/// slices (`["r1", "r2"]`), or all devices (`..` / `NodeSelector::all()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSelector {
    /// Match all registered devices.
    All,
    /// Match one or more exact hostnames or glob patterns (`*`, `?`).
    Patterns(Vec<String>),
}

impl NodeSelector {
    /// Selects all registered devices.
    #[must_use]
    pub const fn all() -> Self {
        Self::All
    }

    fn resolve(&self, known: &[String]) -> Vec<String> {
        match self {
            Self::All => Vec::new(),
            Self::Patterns(patterns) => {
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for pat in patterns {
                    if pat.contains('*') || pat.contains('?') {
                        for name in known {
                            if glob_matches(pat, name) && seen.insert(name.clone()) {
                                out.push(name.clone());
                            }
                        }
                    } else if seen.insert(pat.clone()) {
                        out.push(pat.clone());
                    }
                }
                out
            }
        }
    }
}

impl From<RangeFull> for NodeSelector {
    fn from(_: RangeFull) -> Self {
        Self::All
    }
}

impl From<&str> for NodeSelector {
    fn from(pattern: &str) -> Self {
        Self::Patterns(vec![pattern.to_string()])
    }
}

impl From<String> for NodeSelector {
    fn from(pattern: String) -> Self {
        Self::Patterns(vec![pattern])
    }
}

impl From<&[&str]> for NodeSelector {
    fn from(patterns: &[&str]) -> Self {
        if patterns.is_empty() {
            Self::All
        } else {
            Self::Patterns(patterns.iter().map(|s| (*s).to_string()).collect())
        }
    }
}

impl<const N: usize> From<[&str; N]> for NodeSelector {
    fn from(patterns: [&str; N]) -> Self {
        if patterns.is_empty() {
            Self::All
        } else {
            Self::Patterns(patterns.into_iter().map(str::to_string).collect())
        }
    }
}

impl From<&[String]> for NodeSelector {
    fn from(patterns: &[String]) -> Self {
        if patterns.is_empty() {
            Self::All
        } else {
            Self::Patterns(patterns.to_vec())
        }
    }
}

impl From<Vec<String>> for NodeSelector {
    fn from(patterns: Vec<String>) -> Self {
        if patterns.is_empty() {
            Self::All
        } else {
            Self::Patterns(patterns)
        }
    }
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Ergonomic starting location specifier accepting `"r1"`, `("r1", "PROD")`,
/// [`NodeTarget::interface`], or a full [`StartLocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTarget {
    /// Device hostname.
    pub node: String,
    /// VRF name (defaults to `default`).
    pub vrf: String,
    /// Optional ingress interface name.
    pub interface: Option<String>,
}

impl NodeTarget {
    /// Targets a specific ingress interface on `node`.
    #[must_use]
    pub fn interface(node: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            vrf: DEFAULT_VRF.to_string(),
            interface: Some(interface.into()),
        }
    }
}

impl From<&str> for NodeTarget {
    fn from(node: &str) -> Self {
        Self {
            node: node.to_string(),
            vrf: DEFAULT_VRF.to_string(),
            interface: None,
        }
    }
}

impl From<String> for NodeTarget {
    fn from(node: String) -> Self {
        Self {
            node,
            vrf: DEFAULT_VRF.to_string(),
            interface: None,
        }
    }
}

impl From<(&str, &str)> for NodeTarget {
    fn from((node, vrf): (&str, &str)) -> Self {
        Self {
            node: node.to_string(),
            vrf: vrf.to_string(),
            interface: None,
        }
    }
}

impl From<NodeTarget> for StartLocation {
    fn from(target: NodeTarget) -> Self {
        if let Some(interface) = target.interface {
            Self::Interface {
                node: target.node,
                interface,
            }
        } else {
            Self::NodeVrf {
                node: target.node,
                vrf: target.vrf,
            }
        }
    }
}

/// Concrete flow class that changed disposition between baseline and staged networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowChangeRecord {
    /// Originating device / location.
    pub start_location: String,
    /// Example concrete flow description.
    pub flow: String,
    /// Disposition in the baseline network.
    pub reference_disposition: String,
    /// Disposition in the staged candidate network.
    pub candidate_disposition: String,
}

/// Differential reachability summary returned by [`StagedNetwork::diff_reachability`].
#[derive(Debug, Clone)]
pub struct ReachabilityDiff {
    /// Total number of changed flow equivalence classes.
    pub changed_flow_count: usize,
    /// Number of flow classes that regressed from accepted to dropped.
    pub dropped_count: usize,
    /// Number of flow classes that became newly accepted.
    pub added_count: usize,
    /// Concrete flow classes that regressed from accepted to dropped.
    pub regressions: Vec<FlowChangeRecord>,
    /// Concrete flow classes that became newly permitted / exposed.
    pub exposures: Vec<FlowChangeRecord>,
    table: AnswerTable,
}

impl ReachabilityDiff {
    /// Returns `true` when any previously accepted flow class is now dropped.
    #[must_use]
    pub const fn has_regressions(&self) -> bool {
        self.dropped_count > 0
    }

    /// Returns `true` when any previously dropped flow class is now accepted.
    #[must_use]
    pub const fn has_new_exposures(&self) -> bool {
        self.added_count > 0
    }

    /// Returns `Err(QuestionError::InvalidParameter)` with concrete broken flow
    /// details when any flow regressed from accepted to dropped.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `self.has_regressions()`.
    pub fn ensure_no_regressions(&self) -> Result<(), QuestionError> {
        if self.has_regressions() {
            let preview: Vec<String> = self
                .regressions
                .iter()
                .take(3)
                .map(|r| {
                    format!(
                        "{} [{}]: {} -> {}",
                        r.start_location, r.flow, r.reference_disposition, r.candidate_disposition
                    )
                })
                .collect();
            return Err(QuestionError::InvalidParameter(format!(
                "staged network introduced {} reachability regression(s) ({} total changed flow classes): {}",
                self.dropped_count,
                self.changed_flow_count,
                preview.join("; ")
            )));
        }
        Ok(())
    }

    /// Returns `Err(QuestionError::InvalidParameter)` when any previously dropped
    /// flow class became newly accepted / exposed.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `self.has_new_exposures()`.
    pub fn ensure_no_new_exposures(&self) -> Result<(), QuestionError> {
        if self.has_new_exposures() {
            let preview: Vec<String> = self
                .exposures
                .iter()
                .take(3)
                .map(|r| {
                    format!(
                        "{} [{}]: {} -> {}",
                        r.start_location, r.flow, r.reference_disposition, r.candidate_disposition
                    )
                })
                .collect();
            return Err(QuestionError::InvalidParameter(format!(
                "staged network introduced {} newly exposed flow class(es): {}",
                self.added_count,
                preview.join("; ")
            )));
        }
        Ok(())
    }

    /// Returns the underlying differential reachability [`AnswerTable`].
    #[must_use]
    pub const fn table(&self) -> &AnswerTable {
        &self.table
    }
}

fn lock_err<T>(err: &std::sync::PoisonError<T>) -> QuestionError {
    QuestionError::InvalidParameter(format!("network state lock poisoned: {err}"))
}

/// Unified, `Send + Sync` network analysis entrypoint — lazy by default, with
/// optional eager preloading, per-device handles, and true Copy-on-Write staging.
#[derive(Debug)]
pub struct Network {
    lazy: Mutex<LazySnapshot>,
}

impl Network {
    /// Opens a local snapshot directory lazily (reads zero config files upfront).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, QuestionError> {
        let lazy = LazySnapshot::from_dir(dir.as_ref())?;
        Ok(Self {
            lazy: Mutex::new(lazy),
        })
    }

    /// Registers an explicit list of config files lazily.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any path lacks a valid stem.
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, QuestionError> {
        let lazy = LazySnapshot::from_files(paths)?;
        Ok(Self {
            lazy: Mutex::new(lazy),
        })
    }

    /// Creates a [`Network`] from an in-memory map of `hostname -> config_text`
    /// with automatic platform detection.
    #[must_use]
    pub fn from_configs<I, K, V>(configs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut lazy_map = BTreeMap::new();
        for (k, v) in configs {
            lazy_map.insert(k.into(), (None, v.into()));
        }
        Self {
            lazy: Mutex::new(LazySnapshot::from_map(lazy_map)),
        }
    }

    /// Creates a [`Network`] from an in-memory map of `hostname -> (Platform, config_text)`.
    #[must_use]
    pub fn from_typed_configs<I, K, V>(configs: I) -> Self
    where
        I: IntoIterator<Item = (K, (Platform, V))>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut lazy_map = BTreeMap::new();
        for (k, (platform, v)) in configs {
            lazy_map.insert(k.into(), (Some(platform), v.into()));
        }
        Self {
            lazy: Mutex::new(LazySnapshot::from_map(lazy_map)),
        }
    }

    /// Attaches an explicit [`Layer1Topology`].
    #[must_use]
    pub fn with_layer1(self, topology: Layer1Topology) -> Self {
        let lazy = self
            .lazy
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .with_layer1_topology(topology);
        Self {
            lazy: Mutex::new(lazy),
        }
    }

    /// Attaches an explicit [`OperationalFactBundle`].
    #[must_use]
    pub fn with_facts(self, facts: OperationalFactBundle) -> Self {
        let lazy = self
            .lazy
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .with_facts(facts);
        Self {
            lazy: Mutex::new(lazy),
        }
    }

    /// Sets the default [`LoweringMode`] used when hydrating devices.
    #[must_use]
    pub fn with_lowering_mode(self, mode: LoweringMode) -> Self {
        let lazy = self
            .lazy
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .with_lowering_mode(mode);
        Self {
            lazy: Mutex::new(lazy),
        }
    }

    /// Eagerly hydrates all devices in this network into memory.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to parse.
    pub fn preload(&self) -> Result<NetworkSnapshot, QuestionError> {
        let mut guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.materialize()
    }

    /// Returns the sorted list of registered device names.
    #[must_use]
    pub fn device_names(&self) -> Vec<String> {
        self.lazy.lock().map_or_default(|g| g.device_names())
    }

    /// Returns `true` if `name` has already been parsed into memory.
    #[must_use]
    pub fn is_hydrated(&self, name: &str) -> bool {
        self.lazy.lock().is_ok_and(|g| g.is_hydrated(name))
    }

    /// Returns current hydration and pull-tier telemetry counters.
    #[must_use]
    pub fn stats(&self) -> LazySnapshotStats {
        self.lazy.lock().map_or_default(|g| g.stats())
    }

    /// Returns a lazy per-device [`DeviceHandle`] bridging fleet verification
    /// and single-device `hier_config` (`Tree`, unknowns, LPM lookup).
    #[must_use]
    pub fn device(&self, name: impl Into<String>) -> DeviceHandle<'_> {
        DeviceHandle {
            net: self,
            name: name.into(),
        }
    }

    fn resolve_selector(&self, selector: &NodeSelector) -> Result<Vec<String>, QuestionError> {
        let known = {
            let guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
            guard.device_names()
        };
        Ok(selector.resolve(&known))
    }

    /// Traces a concrete [`Packet`] (or [`Flow`]) starting from `start` (Tier 2),
    /// honoring VRF and ingress interface in [`NodeTarget`] and returning a
    /// strongly-typed [`TraceReport`] with ECMP traces, epistemic verdict, and
    /// path-scoped Unknowns Ledger.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn trace(
        &self,
        start: impl Into<NodeTarget>,
        packet: impl Into<Flow>,
    ) -> Result<TraceReport, QuestionError> {
        let start_loc: StartLocation = start.into().into();
        let mut guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.traceroute_detailed_at(start_loc, packet.into())
    }

    /// Evaluates a declarative [`NetworkAuditSuite`] lazily by unioning the
    /// minimal demand scopes of all assertions in the suite.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn audit(&self, suite: &NetworkAuditSuite) -> Result<AuditReport, QuestionError> {
        let mut guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.evaluate_audit(suite)
    }

    /// Computes firewall policy-path awareness for a [`Packet`] (Tier 2),
    /// honoring VRF and ingress interface in [`NodeTarget`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path(
        &self,
        start: impl Into<NodeTarget>,
        packet: impl Into<Flow>,
    ) -> Result<PolicyPathReport, QuestionError> {
        let start_loc: StartLocation = start.into().into();
        let mut guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.policy_path_at(start_loc, packet.into())
    }

    /// Evaluates symbolic BDD reachability (Tier 2 when `start` is `Some`, Tier 3 otherwise).
    ///
    /// Accepts either [`Traffic`] or [`HeaderConstraint`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn reachability(
        &self,
        start: Option<&str>,
        headers: impl Into<HeaderConstraint>,
    ) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.reachability(start, headers.into())
    }

    /// Evaluates symbolic BDD reachability scoped to `start` without `Some(...)` noise (Tier 2).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn reachability_from(
        &self,
        start: &str,
        headers: impl Into<HeaderConstraint>,
    ) -> Result<AnswerTable, QuestionError> {
        self.reachability(Some(start), headers)
    }

    /// Stages one or more candidate device configuration overrides using a
    /// **true Copy-on-Write lazy overlay** — unchanged device files are never
    /// read from disk.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any overridden device's
    /// baseline config cannot be read.
    pub fn stage<I, K, V>(&self, overrides: I) -> Result<StagedNetwork, QuestionError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        let mut baseline_texts = BTreeMap::new();
        let mut staged_overrides = BTreeMap::new();
        let mut fork_overrides = BTreeMap::new();

        for (k, v) in overrides {
            let name = k.into();
            let candidate_text = v.into();
            let (platform, base_text) = if let Ok((plat, text)) = guard.read_device_source(&name) {
                (plat, text)
            } else {
                (
                    crate::lazy_snapshot::detect_platform_from_text(&candidate_text),
                    String::new(),
                )
            };
            baseline_texts.insert(name.clone(), (platform, base_text));
            staged_overrides.insert(name.clone(), (platform, candidate_text.clone()));
            fork_overrides.insert(name, (Some(platform), candidate_text));
        }

        let scope_nodes: Vec<String> = staged_overrides.keys().cloned().collect();
        let base_fork = guard.fork_with_overrides(BTreeMap::new());
        let candidate_fork = guard.fork_with_overrides(fork_overrides);
        drop(guard);

        Ok(StagedNetwork {
            base: Self {
                lazy: Mutex::new(base_fork),
            },
            baseline_texts,
            staged_overrides,
            scope_nodes,
            candidate: Self {
                lazy: Mutex::new(candidate_fork),
            },
        })
    }

    /// Stages incremental vendor CLI patch snippets (e.g. `"no ip access-list extended UNUSED_ACL"`)
    /// by applying each patch to that device's baseline [`Tree`] via `Tree::future()`.
    ///
    /// Only the targeted device(s) are read from disk; all other devices remain unread.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any targeted device is unknown
    /// or its baseline/patch fails to parse.
    pub fn stage_cli<I, K, V>(&self, cli_patches: I) -> Result<StagedNetwork, QuestionError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut resolved_overrides = Vec::new();
        {
            let guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
            for (k, v) in cli_patches {
                let name = k.into();
                let patch_text = v.into();
                let (platform, base_text) = guard.read_device_source(&name)?;
                let running = Tree::from_str(platform, &base_text).map_err(|err| {
                    QuestionError::InvalidParameter(format!(
                        "failed to parse baseline for {name}: {err}"
                    ))
                })?;
                let patch = Tree::from_str(platform, &patch_text).map_err(|err| {
                    QuestionError::InvalidParameter(format!(
                        "failed to parse CLI patch for {name}: {err}"
                    ))
                })?;
                let future = running.future(&patch, true).map_err(|err| {
                    QuestionError::InvalidParameter(format!(
                        "failed to compute future config for {name}: {err}"
                    ))
                })?;
                let mut rendered = future.dump_simple(false).join("\n");
                if !rendered.is_empty() {
                    rendered.push('\n');
                }
                resolved_overrides.push((name, rendered));
            }
        }
        self.stage(resolved_overrides)
    }

    /// Stages pre-lowered [`NeutralDeviceConfig`] overrides directly into a
    /// lazy Copy-on-Write overlay without reading unchanged devices from disk.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if lock acquisition fails.
    pub fn stage_neutral<I, K>(&self, overrides: I) -> Result<StagedNetwork, QuestionError>
    where
        I: IntoIterator<Item = (K, NeutralDeviceConfig)>,
        K: Into<String>,
    {
        let guard = self.lazy.lock().map_err(|e| lock_err(&e))?;
        let mut neutral_map = BTreeMap::new();
        let mut baseline_texts = BTreeMap::new();
        let mut staged_overrides = BTreeMap::new();
        let mut scope_nodes = Vec::new();
        for (k, dev) in overrides {
            let name = k.into();
            scope_nodes.push(name.clone());
            if let Ok((base_plat, base_text)) = guard.read_device_source(&name) {
                baseline_texts.insert(name.clone(), (base_plat, base_text));
                if let Ok(rendered) = render_tree(&dev, base_plat, RenderMode::AuditDropResidual) {
                    let mut text = rendered.tree.dump_simple(false).join("\n");
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    staged_overrides.insert(name.clone(), (base_plat, text));
                }
            }
            neutral_map.insert(name, dev);
        }
        let base_fork = guard.fork_with_overrides(BTreeMap::new());
        let candidate_fork = guard.fork_with_neutral_overrides(neutral_map);
        drop(guard);

        Ok(StagedNetwork {
            base: Self {
                lazy: Mutex::new(base_fork),
            },
            baseline_texts,
            staged_overrides,
            scope_nodes,
            candidate: Self {
                lazy: Mutex::new(candidate_fork),
            },
        })
    }

    /// Accesses the routing domain namespace (`routes`, `bgp_sessions`, `ospf_sessions`, `loops`, `multipath`).
    #[must_use]
    pub const fn routing(&self) -> RoutingApi<'_> {
        RoutingApi { net: self }
    }

    /// Accesses the security domain namespace (`shadowed_rules`, `test_filter`, `search_filters`, `nat_rules`, `control_plane`).
    #[must_use]
    pub const fn security(&self) -> SecurityApi<'_> {
        SecurityApi { net: self }
    }

    /// Accesses the topology domain namespace (`layer3_edges`, `interfaces`, `stp`, `site_symmetry`, `resiliency`).
    #[must_use]
    pub const fn topology(&self) -> TopologyApi<'_> {
        TopologyApi { net: self }
    }

    /// Accesses the config hygiene domain namespace (`unused_structures`, `undefined_references`, `defined_structures`, `unknowns`, `unknowns_verdict`).
    #[must_use]
    pub const fn hygiene(&self) -> HygieneApi<'_> {
        HygieneApi { net: self }
    }
}

/// Lazy per-device handle returned by [`Network::device`].
#[derive(Debug)]
pub struct DeviceHandle<'a> {
    net: &'a Network,
    name: String,
}

impl DeviceHandle<'_> {
    /// Returns this device's registered hostname.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns `true` if this device has already been hydrated into memory.
    #[must_use]
    pub fn is_hydrated(&self) -> bool {
        self.net.is_hydrated(&self.name)
    }

    /// Lazily reads and parses only this device into a native `hier_config_core::Tree`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if the device is unknown or cannot be parsed.
    pub fn hconfig(&self) -> Result<Tree, QuestionError> {
        let (platform, text) = {
            let guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
            guard.read_device_source(&self.name)?
        };
        Tree::from_str(platform, &text).map_err(|err| {
            QuestionError::InvalidParameter(format!("failed to parse {}: {err}", self.name))
        })
    }

    /// Returns the Tier 0 Unknowns Ledger for this device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns(&self) -> Result<AnswerTable, QuestionError> {
        self.net.hygiene().unknowns(self.name.as_str())
    }

    /// Returns the Tier 0 epistemic verdict (`Proven`, `Conditional`, `Unverifiable`)
    /// for this device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_verdict(&self) -> Result<EpistemicVerdict, QuestionError> {
        self.net.hygiene().unknowns_verdict(self.name.as_str())
    }

    /// Performs longest-prefix-match lookup for `ip` on this device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn lpm(&self, ip: IpAddr, vrf: Option<&str>) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.lpm_routes(ip, Some(&self.name), vrf)
    }

    /// Returns converged RIB routes for this device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes(&self) -> Result<AnswerTable, QuestionError> {
        self.net.routing().routes(self.name.as_str())
    }

    /// Evaluates BGP session compatibility for this device (Tier 1).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_sessions(&self) -> Result<AnswerTable, QuestionError> {
        self.net.routing().bgp_sessions(self.name.as_str())
    }

    /// Finds shadowed / unreachable ACL lines on this device (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD analysis fails.
    pub fn shadowed_rules(&self) -> Result<AnswerTable, QuestionError> {
        self.net.security().shadowed_rules(self.name.as_str())
    }

    /// Returns interface properties for this device (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn interfaces(&self) -> Result<AnswerTable, QuestionError> {
        self.net.topology().interfaces(self.name.as_str())
    }

    /// Traces a concrete [`Packet`] (or [`Flow`]) originating from this device (Tier 2).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn trace(&self, packet: impl Into<Flow>) -> Result<TraceReport, QuestionError> {
        self.net.trace(self.name.as_str(), packet)
    }
}

/// Routing analysis namespace (`net.routing()`).
#[derive(Debug)]
pub struct RoutingApi<'a> {
    net: &'a Network,
}

impl RoutingApi<'_> {
    /// Returns converged RIB routes (optionally filtered via `nodes`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.routes(&resolved)
    }

    /// Evaluates BGP session compatibility (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_sessions(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.bgp_session_compatibility(&resolved)
    }

    /// Evaluates OSPF session compatibility (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn ospf_sessions(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.ospf_session_compatibility(&resolved)
    }

    /// Detects forwarding loops across the network (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or loop detection fails.
    pub fn loops(&self) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.detect_loops()
    }

    /// Checks ECMP multipath consistency across the network (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn multipath(&self) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.multipath_consistency()
    }

    /// Evaluates IS-IS session compatibility (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn isis_sessions(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.isis_session_compatibility(&resolved)
    }

    /// Returns established IS-IS neighbor adjacencies (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn isis_edges(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.isis_edges(&resolved)
    }

    /// Returns IS-IS process configuration including SR-MPLS, SRGB, Flex-Algos, and TI-LFA (Tier 1).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn isis_process_config(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.isis_process_config(&resolved)
    }

    /// Returns converged MPLS LFIB entries (SR-MPLS, LDP, RSVP-TE, SR-TE BSID) (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn mpls_lfib(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.mpls_lfib(&resolved)
    }

    /// Returns pre-computed RFC 9855 TI-LFA backup paths and loop-freedom verification (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn ti_lfa_backups(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.ti_lfa_backups(&resolved)
    }

    /// Returns resolved RSVP-TE tunnels, SR-TE policies, and ODN tunnels (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn mpls_te_tunnels(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.mpls_te_tunnels(&resolved)
    }

    /// Returns configured `SRv6` locators across devices.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn srv6_locators(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.srv6_locators(&resolved)
    }

    /// Returns converged `SRv6` Local SID Table (`MySID`) entries.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn srv6_sid_table(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.srv6_sid_table(&resolved)
    }

    /// Returns resolved `SRv6` SR-TE policies and compressed `uSID` carriers.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn srv6_te_policies(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.srv6_te_policies(&resolved)
    }

    /// Returns pre-computed RFC 9855 `SRv6` TI-LFA backups and loop-freedom verification.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn srv6_ti_lfa_backups(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.srv6_ti_lfa_backups(&resolved)
    }

    /// Traces a `1-to-N` multicast replication tree (`ReplicationDag`) for `(source, group)`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails or parameters are invalid.
    pub fn multicast_tree(
        &self,
        start_node: &str,
        source: &str,
        group: &str,
        vrf: Option<&str>,
        phase: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.multicast_tree(start_node, source, group, vrf, phase)
    }

    /// Audits multicast RPF failures, unicast-vs-PIM blackholes, and BIER anomalies.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn multicast_rpf_audit(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.multicast_rpf_audit(&resolved)
    }

    /// Audits elected RP mappings, BSR/Auto-RP/Static conflicts, and MSDP SA counts.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn multicast_rp_status(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.multicast_rp_status(&resolved)
    }

    /// Audits BGP NG-MVPN (`SAFI 5`) PMSI tunnel bindings (`I-PMSI` / `S-PMSI`) and leaf PEs.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn mvpn_pmsi_status(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.mvpn_pmsi_status(&resolved)
    }

    /// Compares EVPN Type-3 `IMET` flood VTEPs against Type-6 `SMET` selective VTEPs.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evpn_multicast_smet(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.evpn_multicast_smet(&resolved)
    }

    /// Returns converged EVPN RIB routes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evpn_rib(&self, node: Option<&str>) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.evpn_rib(node)
    }

    /// Returns converged BGP Loc-RIB routes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_rib(
        &self,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.bgp_rib(node, vrf)
    }

    /// Returns established EIGRP neighbor adjacencies (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn eigrp_edges(&self) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.eigrp_edges()
    }

    /// Traces routing installation and BGP propagation decisions for `prefix` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn prefix_tracer(&self, prefix: &str) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.prefix_tracer(prefix)
    }

    /// Symbolically proves semantic equivalence of two BGP route policies on `node` (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn compare_route_policies(
        &self,
        node: &str,
        policy_a: &str,
        policy_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.compare_route_policies(node, policy_a, policy_b)
    }
}

/// Security analysis namespace (`net.security()`).
#[derive(Debug)]
pub struct SecurityApi<'a> {
    net: &'a Network,
}

impl SecurityApi<'_> {
    /// Finds shadowed / unreachable ACL lines (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD analysis fails.
    pub fn shadowed_rules(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.filter_line_reachability(&resolved)
    }

    /// Tests configured filters against a concrete [`Packet`] / [`Flow`] (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn test_filter(
        &self,
        nodes: impl Into<NodeSelector>,
        filter_name: Option<&str>,
        packet: impl Into<Flow>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.test_filters(&resolved, filter_name, packet.into())
    }

    /// Symbolically searches filters for headers matching `action` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD search fails.
    pub fn search_filters(
        &self,
        nodes: impl Into<NodeSelector>,
        filter_name: Option<&str>,
        action: AclAction,
        headers: impl Into<HeaderConstraint>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.search_filters(&resolved, filter_name, action, headers.into())
    }

    /// Lists configured NAT rules (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn nat_rules(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.nat_rules(&resolved)
    }

    /// Runs control-plane security posture assertions (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn control_plane(&self) -> Result<Vec<ControlPlaneSecurityFinding>, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.control_plane_security()
    }

    /// Lists modeled security-zone firewall policies (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn zone_policies(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.zone_policies(&resolved)
    }

    /// Compares two IPv4 ACLs on `node` via symbolic BDD equivalence (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD comparison fails.
    pub fn compare_filters(
        &self,
        node: &str,
        filter_a: &str,
        filter_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.compare_filters(node, filter_a, filter_b)
    }
}

/// Topology analysis namespace (`net.topology()`).
#[derive(Debug)]
pub struct TopologyApi<'a> {
    net: &'a Network,
}

impl TopologyApi<'_> {
    /// Returns synthesized Layer 3 adjacencies (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn layer3_edges(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.layer3_edges(&resolved)
    }

    /// Alias for [`TopologyApi::layer3_edges`] matching Python's `net.topology.layer3_links()`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn layer3_links(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        self.layer3_edges(nodes)
    }

    /// Returns interface properties (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn interfaces(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.interface_properties(&resolved)
    }

    /// Returns Spanning Tree Protocol topology (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn stp(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.stp_topology(&resolved)
    }

    /// Clusters isomorphic sites and flags structural snowflakes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn site_symmetry(&self) -> Result<SiteSymmetryReport, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.site_symmetry()
    }

    /// Runs zero-config resiliency scanning (SPOFs, MLAG orphans, timers) (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn resiliency(&self) -> Result<Vec<ResiliencyIssue>, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.find_resiliency_issues()
    }

    /// Returns active IP ownership across interfaces (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn ip_owners(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.ip_owners(&resolved)
    }

    /// Returns MLAG/vPC domain properties (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn mlag(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.mlag_properties(&resolved)
    }

    /// Returns VRRP/HSRP group configuration and election state (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn vrrp_hsrp(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.vrrp_hsrp_properties(&resolved)
    }

    /// Returns directed VXLAN overlay edges (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn vxlan_edges(&self) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.vxlan_edges()
    }

    /// Returns directed `IPsec` tunnel overlay edges (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn ipsec_edges(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.ipsec_edges(&resolved)
    }

    /// Returns configured load-balancer virtual servers (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn virtual_servers(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.virtual_servers(&resolved)
    }

    /// Returns active SD-WAN overlay paths (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn sdwan_paths(&self) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.sdwan_paths()
    }
}

/// Config hygiene namespace (`net.hygiene()`).
#[derive(Debug)]
pub struct HygieneApi<'a> {
    net: &'a Network,
}

impl HygieneApi<'_> {
    /// Lists unused named structures (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unused_structures(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.unused_structures(&resolved)
    }

    /// Lists undefined structure references (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn undefined_references(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.undefined_references(&resolved)
    }

    /// Evaluates Ring 1b management-plane security & operational posture.
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn management_posture(
        &self,
        nodes: impl Into<NodeSelector>,
        failures_only: bool,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.management_posture(&resolved, failures_only)
    }

    /// Inventories programmatic APIs, flow exporters, streaming telemetry, and Ring 2 telemetry agents.
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn telemetry_and_flow(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.telemetry_and_flow(&resolved)
    }

    /// Inventories Ring 2 vendor extensions and cross-vendor portability dispositions.
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn vendor_extensions(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.vendor_extensions(&resolved)
    }

    /// Lists all defined named structures (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn defined_structures(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.defined_structures(&resolved)
    }

    /// Returns the Unknowns Ledger of unmodeled residual commands (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns(&self, nodes: impl Into<NodeSelector>) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.unknowns_ledger(&resolved)
    }

    /// Returns the epistemic verdict (`Proven`, `Conditional`, `Unverifiable`)
    /// for `nodes` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_verdict(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<EpistemicVerdict, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.unknowns_verdict(&resolved)
    }

    /// Reports per-node configuration properties (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn node_properties(
        &self,
        nodes: impl Into<NodeSelector>,
    ) -> Result<AnswerTable, QuestionError> {
        let resolved = self.net.resolve_selector(&nodes.into())?;
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.node_properties(&resolved)
    }

    /// Detects devices whose global configuration properties deviate from fleet majority (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn outliers(&self) -> Result<AnswerTable, QuestionError> {
        let mut guard = self.net.lazy.lock().map_err(|e| lock_err(&e))?;
        guard.outliers()
    }
}

/// Lazy Copy-on-Write candidate change overlay staged on top of a baseline [`Network`].
///
/// Combines differential reachability verification ([`ReachabilityDiff`]) with
/// closed-loop [`WorkflowRemediation`] CLI and rollback generation.
#[derive(Debug)]
pub struct StagedNetwork {
    base: Network,
    baseline_texts: BTreeMap<String, (Platform, String)>,
    staged_overrides: BTreeMap<String, (Platform, String)>,
    scope_nodes: Vec<String>,
    candidate: Network,
}

impl Deref for StagedNetwork {
    type Target = Network;

    fn deref(&self) -> &Self::Target {
        &self.candidate
    }
}

impl StagedNetwork {
    /// Returns shared access to the baseline [`Network`] before staging.
    #[must_use]
    pub const fn baseline(&self) -> &Network {
        &self.base
    }

    /// Returns shared access to the staged candidate [`Network`] for arbitrary queries.
    #[must_use]
    pub const fn candidate(&self) -> &Network {
        &self.candidate
    }

    /// Evaluates a [`NetworkAuditSuite`] differentially against baseline and candidate
    /// (including `assert_no_connectivity_regression`), hydrated lazily around the
    /// staged Cone of Influence.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn audit(&self, suite: &NetworkAuditSuite) -> Result<AuditReport, QuestionError> {
        let mut base_guard = self.base.lazy.lock().map_err(|e| lock_err(&e))?;
        let mut cand_guard = self.candidate.lazy.lock().map_err(|e| lock_err(&e))?;
        base_guard.evaluate_differential_audit(&mut cand_guard, &self.scope_nodes, suite)
    }

    /// Computes scoped Copy-on-Write symbolic differential reachability between
    /// the baseline and staged candidate network, hydrating only the connected
    /// routing Cone of Influence around the staged device(s).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD diffing fails.
    pub fn diff_reachability(
        &self,
        headers: impl Into<HeaderConstraint>,
    ) -> Result<ReachabilityDiff, QuestionError> {
        let mut base_guard = self.base.lazy.lock().map_err(|e| lock_err(&e))?;
        let mut cand_guard = self.candidate.lazy.lock().map_err(|e| lock_err(&e))?;
        let table = base_guard.differential_reachability(
            &mut cand_guard,
            &self.scope_nodes,
            headers.into(),
        )?;
        drop(cand_guard);
        drop(base_guard);

        let mut regressions = Vec::new();
        let mut exposures = Vec::new();
        let cell_str = |row: &crate::answer::AnswerRow, key: &str| -> String {
            row.get(key).map_or_default(|v| match v {
                AnswerValue::String(s) => s.clone(),
                other => format!("{other:?}"),
            })
        };
        for row in table.rows() {
            let ref_disp = cell_str(row, "reference_disposition");
            let cand_disp = cell_str(row, "candidate_disposition");
            let ref_lower = ref_disp.to_ascii_lowercase();
            let cand_lower = cand_disp.to_ascii_lowercase();
            let ref_ok = ref_lower == "accepted" || ref_lower == "deliveredtosubnet";
            let cand_ok = cand_lower == "accepted" || cand_lower == "deliveredtosubnet";
            let rec = FlowChangeRecord {
                start_location: cell_str(row, "start_location"),
                flow: cell_str(row, "flow"),
                reference_disposition: ref_disp,
                candidate_disposition: cand_disp,
            };
            if ref_ok && !cand_ok {
                regressions.push(rec);
            } else if !ref_ok && cand_ok {
                exposures.push(rec);
            }
        }

        Ok(ReachabilityDiff {
            changed_flow_count: table.rows().len(),
            dropped_count: regressions.len(),
            added_count: exposures.len(),
            regressions,
            exposures,
            table,
        })
    }

    /// Computes minimal vendor CLI remediation and rollback plans for every
    /// staged device override using [`WorkflowRemediation`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to parse.
    pub fn remediations(
        &self,
    ) -> Result<BTreeMap<String, WorkflowRemediation<'static>>, QuestionError> {
        let mut out = BTreeMap::new();
        for (name, (platform, target_text)) in &self.staged_overrides {
            let base_text = self
                .baseline_texts
                .get(name)
                .map_or("", |(_, txt)| txt.as_str());
            let running = Tree::from_str(*platform, base_text).map_err(|err| {
                QuestionError::InvalidParameter(format!(
                    "failed to parse baseline for {name}: {err}"
                ))
            })?;
            let generated = Tree::from_str(*platform, target_text).map_err(|err| {
                QuestionError::InvalidParameter(format!(
                    "failed to parse candidate for {name}: {err}"
                ))
            })?;
            let wf = WorkflowRemediation::new(running, generated).map_err(|err| {
                QuestionError::InvalidParameter(format!(
                    "failed to compute remediation for {name}: {err}"
                ))
            })?;
            out.insert(name.clone(), wf);
        }
        Ok(out)
    }
}
