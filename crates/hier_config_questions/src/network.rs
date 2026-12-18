//! Ergonomic, developer-focused Rust API for `hier_config` network verification.
//!
//! [`Network`] unifies demand-driven lazy loading ([`LazySnapshot`]) and eager
//! full-fleet preloading behind a single entrypoint with four domain namespaces
//! ([`Network::routing`], [`Network::security`], [`Network::topology`], and
//! [`Network::hygiene`]), human-friendly [`Packet`] constructors, and
//! closed-loop candidate staging via [`Network::stage`] → [`StagedNetwork`].

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use hier_config_core::{Platform, Tree, WorkflowRemediation};
use hier_config_dataplane::{Dataplane, Flow, StartLocation, TcpFlags};
use hier_config_ir::{AclAction, DEFAULT_VRF, LoweringMode};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, OperationalFactBundle};

use crate::answer::AnswerTable;
use crate::lazy_snapshot::{LazySnapshot, LazySnapshotStats, detect_platform_from_text};
use crate::policy_path::PolicyPathReport;
use crate::questions::{DifferentialReachabilityQuestion, HeaderConstraint, QuestionError};
use crate::resiliency_security::{ControlPlaneSecurityFinding, ResiliencyIssue};
use crate::site_symmetry::SiteSymmetryReport;

/// Human-friendly packet builder converting cleanly into a dataplane [`Flow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    flow: Flow,
}

impl Packet {
    /// Creates a TCP packet (`SYN` set by default, ephemeral source port `49152`).
    #[must_use]
    pub const fn tcp(src_ip: IpAddr, dst_ip: IpAddr, dst_port: u16) -> Self {
        Self {
            flow: Flow {
                src_ip,
                dst_ip,
                ip_protocol: 6,
                src_port: 49_152,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        }
    }

    /// Creates a UDP packet (ephemeral source port `49152`).
    #[must_use]
    pub const fn udp(src_ip: IpAddr, dst_ip: IpAddr, dst_port: u16) -> Self {
        Self {
            flow: Flow {
                src_ip,
                dst_ip,
                ip_protocol: 17,
                src_port: 49_152,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::NONE,
            },
        }
    }

    /// Creates an ICMP echo-request packet (`type = 8, code = 0`).
    #[must_use]
    pub const fn icmp(src_ip: IpAddr, dst_ip: IpAddr) -> Self {
        Self {
            flow: Flow {
                src_ip,
                dst_ip,
                ip_protocol: 1,
                src_port: 0,
                dst_port: 0,
                icmp_type: 8,
                icmp_code: 0,
                tcp_flags: TcpFlags::NONE,
            },
        }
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

/// Ergonomic starting location specifier accepting `"r1"`, `("r1", "PROD")`,
/// or a full [`StartLocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTarget {
    /// Device hostname.
    pub node: String,
    /// VRF name (defaults to `default`).
    pub vrf: String,
}

impl From<&str> for NodeTarget {
    fn from(node: &str) -> Self {
        Self {
            node: node.to_string(),
            vrf: DEFAULT_VRF.to_string(),
        }
    }
}

impl From<String> for NodeTarget {
    fn from(node: String) -> Self {
        Self {
            node,
            vrf: DEFAULT_VRF.to_string(),
        }
    }
}

impl From<(&str, &str)> for NodeTarget {
    fn from((node, vrf): (&str, &str)) -> Self {
        Self {
            node: node.to_string(),
            vrf: vrf.to_string(),
        }
    }
}

impl From<NodeTarget> for StartLocation {
    fn from(target: NodeTarget) -> Self {
        Self::NodeVrf {
            node: target.node,
            vrf: target.vrf,
        }
    }
}

/// Unified network analysis entrypoint — lazy by default, with optional eager
/// preloading and closed-loop candidate staging.
#[derive(Debug)]
pub struct Network {
    lazy: LazySnapshot,
    raw_sources: BTreeMap<String, RawOrigin>,
}

#[derive(Debug, Clone)]
enum RawOrigin {
    File(PathBuf),
    Inline(String, Option<Platform>),
}

impl Network {
    /// Opens a local snapshot directory lazily (reads zero config files upfront).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, QuestionError> {
        let dir_ref = dir.as_ref();
        let lazy = LazySnapshot::from_dir(dir_ref)?;
        let configs_dir = if dir_ref.join("configs").is_dir() {
            dir_ref.join("configs")
        } else {
            dir_ref.to_path_buf()
        };
        let mut raw_sources = BTreeMap::new();
        for name in lazy.device_names() {
            if let Some(found) = find_file_with_stem(&configs_dir, &name) {
                raw_sources.insert(name, RawOrigin::File(found));
            }
        }
        Ok(Self { lazy, raw_sources })
    }

    /// Registers an explicit list of config files lazily.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any path lacks a valid stem.
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, QuestionError> {
        let lazy = LazySnapshot::from_files(paths)?;
        let mut raw_sources = BTreeMap::new();
        for path in paths {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                raw_sources.insert(stem.to_string(), RawOrigin::File(path.clone()));
            }
        }
        Ok(Self { lazy, raw_sources })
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
        let mut raw_sources = BTreeMap::new();
        for (k, v) in configs {
            let name = k.into();
            let text = v.into();
            raw_sources.insert(name.clone(), RawOrigin::Inline(text.clone(), None));
            lazy_map.insert(name, (None, text));
        }
        Self {
            lazy: LazySnapshot::from_map(lazy_map),
            raw_sources,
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
        let mut raw_sources = BTreeMap::new();
        for (k, (platform, v)) in configs {
            let name = k.into();
            let text = v.into();
            raw_sources.insert(
                name.clone(),
                RawOrigin::Inline(text.clone(), Some(platform)),
            );
            lazy_map.insert(name, (Some(platform), text));
        }
        Self {
            lazy: LazySnapshot::from_map(lazy_map),
            raw_sources,
        }
    }

    /// Attaches an explicit [`Layer1Topology`].
    #[must_use]
    pub fn with_layer1(mut self, topology: Layer1Topology) -> Self {
        self.lazy = self.lazy.with_layer1_topology(topology);
        self
    }

    /// Attaches an explicit [`OperationalFactBundle`].
    #[must_use]
    pub fn with_facts(mut self, facts: OperationalFactBundle) -> Self {
        self.lazy = self.lazy.with_facts(facts);
        self
    }

    /// Sets the default [`LoweringMode`] used when hydrating devices.
    #[must_use]
    pub fn with_lowering_mode(mut self, mode: LoweringMode) -> Self {
        self.lazy = self.lazy.with_lowering_mode(mode);
        self
    }

    /// Eagerly hydrates all devices in this network into memory.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to parse.
    pub fn preload(&mut self) -> Result<NetworkSnapshot, QuestionError> {
        self.lazy.materialize()
    }

    /// Returns the sorted list of registered device names.
    #[must_use]
    pub fn device_names(&self) -> Vec<String> {
        self.lazy.device_names()
    }

    /// Returns `true` if `name` has already been parsed into memory.
    #[must_use]
    pub fn is_hydrated(&self, name: &str) -> bool {
        self.lazy.is_hydrated(name)
    }

    /// Returns current hydration and pull-tier telemetry counters.
    #[must_use]
    pub const fn stats(&self) -> LazySnapshotStats {
        self.lazy.stats()
    }

    /// Traces a concrete [`Packet`] (or [`Flow`]) starting from `start` (Tier 2).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn trace(
        &mut self,
        start: impl Into<NodeTarget>,
        packet: impl Into<Flow>,
    ) -> Result<AnswerTable, QuestionError> {
        let target = start.into();
        self.lazy.traceroute(&target.node, packet.into())
    }

    /// Computes firewall policy-path awareness for a [`Packet`] (Tier 2).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path(
        &mut self,
        start: impl Into<NodeTarget>,
        packet: impl Into<Flow>,
    ) -> Result<PolicyPathReport, QuestionError> {
        let target = start.into();
        self.lazy.policy_path(&target.node, packet.into())
    }

    /// Evaluates symbolic BDD reachability (Tier 2 when `start` is `Some`, Tier 3 otherwise).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn reachability(
        &mut self,
        start: Option<&str>,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.lazy.reachability(start, headers)
    }

    /// Stages one or more candidate device configuration overrides in memory,
    /// returning a [`StagedNetwork`] for differential reachability verification
    /// and closed-loop [`WorkflowRemediation`] generation.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any baseline config cannot be read.
    pub fn stage<I, K, V>(&mut self, overrides: I) -> Result<StagedNetwork, QuestionError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut baseline_texts = BTreeMap::new();
        let mut candidate_map: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();
        let mut staged_overrides: BTreeMap<String, (Platform, String)> = BTreeMap::new();

        for (name, origin) in &self.raw_sources {
            let (text, plat) = read_raw_origin(origin)?;
            candidate_map.insert(name.clone(), (plat, text));
        }

        for (k, v) in overrides {
            let name = k.into();
            let candidate_text = v.into();
            let (base_text, explicit_plat) = if let Some(origin) = self.raw_sources.get(&name) {
                read_raw_origin(origin)?
            } else {
                (String::new(), None)
            };
            let platform = explicit_plat.unwrap_or_else(|| {
                if base_text.is_empty() {
                    detect_platform_from_text(&candidate_text)
                } else {
                    detect_platform_from_text(&base_text)
                }
            });
            baseline_texts.insert(name.clone(), (platform, base_text));
            staged_overrides.insert(name.clone(), (platform, candidate_text.clone()));
            candidate_map.insert(name, (Some(platform), candidate_text));
        }

        let base_snapshot = self.lazy.materialize()?;
        let candidate = Self::from_typed_or_auto_map(candidate_map);

        Ok(StagedNetwork {
            base_snapshot,
            baseline_texts,
            staged_overrides,
            candidate,
        })
    }

    fn from_typed_or_auto_map(map: BTreeMap<String, (Option<Platform>, String)>) -> Self {
        let mut raw_sources = BTreeMap::new();
        for (name, (plat, text)) in &map {
            raw_sources.insert(name.clone(), RawOrigin::Inline(text.clone(), *plat));
        }
        Self {
            lazy: LazySnapshot::from_map(map),
            raw_sources,
        }
    }

    /// Accesses the routing domain namespace (`routes`, `bgp_sessions`, `ospf_sessions`, `loops`).
    #[must_use]
    pub const fn routing(&mut self) -> RoutingApi<'_> {
        RoutingApi { net: self }
    }

    /// Accesses the security domain namespace (`shadowed_rules`, `test_filter`, `nat_rules`).
    #[must_use]
    pub const fn security(&mut self) -> SecurityApi<'_> {
        SecurityApi { net: self }
    }

    /// Accesses the topology domain namespace (`layer3_edges`, `interfaces`, `stp`, `site_symmetry`, `resiliency`).
    #[must_use]
    pub const fn topology(&mut self) -> TopologyApi<'_> {
        TopologyApi { net: self }
    }

    /// Accesses the config hygiene domain namespace (`unused_structures`, `undefined_references`, `defined_structures`).
    #[must_use]
    pub const fn hygiene(&mut self) -> HygieneApi<'_> {
        HygieneApi { net: self }
    }
}

/// Routing analysis namespace (`net.routing()`).
#[derive(Debug)]
pub struct RoutingApi<'a> {
    net: &'a mut Network,
}

impl RoutingApi<'_> {
    /// Returns converged RIB routes (optionally filtered to `nodes`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.routes(nodes)
    }

    /// Evaluates BGP session compatibility (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_sessions(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.bgp_session_compatibility(nodes)
    }

    /// Evaluates OSPF session compatibility (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn ospf_sessions(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.ospf_session_compatibility(nodes)
    }

    /// Detects forwarding loops across the network (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or loop detection fails.
    pub fn loops(&mut self) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.detect_loops()
    }

    /// Checks ECMP multipath consistency across the network (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn multipath(&mut self) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.multipath_consistency()
    }
}

/// Security analysis namespace (`net.security()`).
#[derive(Debug)]
pub struct SecurityApi<'a> {
    net: &'a mut Network,
}

impl SecurityApi<'_> {
    /// Finds shadowed / unreachable ACL lines (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD analysis fails.
    pub fn shadowed_rules(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.filter_line_reachability(nodes)
    }

    /// Tests configured filters against a concrete [`Packet`] / [`Flow`] (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn test_filter(
        &mut self,
        nodes: &[String],
        filter_name: Option<&str>,
        packet: impl Into<Flow>,
    ) -> Result<AnswerTable, QuestionError> {
        self.net
            .lazy
            .test_filters(nodes, filter_name, packet.into())
    }

    /// Symbolically searches filters for headers matching `action` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD search fails.
    pub fn search_filters(
        &mut self,
        nodes: &[String],
        filter_name: Option<&str>,
        action: AclAction,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.net
            .lazy
            .search_filters(nodes, filter_name, action, headers)
    }

    /// Lists configured NAT rules (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn nat_rules(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.nat_rules(nodes)
    }

    /// Runs control-plane security posture assertions (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn control_plane(&mut self) -> Result<Vec<ControlPlaneSecurityFinding>, QuestionError> {
        self.net.lazy.control_plane_security()
    }
}

/// Topology analysis namespace (`net.topology()`).
#[derive(Debug)]
pub struct TopologyApi<'a> {
    net: &'a mut Network,
}

impl TopologyApi<'_> {
    /// Returns synthesized Layer 3 adjacencies (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn layer3_edges(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.layer3_edges(nodes)
    }

    /// Returns interface properties (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn interfaces(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.interface_properties(nodes)
    }

    /// Returns Spanning Tree Protocol topology (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn stp(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.stp_topology(nodes)
    }

    /// Clusters isomorphic sites and flags structural snowflakes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn site_symmetry(&mut self) -> Result<SiteSymmetryReport, QuestionError> {
        self.net.lazy.site_symmetry()
    }

    /// Runs zero-config resiliency scanning (SPOFs, MLAG orphans, timers) (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn resiliency(&mut self) -> Result<Vec<ResiliencyIssue>, QuestionError> {
        self.net.lazy.find_resiliency_issues()
    }
}

/// Config hygiene namespace (`net.hygiene()`).
#[derive(Debug)]
pub struct HygieneApi<'a> {
    net: &'a mut Network,
}

impl HygieneApi<'_> {
    /// Lists unused named structures (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unused_structures(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.unused_structures(nodes)
    }

    /// Lists undefined structure references (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn undefined_references(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.undefined_references(nodes)
    }

    /// Lists all defined named structures (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn defined_structures(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.net.lazy.defined_structures(nodes)
    }
}

/// Candidate change overlay staged on top of a baseline [`Network`].
///
/// Combines differential reachability verification with closed-loop
/// [`WorkflowRemediation`] CLI and rollback generation.
#[derive(Debug)]
pub struct StagedNetwork {
    base_snapshot: NetworkSnapshot,
    baseline_texts: BTreeMap<String, (Platform, String)>,
    staged_overrides: BTreeMap<String, (Platform, String)>,
    candidate: Network,
}

impl StagedNetwork {
    /// Returns mutable access to the staged candidate [`Network`] for arbitrary queries.
    #[must_use]
    pub const fn candidate_mut(&mut self) -> &mut Network {
        &mut self.candidate
    }

    /// Computes symbolic differential reachability between the baseline and
    /// staged candidate network.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD diffing fails.
    pub fn diff_reachability(
        &mut self,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let candidate_snap = self.candidate.preload()?;
        let base_dp = Dataplane::from_snapshot_lazy(&self.base_snapshot);
        let cand_dp = Dataplane::from_snapshot_lazy(&candidate_snap);
        DifferentialReachabilityQuestion::new()
            .with_headers(headers)
            .execute(&base_dp, &cand_dp)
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

fn find_file_with_stem(dir: &Path, stem: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.file_stem().and_then(|s| s.to_str()) == Some(stem) {
            return Some(path);
        }
    }
    None
}

fn read_raw_origin(origin: &RawOrigin) -> Result<(String, Option<Platform>), QuestionError> {
    match origin {
        RawOrigin::File(path) => {
            let text = fs::read_to_string(path).map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to read {}: {err}", path.display()))
            })?;
            Ok((text, None))
        }
        RawOrigin::Inline(text, plat) => Ok((text.clone(), *plat)),
    }
}
