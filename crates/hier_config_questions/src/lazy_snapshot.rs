//! Demand-driven ("working in reverse") snapshot and 4-tier pull planner.
//!
//! [`LazySnapshot`] points at a local directory, an explicit list of config
//! files, or an in-memory map of device configurations without parsing anything
//! upfront. Each question declares its [`QuestionDemand`] tier and hydrates
//! only the minimal set of devices required:
//!
//! - **Tier 0 (Node-Local):** Reads & parses only the target node(s); skips
//!   all other configs, L1/L2/L3 topology synthesis, and dataplane convergence.
//! - **Tier 1 (1-Hop Neighborhood):** Resolves immediate peers via optional
//!   `layer1_topology.json` or a fast zero-AST IP/prefix ownership scan, then
//!   hydrates only target devices + their 1-hop neighbors.
//! - **Tier 2 (Scoped Path / Cone of Influence):** Expands the connected
//!   routing component around the flow endpoints, leaving unrelated sites and
//!   isolated devices unread on disk.
//! - **Tier 3 (Fleet-Wide):** Hydrates any remaining unread devices (reusing
//!   every device already parsed in earlier calls) and runs full analysis.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use hier_config_codecs::lower_tree_with_opts;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, Flow, StartLocation};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, Ipv4Prefix, Ipv6Prefix, LoweringMode, LoweringOptions,
    NeutralDeviceConfig,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, OperationalFactBundle};
use serde::{Deserialize, Serialize};

use crate::analysis_questions::{DetectLoopsQuestion, MultipathConsistencyQuestion};
use crate::answer::AnswerTable;
use crate::batfish_questions::LpmRoutesQuestion;
use crate::introspection_questions::DefinedStructuresQuestion;
use crate::nat::NatRulesQuestion;
use crate::policy_path::{PolicyPathQuestion, PolicyPathReport};
use crate::questions::{
    FilterLineReachabilityQuestion, HeaderConstraint, InterfacePropertiesQuestion, QuestionError,
    ReachabilityQuestion, RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion,
    TracerouteQuestion, UndefinedReferencesQuestion, UnusedStructuresQuestion,
};
use crate::resiliency_security::{
    ControlPlaneSecurityFinding, ControlPlaneSecurityQuestion, ResiliencyIssue,
    ResiliencyScannerQuestion,
};
use crate::routing_sessions::{BgpSessionCompatibilityQuestion, OspfSessionCompatibilityQuestion};
use crate::site_symmetry::{SiteSymmetryQuestion, SiteSymmetryReport};
use crate::stp::StpTopologyQuestion;
use crate::unknowns::{EpistemicVerdict, UnknownsLedgerQuestion, epistemic_verdict_for_devices};
use crate::vrrp_and_compat_questions::Layer3EdgesQuestion;

/// Demand classification describing the minimal artifact scope a question needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionDemand {
    /// Tier 0: Only the named device(s) need to be parsed; zero topology or dataplane.
    NodeLocal {
        /// Target device names. Empty means all devices (escalates to Tier 3).
        nodes: Vec<String>,
        /// Whether unbound/dormant structures must be hydrated (`LoweringMode::Full`).
        need_dormant: bool,
    },
    /// Tier 1: Target device(s) plus their 1-hop L1/L3/BGP neighbors.
    Neighborhood {
        /// Target device names. Empty means all devices (escalates to Tier 3).
        nodes: Vec<String>,
    },
    /// Tier 2: Connected routing component / Cone of Influence for a scoped flow.
    FlowEndpoints {
        /// Optional starting device name.
        start_node: Option<String>,
        /// Optional source IP address.
        src_ip: Option<IpAddr>,
        /// Optional destination IP address.
        dst_ip: Option<IpAddr>,
    },
    /// Tier 3: Full fleet snapshot required.
    FleetWide,
}

/// Telemetry counters recorded by [`LazySnapshot`] to verify demand-driven pulls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LazySnapshotStats {
    /// Total devices registered in the snapshot directory/map.
    pub total_devices: usize,
    /// Devices currently hydrated into parsed [`NeutralDeviceConfig`]s.
    pub hydrated_devices: usize,
    /// Total config blobs read and parsed (file reads or inline parses).
    pub blobs_read: usize,
    /// Devices upgraded from `ActiveOnly` to `Full` for dormant-structure inspection.
    pub full_rehydrations: usize,
    /// Number of devices scanned to build the lightweight IP/prefix index.
    pub ip_index_scans: usize,
    /// Number of scoped or full [`Dataplane`] builds executed.
    pub dataplane_builds: usize,
    /// Number of Tier 0 (node-local) queries executed.
    pub tier0_queries: usize,
    /// Number of Tier 1 (1-hop neighborhood) queries executed.
    pub tier1_queries: usize,
    /// Number of Tier 2 (scoped path / Cone of Influence) queries executed.
    pub tier2_queries: usize,
    /// Number of Tier 3 (fleet-wide) queries executed.
    pub tier3_queries: usize,
}

#[derive(Debug, Clone)]
enum LazyDeviceSource {
    File {
        path: PathBuf,
        platform: Option<Platform>,
    },
    Inline {
        text: String,
        platform: Option<Platform>,
    },
}

#[derive(Debug, Default)]
struct LazyIpIndex {
    ip_to_devices: BTreeMap<IpAddr, BTreeSet<String>>,
    v4_subnet_to_devices: BTreeMap<Ipv4Prefix, BTreeSet<String>>,
    v6_subnet_to_devices: BTreeMap<Ipv6Prefix, BTreeSet<String>>,
    device_v4_subnets: BTreeMap<String, Vec<Ipv4Prefix>>,
    device_v6_subnets: BTreeMap<String, Vec<Ipv6Prefix>>,
    device_ips: BTreeMap<String, Vec<IpAddr>>,
}

/// Demand-driven snapshot that reads and parses device configs only when
/// required by a question.
#[derive(Debug)]
pub struct LazySnapshot {
    sources: BTreeMap<String, LazyDeviceSource>,
    hydrated: BTreeMap<String, (NeutralDeviceConfig, LoweringMode)>,
    layer1_path: Option<PathBuf>,
    layer1_topology: Option<Layer1Topology>,
    facts_path: Option<PathBuf>,
    facts: Option<OperationalFactBundle>,
    ip_index: Option<LazyIpIndex>,
    default_lowering_mode: LoweringMode,
    stats: LazySnapshotStats,
}

impl LazySnapshot {
    /// Registers device configs from a local directory without reading or
    /// parsing any config file upfront.
    ///
    /// If `<dir>/configs/` exists, scans that subdirectory; otherwise scans
    /// `<dir>` directly. Optional `layer1_topology.json` and `facts.json` files
    /// are recorded for lazy loading on Tier 1+ queries.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidInput`] if `dir` cannot be read.
    pub fn from_dir(dir: &Path) -> Result<Self, QuestionError> {
        let configs_dir = if dir.join("configs").is_dir() {
            dir.join("configs")
        } else {
            dir.to_path_buf()
        };

        let entries = fs::read_dir(&configs_dir).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to read snapshot directory {}: {err}",
                configs_dir.display()
            ))
        })?;

        let mut sources = BTreeMap::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to read directory entry: {err}"))
            })?;
            let path = entry.path();
            if !path.is_file() || is_skipped_dir_file(&path) {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                sources.insert(
                    stem.to_string(),
                    LazyDeviceSource::File {
                        path,
                        platform: None,
                    },
                );
            }
        }

        let layer1_path = find_optional_json(dir, "layer1_topology.json");
        let facts_path = find_optional_json(dir, "facts.json");
        let total_devices = sources.len();

        Ok(Self {
            sources,
            hydrated: BTreeMap::new(),
            layer1_path,
            layer1_topology: None,
            facts_path,
            facts: None,
            ip_index: None,
            default_lowering_mode: LoweringMode::Full,
            stats: LazySnapshotStats {
                total_devices,
                ..LazySnapshotStats::default()
            },
        })
    }

    /// Registers an explicit list of config file paths without reading or
    /// parsing them upfront.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidInput`] if any path lacks a valid file stem.
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, QuestionError> {
        let mut sources = BTreeMap::new();
        for path in paths {
            let stem = path.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
                QuestionError::InvalidParameter(format!(
                    "config path has no valid file stem: {}",
                    path.display()
                ))
            })?;
            sources.insert(
                stem.to_string(),
                LazyDeviceSource::File {
                    path: path.clone(),
                    platform: None,
                },
            );
        }
        let total_devices = sources.len();
        Ok(Self {
            sources,
            hydrated: BTreeMap::new(),
            layer1_path: None,
            layer1_topology: None,
            facts_path: None,
            facts: None,
            ip_index: None,
            default_lowering_mode: LoweringMode::Full,
            stats: LazySnapshotStats {
                total_devices,
                ..LazySnapshotStats::default()
            },
        })
    }

    /// Registers in-memory device config texts (with optional explicit platform)
    /// without parsing them upfront.
    #[must_use]
    pub fn from_map(configs: BTreeMap<String, (Option<Platform>, String)>) -> Self {
        let mut sources = BTreeMap::new();
        for (name, (platform, text)) in configs {
            sources.insert(name, LazyDeviceSource::Inline { text, platform });
        }
        let total_devices = sources.len();
        Self {
            sources,
            hydrated: BTreeMap::new(),
            layer1_path: None,
            layer1_topology: None,
            facts_path: None,
            facts: None,
            ip_index: None,
            default_lowering_mode: LoweringMode::Full,
            stats: LazySnapshotStats {
                total_devices,
                ..LazySnapshotStats::default()
            },
        }
    }

    /// Attaches an explicit [`Layer1Topology`] for Tier 1/2/3 queries.
    #[must_use]
    pub fn with_layer1_topology(mut self, topology: Layer1Topology) -> Self {
        self.layer1_topology = Some(topology);
        self
    }

    /// Attaches an explicit [`OperationalFactBundle`] for Tier 1/2/3 queries.
    #[must_use]
    pub fn with_facts(mut self, facts: OperationalFactBundle) -> Self {
        self.facts = Some(facts);
        self
    }

    /// Sets the default [`LoweringMode`] used when hydrating devices.
    #[must_use]
    pub const fn with_lowering_mode(mut self, mode: LoweringMode) -> Self {
        self.default_lowering_mode = mode;
        self
    }

    /// Returns the list of registered device names in sorted order.
    #[must_use]
    pub fn device_names(&self) -> Vec<String> {
        self.sources.keys().cloned().collect()
    }

    /// Returns current hydration and pull-tier telemetry counters.
    #[must_use]
    pub const fn stats(&self) -> LazySnapshotStats {
        self.stats
    }

    /// Returns `true` if `name` has already been read and parsed into memory.
    #[must_use]
    pub fn is_hydrated(&self, name: &str) -> bool {
        self.hydrated.contains_key(name)
    }

    /// Reads the raw configuration text and resolved [`Platform`] for a single
    /// registered device without hydrating or reading any other device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `name` is unknown or cannot be read.
    pub fn read_device_source(&self, name: &str) -> Result<(Platform, String), QuestionError> {
        let source = self
            .sources
            .get(name)
            .ok_or_else(|| QuestionError::InvalidParameter(format!("unknown device: {name}")))?;
        let (text, explicit_platform) = read_source_text(source)?;
        let platform = explicit_platform.unwrap_or_else(|| detect_platform_from_text(&text));
        Ok((platform, text))
    }

    /// Creates a lazy Copy-on-Write fork overlaying `overrides` on top of this
    /// snapshot **without reading any unchanged device files from disk**.
    ///
    /// Already-hydrated unchanged devices are reused directly without re-parsing.
    #[must_use]
    pub fn fork_with_overrides(
        &self,
        overrides: BTreeMap<String, (Option<Platform>, String)>,
    ) -> Self {
        let mut sources = self.sources.clone();
        let mut hydrated = self.hydrated.clone();
        for (name, (platform, text)) in overrides {
            hydrated.remove(&name);
            sources.insert(name, LazyDeviceSource::Inline { text, platform });
        }
        let total_devices = sources.len();
        let hydrated_devices = hydrated.len();
        Self {
            sources,
            hydrated,
            layer1_path: self.layer1_path.clone(),
            layer1_topology: self.layer1_topology.clone(),
            facts_path: self.facts_path.clone(),
            facts: self.facts.clone(),
            ip_index: None,
            default_lowering_mode: self.default_lowering_mode,
            stats: LazySnapshotStats {
                total_devices,
                hydrated_devices,
                ..LazySnapshotStats::default()
            },
        }
    }

    /// Hydrates all remaining unread devices (reusing any already-hydrated
    /// devices) and returns a standard eager [`NetworkSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidInput`] if any config fails to read or parse.
    pub fn materialize(&mut self) -> Result<NetworkSnapshot, QuestionError> {
        let all_names: Vec<String> = self.sources.keys().cloned().collect();
        self.hydrate_devices(&all_names, self.default_lowering_mode)?;
        Ok(self.build_scoped_snapshot(&all_names))
    }

    // ---------------------------------------------------------------------
    // Tier 0: Node-Local Policy & Hygiene Questions
    // ---------------------------------------------------------------------

    /// Executes `filter_line_reachability` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or filter analysis fails.
    pub fn filter_line_reachability(
        &mut self,
        nodes: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, false)?;
        let mut q = FilterLineReachabilityQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        q.execute(&scoped)
    }

    /// Executes `test_filters` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn test_filters(
        &mut self,
        nodes: &[String],
        filter_name: Option<&str>,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, false)?;
        let mut q = TestFiltersQuestion::new(flow);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if let Some(name) = filter_name {
            q = q.with_filters(vec![name.to_string()]);
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `search_filters` (Tier 0 when `nodes` is non-empty).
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
        let scoped = self.prepare_node_local(nodes, false)?;
        let mut q = SearchFiltersQuestion::new(action).with_headers(headers);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if let Some(name) = filter_name {
            q = q.with_filters(vec![name.to_string()]);
        }
        q.execute(&scoped)
    }

    /// Executes `defined_structures` (Tier 0, hydrating full structures).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn defined_structures(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, true)?;
        let mut q = DefinedStructuresQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `unused_structures` (Tier 0, hydrating dormant structures).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unused_structures(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, true)?;
        let mut q = UnusedStructuresQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `undefined_references` (Tier 0, hydrating full structures).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn undefined_references(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, true)?;
        let mut q = UndefinedReferencesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `nat_rules` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn nat_rules(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, false)?;
        let mut q = NatRulesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `interface_properties` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn interface_properties(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, false)?;
        let mut q = InterfacePropertiesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    // ---------------------------------------------------------------------
    // Tier 1: 1-Hop Neighborhood & Session Compatibility Questions
    // ---------------------------------------------------------------------

    /// Executes `layer3_edges` (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn layer3_edges(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_neighborhood(nodes)?;
        let mut q = Layer3EdgesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `stp_topology` (Tier 1 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn stp_topology(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_neighborhood(nodes)?;
        let mut q = StpTopologyQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&scoped))
    }

    /// Executes `bgp_session_compatibility` (Tier 1 scoped dataplane when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_session_compatibility(
        &mut self,
        nodes: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_neighborhood(nodes)?;
        let dp = self.build_dataplane(&scoped);
        let mut q = BgpSessionCompatibilityQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&dp))
    }

    /// Executes `ospf_session_compatibility` (Tier 1 scoped dataplane when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn ospf_session_compatibility(
        &mut self,
        nodes: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_neighborhood(nodes)?;
        let dp = self.build_dataplane(&scoped);
        let mut q = OspfSessionCompatibilityQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&dp))
    }

    // ---------------------------------------------------------------------
    // Tier 2: Scoped Path & Cone-of-Influence Questions
    // ---------------------------------------------------------------------

    /// Executes concrete `traceroute` by hydrating only the connected routing
    /// Cone of Influence containing `start_node` and `flow.dst_ip`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute(
        &mut self,
        start_node: &str,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        let scoped =
            self.prepare_flow_cone(Some(start_node), Some(flow.src_ip), Some(flow.dst_ip))?;
        let dp = self.build_dataplane(&scoped);
        let start = StartLocation::NodeVrf {
            node: start_node.to_string(),
            vrf: DEFAULT_VRF.to_string(),
        };
        Ok(TracerouteQuestion::new(start, flow).execute(&dp))
    }

    /// Executes `policy_path` over the scoped Cone of Influence.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path(
        &mut self,
        start_node: &str,
        flow: Flow,
    ) -> Result<PolicyPathReport, QuestionError> {
        let scoped =
            self.prepare_flow_cone(Some(start_node), Some(flow.src_ip), Some(flow.dst_ip))?;
        let dp = self.build_dataplane(&scoped);
        let start = StartLocation::NodeVrf {
            node: start_node.to_string(),
            vrf: DEFAULT_VRF.to_string(),
        };
        let q = PolicyPathQuestion::new(start, flow);
        Ok(q.execute(&dp))
    }

    /// Executes symbolic `reachability` (Tier 2 when `start_node` is provided,
    /// escalating to Tier 3 for unconstrained fleet-wide reachability).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD reachability fails.
    pub fn reachability(
        &mut self,
        start_node: Option<&str>,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let scoped = if let Some(node) = start_node {
            self.prepare_flow_cone(Some(node), None, None)?
        } else {
            self.stats.tier3_queries += 1;
            self.materialize()?
        };
        let dp = self.build_dataplane(&scoped);
        let mut q = ReachabilityQuestion::new().with_headers(headers);
        if let Some(node) = start_node {
            q = q.with_start_location(StartLocation::NodeVrf {
                node: node.to_string(),
                vrf: DEFAULT_VRF.to_string(),
            });
        }
        q.execute(&dp)
    }

    // ---------------------------------------------------------------------
    // Tier 3: Fleet-Wide Questions
    // ---------------------------------------------------------------------

    /// Executes `routes` (Tier 3; reuses all previously hydrated devices).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        let dp = self.build_dataplane(&full);
        let mut q = RoutesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        Ok(q.execute(&dp))
    }

    /// Executes `detect_loops` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn detect_loops(&mut self) -> Result<AnswerTable, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        let dp = self.build_dataplane(&full);
        DetectLoopsQuestion::new().execute(&dp)
    }

    /// Executes `multipath_consistency` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn multipath_consistency(&mut self) -> Result<AnswerTable, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        let dp = self.build_dataplane(&full);
        MultipathConsistencyQuestion::new().execute(&dp)
    }

    /// Executes `find_resiliency_issues` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn find_resiliency_issues(&mut self) -> Result<Vec<ResiliencyIssue>, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        let dp = self.build_dataplane(&full);
        Ok(ResiliencyScannerQuestion::new().execute(&dp))
    }

    /// Executes `control_plane_security` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn control_plane_security(
        &mut self,
    ) -> Result<Vec<ControlPlaneSecurityFinding>, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        Ok(ControlPlaneSecurityQuestion::new().execute(&full))
    }

    /// Executes `site_symmetry` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn site_symmetry(&mut self) -> Result<SiteSymmetryReport, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        Ok(SiteSymmetryQuestion::new().execute(&full))
    }

    /// Executes `unknowns_ledger` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_ledger(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let scoped = self.prepare_node_local(nodes, false)?;
        let mut q = UnknownsLedgerQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.iter().cloned());
        }
        Ok(q.execute(&scoped))
    }

    /// Computes the epistemic [`EpistemicVerdict`] (`Proven`, `Conditional`,
    /// or `Unverifiable`) for `nodes` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_verdict(
        &mut self,
        nodes: &[String],
    ) -> Result<EpistemicVerdict, QuestionError> {
        let scoped = self.prepare_node_local(nodes, false)?;
        let target: BTreeSet<String> = if nodes.is_empty() {
            scoped.devices().keys().cloned().collect()
        } else {
            nodes.iter().cloned().collect()
        };
        let (verdict, _) = epistemic_verdict_for_devices(&scoped, &target);
        Ok(verdict)
    }

    /// Performs longest-prefix-match lookup for `ip` (Tier 3; reuses hydrated devices).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn lpm_routes(
        &mut self,
        ip: IpAddr,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        self.stats.tier3_queries += 1;
        let full = self.materialize()?;
        let dp = self.build_dataplane(&full);
        let mut q = LpmRoutesQuestion::new(ip);
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        if let Some(v) = vrf {
            q = q.with_vrfs(vec![v.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    // ---------------------------------------------------------------------
    // Internal 4-Tier Planners & Hydration
    // ---------------------------------------------------------------------

    fn prepare_node_local(
        &mut self,
        nodes: &[String],
        need_dormant: bool,
    ) -> Result<NetworkSnapshot, QuestionError> {
        let mode = if need_dormant {
            LoweringMode::Full
        } else {
            self.default_lowering_mode
        };
        if nodes.is_empty() {
            self.stats.tier3_queries += 1;
            let all_names: Vec<String> = self.sources.keys().cloned().collect();
            self.hydrate_devices(&all_names, mode)?;
            return Ok(self.build_scoped_snapshot(&all_names));
        }
        self.stats.tier0_queries += 1;
        let present = self.filter_existing_nodes(nodes);
        self.hydrate_devices(&present, mode)?;
        Ok(self.build_scoped_snapshot(&present))
    }

    fn prepare_neighborhood(&mut self, nodes: &[String]) -> Result<NetworkSnapshot, QuestionError> {
        if nodes.is_empty() {
            self.stats.tier3_queries += 1;
            return self.materialize();
        }
        self.stats.tier1_queries += 1;
        self.ensure_aux_files_loaded()?;

        let targets = self.filter_existing_nodes(nodes);
        let mut scope: BTreeSet<String> = targets.iter().cloned().collect();

        // 1) Add 1-hop neighbors from explicit Layer1Topology if present.
        if let Some(l1) = &self.layer1_topology {
            for target in &targets {
                for peer in l1_neighbors_of(l1, target) {
                    if self.sources.contains_key(&peer) {
                        scope.insert(peer);
                    }
                }
            }
        }

        // 2) Add 1-hop subnet / BGP-peer neighbors via lightweight IP index.
        self.ensure_ip_index()?;
        if let Some(idx) = &self.ip_index {
            for target in &targets {
                for peer in idx.direct_neighbors_of(target) {
                    scope.insert(peer);
                }
            }
        }

        let ordered: Vec<String> = scope.into_iter().collect();
        self.hydrate_devices(&ordered, self.default_lowering_mode)?;
        Ok(self.build_scoped_snapshot(&ordered))
    }

    fn prepare_flow_cone(
        &mut self,
        start_node: Option<&str>,
        src_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
    ) -> Result<NetworkSnapshot, QuestionError> {
        self.stats.tier2_queries += 1;
        self.ensure_aux_files_loaded()?;
        self.ensure_ip_index()?;

        let mut seeds: VecDeque<String> = VecDeque::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();

        if let Some(node) = start_node
            && self.sources.contains_key(node)
            && visited.insert(node.to_string())
        {
            seeds.push_back(node.to_string());
        }

        if let Some(idx) = &self.ip_index {
            for ip in [src_ip, dst_ip].into_iter().flatten() {
                for owner in idx.owners_of_ip(ip) {
                    if visited.insert(owner.clone()) {
                        seeds.push_back(owner);
                    }
                }
            }
        }

        if seeds.is_empty() {
            return self.materialize();
        }

        // BFS over L1 + shared-subnet/peer graph to capture the full connected
        // routing component while leaving unrelated sites unread on disk.
        while let Some(curr) = seeds.pop_front() {
            if let Some(l1) = &self.layer1_topology {
                for peer in l1_neighbors_of(l1, &curr) {
                    if self.sources.contains_key(&peer) && visited.insert(peer.clone()) {
                        seeds.push_back(peer);
                    }
                }
            }
            if let Some(idx) = &self.ip_index {
                for peer in idx.direct_neighbors_of(&curr) {
                    if visited.insert(peer.clone()) {
                        seeds.push_back(peer);
                    }
                }
            }
        }

        let ordered: Vec<String> = visited.into_iter().collect();
        self.hydrate_devices(&ordered, self.default_lowering_mode)?;
        Ok(self.build_scoped_snapshot(&ordered))
    }

    fn filter_existing_nodes(&self, nodes: &[String]) -> Vec<String> {
        nodes
            .iter()
            .filter(|n| self.sources.contains_key(n.as_str()))
            .cloned()
            .collect()
    }

    fn hydrate_devices(
        &mut self,
        names: &[String],
        required_mode: LoweringMode,
    ) -> Result<(), QuestionError> {
        for name in names {
            let needs_parse = match self.hydrated.get(name) {
                None => true,
                Some((_, mode)) => {
                    *mode == LoweringMode::ActiveOnly && required_mode == LoweringMode::Full
                }
            };
            if !needs_parse {
                continue;
            }
            let was_active_only = self.hydrated.contains_key(name);
            let source = self.sources.get(name).ok_or_else(|| {
                QuestionError::InvalidParameter(format!("unknown device: {name}"))
            })?;
            let (raw, explicit_platform) = read_source_text(source)?;
            let platform = explicit_platform.unwrap_or_else(|| detect_platform_from_text(&raw));
            let tree = Tree::from_str(platform, &raw).map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to parse {name}: {err}"))
            })?;
            let opts = LoweringOptions {
                mode: required_mode,
            };
            let dev = lower_tree_with_opts(&tree, opts).map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to lower {name}: {err}"))
            })?;
            self.hydrated.insert(name.clone(), (dev, required_mode));
            self.stats.blobs_read += 1;
            if was_active_only {
                self.stats.full_rehydrations += 1;
            }
            self.stats.hydrated_devices = self.hydrated.len();
        }
        Ok(())
    }

    fn build_scoped_snapshot(&self, names: &[String]) -> NetworkSnapshot {
        let mut snap = NetworkSnapshot::new();
        let mut devices = Vec::with_capacity(names.len());
        for name in names {
            if let Some((dev, _)) = self.hydrated.get(name) {
                devices.push((name.clone(), dev.clone()));
            }
        }
        snap.insert_devices(devices);
        if let Some(l1) = &self.layer1_topology {
            snap = snap.with_layer1(l1.clone());
        }
        if let Some(facts) = &self.facts {
            snap.apply_fact_bundle(facts);
        }
        snap
    }

    fn build_dataplane(&mut self, snapshot: &NetworkSnapshot) -> Dataplane {
        self.stats.dataplane_builds += 1;
        Dataplane::from_snapshot_lazy(snapshot)
    }

    fn ensure_aux_files_loaded(&mut self) -> Result<(), QuestionError> {
        if self.layer1_topology.is_none()
            && let Some(path) = &self.layer1_path
        {
            let text = fs::read_to_string(path).map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to read {}: {err}", path.display()))
            })?;
            let topo: Layer1Topology = serde_json::from_str(&text).map_err(|err| {
                QuestionError::InvalidParameter(format!(
                    "failed to parse {}: {err}",
                    path.display()
                ))
            })?;
            self.layer1_topology = Some(topo);
        }
        if self.facts.is_none()
            && let Some(path) = &self.facts_path
        {
            let text = fs::read_to_string(path).map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to read {}: {err}", path.display()))
            })?;
            let bundle: OperationalFactBundle = serde_json::from_str(&text).map_err(|err| {
                QuestionError::InvalidParameter(format!(
                    "failed to parse {}: {err}",
                    path.display()
                ))
            })?;
            self.facts = Some(bundle);
        }
        Ok(())
    }

    fn ensure_ip_index(&mut self) -> Result<(), QuestionError> {
        if self.ip_index.is_some() {
            return Ok(());
        }
        let mut idx = LazyIpIndex::default();
        for (name, source) in &self.sources {
            let (raw, _) = read_source_text(source)?;
            self.stats.ip_index_scans += 1;
            let (ips, v4_subnets, v6_subnets) = scan_ip_tokens(&raw);
            for ip in &ips {
                idx.ip_to_devices
                    .entry(*ip)
                    .or_default()
                    .insert(name.clone());
            }
            for subnet in &v4_subnets {
                idx.v4_subnet_to_devices
                    .entry(*subnet)
                    .or_default()
                    .insert(name.clone());
            }
            for subnet in &v6_subnets {
                idx.v6_subnet_to_devices
                    .entry(*subnet)
                    .or_default()
                    .insert(name.clone());
            }
            idx.device_ips.insert(name.clone(), ips);
            idx.device_v4_subnets.insert(name.clone(), v4_subnets);
            idx.device_v6_subnets.insert(name.clone(), v6_subnets);
        }
        self.ip_index = Some(idx);
        Ok(())
    }
}

impl LazyIpIndex {
    fn direct_neighbors_of(&self, device: &str) -> BTreeSet<String> {
        let mut peers = BTreeSet::new();
        if let Some(subnets) = self.device_v4_subnets.get(device) {
            for subnet in subnets {
                if let Some(owners) = self.v4_subnet_to_devices.get(subnet) {
                    peers.extend(owners.iter().filter(|o| o.as_str() != device).cloned());
                }
            }
        }
        if let Some(subnets) = self.device_v6_subnets.get(device) {
            for subnet in subnets {
                if let Some(owners) = self.v6_subnet_to_devices.get(subnet) {
                    peers.extend(owners.iter().filter(|o| o.as_str() != device).cloned());
                }
            }
        }
        if let Some(ips) = self.device_ips.get(device) {
            for ip in ips {
                if let Some(owners) = self.ip_to_devices.get(ip) {
                    peers.extend(owners.iter().filter(|o| o.as_str() != device).cloned());
                }
            }
        }
        peers
    }

    fn owners_of_ip(&self, ip: IpAddr) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(owners) = self.ip_to_devices.get(&ip) {
            out.extend(owners.iter().cloned());
        }
        match ip {
            IpAddr::V4(v4) => {
                for (subnet, owners) in &self.v4_subnet_to_devices {
                    if subnet.contains(v4) {
                        out.extend(owners.iter().cloned());
                    }
                }
            }
            IpAddr::V6(v6) => {
                for (subnet, owners) in &self.v6_subnet_to_devices {
                    if subnet.contains(v6) {
                        out.extend(owners.iter().cloned());
                    }
                }
            }
        }
        out
    }
}

fn l1_neighbors_of(topology: &Layer1Topology, device: &str) -> Vec<String> {
    let mut peers = Vec::new();
    for edge in topology.edges() {
        if edge.node1.node == device {
            peers.push(edge.node2.node.clone());
        } else if edge.node2.node == device {
            peers.push(edge.node1.node.clone());
        }
    }
    peers
}

fn is_skipped_dir_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return true;
    };
    name.starts_with('.')
        || name == "layer1_topology.json"
        || name == "facts.json"
        || name == "isp_configuration.json"
        || name == "manifest.json"
}

fn find_optional_json(dir: &Path, filename: &str) -> Option<PathBuf> {
    let direct = dir.join(filename);
    if direct.is_file() {
        return Some(direct);
    }
    let batfish_subdir = dir.join("batfish").join(filename);
    if batfish_subdir.is_file() {
        return Some(batfish_subdir);
    }
    None
}

fn read_source_text(
    source: &LazyDeviceSource,
) -> Result<(String, Option<Platform>), QuestionError> {
    match source {
        LazyDeviceSource::File { path, platform } => {
            let text = fs::read_to_string(path).map_err(|err| {
                QuestionError::InvalidParameter(format!("failed to read {}: {err}", path.display()))
            })?;
            Ok((text, *platform))
        }
        LazyDeviceSource::Inline { text, platform } => Ok((text.clone(), *platform)),
    }
}

/// Fast platform heuristic matching `hier_config` RANCID/syntax headers.
#[must_use]
pub fn detect_platform_from_text(text: &str) -> Platform {
    for line in text.lines().take(8) {
        let lower = line.trim().to_ascii_lowercase();
        if lower.contains("rancid-content-type: arista") {
            return Platform::AristaEos;
        }
        if lower.contains("rancid-content-type: fortios") || lower == "config system global" {
            return Platform::FortinetFortios;
        }
        if lower.contains("rancid-content-type: cisco-nx")
            || lower.starts_with("!command: show running-config")
            || lower.starts_with("feature ")
        {
            return Platform::CiscoNxos;
        }
        if lower.contains("rancid-content-type: cisco-xr") {
            return Platform::CiscoXr;
        }
        if lower.contains("rancid-content-type: juniper") || lower.starts_with("set system ") {
            return Platform::JuniperJunos;
        }
    }
    Platform::CiscoIos
}

/// Zero-AST fast token scan extracting IPv4 and IPv6 addresses and non-default
/// subnets (`/8..=/31` for IPv4, `/16..=/127` for IPv6) for lightweight peer
/// and Cone-of-Influence discovery without full parsing.
fn scan_ip_tokens(text: &str) -> (Vec<IpAddr>, Vec<Ipv4Prefix>, Vec<Ipv6Prefix>) {
    let mut ips = Vec::new();
    let mut v4_subnets = Vec::new();
    let mut v6_subnets = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for (i, &tok) in tokens.iter().enumerate() {
            let clean = tok.trim_end_matches(';');
            if let Some((ip_part, len_part)) = clean.split_once('/') {
                if let (Ok(ip), Ok(len)) = (ip_part.parse::<Ipv4Addr>(), len_part.parse::<u8>()) {
                    ips.push(IpAddr::V4(ip));
                    if (8..=31).contains(&len)
                        && let Ok(pfx) = Ipv4Prefix::new(ip, len)
                        && let Ok(canon) = Ipv4Prefix::new(pfx.network(), len)
                    {
                        v4_subnets.push(canon);
                    }
                } else if let (Ok(ip), Ok(len)) =
                    (ip_part.parse::<Ipv6Addr>(), len_part.parse::<u8>())
                {
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        ips.push(IpAddr::V6(ip));
                    }
                    if (16..=127).contains(&len)
                        && let Ok(pfx) = Ipv6Prefix::new(ip, len)
                        && let Ok(canon) = Ipv6Prefix::new(pfx.network(), len)
                    {
                        v6_subnets.push(canon);
                    }
                }
            } else if let Ok(ip) = clean.parse::<Ipv4Addr>() {
                // Skip subnet masks (255.x.x.x) and wildcard masks (0.x.x.x)
                // so unrelated devices sharing a /24 or /30 mask never collide.
                let first_octet = ip.octets()[0];
                if first_octet == 0 || first_octet == 255 || netmask_to_prefix_len(ip).is_some() {
                    continue;
                }
                // Check IOS-style `ip address <ip> <mask>`
                if let Some(&next) = tokens.get(i + 1)
                    && let Ok(mask) = next.trim_end_matches(';').parse::<Ipv4Addr>()
                    && let Some(len) = netmask_to_prefix_len(mask)
                    && (8..=31).contains(&len)
                    && let Ok(pfx) = Ipv4Prefix::new(ip, len)
                    && let Ok(canon) = Ipv4Prefix::new(pfx.network(), len)
                {
                    v4_subnets.push(canon);
                }
                ips.push(IpAddr::V4(ip));
            } else if clean.contains(':')
                && let Ok(ip) = clean.parse::<Ipv6Addr>()
                && !ip.is_unspecified()
                && !ip.is_loopback()
            {
                ips.push(IpAddr::V6(ip));
            }
        }
    }

    (ips, v4_subnets, v6_subnets)
}

fn netmask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let canonical = if ones == 0 {
        0u32
    } else {
        !0u32 << (32 - ones)
    };
    if bits == canonical && (8..=31).contains(&ones) {
        u8::try_from(ones).ok()
    } else {
        None
    }
}
