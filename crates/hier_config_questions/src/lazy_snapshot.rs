//! Demand-driven ("working in reverse") unified snapshot and 4-tier pull planner.
//!
//! [`LazySnapshot`] points at a local directory (flat, Batfish `configs/`, or
//! nested `<site>/<dev>/running-config`), an explicit list of config files, or
//! an in-memory map of device configurations without parsing any AST upfront.
//! Each question declares its [`QuestionDemand`] tier and hydrates only the
//! minimal set of devices required into a byte-bounded, scan-resistant
//! [`SegmentedWeightCache`] (`S3-FIFO`, `256 MiB` default):
//!
//! - **Tier 0 (Node-Local):** Reads & parses only the target node(s); skips
//!   all other configs, L1/L2/L3 topology synthesis, and dataplane convergence.
//! - **Tier 1 (1-Hop Neighborhood):** Resolves immediate peers via
//!   [`FleetRoutingSkeleton`] v2 (L1/L2/L3/BGP/FHRP/MLAG), hydrating only
//!   target devices + their 1-hop neighbors.
//! - **Tier 2 (Scoped Path / Cone of Influence):** Expands the conservative
//!   over-approximating VRF/EVPN/overlay/DNAT/L2/FHRP/MLAG transit cone around
//!   the flow endpoints, leaving unrelated sites unread on disk.
//! - **Tier 3 (Fleet-Wide):** Hydrates any remaining unread devices (reusing
//!   every device already cached in earlier calls) and runs full analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::UNIX_EPOCH;

use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, SlaEvaluator, StartLocation, Trace, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, LoweringMode, LoweringOptions,
    NeutralConfig, NeutralDeviceConfig,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_simd::{Blake3Hasher, blake3_hash};
use hier_config_symbolic::{Flow, IpPrefix as HsIpPrefix};
use hier_config_topology::{
    Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface, OperationalFactBundle,
};
use serde::{Deserialize, Serialize};

use crate::analysis_questions::{
    CompareFiltersQuestion, DetectLoopsQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
};
use crate::answer::AnswerTable;
use crate::audit::{AuditReport, EndpointSelector, NetworkAssertion, NetworkAuditSuite};
use crate::batfish_questions::{BgpRibQuestion, IpOwnersQuestion, LpmRoutesQuestion};
use crate::cache::{
    CacheStats, DEFAULT_HYDRATED_CACHE_MAX_BYTES, DeviceCacheKey, ScopedContextCache,
    ScopedExecutionContext, SegmentedWeightCache, SingleflightLoader, cone_cache_key,
};
use crate::discovery::{
    DetectedSourceKind, InventorySpec, LazyDeviceSource, SNIFF_BYTES, classify_source_from_sniff,
    discover_config_dir, hydrate_device_source_arc,
};
use crate::eigrp_rip::EigrpEdgesQuestion;
use crate::evpn::{
    EvpnRibQuestion, IpsecEdgesQuestion, MlagPropertiesQuestion, VrrpHsrpPropertiesQuestion,
    VxlanEdgesQuestion,
};
use crate::firewall::ZonePoliciesQuestion;
use crate::index_sidecar::{
    DEFAULT_INDEX_FILENAME, DeviceIndexRecord, HierIndexSidecar, IndexSourceKind, IndexWarning,
    IndexWritePolicy, blake3_file, cache_index_path, git_changed_paths_since, git_head_oid,
    inventory_blake3_prefix, load_sidecar_with_recovery,
};
use crate::introspection_questions::{
    DefinedStructuresQuestion, NodePropertiesQuestion, OutliersQuestion,
};
use crate::isis::{IsisEdgesQuestion, IsisSessionCompatibilityQuestion};
use crate::load_balancer::VirtualServersQuestion;
use crate::minesweeper::CompareRoutePoliciesQuestion;
use crate::nat::NatRulesQuestion;
use crate::nfv_sdwan::SdWanPathsQuestion;
use crate::policy_path::{PolicyPathQuestion, PolicyPathReport};
use crate::questions::{
    DifferentialReachabilityQuestion, FilterLineReachabilityQuestion, HeaderConstraint,
    InterfacePropertiesQuestion, QuestionError, ReachabilityQuestion, RoutesQuestion,
    SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UnusedStructuresQuestion,
};
use crate::resiliency_security::{
    ControlPlaneSecurityFinding, ControlPlaneSecurityQuestion, ResiliencyIssue,
    ResiliencyScannerQuestion,
};
use crate::routing_sessions::{BgpSessionCompatibilityQuestion, OspfSessionCompatibilityQuestion};
use crate::sandbox::{MAX_CONFIG_FILE_BYTES, SandboxError, read_sandboxed_file_to_string};
use crate::site_symmetry::{SiteSymmetryQuestion, SiteSymmetryReport};
use crate::skeleton::{
    DeviceGraphSummary, DeviceRoutingSkeleton, FleetRoutingSkeleton, PlannedDemandBatch,
    plan_demand_batches, scan_config_text_skeleton, skeleton_from_neutral,
};
use crate::stp::StpTopologyQuestion;
use crate::unknowns::{
    EpistemicVerdict, UnknownsLedgerQuestion, epistemic_verdict_for_devices,
    epistemic_verdict_for_traces,
};
use crate::vrrp_and_compat_questions::Layer3EdgesQuestion;

static NEXT_PRELOWERED_HASH_ID: AtomicU64 = AtomicU64::new(1);

type KeyedScopedContext = ([u8; 32], Arc<ScopedExecutionContext>);

pub use crate::skeleton::QuestionDemand;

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
    /// Number of devices scanned to build the lightweight routing skeleton.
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
    /// Approximate heap bytes currently resident in the hydrated device cache.
    #[serde(default)]
    pub hydrated_cache_bytes: usize,
    /// Configured maximum byte budget for the hydrated device cache.
    #[serde(default)]
    pub hydrated_cache_max_bytes: usize,
    /// Cumulative hydrated device cache hits.
    #[serde(default)]
    pub cache_hits: u64,
    /// Cumulative hydrated device cache evictions.
    #[serde(default)]
    pub cache_evictions: u64,
    /// Number of differential queries that reused converged FIBs in `O(1)` via
    /// [`Dataplane::fork_with_snapshot`].
    #[serde(default)]
    pub fib_reuses: usize,
    /// Whether the catalog/skeleton was loaded from a `.hier_index` sidecar.
    #[serde(default)]
    pub index_loaded_from_sidecar: bool,
    /// Cumulative files incrementally refreshed via [`LazySnapshot::reload`].
    #[serde(default)]
    pub incremental_reload_files: usize,
}

/// Summary returned by [`LazySnapshot::reload`] after checking on-disk freshness.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadReport {
    /// Newly discovered devices added to the catalog.
    pub added: usize,
    /// Devices removed from disk and evicted from cache.
    pub removed: usize,
    /// Devices whose on-disk metadata changed and were invalidated from cache.
    pub modified: usize,
    /// Devices whose on-disk metadata was unchanged (preserved in cache).
    pub unchanged: usize,
}

#[derive(Debug, Default)]
struct AtomicLazyStats {
    blobs_read: AtomicUsize,
    full_rehydrations: AtomicUsize,
    ip_index_scans: AtomicUsize,
    dataplane_builds: AtomicUsize,
    tier0_queries: AtomicUsize,
    tier1_queries: AtomicUsize,
    tier2_queries: AtomicUsize,
    tier3_queries: AtomicUsize,
    fib_reuses: AtomicUsize,
    index_loaded_from_sidecar: AtomicBool,
    incremental_reload_files: AtomicUsize,
}

/// Strongly-typed concrete traceroute outcome pairing ECMP [`Trace`] paths
/// with path-scoped epistemic honesty ([`EpistemicVerdict`] + Unknowns Ledger).
#[derive(Debug, Clone)]
pub struct TraceReport {
    /// Concrete ECMP forwarding traces from `start_node`.
    pub traces: Vec<Trace>,
    /// `true` when at least one trace ended in `Accepted` or `DeliveredToSubnet`.
    pub accepted: bool,
    /// Epistemic verdict across devices/interfaces traversed by `traces`.
    pub verdict: EpistemicVerdict,
    /// Path-scoped Unknowns Ledger covering only traversed devices.
    pub unknowns: AnswerTable,
    /// Tabular traceroute representation suitable for assertions/reporting.
    pub table: AnswerTable,
}

impl TraceReport {
    /// Returns `Ok(())` when at least one trace was accepted; otherwise returns
    /// an error describing the actual disposition(s).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] when `!self.accepted`.
    pub fn ensure_accepted(&self) -> Result<(), QuestionError> {
        if !self.accepted {
            let disps: Vec<String> = self
                .traces
                .iter()
                .map(|t| format!("{:?}", t.disposition))
                .collect();
            return Err(QuestionError::InvalidParameter(format!(
                "expected packet to be accepted, got disposition(s): [{}] (verdict: {})",
                disps.join(", "),
                self.verdict.as_str()
            )));
        }
        Ok(())
    }

    /// Returns `Ok(())` when zero traces were accepted; otherwise returns an error.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] when `self.accepted`.
    pub fn ensure_denied(&self) -> Result<(), QuestionError> {
        if self.accepted {
            return Err(QuestionError::InvalidParameter(format!(
                "expected packet to be denied, but at least one path was accepted (verdict: {})",
                self.verdict.as_str()
            )));
        }
        Ok(())
    }
}

/// Generates repetitive tiered question-dispatch methods on [`LazySnapshot`]
/// providing both concurrent `&self` (`*_shared`) and backward-compatible
/// `&mut self` entrypoints.
macro_rules! lazy_dispatch {
    () => {};
    (tier0_snap $( #[doc = $d:literal] )* $m:ident / $ms:ident ( dormant = $dorm:expr ) => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let ctx = self.prepare_node_local_ctx(nodes, $dorm)?;
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            Ok(q.execute(ctx.snapshot()))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier0_snap_res $( #[doc = $d:literal] )* $m:ident / $ms:ident ( dormant = $dorm:expr ) => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration or evaluation fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration or evaluation fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let ctx = self.prepare_node_local_ctx(nodes, $dorm)?;
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            q.execute(ctx.snapshot())
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier0_dp $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let (key, ctx) = self.prepare_node_local_keyed(nodes, false)?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            Ok(q.execute(&dp))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier1_snap $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let (_, ctx) = self.prepare_neighborhood_keyed(nodes)?;
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            Ok(q.execute(ctx.snapshot()))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier1_dp $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let (key, ctx) = self.prepare_neighborhood_keyed(nodes)?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            Ok(q.execute(&dp))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier1_dp_all $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let (key, ctx) = self.prepare_neighborhood_keyed(nodes)?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            Ok(<$q>::new().execute(&dp))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier3_dp_nodes $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let dp = self.prepare_tier3_dataplane_shared()?;
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            Ok(q.execute(&dp))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier3_dp_unit $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path, $r:ty; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self) -> Result<$r, QuestionError> {
            self.$ms()
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self) -> Result<$r, QuestionError> {
            let dp = self.prepare_tier3_dataplane_shared()?;
            Ok(<$q>::new().execute(&dp))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier3_dp_res $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration or evaluation fails.
        pub fn $m(&mut self) -> Result<AnswerTable, QuestionError> {
            self.$ms()
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration or evaluation fails.
        pub fn $ms(&self) -> Result<AnswerTable, QuestionError> {
            let dp = self.prepare_tier3_dataplane_shared()?;
            <$q>::new().execute(&dp)
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier3_snap_unit $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path, $r:ty; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self) -> Result<$r, QuestionError> {
            self.$ms()
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self) -> Result<$r, QuestionError> {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            let (_, ctx) = self.materialize_ctx()?;
            Ok(<$q>::new().execute(ctx.snapshot()))
        }
        lazy_dispatch! { $($rest)* }
    };
    (tier0_snap_eval $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            let ctx = self.prepare_node_local_ctx(nodes, false)?;
            let mut q = <$q>::new();
            q.nodes = nodes.to_vec();
            Ok(q.evaluate(ctx.snapshot()))
        }
        lazy_dispatch! { $($rest)* }
    };
    (multicast_dp $( #[doc = $d:literal] )* $m:ident / $ms:ident => $q:path; $($rest:tt)*) => {
        $( #[doc = $d] )*
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $m(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.$ms(nodes)
        }
        $( #[doc = $d] )*
        ///
        /// Concurrent `&self` variant.
        ///
        /// # Errors
        /// Returns [`QuestionError`] if hydration fails.
        pub fn $ms(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            let (key, ctx) = self.multicast_scoped_ctx(None)?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            let mut q = <$q>::new();
            if !nodes.is_empty() { q = q.with_nodes(nodes.to_vec()); }
            Ok(q.execute(&dp))
        }
        lazy_dispatch! { $($rest)* }
    };
}

#[derive(Debug)]
struct LazySnapshotState {
    /// Immutable base catalog shared via `Arc` across Copy-on-Write forks.
    base_sources: Arc<BTreeMap<String, LazyDeviceSource>>,
    /// Per-fork Copy-on-Write overrides layered on top of `base_sources`.
    override_sources: BTreeMap<String, LazyDeviceSource>,
    /// Content/metadata `BLAKE3` hashes for `base_sources`, shared via `Arc`.
    base_hashes: Arc<BTreeMap<String, [u8; 32]>>,
    /// Content/metadata `BLAKE3` hashes for `override_sources`.
    override_hashes: BTreeMap<String, [u8; 32]>,
    /// Tracks lowering mode (`ActiveOnly` vs `Full`) of hydrated devices in this view.
    hydrated_modes: BTreeMap<String, LoweringMode>,
    /// Optional explicit/discovered Layer 1 topology.
    layer1_topology: Option<Layer1Topology>,
    /// Optional explicit/discovered operational facts.
    facts: Option<OperationalFactBundle>,
    /// Monotonic counter incremented when `layer1_topology` or `facts` changes.
    aux_version: u64,
    /// Lazily constructed, `Arc`-shared routing skeleton v2.
    skeleton: Option<Arc<FleetRoutingSkeleton>>,
    /// Optional `InventorySpec` discovered from `inventory.json` or supplied explicitly.
    inventory: Option<InventorySpec>,
    /// Git `HEAD` commit OID recorded at load/reload time (when in a Git repo).
    git_head_oid: Option<[u8; 20]>,
    /// Structured non-fatal warnings emitted during `.hier_index` load/recovery.
    index_warnings: Vec<IndexWarning>,
}

impl LazySnapshotState {
    fn contains_device(&self, name: &str) -> bool {
        self.override_sources.contains_key(name) || self.base_sources.contains_key(name)
    }

    fn get_source(&self, name: &str) -> Option<&LazyDeviceSource> {
        self.override_sources
            .get(name)
            .or_else(|| self.base_sources.get(name))
    }

    fn get_hash(&self, name: &str) -> Option<[u8; 32]> {
        self.override_hashes
            .get(name)
            .or_else(|| self.base_hashes.get(name))
            .copied()
    }

    fn total_devices(&self) -> usize {
        let mut count = self.base_sources.len();
        for name in self.override_sources.keys() {
            if !self.base_sources.contains_key(name) {
                count += 1;
            }
        }
        count
    }

    fn device_names(&self) -> Vec<String> {
        if self.override_sources.is_empty() {
            return self.base_sources.keys().cloned().collect();
        }
        let mut names: BTreeSet<String> = self.base_sources.keys().cloned().collect();
        names.extend(self.override_sources.keys().cloned());
        names.into_iter().collect()
    }

    fn merged_sources_map(&self) -> BTreeMap<String, LazyDeviceSource> {
        let mut merged = (*self.base_sources).clone();
        for (name, src) in &self.override_sources {
            merged.insert(name.clone(), src.clone());
        }
        merged
    }
}

/// Demand-driven snapshot that reads and parses device configs only when
/// required by a question, supporting concurrent `&self` queries and
/// Copy-on-Write `Arc` sharing across forks.
#[derive(Debug)]
pub struct LazySnapshot {
    canon_root: Option<PathBuf>,
    layer1_path: Option<PathBuf>,
    facts_path: Option<PathBuf>,
    index_write_policy: IndexWritePolicy,
    default_lowering_mode: LoweringMode,
    state: RwLock<LazySnapshotState>,
    cache: Arc<SegmentedWeightCache>,
    singleflight: Arc<SingleflightLoader>,
    scoped_contexts: Arc<ScopedContextCache>,
    built_dataplane_keys: Mutex<BTreeSet<[u8; 32]>>,
    stats: AtomicLazyStats,
}

impl LazySnapshot {
    /// Registers device configs from a local directory without reading or
    /// parsing any config AST upfront.
    ///
    /// Supports flat directories (`<dir>/<dev>.cfg`), Batfish layouts
    /// (`<dir>/configs/`), nested repositories (`<dir>/<site>/<dev>/running-config`),
    /// `inventory.json` sidecars, standalone codecs, and structured JSON configs
    /// while enforcing [`crate::sandbox`] path containment.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    pub fn from_dir(dir: &Path) -> Result<Self, QuestionError> {
        Self::from_dir_with_inventory(dir, None)
    }

    /// Registers device configs from a local directory with an optional explicit
    /// [`InventorySpec`] taking precedence over any sidecar `inventory.json`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    pub fn from_dir_with_inventory(
        dir: &Path,
        explicit_inventory: Option<&InventorySpec>,
    ) -> Result<Self, QuestionError> {
        Self::from_dir_with_options(dir, explicit_inventory, IndexWritePolicy::ReadOnly)
    }

    /// Registers device configs from a local directory with an optional explicit
    /// [`InventorySpec`] and [`IndexWritePolicy`] controlling `.hier_index`
    /// sidecar persistence.
    ///
    /// Opportunistically loads an existing `.hier_index` sidecar when valid,
    /// transparently auto-recovering with a structured [`IndexWarning`] on
    /// corruption or fingerprint/inventory mismatch. Under
    /// [`IndexWritePolicy::ReadOnly`], never writes to the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    #[allow(clippy::too_many_lines)]
    pub fn from_dir_with_options(
        dir: &Path,
        explicit_inventory: Option<&InventorySpec>,
        write_policy: IndexWritePolicy,
    ) -> Result<Self, QuestionError> {
        let configs_subdir = dir.join("configs");
        let (scan_dir, parent_sidecar) = if configs_subdir.is_dir() {
            (configs_subdir, InventorySpec::load_sidecar(dir))
        } else {
            (dir.to_path_buf(), None)
        };

        let merged_explicit = match (explicit_inventory, parent_sidecar) {
            (Some(explicit), Some(sidecar)) => Some(explicit.clone().with_fallback(sidecar)),
            (Some(explicit), None) => Some(explicit.clone()),
            (None, Some(sidecar)) => Some(sidecar),
            (None, None) => None,
        };
        let scan_sidecar_inv = InventorySpec::load_sidecar(&scan_dir);
        let effective_inv = match (merged_explicit.as_ref(), scan_sidecar_inv) {
            (Some(explicit), Some(sidecar)) => Some(explicit.clone().with_fallback(sidecar)),
            (Some(explicit), None) => Some(explicit.clone()),
            (None, Some(sidecar)) => Some(sidecar),
            (None, None) => None,
        };

        let canon_scan = fs::canonicalize(&scan_dir).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to canonicalize snapshot directory {}: {err}",
                scan_dir.display()
            ))
        })?;
        let layer1_path = find_optional_json(dir, "layer1_topology.json");
        let facts_path = find_optional_json(dir, "facts.json");
        let expected_inv_prefix = inventory_blake3_prefix(effective_inv.as_ref());

        // Opportunistically load an existing `.hier_index` sidecar.
        let mut warnings = Vec::new();
        let candidate_paths: Vec<PathBuf> = match &write_policy {
            IndexWritePolicy::CacheDir(cache_dir) => vec![
                cache_index_path(cache_dir, &canon_scan),
                canon_scan.join(DEFAULT_INDEX_FILENAME),
            ],
            IndexWritePolicy::ReadOnly | IndexWritePolicy::InRepoSidecar => {
                vec![canon_scan.join(DEFAULT_INDEX_FILENAME)]
            }
        };

        let mut loaded_sidecar = None;
        for cand in &candidate_paths {
            let outcome = load_sidecar_with_recovery(cand, expected_inv_prefix);
            if let Some(w) = outcome.warning {
                warnings.push(w);
            }
            if let Some(sc) = outcome.sidecar {
                loaded_sidecar = Some(sc);
                break;
            }
        }

        if let Some(sidecar) = loaded_sidecar
            && let Some((sources, hashes, skeleton, head_oid, delta_files)) =
                try_hydrate_catalog_from_sidecar(&canon_scan, &sidecar, effective_inv.as_ref())
        {
            let snap = Self::from_sources_with_state(
                sources,
                hashes,
                Some(canon_scan),
                effective_inv,
                layer1_path,
                facts_path,
                Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
                write_policy,
                Some(Arc::new(skeleton)),
                head_oid,
                warnings,
                true,
            );
            if delta_files > 0 {
                snap.stats
                    .incremental_reload_files
                    .fetch_add(delta_files, Ordering::Relaxed);
                snap.persist_sidecar_if_allowed();
            }
            return Ok(snap);
        }

        let report = discover_config_dir(&scan_dir, merged_explicit.as_ref()).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to read snapshot directory {}: {err}",
                scan_dir.display()
            ))
        })?;
        let head_oid = git_head_oid(&report.scan_root);
        let hashes: BTreeMap<String, [u8; 32]> = report
            .sources
            .iter()
            .map(|(name, src)| (name.clone(), compute_source_hash(src)))
            .collect();

        let snap = Self::from_sources_with_state(
            report.sources,
            hashes,
            Some(report.scan_root),
            report.inventory,
            layer1_path,
            facts_path,
            Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
            write_policy,
            None,
            head_oid,
            warnings,
            false,
        );
        snap.persist_sidecar_if_allowed();
        Ok(snap)
    }

    fn from_sources_inner(
        sources: BTreeMap<String, LazyDeviceSource>,
        canon_root: Option<PathBuf>,
        inventory: Option<InventorySpec>,
        layer1_path: Option<PathBuf>,
        facts_path: Option<PathBuf>,
        cache: Arc<SegmentedWeightCache>,
    ) -> Self {
        let mut base_hashes = BTreeMap::new();
        for (name, src) in &sources {
            base_hashes.insert(name.clone(), compute_source_hash(src));
        }
        Self::from_sources_with_state(
            sources,
            base_hashes,
            canon_root,
            inventory,
            layer1_path,
            facts_path,
            cache,
            IndexWritePolicy::ReadOnly,
            None,
            None,
            Vec::new(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_sources_with_state(
        sources: BTreeMap<String, LazyDeviceSource>,
        base_hashes: BTreeMap<String, [u8; 32]>,
        canon_root: Option<PathBuf>,
        inventory: Option<InventorySpec>,
        layer1_path: Option<PathBuf>,
        facts_path: Option<PathBuf>,
        cache: Arc<SegmentedWeightCache>,
        index_write_policy: IndexWritePolicy,
        skeleton: Option<Arc<FleetRoutingSkeleton>>,
        git_head_oid: Option<[u8; 20]>,
        index_warnings: Vec<IndexWarning>,
        loaded_from_sidecar: bool,
    ) -> Self {
        let stats = AtomicLazyStats::default();
        if loaded_from_sidecar {
            stats
                .index_loaded_from_sidecar
                .store(true, Ordering::Relaxed);
        }
        Self {
            canon_root,
            layer1_path,
            facts_path,
            index_write_policy,
            default_lowering_mode: LoweringMode::Full,
            state: RwLock::new(LazySnapshotState {
                base_sources: Arc::new(sources),
                override_sources: BTreeMap::new(),
                base_hashes: Arc::new(base_hashes),
                override_hashes: BTreeMap::new(),
                hydrated_modes: BTreeMap::new(),
                layer1_topology: None,
                facts: None,
                aux_version: 0,
                skeleton,
                inventory,
                git_head_oid,
                index_warnings,
            }),
            cache,
            singleflight: Arc::new(SingleflightLoader::new()),
            scoped_contexts: Arc::new(ScopedContextCache::new()),
            built_dataplane_keys: Mutex::new(BTreeSet::new()),
            stats,
        }
    }

    /// Registers an explicit list of config file paths without parsing any
    /// config AST upfront.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any path lacks a valid file stem.
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, QuestionError> {
        let mut sources = BTreeMap::new();
        for path in paths {
            let stem = path.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
                QuestionError::InvalidParameter(format!(
                    "config path has no valid file stem: {}",
                    path.display()
                ))
            })?;
            let (kind, byte_len, mtime_secs, mtime_nanos) = sniff_explicit_file(path);
            let rel_path = path.to_string_lossy().replace('\\', "/");
            sources.insert(
                stem.to_string(),
                LazyDeviceSource {
                    device_name: stem.to_string(),
                    rel_path,
                    path: Some(path.clone()),
                    kind,
                    site: "default".to_string(),
                    role: "unknown".to_string(),
                    inventory_pinned: false,
                    byte_len,
                    mtime_secs,
                    mtime_nanos,
                },
            );
        }
        Ok(Self::from_sources_inner(
            sources,
            None,
            None,
            None,
            None,
            Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
        ))
    }

    /// Registers in-memory device config texts (with optional explicit platform)
    /// without parsing them upfront.
    #[must_use]
    pub fn from_map(configs: BTreeMap<String, (Option<Platform>, String)>) -> Self {
        let sources: BTreeMap<String, LazyDeviceSource> = configs
            .into_iter()
            .map(|(name, (explicit_platform, text))| {
                let inventory_pinned = explicit_platform.is_some();
                let platform =
                    explicit_platform.unwrap_or_else(|| detect_platform_from_text(&text));
                let mut src = LazyDeviceSource::inline_cli(name.clone(), platform, Arc::from(text));
                src.inventory_pinned = inventory_pinned;
                (name, src)
            })
            .collect();
        Self::from_sources_inner(
            sources,
            None,
            None,
            None,
            None,
            Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
        )
    }

    /// Configures the byte budget for the underlying [`SegmentedWeightCache`]
    /// (default: `256 MiB`).
    #[must_use]
    pub fn with_cache_budget_bytes(mut self, max_bytes: usize) -> Self {
        self.cache = Arc::new(SegmentedWeightCache::new(max_bytes));
        self
    }

    /// Attaches an explicit [`Layer1Topology`] for Tier 1/2/3 queries.
    #[must_use]
    pub fn with_layer1_topology(self, topology: Layer1Topology) -> Self {
        {
            let mut st = self.write_state();
            st.layer1_topology = Some(topology);
            st.aux_version = st.aux_version.saturating_add(1);
            st.skeleton = None;
        }
        self.clear_scoped_contexts();
        self
    }

    /// Attaches an explicit [`OperationalFactBundle`] for Tier 1/2/3 queries.
    #[must_use]
    pub fn with_facts(self, facts: OperationalFactBundle) -> Self {
        {
            let mut st = self.write_state();
            st.facts = Some(facts);
            st.aux_version = st.aux_version.saturating_add(1);
        }
        self.clear_scoped_contexts();
        self
    }

    /// Adds an explicit Layer 1 physical edge in-place for Tier 1/2/3 queries.
    pub fn add_layer1_edge(
        &mut self,
        node1: &str,
        interface1: &str,
        node2: &str,
        interface2: &str,
        bidirectional: bool,
    ) {
        self.add_layer1_edge_shared(node1, interface1, node2, interface2, bidirectional);
    }

    /// Concurrent `&self` variant of [`Self::add_layer1_edge`].
    pub fn add_layer1_edge_shared(
        &self,
        node1: &str,
        interface1: &str,
        node2: &str,
        interface2: &str,
        bidirectional: bool,
    ) {
        {
            let mut st = self.write_state();
            let topo = st
                .layer1_topology
                .get_or_insert_with(Layer1Topology::default);
            let a = NodeInterface::new(node1, interface1);
            let b = NodeInterface::new(node2, interface2);
            if bidirectional {
                topo.add_bidirectional_edge(a, b);
            } else {
                topo.add_edge(Layer1Edge::new(a, b));
            }
            st.aux_version = st.aux_version.saturating_add(1);
            st.skeleton = None;
        }
        self.clear_scoped_contexts();
    }

    /// Applies an [`OperationalFactBundle`] in-place for Tier 1/2/3 queries.
    pub fn set_facts(&mut self, facts: OperationalFactBundle) {
        self.set_facts_shared(facts);
    }

    /// Concurrent `&self` variant of [`Self::set_facts`].
    pub fn set_facts_shared(&self, facts: OperationalFactBundle) {
        {
            let mut st = self.write_state();
            st.facts = Some(facts);
            st.aux_version = st.aux_version.saturating_add(1);
        }
        self.clear_scoped_contexts();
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
        self.read_state().device_names()
    }

    /// Returns a reference to the shared byte-bounded [`SegmentedWeightCache`].
    #[must_use]
    pub const fn cache(&self) -> &Arc<SegmentedWeightCache> {
        &self.cache
    }

    /// Returns point-in-time [`CacheStats`] for the hydrated device cache.
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Returns current hydration and pull-tier telemetry counters.
    #[must_use]
    pub fn stats(&self) -> LazySnapshotStats {
        let cache_stats = self.cache.stats();
        let (total_devices, hydrated_devices) = {
            let st = self.read_state();
            let hydrated = self.count_resident_hydrated(&st, cache_stats.evictions > 0);
            (st.total_devices(), hydrated)
        };
        LazySnapshotStats {
            total_devices,
            hydrated_devices,
            blobs_read: self.stats.blobs_read.load(Ordering::Relaxed),
            full_rehydrations: self.stats.full_rehydrations.load(Ordering::Relaxed),
            ip_index_scans: self.stats.ip_index_scans.load(Ordering::Relaxed),
            dataplane_builds: self.stats.dataplane_builds.load(Ordering::Relaxed),
            tier0_queries: self.stats.tier0_queries.load(Ordering::Relaxed),
            tier1_queries: self.stats.tier1_queries.load(Ordering::Relaxed),
            tier2_queries: self.stats.tier2_queries.load(Ordering::Relaxed),
            tier3_queries: self.stats.tier3_queries.load(Ordering::Relaxed),
            hydrated_cache_bytes: cache_stats.total_bytes,
            hydrated_cache_max_bytes: cache_stats.max_bytes,
            cache_hits: cache_stats.hits,
            cache_evictions: cache_stats.evictions,
            fib_reuses: self.stats.fib_reuses.load(Ordering::Relaxed),
            index_loaded_from_sidecar: self.stats.index_loaded_from_sidecar.load(Ordering::Relaxed),
            incremental_reload_files: self.stats.incremental_reload_files.load(Ordering::Relaxed),
        }
    }

    /// Returns `true` if `name` is currently hydrated in the device cache for
    /// this snapshot's version of `name`.
    #[must_use]
    pub fn is_hydrated(&self, name: &str) -> bool {
        let st = self.read_state();
        let Some(hash) = st.get_hash(name) else {
            return false;
        };
        if self
            .cache
            .get_ephemeral(&DeviceCacheKey::new(name, hash))
            .is_some()
        {
            return true;
        }
        self.cache
            .get_ephemeral(&DeviceCacheKey::new(name, active_only_hash(hash)))
            .is_some()
    }

    /// Lazily hydrates a single device and returns a shared
    /// `Arc<NeutralDeviceConfig>` with zero deep-cloning.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `name` is unknown or fails
    /// to read/parse/lower.
    pub fn hydrate_single_device(
        &self,
        name: &str,
    ) -> Result<Arc<NeutralDeviceConfig>, QuestionError> {
        self.hydrate_device_arc(name, self.default_lowering_mode)
    }

    /// Lazily hydrates all requested `names` under `required_mode` and returns
    /// shared `Arc<NeutralDeviceConfig>` handles.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any device fails to hydrate.
    pub fn hydrate_devices_shared(
        &self,
        names: &[String],
        required_mode: LoweringMode,
    ) -> Result<Vec<(String, Arc<NeutralDeviceConfig>)>, QuestionError> {
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let dev = self.hydrate_device_arc(name, required_mode)?;
            out.push((name.clone(), dev));
        }
        Ok(out)
    }

    /// Returns the lazily built, `Arc`-shared [`FleetRoutingSkeleton`] v2 for
    /// this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if auxiliary sidecar files cannot be loaded.
    pub fn skeleton(&self) -> Result<Arc<FleetRoutingSkeleton>, QuestionError> {
        self.ensure_aux_files_loaded()?;
        Ok(self.ensure_skeleton())
    }

    /// Returns lightweight [`DeviceGraphSummary`] records for all devices
    /// derived from [`FleetRoutingSkeleton`] without hydrating any ASTs.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if skeleton construction fails.
    pub fn device_graph_summaries(
        &self,
    ) -> Result<BTreeMap<String, DeviceGraphSummary>, QuestionError> {
        let skel = self.skeleton()?;
        let st = self.read_state();
        let mut out = BTreeMap::new();
        for (name, dev_skel) in &skel.devices {
            let platform = st.get_source(name).map(|s| match &s.kind {
                DetectedSourceKind::CoreCli(p)
                | DetectedSourceKind::InlineCli { platform: p, .. } => {
                    format!("{p:?}")
                }
                DetectedSourceKind::StandaloneCli(c) => c.as_str().to_string(),
                DetectedSourceKind::StructuredJson => "OpenConfig".to_string(),
                DetectedSourceKind::PreLowered(d) => d
                    .residual
                    .source_platform
                    .map_or_else(|| "Neutral".to_string(), |p| format!("{p:?}")),
            });
            out.insert(
                name.clone(),
                DeviceGraphSummary::from_skeleton(name, platform, dev_skel),
            );
        }
        Ok(out)
    }

    /// Plans deduplicated and Jaccard-merged execution batches for a list of
    /// [`QuestionDemand`] specifications using [`FleetRoutingSkeleton`] v2.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if skeleton construction fails.
    pub fn plan_demand_batches(
        &self,
        demands: &[QuestionDemand],
        max_merged_cone: usize,
    ) -> Result<Vec<PlannedDemandBatch>, QuestionError> {
        let skel = self.skeleton()?;
        Ok(plan_demand_batches(&skel, demands, max_merged_cone))
    }

    /// Returns a cached [`ScopedExecutionContext`] for the requested `names`
    /// under `default_lowering_mode`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if any device fails to hydrate.
    pub fn scoped_context(
        &self,
        names: &[String],
    ) -> Result<Arc<ScopedExecutionContext>, QuestionError> {
        let (_, ctx) = self.build_scoped_ctx(names, self.default_lowering_mode)?;
        Ok(ctx)
    }

    /// Returns structured non-fatal warnings emitted during `.hier_index`
    /// sidecar load/recovery.
    #[must_use]
    pub fn index_warnings(&self) -> Vec<IndexWarning> {
        self.read_state().index_warnings.clone()
    }

    /// Returns the configured [`IndexWritePolicy`] for this snapshot.
    #[must_use]
    pub const fn index_write_policy(&self) -> &IndexWritePolicy {
        &self.index_write_policy
    }

    /// Returns the canonicalized scan root directory when directory-backed.
    #[must_use]
    pub fn canon_root(&self) -> Option<&Path> {
        self.canon_root.as_deref()
    }

    /// Returns the default `.hier_index` target path under the active
    /// [`IndexWritePolicy`], or `None` when not directory-backed.
    #[must_use]
    pub fn default_sidecar_path(&self) -> Option<PathBuf> {
        let root = self.canon_root.as_deref()?;
        Some(match &self.index_write_policy {
            IndexWritePolicy::CacheDir(cache_dir) => cache_index_path(cache_dir, root),
            IndexWritePolicy::ReadOnly | IndexWritePolicy::InRepoSidecar => {
                root.join(DEFAULT_INDEX_FILENAME)
            }
        })
    }

    /// Builds a content-addressed `HCIDX001` [`HierIndexSidecar`] capturing all
    /// disk-backed devices, their `BLAKE3` content digests, and the full
    /// [`FleetRoutingSkeleton`] v2.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any disk file cannot be
    /// hashed or skeleton construction fails.
    pub fn build_index_sidecar(&self) -> Result<HierIndexSidecar, QuestionError> {
        let skel = self.skeleton()?;
        let (base_sources, inventory, git_oid) = {
            let st = self.read_state();
            let head = st
                .git_head_oid
                .or_else(|| self.canon_root.as_deref().and_then(git_head_oid));
            (Arc::clone(&st.base_sources), st.inventory.clone(), head)
        };

        let items: Vec<(&String, &LazyDeviceSource)> = base_sources.iter().collect();
        let mut records = Vec::with_capacity(items.len());
        if !items.is_empty() {
            let workers = std::thread::available_parallelism()
                .map_or(4, std::num::NonZeroUsize::get)
                .clamp(1, 16)
                .min(items.len());
            let chunk_size = items.len().div_ceil(workers);
            let skel_ref = &skel;
            let results: Vec<Result<Vec<DeviceIndexRecord>, QuestionError>> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for chunk in items.chunks(chunk_size) {
                        handles.push(scope.spawn(move || {
                            let mut local = Vec::with_capacity(chunk.len());
                            for &(name, src) in chunk {
                                let Some(kind) = IndexSourceKind::from_detected(&src.kind) else {
                                    continue;
                                };
                                let raw_blake3 = if let Some(p) = src.path.as_deref() {
                                    blake3_file(p).map_err(|err| {
                                        QuestionError::InvalidParameter(err.to_string())
                                    })?
                                } else {
                                    compute_source_hash(src)
                                };
                                let dev_skel =
                                    skel_ref.devices.get(name).cloned().unwrap_or_default();
                                local.push(DeviceIndexRecord {
                                    device_name: src.device_name.clone(),
                                    rel_path: src.rel_path.clone(),
                                    site: src.site.clone(),
                                    role: src.role.clone(),
                                    kind,
                                    inventory_pinned: src.inventory_pinned,
                                    byte_len: src.byte_len,
                                    mtime_secs: src.mtime_secs,
                                    mtime_nanos: src.mtime_nanos,
                                    raw_blake3,
                                    skeleton: dev_skel,
                                });
                            }
                            Ok(local)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                Err(QuestionError::InvalidParameter(
                                    "index builder worker panicked".to_string(),
                                ))
                            })
                        })
                        .collect()
                });
            for batch in results {
                records.extend(batch?);
            }
        }

        // Record true content hashes in state so subsequent reloads detect no-op touches.
        {
            let mut st = self.write_state();
            let mut updated_hashes = (*st.base_hashes).clone();
            for rec in &records {
                updated_hashes.insert(rec.device_name.clone(), rec.raw_blake3);
            }
            st.base_hashes = Arc::new(updated_hashes);
            if st.git_head_oid.is_none() {
                st.git_head_oid = git_oid;
            }
        }

        Ok(HierIndexSidecar::from_catalog(
            records,
            &skel,
            git_oid,
            inventory.as_ref(),
        ))
    }

    /// Builds and atomically writes an `HCIDX001` `.hier_index` sidecar to
    /// `out_path`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if building or atomic write
    /// fails.
    pub fn write_index_sidecar(&self, out_path: &Path) -> Result<HierIndexSidecar, QuestionError> {
        let sidecar = self.build_index_sidecar()?;
        sidecar
            .write_atomic(out_path)
            .map_err(|err| QuestionError::InvalidParameter(err.to_string()))?;
        Ok(sidecar)
    }

    fn persist_sidecar_if_allowed(&self) {
        let target = match &self.index_write_policy {
            IndexWritePolicy::ReadOnly => return,
            IndexWritePolicy::InRepoSidecar => self
                .canon_root
                .as_deref()
                .map(|r| r.join(DEFAULT_INDEX_FILENAME)),
            IndexWritePolicy::CacheDir(cache_dir) => self
                .canon_root
                .as_deref()
                .map(|r| cache_index_path(cache_dir, r)),
        };
        if let Some(path) = target
            && let Err(err) = self.write_index_sidecar(&path)
        {
            self.write_state().index_warnings.push(IndexWarning {
                path,
                code: "index_write_failed".to_string(),
                message: err.to_string(),
            });
        }
    }

    /// Incrementally validates on-disk config files via `git diff-tree -r -z` /
    /// `git status --porcelain=v1 -z` (when inside a Git worktree) or parallel
    /// `stat()` metadata, invalidating only modified or removed devices from
    /// [`SegmentedWeightCache`] while preserving all unchanged hydrated ASTs.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if the directory can no longer be scanned.
    #[allow(clippy::too_many_lines)]
    pub fn reload(&self) -> Result<ReloadReport, QuestionError> {
        let Some(root) = self.canon_root.as_deref() else {
            return Ok(ReloadReport::default());
        };

        // Fast O(k) Git delta path when inside a Git repository with a recorded HEAD OID.
        let old_oid = self.read_state().git_head_oid;
        if let Some(oid) = old_oid
            && let Some(delta) = git_changed_paths_since(root, oid)
        {
            if delta.clean_unchanged {
                let unchanged = self.read_state().base_sources.len();
                return Ok(ReloadReport {
                    added: 0,
                    removed: 0,
                    modified: 0,
                    unchanged,
                });
            }
            let report = self.apply_git_delta_reload(root, &delta)?;
            if report.added + report.removed + report.modified > 0 {
                self.persist_sidecar_if_allowed();
            }
            return Ok(report);
        }

        // Non-Git fallback: parallel stat() discovery + BLAKE3 content verification on changed files.
        let inv = self.read_state().inventory.clone();
        let report = discover_config_dir(root, inv.as_ref()).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to reload snapshot directory {}: {err}",
                root.display()
            ))
        })?;
        let new_head = git_head_oid(root);

        let mut added = 0_usize;
        let mut removed = 0_usize;
        let mut modified = 0_usize;
        let mut unchanged = 0_usize;

        {
            let mut st = self.write_state();
            let old_base = Arc::clone(&st.base_sources);
            let old_hashes = Arc::clone(&st.base_hashes);
            let mut new_hashes = BTreeMap::new();
            let mut rescan_names: Vec<String> = Vec::new();
            let mut removed_names: Vec<String> = Vec::new();

            for (name, new_src) in &report.sources {
                match old_base.get(name) {
                    None => {
                        let new_hash = new_src
                            .path
                            .as_deref()
                            .and_then(|p| blake3_file(p).ok())
                            .unwrap_or_else(|| compute_source_hash(new_src));
                        new_hashes.insert(name.clone(), new_hash);
                        rescan_names.push(name.clone());
                        added += 1;
                    }
                    Some(old_src) => {
                        if old_src.rel_path == new_src.rel_path
                            && old_src.byte_len == new_src.byte_len
                            && old_src.mtime_secs == new_src.mtime_secs
                            && old_src.mtime_nanos == new_src.mtime_nanos
                        {
                            let h = old_hashes
                                .get(name)
                                .copied()
                                .unwrap_or_else(|| compute_source_hash(new_src));
                            new_hashes.insert(name.clone(), h);
                            unchanged += 1;
                        } else {
                            let new_hash = new_src
                                .path
                                .as_deref()
                                .and_then(|p| blake3_file(p).ok())
                                .unwrap_or_else(|| compute_source_hash(new_src));
                            new_hashes.insert(name.clone(), new_hash);
                            if old_hashes.get(name) == Some(&new_hash) {
                                // Content identical despite mtime touch: keep cached AST!
                                unchanged += 1;
                            } else {
                                modified += 1;
                                self.cache.invalidate_device(name);
                                st.hydrated_modes.remove(name);
                                rescan_names.push(name.clone());
                            }
                        }
                    }
                }
            }

            for old_name in old_base.keys() {
                if !report.sources.contains_key(old_name) {
                    removed += 1;
                    removed_names.push(old_name.clone());
                    self.cache.invalidate_device(old_name);
                    st.hydrated_modes.remove(old_name);
                }
            }

            let changed = added + removed + modified;
            st.git_head_oid = new_head;
            if changed > 0 {
                // Incrementally update skeleton in-place if already built.
                if let Some(existing_skel) = st.skeleton.as_ref() {
                    let mut devices = existing_skel.devices.clone();
                    for rem in &removed_names {
                        devices.remove(rem);
                    }
                    for name in &rescan_names {
                        if let Some(src) = report.sources.get(name) {
                            let skel = scan_single_source_skeleton(src);
                            devices.insert(name.clone(), skel);
                        }
                    }
                    let sites: BTreeMap<String, String> = report
                        .sources
                        .iter()
                        .map(|(n, s)| (n.clone(), s.site.clone()))
                        .collect();
                    st.skeleton = Some(Arc::new(FleetRoutingSkeleton::assemble(
                        devices,
                        &sites,
                        st.layer1_topology.as_ref(),
                    )));
                }
                st.base_sources = Arc::new(report.sources);
                st.base_hashes = Arc::new(new_hashes);
                st.inventory = report.inventory;
                self.stats
                    .incremental_reload_files
                    .fetch_add(changed, Ordering::Relaxed);
                self.clear_scoped_contexts();
            }
        }

        if added + removed + modified > 0 {
            self.persist_sidecar_if_allowed();
        }

        Ok(ReloadReport {
            added,
            removed,
            modified,
            unchanged,
        })
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn apply_git_delta_reload(
        &self,
        root: &Path,
        delta: &crate::index_sidecar::GitDelta,
    ) -> Result<ReloadReport, QuestionError> {
        let mut st = self.write_state();
        let mut sources = (*st.base_sources).clone();
        let mut hashes = (*st.base_hashes).clone();
        let inv = st.inventory.clone();

        let rel_to_name: BTreeMap<String, String> = sources
            .iter()
            .map(|(name, src)| (src.rel_path.clone(), name.clone()))
            .collect();

        let mut added = 0_usize;
        let mut removed = 0_usize;
        let mut modified = 0_usize;
        let mut rescan_names: Vec<String> = Vec::new();
        let mut removed_names: Vec<String> = Vec::new();

        for rel in &delta.changed_rel_paths {
            if is_sidecar_or_metadata_rel_path(rel) {
                continue;
            }
            if crate::sandbox::validate_relative_path(Path::new(rel)).is_err() {
                continue;
            }
            let abs = root.join(rel);
            if !abs.is_file() {
                if let Some(old_name) = rel_to_name.get(rel) {
                    sources.remove(old_name);
                    hashes.remove(old_name);
                    self.cache.invalidate_device(old_name);
                    st.hydrated_modes.remove(old_name);
                    removed_names.push(old_name.clone());
                    removed += 1;
                }
                continue;
            }

            let new_raw_hash = blake3_file(&abs)
                .map_err(|err| QuestionError::InvalidParameter(err.to_string()))?;
            let (kind, byte_len, mtime_secs, mtime_nanos) = sniff_explicit_file(&abs);

            if let Some(old_name) = rel_to_name.get(rel) {
                if hashes.get(old_name) == Some(&new_raw_hash) {
                    // Content identical; refresh mtime/size without evicting cache!
                    if let Some(existing) = sources.get_mut(old_name) {
                        existing.byte_len = byte_len;
                        existing.mtime_secs = mtime_secs;
                        existing.mtime_nanos = mtime_nanos;
                    }
                    continue;
                }
                let mut updated =
                    sources
                        .get(old_name)
                        .cloned()
                        .unwrap_or_else(|| LazyDeviceSource {
                            device_name: old_name.clone(),
                            rel_path: rel.clone(),
                            path: Some(abs.clone()),
                            kind: kind.clone(),
                            site: "default".to_string(),
                            role: "unknown".to_string(),
                            inventory_pinned: false,
                            byte_len,
                            mtime_secs,
                            mtime_nanos,
                        });
                if !updated.inventory_pinned {
                    updated.kind = kind;
                }
                updated.path = Some(abs);
                updated.byte_len = byte_len;
                updated.mtime_secs = mtime_secs;
                updated.mtime_nanos = mtime_nanos;
                sources.insert(old_name.clone(), updated);
                hashes.insert(old_name.clone(), new_raw_hash);
                self.cache.invalidate_device(old_name);
                st.hydrated_modes.remove(old_name);
                rescan_names.push(old_name.clone());
                modified += 1;
            } else {
                let Some(stem) = abs.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let dev_name = if sources.contains_key(stem) {
                    rel.replace('/', "_")
                } else {
                    stem.to_string()
                };
                let (resolved_kind, site, role, pinned) =
                    if let Some(m) = inv.as_ref().and_then(|i| i.resolve(&dev_name)) {
                        (
                            DetectedSourceKind::CoreCli(m.platform),
                            m.site.unwrap_or_else(|| "default".to_string()),
                            m.role.unwrap_or_else(|| "unknown".to_string()),
                            true,
                        )
                    } else {
                        (kind, "default".to_string(), "unknown".to_string(), false)
                    };
                sources.insert(
                    dev_name.clone(),
                    LazyDeviceSource {
                        device_name: dev_name.clone(),
                        rel_path: rel.clone(),
                        path: Some(abs),
                        kind: resolved_kind,
                        site,
                        role,
                        inventory_pinned: pinned,
                        byte_len,
                        mtime_secs,
                        mtime_nanos,
                    },
                );
                hashes.insert(dev_name.clone(), new_raw_hash);
                rescan_names.push(dev_name);
                added += 1;
            }
        }

        let changed = added + removed + modified;
        let unchanged = sources.len().saturating_sub(added + modified);
        st.git_head_oid = Some(delta.head_oid);

        if changed > 0 {
            if let Some(existing_skel) = st.skeleton.as_ref() {
                let mut devices = existing_skel.devices.clone();
                for rem in &removed_names {
                    devices.remove(rem);
                }
                for name in &rescan_names {
                    if let Some(src) = sources.get(name) {
                        devices.insert(name.clone(), scan_single_source_skeleton(src));
                    }
                }
                let sites: BTreeMap<String, String> = sources
                    .iter()
                    .map(|(n, s)| (n.clone(), s.site.clone()))
                    .collect();
                st.skeleton = Some(Arc::new(FleetRoutingSkeleton::assemble(
                    devices,
                    &sites,
                    st.layer1_topology.as_ref(),
                )));
            }
            st.base_sources = Arc::new(sources);
            st.base_hashes = Arc::new(hashes);
            self.stats
                .incremental_reload_files
                .fetch_add(changed, Ordering::Relaxed);
            self.clear_scoped_contexts();
        }

        Ok(ReloadReport {
            added,
            removed,
            modified,
            unchanged,
        })
    }

    /// Reads the raw configuration text and resolved [`Platform`] for a single
    /// registered device without hydrating or reading any other device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `name` is unknown or cannot be read.
    pub fn read_device_source(&self, name: &str) -> Result<(Platform, String), QuestionError> {
        let source = {
            let st = self.read_state();
            st.get_source(name)
                .cloned()
                .ok_or_else(|| QuestionError::InvalidParameter(format!("unknown device: {name}")))?
        };
        match &source.kind {
            DetectedSourceKind::InlineCli { platform, text } => Ok((*platform, text.to_string())),
            DetectedSourceKind::CoreCli(platform) => {
                let text = read_lazy_file_text(&source, self.canon_root.as_deref())?;
                Ok((*platform, text))
            }
            DetectedSourceKind::StandaloneCli(_) | DetectedSourceKind::StructuredJson => {
                let text = read_lazy_file_text(&source, self.canon_root.as_deref())?;
                Ok((Platform::Generic, text))
            }
            DetectedSourceKind::PreLowered(dev) => Ok((
                dev.residual.source_platform.unwrap_or(Platform::Generic),
                String::new(),
            )),
        }
    }

    /// Creates a lazy Copy-on-Write fork overlaying `overrides` on top of this
    /// snapshot **without reading any unchanged device files from disk**,
    /// sharing unchanged base sources, hydrated device `Arc`s, and the routing
    /// skeleton via `Arc`.
    #[must_use]
    pub fn fork_with_overrides(
        &self,
        overrides: BTreeMap<String, (Option<Platform>, String)>,
    ) -> Self {
        let st = self.read_state();
        let mut override_sources = st.override_sources.clone();
        let mut override_hashes = st.override_hashes.clone();
        let mut hydrated_modes = st.hydrated_modes.clone();

        let mut updated_device_skels: Vec<(String, DeviceRoutingSkeleton)> = Vec::new();
        let has_base_skel = st.skeleton.is_some();

        for (name, (explicit_platform, text)) in overrides {
            hydrated_modes.remove(&name);
            let inventory_pinned = explicit_platform.is_some();
            let platform = explicit_platform.unwrap_or_else(|| detect_platform_from_text(&text));
            if has_base_skel {
                updated_device_skels.push((name.clone(), scan_config_text_skeleton(&text)));
            }
            let mut src = LazyDeviceSource::inline_cli(name.clone(), platform, Arc::from(text));
            src.inventory_pinned = inventory_pinned;
            let hash = compute_source_hash(&src);
            override_hashes.insert(name.clone(), hash);
            override_sources.insert(name, src);
        }

        let next_skeleton = derive_fork_skeleton(
            st.skeleton.as_ref(),
            &updated_device_skels,
            &st.base_sources,
            &override_sources,
            st.layer1_topology.as_ref(),
        );

        Self {
            canon_root: self.canon_root.clone(),
            layer1_path: self.layer1_path.clone(),
            facts_path: self.facts_path.clone(),
            index_write_policy: IndexWritePolicy::ReadOnly,
            default_lowering_mode: self.default_lowering_mode,
            state: RwLock::new(LazySnapshotState {
                base_sources: Arc::clone(&st.base_sources),
                override_sources,
                base_hashes: Arc::clone(&st.base_hashes),
                override_hashes,
                hydrated_modes,
                layer1_topology: st.layer1_topology.clone(),
                facts: st.facts.clone(),
                aux_version: st.aux_version,
                skeleton: next_skeleton,
                inventory: st.inventory.clone(),
                git_head_oid: st.git_head_oid,
                index_warnings: Vec::new(),
            }),
            cache: Arc::clone(&self.cache),
            singleflight: Arc::clone(&self.singleflight),
            scoped_contexts: Arc::new(ScopedContextCache::new()),
            built_dataplane_keys: Mutex::new(BTreeSet::new()),
            stats: AtomicLazyStats::default(),
        }
    }

    /// Creates a lazy Copy-on-Write fork overlaying pre-lowered
    /// [`NeutralDeviceConfig`] overrides directly into the shared hydrated cache
    /// without reading any unchanged device files from disk.
    #[must_use]
    pub fn fork_with_neutral_overrides(
        &self,
        overrides: BTreeMap<String, NeutralDeviceConfig>,
    ) -> Self {
        let st = self.read_state();
        let mut override_sources = st.override_sources.clone();
        let mut override_hashes = st.override_hashes.clone();
        let mut hydrated_modes = st.hydrated_modes.clone();

        let mut updated_device_skels: Vec<(String, DeviceRoutingSkeleton)> = Vec::new();
        let has_base_skel = st.skeleton.is_some();

        for (name, dev) in overrides {
            let arc_dev = Arc::new(dev);
            if has_base_skel {
                updated_device_skels.push((name.clone(), skeleton_from_neutral(&arc_dev.neutral)));
            }
            let src = LazyDeviceSource::pre_lowered(name.clone(), Arc::clone(&arc_dev));
            let hash = compute_source_hash(&src);
            let _ = self
                .cache
                .insert(DeviceCacheKey::new(name.clone(), hash), arc_dev, false);
            override_hashes.insert(name.clone(), hash);
            override_sources.insert(name.clone(), src);
            hydrated_modes.insert(name, LoweringMode::Full);
        }

        let next_skeleton = derive_fork_skeleton(
            st.skeleton.as_ref(),
            &updated_device_skels,
            &st.base_sources,
            &override_sources,
            st.layer1_topology.as_ref(),
        );

        Self {
            canon_root: self.canon_root.clone(),
            layer1_path: self.layer1_path.clone(),
            facts_path: self.facts_path.clone(),
            index_write_policy: IndexWritePolicy::ReadOnly,
            default_lowering_mode: self.default_lowering_mode,
            state: RwLock::new(LazySnapshotState {
                base_sources: Arc::clone(&st.base_sources),
                override_sources,
                base_hashes: Arc::clone(&st.base_hashes),
                override_hashes,
                hydrated_modes,
                layer1_topology: st.layer1_topology.clone(),
                facts: st.facts.clone(),
                aux_version: st.aux_version,
                skeleton: next_skeleton,
                inventory: st.inventory.clone(),
                git_head_oid: st.git_head_oid,
                index_warnings: Vec::new(),
            }),
            cache: Arc::clone(&self.cache),
            singleflight: Arc::clone(&self.singleflight),
            scoped_contexts: Arc::new(ScopedContextCache::new()),
            built_dataplane_keys: Mutex::new(BTreeSet::new()),
            stats: AtomicLazyStats::default(),
        }
    }

    /// Hydrates all remaining unread devices (reusing any already-hydrated
    /// devices) and returns a standard eager [`NetworkSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to read or parse.
    pub fn materialize(&mut self) -> Result<NetworkSnapshot, QuestionError> {
        self.materialize_shared()
    }

    /// Concurrent `&self` variant of [`Self::materialize`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to read or parse.
    pub fn materialize_shared(&self) -> Result<NetworkSnapshot, QuestionError> {
        let (_, ctx) = self.materialize_ctx()?;
        Ok(ctx.snapshot().as_ref().clone())
    }

    // ---------------------------------------------------------------------
    // Tier 0 / Tier 1 / Tier 3 / Multicast Declarative Question Dispatch
    // ---------------------------------------------------------------------

    lazy_dispatch! {
        tier0_snap
        /// Executes `defined_structures` (Tier 0, hydrating full structures).
        defined_structures / defined_structures_shared (dormant = true) => DefinedStructuresQuestion;
        tier0_snap
        /// Executes `unused_structures` (Tier 0, hydrating dormant structures).
        unused_structures / unused_structures_shared (dormant = true) => UnusedStructuresQuestion;
        tier0_snap
        /// Executes `undefined_references` (Tier 0, hydrating full structures).
        undefined_references / undefined_references_shared (dormant = true) => UndefinedReferencesQuestion;
        tier0_snap
        /// Executes `nat_rules` (Tier 0 when `nodes` is non-empty).
        nat_rules / nat_rules_shared (dormant = false) => NatRulesQuestion;
        tier0_snap
        /// Executes `interface_properties` (Tier 0 when `nodes` is non-empty).
        interface_properties / interface_properties_shared (dormant = false) => InterfacePropertiesQuestion;
        tier0_snap
        /// Executes `unknowns_ledger` (Tier 0 when `nodes` is non-empty).
        unknowns_ledger / unknowns_ledger_shared (dormant = false) => UnknownsLedgerQuestion;
        tier0_snap
        /// Reports per-node configuration properties (Tier 0 when `nodes` is non-empty).
        node_properties / node_properties_shared (dormant = false) => NodePropertiesQuestion;

        tier0_snap_eval
        /// Inventories Ring 1b programmatic APIs, flow exporters, telemetry subscriptions,
        /// and Ring 2 telemetry agents (Tier 0 when `nodes` is non-empty).
        telemetry_and_flow / telemetry_and_flow_shared => crate::management_questions::TelemetryAndFlowQuestion;
        tier0_snap_eval
        /// Inventories Ring 2 vendor extensions and cross-vendor portability dispositions
        /// (Tier 0 when `nodes` is non-empty).
        vendor_extensions / vendor_extensions_shared => crate::management_questions::VendorExtensionsQuestion;

        tier0_snap_res
        /// Executes `filter_line_reachability` (Tier 0 when `nodes` is non-empty).
        filter_line_reachability / filter_line_reachability_shared (dormant = false) => FilterLineReachabilityQuestion;

        tier0_dp
        /// Returns configured load-balancer virtual servers (Tier 0 when `nodes` is non-empty).
        virtual_servers / virtual_servers_shared => VirtualServersQuestion;

        tier1_snap
        /// Executes `layer3_edges` (Tier 1 when `nodes` is non-empty).
        layer3_edges / layer3_edges_shared => Layer3EdgesQuestion;
        tier1_snap
        /// Executes `stp_topology` (Tier 1 when `nodes` is non-empty).
        stp_topology / stp_topology_shared => StpTopologyQuestion;

        tier1_dp
        /// Executes `bgp_session_compatibility` (Tier 1 scoped dataplane when `nodes` is non-empty).
        bgp_session_compatibility / bgp_session_compatibility_shared => BgpSessionCompatibilityQuestion;
        tier1_dp
        /// Executes `ospf_session_compatibility` (Tier 1 scoped dataplane when `nodes` is non-empty).
        ospf_session_compatibility / ospf_session_compatibility_shared => OspfSessionCompatibilityQuestion;
        tier1_dp
        /// Evaluates IS-IS session compatibility (Tier 1 when `nodes` is non-empty).
        isis_session_compatibility / isis_session_compatibility_shared => IsisSessionCompatibilityQuestion;
        tier1_dp
        /// Returns established IS-IS neighbor adjacencies (Tier 1 when `nodes` is non-empty).
        isis_edges / isis_edges_shared => IsisEdgesQuestion;
        tier1_dp
        /// Returns IS-IS process configuration including SR-MPLS, SRGB, Flex-Algos, and TI-LFA (Tier 1).
        isis_process_config / isis_process_config_shared => crate::IsisProcessConfigQuestion;
        tier1_dp
        /// Returns configured `SRv6` locators across devices (Tier 1 when `nodes` is non-empty).
        srv6_locators / srv6_locators_shared => crate::Srv6LocatorsQuestion;

        tier1_dp_all
        /// Returns active IP-to-interface ownership (Tier 1 when `nodes` is non-empty).
        ip_owners / ip_owners_shared => IpOwnersQuestion;
        tier1_dp_all
        /// Returns MLAG/vPC domain properties (Tier 1 when `nodes` is non-empty).
        mlag_properties / mlag_properties_shared => MlagPropertiesQuestion;
        tier1_dp_all
        /// Returns VRRP/HSRP group configuration and election state (Tier 1 when `nodes` is non-empty).
        vrrp_hsrp_properties / vrrp_hsrp_properties_shared => VrrpHsrpPropertiesQuestion;
        tier1_dp_all
        /// Returns directed `IPsec` tunnel overlay edges (Tier 1 when `nodes` is non-empty).
        ipsec_edges / ipsec_edges_shared => IpsecEdgesQuestion;

        tier3_dp_nodes
        /// Returns converged MPLS LFIB entries (SR-MPLS, LDP, RSVP-TE, SR-TE BSID) (Tier 3).
        mpls_lfib / mpls_lfib_shared => crate::MplsLfibQuestion;
        tier3_dp_nodes
        /// Returns pre-computed RFC 9855 TI-LFA backup paths and loop-freedom verification results (Tier 3).
        ti_lfa_backups / ti_lfa_backups_shared => crate::TiLfaBackupsQuestion;
        tier3_dp_nodes
        /// Returns resolved RSVP-TE tunnels, SR-TE policies, and ODN tunnels (Tier 3).
        mpls_te_tunnels / mpls_te_tunnels_shared => crate::MplsTeTunnelsQuestion;
        tier3_dp_nodes
        /// Returns converged `SRv6` Local SID Table (`MySID`) entries (Tier 3).
        srv6_sid_table / srv6_sid_table_shared => crate::Srv6SidTableQuestion;
        tier3_dp_nodes
        /// Returns resolved `SRv6` SR-TE policies and compressed `uSID` carriers (Tier 3).
        srv6_te_policies / srv6_te_policies_shared => crate::Srv6TePoliciesQuestion;
        tier3_dp_nodes
        /// Returns pre-computed RFC 9855 `SRv6` TI-LFA backup paths and loop-freedom verification (Tier 3).
        srv6_ti_lfa_backups / srv6_ti_lfa_backups_shared => crate::Srv6TiLfaBackupsQuestion;
        tier3_dp_nodes
        /// Returns configured PBR / FBF policies with live tracked next-hop and reachability status (Tier 3).
        pbr_policies / pbr_policies_shared => crate::PbrPoliciesQuestion;

        tier3_dp_unit
        /// Executes `find_resiliency_issues` (Tier 3).
        find_resiliency_issues / find_resiliency_issues_shared => ResiliencyScannerQuestion, Vec<ResiliencyIssue>;
        tier3_dp_unit
        /// Returns established EIGRP neighbor adjacencies (Tier 3).
        eigrp_edges / eigrp_edges_shared => EigrpEdgesQuestion, AnswerTable;
        tier3_dp_unit
        /// Returns directed VXLAN overlay edges (Tier 3).
        vxlan_edges / vxlan_edges_shared => VxlanEdgesQuestion, AnswerTable;

        tier3_dp_res
        /// Executes `detect_loops` (Tier 3).
        detect_loops / detect_loops_shared => DetectLoopsQuestion;
        tier3_dp_res
        /// Executes `multipath_consistency` (Tier 3).
        multipath_consistency / multipath_consistency_shared => MultipathConsistencyQuestion;

        tier3_snap_unit
        /// Executes `control_plane_security` (Tier 3).
        control_plane_security / control_plane_security_shared => ControlPlaneSecurityQuestion, Vec<ControlPlaneSecurityFinding>;
        tier3_snap_unit
        /// Executes `site_symmetry` (Tier 3).
        site_symmetry / site_symmetry_shared => SiteSymmetryQuestion, SiteSymmetryReport;
        tier3_snap_unit
        /// Detects devices whose global configuration properties deviate from fleet majority (Tier 3).
        outliers / outliers_shared => OutliersQuestion, AnswerTable;

        multicast_dp
        /// Audits multicast RPF failures, unicast-vs-PIM blackholes, and BIER anomalies.
        multicast_rpf_audit / multicast_rpf_audit_shared => crate::MulticastRpfAuditQuestion;
        multicast_dp
        /// Audits elected RP mappings, BSR/Auto-RP/Static conflicts, and MSDP SA counts.
        multicast_rp_status / multicast_rp_status_shared => crate::MulticastRpStatusQuestion;
        multicast_dp
        /// Audits BGP NG-MVPN (`SAFI 5`) PMSI tunnel bindings (`I-PMSI` / `S-PMSI`) and leaf PEs.
        mvpn_pmsi_status / mvpn_pmsi_status_shared => crate::MvpnPmsiStatusQuestion;
        multicast_dp
        /// Compares EVPN Type-3 `IMET` flood VTEPs against Type-6 `SMET` selective VTEPs.
        evpn_multicast_smet / evpn_multicast_smet_shared => crate::EvpnMulticastSmetQuestion;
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
        self.test_filters_shared(nodes, filter_name, flow)
    }

    /// Concurrent `&self` variant of [`Self::test_filters`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn test_filters_shared(
        &self,
        nodes: &[String],
        filter_name: Option<&str>,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let mut q = TestFiltersQuestion::new(flow);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if let Some(name) = filter_name {
            q = q.with_filters(vec![name.to_string()]);
        }
        Ok(q.execute(ctx.snapshot()))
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
        self.search_filters_shared(nodes, filter_name, action, headers)
    }

    /// Concurrent `&self` variant of [`Self::search_filters`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD search fails.
    pub fn search_filters_shared(
        &self,
        nodes: &[String],
        filter_name: Option<&str>,
        action: AclAction,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let mut q = SearchFiltersQuestion::new(action).with_headers(headers);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if let Some(name) = filter_name {
            q = q.with_filters(vec![name.to_string()]);
        }
        q.execute(ctx.snapshot())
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
        self.traceroute_shared(start_node, flow)
    }

    /// Concurrent `&self` variant of [`Self::traceroute`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_shared(
        &self,
        start_node: &str,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        let (key, ctx) =
            self.prepare_flow_cone_keyed(&[start_node.to_string()], &[], &[flow.dst_ip], &[])?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let start = StartLocation::node_vrf(start_node, DEFAULT_VRF);
        Ok(TracerouteQuestion::new(start, flow).execute(&dp))
    }

    /// Executes concrete `traceroute` and returns a strongly-typed [`TraceReport`]
    /// pairing ECMP [`Trace`]s with path-scoped [`EpistemicVerdict`] and Unknowns Ledger.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_detailed(
        &mut self,
        start_node: &str,
        flow: Flow,
    ) -> Result<TraceReport, QuestionError> {
        self.traceroute_detailed_at_shared(StartLocation::node_vrf(start_node, DEFAULT_VRF), flow)
    }

    /// Executes concrete `traceroute` from an explicit [`StartLocation`] (node,
    /// VRF, or ingress interface) and returns a strongly-typed [`TraceReport`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_detailed_at(
        &mut self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<TraceReport, QuestionError> {
        self.traceroute_detailed_at_shared(start, flow)
    }

    /// Concurrent `&self` variant of [`Self::traceroute_detailed_at`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_detailed_at_shared(
        &self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<TraceReport, QuestionError> {
        let start_node = start_location_node(&start).to_string();
        let (key, ctx) = self.prepare_flow_cone_keyed(
            std::slice::from_ref(&start_node),
            &[],
            &[flow.dst_ip],
            &[],
        )?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let traces = TracerouteEngine::new(&dp).trace(&start, flow);
        let accepted = traces.iter().any(|t| {
            matches!(
                t.disposition,
                FlowDisposition::Accepted | FlowDisposition::DeliveredToSubnet
            )
        });
        let (verdict, _) = epistemic_verdict_for_traces(ctx.snapshot(), &traces);
        let mut traversed: BTreeSet<String> = BTreeSet::new();
        for t in &traces {
            for hop in &t.hops {
                traversed.insert(hop.node.clone());
            }
        }
        let unknowns = if traversed.is_empty() {
            UnknownsLedgerQuestion::new()
                .with_nodes([start_node])
                .execute(ctx.snapshot())
        } else {
            UnknownsLedgerQuestion::new()
                .with_nodes(traversed)
                .execute(ctx.snapshot())
        };
        let table = TracerouteQuestion::new(start, flow).execute(&dp);
        Ok(TraceReport {
            traces,
            accepted,
            verdict,
            unknowns,
            table,
        })
    }

    /// Executes scoped Copy-on-Write symbolic differential reachability between
    /// `self` (baseline) and `candidate`, reusing unchanged FIBs in `O(1)` via
    /// [`Dataplane::fork_with_snapshot`] whenever routing inputs are unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn differential_reachability(
        &mut self,
        candidate: &mut Self,
        scope_nodes: &[String],
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.differential_reachability_shared(candidate, scope_nodes, headers)
    }

    /// Concurrent `&self` variant of [`Self::differential_reachability`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn differential_reachability_shared(
        &self,
        candidate: &Self,
        scope_nodes: &[String],
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let (seed_ips, seed_prefixes) = header_constraint_seeds(&headers);
        let ((base_key, base_ctx), (_cand_key, cand_ctx)) = self.prepare_differential_ctxs(
            candidate,
            false,
            scope_nodes,
            &seed_ips,
            &seed_prefixes,
        )?;

        let base_dp = self.dataplane_for_ctx(base_key, &base_ctx);
        let cand_dp = self.fork_candidate_dataplane(&base_dp, candidate, cand_ctx.snapshot());
        DifferentialReachabilityQuestion::new()
            .with_headers(headers)
            .execute(&base_dp, &cand_dp)
    }

    fn fork_candidate_dataplane(
        &self,
        base_dp: &Dataplane,
        candidate: &Self,
        cand_snap: &NetworkSnapshot,
    ) -> Dataplane {
        if base_dp.shares_routing_inputs(cand_snap) {
            self.stats.fib_reuses.fetch_add(1, Ordering::Relaxed);
            return base_dp.fork_with_snapshot(cand_snap);
        }
        candidate
            .stats
            .dataplane_builds
            .fetch_add(1, Ordering::Relaxed);
        base_dp.fork_with_snapshot(cand_snap)
    }

    fn prepare_differential_ctxs(
        &self,
        candidate: &Self,
        needs_fleet: bool,
        seed_nodes: &[String],
        seed_ips: &[IpAddr],
        seed_prefixes: &[IpPrefix],
    ) -> Result<(KeyedScopedContext, KeyedScopedContext), QuestionError> {
        if needs_fleet || (seed_nodes.is_empty() && seed_ips.is_empty() && seed_prefixes.is_empty())
        {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            candidate
                .stats
                .tier3_queries
                .fetch_add(1, Ordering::Relaxed);
            return Ok((self.materialize_ctx()?, candidate.materialize_ctx()?));
        }
        self.stats.tier2_queries.fetch_add(1, Ordering::Relaxed);
        candidate
            .stats
            .tier2_queries
            .fetch_add(1, Ordering::Relaxed);

        let mut union: BTreeSet<String> = self
            .expand_cone_shared(seed_nodes, &[], seed_ips, seed_prefixes)?
            .into_iter()
            .collect();
        union.extend(candidate.expand_cone_shared(seed_nodes, &[], seed_ips, seed_prefixes)?);
        if union.is_empty() {
            return Ok((self.materialize_ctx()?, candidate.materialize_ctx()?));
        }
        let ordered: Vec<String> = union.into_iter().collect();
        let base_present = self.filter_existing_nodes(&ordered);
        let cand_present = candidate.filter_existing_nodes(&ordered);
        Ok((
            self.build_scoped_ctx(&base_present, self.default_lowering_mode)?,
            candidate.build_scoped_ctx(&cand_present, candidate.default_lowering_mode)?,
        ))
    }

    /// Evaluates a declarative [`NetworkAuditSuite`] lazily by unioning the
    /// minimal demand scopes of all assertions in the suite.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_audit(
        &mut self,
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        self.evaluate_audit_shared(suite)
    }

    /// Concurrent `&self` variant of [`Self::evaluate_audit`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_audit_shared(
        &self,
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        let (seed_nodes, seed_ips, seed_prefixes, needs_fleet) =
            collect_audit_seeds(suite, &[], false);

        if needs_fleet || (seed_nodes.is_empty() && seed_ips.is_empty() && seed_prefixes.is_empty())
        {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            let (key, ctx) = self.materialize_ctx()?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            return Ok(suite.evaluate(ctx.snapshot(), &dp));
        }

        self.stats.tier2_queries.fetch_add(1, Ordering::Relaxed);
        let cone = self.expand_cone_shared(&seed_nodes, &[], &seed_ips, &seed_prefixes)?;
        if cone.is_empty() {
            let (key, ctx) = self.materialize_ctx()?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            return Ok(suite.evaluate(ctx.snapshot(), &dp));
        }
        let (key, ctx) = self.build_scoped_ctx(&cone, self.default_lowering_mode)?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        Ok(suite.evaluate(ctx.snapshot(), &dp))
    }

    /// Evaluates a [`NetworkAuditSuite`] differentially between `self` (baseline)
    /// and `candidate`, hydrating only the connected Cone of Influence around
    /// `scope_nodes` when all assertions are scoped and reusing unchanged FIBs
    /// in `O(1)` via [`Dataplane::fork_with_snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_differential_audit(
        &mut self,
        candidate: &mut Self,
        scope_nodes: &[String],
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        self.evaluate_differential_audit_shared(candidate, scope_nodes, suite)
    }

    /// Concurrent `&self` variant of [`Self::evaluate_differential_audit`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_differential_audit_shared(
        &self,
        candidate: &Self,
        scope_nodes: &[String],
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        let (seed_nodes, seed_ips, seed_prefixes, needs_fleet) =
            collect_audit_seeds(suite, scope_nodes, true);
        let ((base_key, base_ctx), (_cand_key, cand_ctx)) = self.prepare_differential_ctxs(
            candidate,
            needs_fleet,
            &seed_nodes,
            &seed_ips,
            &seed_prefixes,
        )?;

        let base_dp = self.dataplane_for_ctx(base_key, &base_ctx);
        let cand_dp = self.fork_candidate_dataplane(&base_dp, candidate, cand_ctx.snapshot());
        Ok(suite.evaluate_differential(&base_dp, &cand_dp))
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
        self.policy_path_at_shared(StartLocation::node_vrf(start_node, DEFAULT_VRF), flow)
    }

    /// Executes `policy_path` from an explicit [`StartLocation`] (node, VRF, or ingress interface).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path_at(
        &mut self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<PolicyPathReport, QuestionError> {
        self.policy_path_at_shared(start, flow)
    }

    /// Concurrent `&self` variant of [`Self::policy_path_at`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path_at_shared(
        &self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<PolicyPathReport, QuestionError> {
        let start_node = start_location_node(&start).to_string();
        let (key, ctx) = self.prepare_flow_cone_keyed(
            std::slice::from_ref(&start_node),
            &[],
            &[flow.dst_ip],
            &[],
        )?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let q = PolicyPathQuestion::new(start, flow);
        Ok(q.execute(&dp))
    }

    /// Executes symbolic `reachability` (Tier 2 when `start_node` is provided,
    /// honoring `headers.src_prefixes` and `headers.dst_prefixes`, escalating to
    /// Tier 3 for unconstrained fleet-wide reachability).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD reachability fails.
    pub fn reachability(
        &mut self,
        start_node: Option<&str>,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.reachability_shared(start_node, headers)
    }

    /// Concurrent `&self` variant of [`Self::reachability`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD reachability fails.
    pub fn reachability_shared(
        &self,
        start_node: Option<&str>,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let (key, ctx) = if let Some(node) = start_node {
            let (seed_ips, seed_prefixes) = header_constraint_seeds(&headers);
            self.prepare_flow_cone_keyed(&[node.to_string()], &[], &seed_ips, &seed_prefixes)?
        } else {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            self.materialize_ctx()?
        };
        let dp = self.dataplane_for_ctx(key, &ctx);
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
    // Tier 3 & Parameterized Questions
    // ---------------------------------------------------------------------

    /// Executes `routes` (Tier 3; reuses all previously hydrated devices).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.routes_filtered_shared(nodes, &[], None, &[])
    }

    /// Concurrent `&self` variant of [`Self::routes`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes_shared(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.routes_filtered_shared(nodes, &[], None, &[])
    }

    /// Executes `routes` with optional `vrfs`, `prefix`, and `protocols` filters (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn routes_filtered(
        &mut self,
        nodes: &[String],
        vrfs: &[String],
        prefix: Option<&str>,
        protocols: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        self.routes_filtered_shared(nodes, vrfs, prefix, protocols)
    }

    /// Concurrent `&self` variant of [`Self::routes_filtered`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn routes_filtered_shared(
        &self,
        nodes: &[String],
        vrfs: &[String],
        prefix: Option<&str>,
        protocols: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = RoutesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if !vrfs.is_empty() {
            q = q.with_vrfs(vrfs.to_vec());
        }
        if let Some(raw_prefix) = prefix {
            let parsed: IpPrefix = raw_prefix.parse().map_err(|err| {
                QuestionError::InvalidParameter(format!("invalid prefix '{raw_prefix}': {err}"))
            })?;
            q = q.with_prefix(parsed);
        }
        if !protocols.is_empty() {
            let mut parsed_protos = Vec::with_capacity(protocols.len());
            for raw in protocols {
                expand_route_protocols(raw, &mut parsed_protos)?;
            }
            q = q.with_protocols(parsed_protos);
        }
        Ok(q.execute(&dp))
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
        self.unknowns_verdict_shared(nodes)
    }

    /// Concurrent `&self` variant of [`Self::unknowns_verdict`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_verdict_shared(
        &self,
        nodes: &[String],
    ) -> Result<EpistemicVerdict, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let target: BTreeSet<String> = if nodes.is_empty() {
            ctx.snapshot().devices().keys().cloned().collect()
        } else {
            nodes.iter().cloned().collect()
        };
        let (verdict, _) = epistemic_verdict_for_devices(ctx.snapshot(), &target);
        Ok(verdict)
    }

    /// Evaluates Ring 1b management-plane security & operational posture (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn management_posture(
        &mut self,
        nodes: &[String],
        failures_only: bool,
    ) -> Result<AnswerTable, QuestionError> {
        self.management_posture_shared(nodes, failures_only)
    }

    /// Concurrent `&self` variant of [`Self::management_posture`].
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn management_posture_shared(
        &self,
        nodes: &[String],
        failures_only: bool,
    ) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let q = crate::management_questions::ManagementPostureQuestion {
            nodes: nodes.to_vec(),
            failures_only,
        };
        Ok(q.evaluate(ctx.snapshot()))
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
        self.lpm_routes_shared(ip, node, vrf)
    }

    /// Concurrent `&self` variant of [`Self::lpm_routes`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn lpm_routes_shared(
        &self,
        ip: IpAddr,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = LpmRoutesQuestion::new(ip);
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        if let Some(v) = vrf {
            q = q.with_vrfs(vec![v.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    /// Returns modeled security-zone firewall policies (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn zone_policies(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.zone_policies_shared(nodes)
    }

    /// Concurrent `&self` variant of [`Self::zone_policies`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn zone_policies_shared(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let mut q = ZonePoliciesQuestion::new();
        for node in nodes {
            q = q.with_node(node.clone());
        }
        Ok(q.execute(ctx.snapshot()))
    }

    /// Compares two IPv4 ACLs on `node` via symbolic BDD equivalence (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD comparison fails.
    pub fn compare_filters(
        &mut self,
        node: &str,
        filter_a: &str,
        filter_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        self.compare_filters_shared(node, filter_a, filter_b)
    }

    /// Concurrent `&self` variant of [`Self::compare_filters`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD comparison fails.
    pub fn compare_filters_shared(
        &self,
        node: &str,
        filter_a: &str,
        filter_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        let target = vec![node.to_string()];
        let ctx = self.prepare_node_local_ctx(&target, false)?;
        CompareFiltersQuestion::pair(filter_a, filter_b)
            .with_nodes(target)
            .execute_same_snapshot(ctx.snapshot())
    }

    /// Resolves multicast-active devices directly from [`FleetRoutingSkeleton`]'s
    /// `has_multicast` flag (zero sequential full-repo disk re-reads!) and expands
    /// to their connected transit cone closure (`lazy == eager` parity).
    fn multicast_scoped_ctx(
        &self,
        seed_node: Option<&str>,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        self.ensure_aux_files_loaded()?;
        let skel = self.ensure_skeleton();
        let mc_nodes: Vec<String> = skel
            .devices
            .iter()
            .filter(|(_, dev_skel)| dev_skel.has_multicast)
            .map(|(name, _)| name.clone())
            .collect();

        let total = self.read_state().total_devices();
        if mc_nodes.is_empty() {
            if let Some(s) = seed_node
                && self.read_state().contains_device(s)
            {
                return self.build_scoped_ctx(&[s.to_string()], self.default_lowering_mode);
            }
            return self.build_scoped_ctx(&[], self.default_lowering_mode);
        }
        if mc_nodes.len() == total {
            return self.materialize_ctx();
        }
        let mut seed_nodes = mc_nodes;
        if let Some(s) = seed_node {
            seed_nodes.push(s.to_string());
        }
        let cone = skel.expand_transit_cone(&seed_nodes, &[], &[]);
        let present = self.filter_existing_nodes(&cone);
        self.build_scoped_ctx(&present, self.default_lowering_mode)
    }

    /// Traces a `1-to-N` multicast replication tree (`ReplicationDag`) for `(source, group)`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails or `source`/`group` cannot be parsed.
    pub fn multicast_tree(
        &mut self,
        start_node: &str,
        source: &str,
        group: &str,
        vrf: Option<&str>,
        phase: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        self.multicast_tree_shared(start_node, source, group, vrf, phase)
    }

    /// Concurrent `&self` variant of [`Self::multicast_tree`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails or `source`/`group` cannot be parsed.
    pub fn multicast_tree_shared(
        &self,
        start_node: &str,
        source: &str,
        group: &str,
        vrf: Option<&str>,
        phase: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let src_ip: IpAddr = source.parse().map_err(|_| {
            QuestionError::InvalidParameter(format!("invalid multicast source IP '{source}'"))
        })?;
        let grp_ip: IpAddr = group.parse().map_err(|_| {
            QuestionError::InvalidParameter(format!("invalid multicast group IP '{group}'"))
        })?;
        let mphase = match phase.unwrap_or("spt").to_ascii_lowercase().as_str() {
            "rpt" | "shared" | "shared_tree" => hier_config_forwarding::MulticastPhase::SharedTree,
            "both" => hier_config_forwarding::MulticastPhase::Both,
            _ => hier_config_forwarding::MulticastPhase::ShortestPathTree,
        };
        self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
        let (key, ctx) = self.multicast_scoped_ctx(Some(start_node))?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let mut q =
            crate::MulticastTreeQuestion::new(start_node, src_ip, grp_ip).with_phase(mphase);
        if let Some(v) = vrf {
            q = q.with_vrf(v);
        }
        Ok(q.execute(&dp))
    }

    /// Returns converged EVPN Type-2/3/5 RIB routes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evpn_rib(&mut self, node: Option<&str>) -> Result<AnswerTable, QuestionError> {
        self.evpn_rib_shared(node)
    }

    /// Concurrent `&self` variant of [`Self::evpn_rib`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evpn_rib_shared(&self, node: Option<&str>) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = EvpnRibQuestion::new();
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    /// Returns converged BGP Loc-RIB routes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_rib(
        &mut self,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        self.bgp_rib_shared(node, vrf)
    }

    /// Concurrent `&self` variant of [`Self::bgp_rib`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_rib_shared(
        &self,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = BgpRibQuestion::new();
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        if let Some(v) = vrf {
            q = q.with_vrfs(vec![v.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    /// Returns active SD-WAN overlay paths (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn sdwan_paths(&mut self) -> Result<AnswerTable, QuestionError> {
        self.sdwan_paths_shared()
    }

    /// Concurrent `&self` variant of [`Self::sdwan_paths`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn sdwan_paths_shared(&self) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        Ok(SdWanPathsQuestion::new().execute(&dp, &SlaEvaluator::new()))
    }

    /// Traces routing installation and BGP propagation decisions for `prefix` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn prefix_tracer(&mut self, prefix: &str) -> Result<AnswerTable, QuestionError> {
        self.prefix_tracer_shared(prefix)
    }

    /// Concurrent `&self` variant of [`Self::prefix_tracer`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn prefix_tracer_shared(&self, prefix: &str) -> Result<AnswerTable, QuestionError> {
        let parsed: IpPrefix = prefix.parse().map_err(|err| {
            QuestionError::InvalidParameter(format!("invalid IP prefix '{prefix}': {err}"))
        })?;
        let dp = self.prepare_tier3_dataplane_shared()?;
        Ok(PrefixTracerQuestion::new(parsed).execute(&dp))
    }

    /// Symbolically proves semantic equivalence of two BGP route policies on `node` (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn compare_route_policies(
        &mut self,
        node: &str,
        policy_a: &str,
        policy_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        self.compare_route_policies_shared(node, policy_a, policy_b)
    }

    /// Concurrent `&self` variant of [`Self::compare_route_policies`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn compare_route_policies_shared(
        &self,
        node: &str,
        policy_a: &str,
        policy_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        let target = vec![node.to_string()];
        let ctx = self.prepare_node_local_ctx(&target, false)?;
        Ok(CompareRoutePoliciesQuestion::new(policy_a, policy_b)
            .with_nodes(target)
            .execute(ctx.snapshot()))
    }

    // ---------------------------------------------------------------------
    // Internal Lock-Free / Interior-Mutable 4-Tier Planners & Hydration
    // ---------------------------------------------------------------------

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, LazySnapshotState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, LazySnapshotState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn clear_scoped_contexts(&self) {
        self.scoped_contexts.clear();
        self.built_dataplane_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn count_resident_hydrated(&self, st: &LazySnapshotState, check_evictions: bool) -> usize {
        if !check_evictions {
            return st.hydrated_modes.len();
        }
        let mut count = 0_usize;
        for name in st.hydrated_modes.keys() {
            if let Some(hash) = st.get_hash(name)
                && (self
                    .cache
                    .get_ephemeral(&DeviceCacheKey::new(name, hash))
                    .is_some()
                    || self
                        .cache
                        .get_ephemeral(&DeviceCacheKey::new(name, active_only_hash(hash)))
                        .is_some())
            {
                count += 1;
            }
        }
        count
    }

    fn prepare_tier3_dataplane_shared(&self) -> Result<Arc<Dataplane>, QuestionError> {
        self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
        let (key, ctx) = self.materialize_ctx()?;
        Ok(self.dataplane_for_ctx(key, &ctx))
    }

    fn materialize_ctx(&self) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        self.ensure_aux_files_loaded()?;
        let all_names = self.device_names();
        self.build_scoped_ctx(&all_names, self.default_lowering_mode)
    }

    fn prepare_node_local_ctx(
        &self,
        nodes: &[String],
        need_dormant: bool,
    ) -> Result<Arc<ScopedExecutionContext>, QuestionError> {
        let (_, ctx) = self.prepare_node_local_keyed(nodes, need_dormant)?;
        Ok(ctx)
    }

    fn prepare_node_local_keyed(
        &self,
        nodes: &[String],
        need_dormant: bool,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        let mode = if need_dormant {
            LoweringMode::Full
        } else {
            self.default_lowering_mode
        };
        if nodes.is_empty() {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            let all_names = self.device_names();
            return self.build_scoped_ctx(&all_names, mode);
        }
        self.stats.tier0_queries.fetch_add(1, Ordering::Relaxed);
        let present = self.filter_existing_nodes(nodes);
        self.build_scoped_ctx(&present, mode)
    }

    fn prepare_neighborhood_keyed(
        &self,
        nodes: &[String],
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        if nodes.is_empty() {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            return self.materialize_ctx();
        }
        self.stats.tier1_queries.fetch_add(1, Ordering::Relaxed);
        self.ensure_aux_files_loaded()?;
        let skel = self.ensure_skeleton();

        let targets = self.filter_existing_nodes(nodes);
        let neighbors = skel.expand_neighborhood_uncapped(&targets, 1);
        let present = self.filter_existing_nodes(&neighbors);
        self.build_scoped_ctx(&present, self.default_lowering_mode)
    }

    fn expand_cone_shared(
        &self,
        src_seeds: &[String],
        dst_seeds: &[String],
        target_ips: &[IpAddr],
        target_prefixes: &[IpPrefix],
    ) -> Result<Vec<String>, QuestionError> {
        self.ensure_aux_files_loaded()?;
        let skel = self.ensure_skeleton();
        let mut combined_dst: Vec<String> = dst_seeds.to_vec();
        for &pfx in target_prefixes {
            combined_dst.extend(skel.resolve_prefix_devices(pfx));
        }
        let cone = skel.expand_transit_cone(src_seeds, &combined_dst, target_ips);
        Ok(self.filter_existing_nodes(&cone))
    }

    fn prepare_flow_cone_keyed(
        &self,
        src_seeds: &[String],
        dst_seeds: &[String],
        target_ips: &[IpAddr],
        target_prefixes: &[IpPrefix],
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        self.stats.tier2_queries.fetch_add(1, Ordering::Relaxed);
        let cone = self.expand_cone_shared(src_seeds, dst_seeds, target_ips, target_prefixes)?;
        if cone.is_empty() {
            return self.materialize_ctx();
        }
        self.build_scoped_ctx(&cone, self.default_lowering_mode)
    }

    fn filter_existing_nodes(&self, nodes: &[String]) -> Vec<String> {
        let st = self.read_state();
        nodes
            .iter()
            .filter(|n| st.contains_device(n.as_str()))
            .cloned()
            .collect()
    }

    fn hydrate_device_arc(
        &self,
        name: &str,
        required_mode: LoweringMode,
    ) -> Result<Arc<NeutralDeviceConfig>, QuestionError> {
        let (source, full_hash, prev_mode) = {
            let st = self.read_state();
            let src = st.get_source(name).cloned().ok_or_else(|| {
                QuestionError::InvalidParameter(format!("unknown device: {name}"))
            })?;
            let hash = st
                .get_hash(name)
                .unwrap_or_else(|| compute_source_hash(&src));
            let mode = st.hydrated_modes.get(name).copied();
            (src, hash, mode)
        };

        // A Full-mode cached entry satisfies both ActiveOnly and Full requests.
        let full_key = DeviceCacheKey::new(name, full_hash);
        if let Some(hit) = self.cache.get(&full_key) {
            if prev_mode != Some(LoweringMode::Full) {
                self.write_state()
                    .hydrated_modes
                    .insert(name.to_string(), LoweringMode::Full);
            }
            return Ok(hit);
        }

        let target_key = if required_mode == LoweringMode::Full {
            full_key
        } else {
            let active_key = DeviceCacheKey::new(name, active_only_hash(full_hash));
            if let Some(hit) = self.cache.get(&active_key) {
                if prev_mode.is_none() {
                    self.write_state()
                        .hydrated_modes
                        .insert(name.to_string(), LoweringMode::ActiveOnly);
                }
                return Ok(hit);
            }
            active_key
        };

        let opts = LoweringOptions {
            mode: required_mode,
            retain_provenance: false,
            retain_residual: true,
        };
        let canon_root = self.canon_root.as_deref();
        let loaded_fresh = AtomicBool::new(false);

        let dev = self
            .singleflight
            .get_or_load(&self.cache, target_key, false, || {
                let hydrated = hydrate_device_source_arc(&source, canon_root, opts)
                    .map_err(|err| err.to_string())?;
                loaded_fresh.store(true, Ordering::Relaxed);
                Ok(hydrated)
            })
            .map_err(QuestionError::InvalidParameter)?;

        if loaded_fresh.load(Ordering::Relaxed) {
            self.stats.blobs_read.fetch_add(1, Ordering::Relaxed);
            if required_mode == LoweringMode::Full && prev_mode == Some(LoweringMode::ActiveOnly) {
                self.stats.full_rehydrations.fetch_add(1, Ordering::Relaxed);
            }
            self.write_state()
                .hydrated_modes
                .insert(name.to_string(), required_mode);
        }

        Ok(dev)
    }

    fn build_scoped_ctx(
        &self,
        names: &[String],
        required_mode: LoweringMode,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        let mut hydrated = Vec::with_capacity(names.len());
        let mut key_parts: Vec<(String, [u8; 32])> = Vec::with_capacity(names.len() + 1);

        for name in names {
            let dev = self.hydrate_device_arc(name, required_mode)?;
            let base_hash = self.read_state().get_hash(name).unwrap_or([0u8; 32]);
            let eff_hash = if required_mode == LoweringMode::Full {
                base_hash
            } else {
                active_only_hash(base_hash)
            };
            key_parts.push((name.clone(), eff_hash));
            hydrated.push((name.clone(), dev));
        }

        let (aux_version, layer1, facts) = {
            let st = self.read_state();
            (st.aux_version, st.layer1_topology.clone(), st.facts.clone())
        };
        if aux_version > 0 || layer1.is_some() || facts.is_some() {
            let aux_hash = blake3_hash(&aux_version.to_le_bytes());
            key_parts.push(("__aux_version__".to_string(), aux_hash));
        }

        let key_refs: Vec<(&str, [u8; 32])> =
            key_parts.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let cone_key = cone_cache_key(&key_refs);

        let ctx = self.scoped_contexts.get_or_insert_with(cone_key, || {
            let mut snap = NetworkSnapshot::new();
            let devices: Vec<(String, NeutralDeviceConfig)> = hydrated
                .into_iter()
                .map(|(n, arc_dev)| (n, arc_dev.as_ref().clone()))
                .collect();
            snap.insert_devices(devices);
            if let Some(l1) = layer1 {
                snap = snap.with_layer1(l1);
            }
            if let Some(f) = facts {
                snap.apply_fact_bundle(&f);
            }
            Arc::new(ScopedExecutionContext::new(Arc::new(snap)))
        });

        Ok((cone_key, ctx))
    }

    fn dataplane_for_ctx(
        &self,
        cone_key: [u8; 32],
        ctx: &Arc<ScopedExecutionContext>,
    ) -> Arc<Dataplane> {
        let dp = Arc::clone(ctx.dataplane());
        let inserted = self
            .built_dataplane_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cone_key);
        if inserted {
            self.stats.dataplane_builds.fetch_add(1, Ordering::Relaxed);
        }
        dp
    }

    fn ensure_aux_files_loaded(&self) -> Result<(), QuestionError> {
        let (need_l1, need_facts) = {
            let st = self.read_state();
            (
                st.layer1_topology.is_none() && self.layer1_path.is_some(),
                st.facts.is_none() && self.facts_path.is_some(),
            )
        };
        if !need_l1 && !need_facts {
            return Ok(());
        }
        let loaded_l1: Option<Layer1Topology> = if need_l1 {
            load_json_file(self.layer1_path.as_ref())?
        } else {
            None
        };
        let loaded_facts: Option<OperationalFactBundle> = if need_facts {
            load_json_file(self.facts_path.as_ref())?
        } else {
            None
        };
        let mut st = self.write_state();
        let mut changed = false;
        if let Some(l1) = loaded_l1
            && st.layer1_topology.is_none()
        {
            st.layer1_topology = Some(l1);
            st.skeleton = None;
            changed = true;
        }
        if let Some(f) = loaded_facts
            && st.facts.is_none()
        {
            st.facts = Some(f);
            changed = true;
        }
        if changed {
            st.aux_version = st.aux_version.saturating_add(1);
            drop(st);
            self.clear_scoped_contexts();
        }
        Ok(())
    }

    fn ensure_skeleton(&self) -> Arc<FleetRoutingSkeleton> {
        if let Some(existing) = self.read_state().skeleton.as_ref().map(Arc::clone) {
            return existing;
        }

        let (merged_sources, layer1) = {
            let st = self.read_state();
            (st.merged_sources_map(), st.layer1_topology.clone())
        };
        let prelowered: BTreeMap<String, NeutralConfig> = BTreeMap::new();
        let built = Arc::new(FleetRoutingSkeleton::build(
            &merged_sources,
            &prelowered,
            &[],
            layer1.as_ref(),
        ));
        let scanned_count = merged_sources.len();

        let mut st = self.write_state();
        if let Some(existing) = st.skeleton.as_ref() {
            return Arc::clone(existing);
        }
        st.skeleton = Some(Arc::clone(&built));
        self.stats
            .ip_index_scans
            .fetch_add(scanned_count, Ordering::Relaxed);
        built
    }
}

fn derive_fork_skeleton(
    base_skeleton: Option<&Arc<FleetRoutingSkeleton>>,
    updated_device_skels: &[(String, DeviceRoutingSkeleton)],
    base_sources: &BTreeMap<String, LazyDeviceSource>,
    override_sources: &BTreeMap<String, LazyDeviceSource>,
    layer1: Option<&Layer1Topology>,
) -> Option<Arc<FleetRoutingSkeleton>> {
    let base_skel = base_skeleton?;
    if updated_device_skels.is_empty() {
        return Some(Arc::clone(base_skel));
    }

    let any_changed = updated_device_skels
        .iter()
        .any(|(name, new_skel)| base_skel.devices.get(name) != Some(new_skel));
    if !any_changed {
        return Some(Arc::clone(base_skel));
    }

    let mut devices = base_skel.devices.clone();
    for (name, new_skel) in updated_device_skels {
        devices.insert(name.clone(), new_skel.clone());
    }
    let mut sites = BTreeMap::new();
    for (name, src) in base_sources {
        sites.insert(name.clone(), src.site.clone());
    }
    for (name, src) in override_sources {
        sites.insert(name.clone(), src.site.clone());
    }
    Some(Arc::new(FleetRoutingSkeleton::assemble(
        devices, &sites, layer1,
    )))
}

fn compute_source_hash(source: &LazyDeviceSource) -> [u8; 32] {
    match &source.kind {
        DetectedSourceKind::InlineCli { text, .. } => blake3_hash(text.as_bytes()),
        DetectedSourceKind::PreLowered(_) => {
            let id = NEXT_PRELOWERED_HASH_ID.fetch_add(1, Ordering::Relaxed);
            let mut h = Blake3Hasher::new();
            h.update(b"prelowered:");
            h.update(source.device_name.as_bytes());
            h.update(&id.to_le_bytes());
            h.finalize()
        }
        DetectedSourceKind::CoreCli(_)
        | DetectedSourceKind::StandaloneCli(_)
        | DetectedSourceKind::StructuredJson => {
            let mut h = Blake3Hasher::new();
            h.update(b"file:");
            h.update(source.rel_path.as_bytes());
            h.update(&source.byte_len.to_le_bytes());
            h.update(&source.mtime_secs.to_le_bytes());
            h.update(&source.mtime_nanos.to_le_bytes());
            h.finalize()
        }
    }
}

fn active_only_hash(full_hash: [u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&full_hash);
    buf[32] = 1;
    blake3_hash(&buf)
}

fn sniff_explicit_file(path: &Path) -> (DetectedSourceKind, u64, u64, u32) {
    let (byte_len, mtime_secs, mtime_nanos) = fs::metadata(path).map_or((0, 0, 0), |meta| {
        let len = meta.len();
        let (secs, nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        (len, secs, nanos)
    });

    let mut sample_buf = vec![0u8; SNIFF_BYTES];
    let sample_text = fs::File::open(path)
        .and_then(|mut f| f.read(&mut sample_buf))
        .ok()
        .map_or_default(|n| String::from_utf8_lossy(&sample_buf[..n]).into_owned());

    let kind = classify_source_from_sniff(path, &sample_text)
        .unwrap_or(DetectedSourceKind::CoreCli(Platform::Generic));
    (kind, byte_len, mtime_secs, mtime_nanos)
}

fn read_lazy_file_text(
    source: &LazyDeviceSource,
    canon_root: Option<&Path>,
) -> Result<String, QuestionError> {
    let path = source.path.as_deref().ok_or_else(|| {
        QuestionError::InvalidParameter(format!(
            "file-backed device '{}' has no path",
            source.device_name
        ))
    })?;
    let res: Result<String, SandboxError> = if let Some(root) = canon_root {
        read_sandboxed_file_to_string(root, path, MAX_CONFIG_FILE_BYTES)
    } else {
        crate::sandbox::check_file_size_limit(path, MAX_CONFIG_FILE_BYTES)?;
        fs::read_to_string(path)
            .map_err(|err| SandboxError::Io(format!("failed to read {}: {err}", path.display())))
    };
    res.map_err(|err| QuestionError::InvalidParameter(err.to_string()))
}

fn load_json_file<T: serde::de::DeserializeOwned>(
    path: Option<&PathBuf>,
) -> Result<Option<T>, QuestionError> {
    let Some(p) = path else {
        return Ok(None);
    };
    let text = fs::read_to_string(p).map_err(|err| {
        QuestionError::InvalidParameter(format!("failed to read {}: {err}", p.display()))
    })?;
    let parsed = serde_json::from_str(&text).map_err(|err| {
        QuestionError::InvalidParameter(format!("failed to parse {}: {err}", p.display()))
    })?;
    Ok(Some(parsed))
}

fn header_constraint_seeds(headers: &HeaderConstraint) -> (Vec<IpAddr>, Vec<IpPrefix>) {
    let mut ips = Vec::new();
    let mut prefixes = Vec::new();
    for prefix in headers.src_prefixes.iter().chain(&headers.dst_prefixes) {
        match prefix {
            HsIpPrefix::V4(v4) => {
                ips.push(IpAddr::V4(v4.addr()));
                if let Ok(ir_v4) = Ipv4Prefix::new(v4.addr(), v4.prefix_len()) {
                    prefixes.push(IpPrefix::V4(ir_v4));
                }
            }
            HsIpPrefix::V6(v6) => {
                ips.push(IpAddr::V6(v6.addr()));
                if let Ok(ir_v6) = Ipv6Prefix::new(v6.addr(), v6.prefix_len()) {
                    prefixes.push(IpPrefix::V6(ir_v6));
                }
            }
        }
    }
    (ips, prefixes)
}

const fn start_location_node(start: &StartLocation) -> &str {
    match start {
        StartLocation::NodeVrf { node, .. } | StartLocation::Interface { node, .. } => {
            node.as_str()
        }
    }
}

fn expand_route_protocols(raw: &str, out: &mut Vec<RouteProtocol>) -> Result<(), QuestionError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "connected" => out.push(RouteProtocol::Connected),
        "static" => out.push(RouteProtocol::Static),
        "ospf" => out.extend([
            RouteProtocol::Ospf,
            RouteProtocol::OspfInterArea,
            RouteProtocol::OspfE1,
            RouteProtocol::OspfE2,
        ]),
        "isis" | "is-is" => out.extend([RouteProtocol::IsisL1, RouteProtocol::IsisL2]),
        "eigrp" => out.extend([RouteProtocol::EigrpInternal, RouteProtocol::EigrpExternal]),
        "rip" => out.push(RouteProtocol::Rip),
        "bgp" => out.extend([RouteProtocol::Ebgp, RouteProtocol::Ibgp]),
        "ebgp" => out.push(RouteProtocol::Ebgp),
        "ibgp" => out.push(RouteProtocol::Ibgp),
        "evpn" | "evpn_type5" => out.push(RouteProtocol::EvpnType5),
        other => {
            return Err(QuestionError::InvalidParameter(format!(
                "unknown route protocol '{other}'"
            )));
        }
    }
    Ok(())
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

/// Fast platform heuristic delegating to the unified detector in `hier_config_codecs`.
#[must_use]
pub fn detect_platform_from_text(text: &str) -> Platform {
    hier_config_codecs::detect_platform_from_text(text)
}

fn collect_audit_seeds(
    suite: &NetworkAuditSuite,
    initial_nodes: &[String],
    include_regression_flows: bool,
) -> (Vec<String>, Vec<IpAddr>, Vec<IpPrefix>, bool) {
    let mut seed_nodes: Vec<String> = initial_nodes.to_vec();
    let mut seed_ips: Vec<IpAddr> = Vec::new();
    let mut seed_prefixes: Vec<IpPrefix> = Vec::new();
    let mut needs_fleet = false;

    let push_endpoint = |ep: &EndpointSelector,
                         nodes: &mut Vec<String>,
                         ips: &mut Vec<IpAddr>,
                         prefixes: &mut Vec<IpPrefix>| match ep {
        EndpointSelector::Device(n)
        | EndpointSelector::DeviceVrf(n, _)
        | EndpointSelector::Interface(n, _) => nodes.push(n.clone()),
        EndpointSelector::Network(pfx @ IpPrefix::V4(v4)) => {
            ips.push(IpAddr::V4(v4.network()));
            prefixes.push(*pfx);
        }
        EndpointSelector::Network(pfx @ IpPrefix::V6(v6)) => {
            ips.push(IpAddr::V6(v6.network()));
            prefixes.push(*pfx);
        }
    };

    for assertion in suite.assertion_refs() {
        match assertion {
            NetworkAssertion::BgpAdjacency {
                device_a, device_b, ..
            }
            | NetworkAssertion::OspfAdjacency {
                device_a, device_b, ..
            }
            | NetworkAssertion::IsisAdjacency {
                device_a, device_b, ..
            }
            | NetworkAssertion::L3Adjacency { device_a, device_b }
            | NetworkAssertion::NoProtocolAdjacency {
                device_a, device_b, ..
            } => {
                seed_nodes.push(device_a.clone());
                seed_nodes.push(device_b.clone());
            }
            NetworkAssertion::NetworkCanReach { src, dst, .. }
            | NetworkAssertion::NetworkCannotReach { src, dst, .. }
            | NetworkAssertion::MultipathConsistency { src, dst, .. } => {
                push_endpoint(src, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
                push_endpoint(dst, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
            }
            NetworkAssertion::NoConnectivityRegression { protected_flows }
                if include_regression_flows =>
            {
                for (src, dst, _) in protected_flows {
                    push_endpoint(src, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
                    push_endpoint(dst, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
                }
            }
            _ => {
                needs_fleet = true;
            }
        }
    }

    (seed_nodes, seed_ips, seed_prefixes, needs_fleet)
}

type SidecarHydrationTuple = (
    BTreeMap<String, LazyDeviceSource>,
    BTreeMap<String, [u8; 32]>,
    FleetRoutingSkeleton,
    Option<[u8; 20]>,
    usize,
);

fn is_sidecar_or_metadata_rel_path(rel: &str) -> bool {
    let fname = Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(rel);
    matches!(
        fname,
        ".hier_index"
            | "inventory.json"
            | "layer1_topology.json"
            | "facts.json"
            | "topology.json"
            | "isp_configuration.json"
    ) || fname.starts_with(".hier_index.tmp.")
        || fname.starts_with('.')
}

fn scan_single_source_skeleton(src: &LazyDeviceSource) -> DeviceRoutingSkeleton {
    match &src.kind {
        DetectedSourceKind::InlineCli { text, .. } => scan_config_text_skeleton(text),
        DetectedSourceKind::PreLowered(dev) => skeleton_from_neutral(&dev.neutral),
        DetectedSourceKind::CoreCli(_)
        | DetectedSourceKind::StandaloneCli(_)
        | DetectedSourceKind::StructuredJson => {
            if let Some(p) = src.path.as_deref()
                && let Ok(text) = fs::read_to_string(p)
            {
                return scan_config_text_skeleton(&text);
            }
            DeviceRoutingSkeleton::default()
        }
    }
}

/// Attempts to hydrate the full device catalog and [`FleetRoutingSkeleton`]
/// directly from a validated [`HierIndexSidecar`] with zero config file reads
/// when clean, or `O(k)` reads when only `k` files changed.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn try_hydrate_catalog_from_sidecar(
    canon_root: &Path,
    sidecar: &HierIndexSidecar,
    inventory: Option<&InventorySpec>,
) -> Option<SidecarHydrationTuple> {
    let mut sources = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut skel_devices = BTreeMap::new();
    let mut sites = BTreeMap::new();
    let mut rel_to_name = BTreeMap::new();

    for rec in &sidecar.devices {
        let src = rec.to_lazy_source(canon_root);
        rel_to_name.insert(rec.rel_path.clone(), rec.device_name.clone());
        sites.insert(rec.device_name.clone(), rec.site.clone());
        skel_devices.insert(rec.device_name.clone(), rec.skeleton.clone());
        hashes.insert(rec.device_name.clone(), rec.raw_blake3);
        sources.insert(rec.device_name.clone(), src);
    }

    // 1. Git fast path: if HEAD matches and working tree is clean, zero stat() or open() calls!
    if sidecar.git_head_oid != [0_u8; 20]
        && let Some(delta) = git_changed_paths_since(canon_root, sidecar.git_head_oid)
    {
        if delta.clean_unchanged {
            let fleet = FleetRoutingSkeleton::assemble(skel_devices, &sites, None);
            return Some((sources, hashes, fleet, Some(delta.head_oid), 0));
        }

        let mut delta_count = 0_usize;
        for rel in &delta.changed_rel_paths {
            if is_sidecar_or_metadata_rel_path(rel) {
                continue;
            }
            if crate::sandbox::validate_relative_path(Path::new(rel)).is_err() {
                continue;
            }
            let abs = canon_root.join(rel);
            if !abs.is_file() {
                if let Some(old_name) = rel_to_name.get(rel) {
                    sources.remove(old_name);
                    hashes.remove(old_name);
                    skel_devices.remove(old_name);
                    sites.remove(old_name);
                    delta_count += 1;
                }
                continue;
            }
            let raw_hash = blake3_file(&abs).ok()?;
            let (kind, byte_len, mtime_secs, mtime_nanos) = sniff_explicit_file(&abs);
            if let Some(old_name) = rel_to_name.get(rel) {
                if hashes.get(old_name) == Some(&raw_hash) {
                    if let Some(existing) = sources.get_mut(old_name) {
                        existing.byte_len = byte_len;
                        existing.mtime_secs = mtime_secs;
                        existing.mtime_nanos = mtime_nanos;
                    }
                    continue;
                }
                let mut updated = sources.get(old_name)?.clone();
                if !updated.inventory_pinned {
                    updated.kind = kind;
                }
                updated.path = Some(abs);
                updated.byte_len = byte_len;
                updated.mtime_secs = mtime_secs;
                updated.mtime_nanos = mtime_nanos;
                skel_devices.insert(old_name.clone(), scan_single_source_skeleton(&updated));
                sources.insert(old_name.clone(), updated);
                hashes.insert(old_name.clone(), raw_hash);
            } else {
                let stem = abs.file_stem().and_then(|s| s.to_str())?;
                let dev_name = if sources.contains_key(stem) {
                    rel.replace('/', "_")
                } else {
                    stem.to_string()
                };
                let (resolved_kind, site, role, pinned) =
                    if let Some(m) = inventory.and_then(|i| i.resolve(&dev_name)) {
                        (
                            DetectedSourceKind::CoreCli(m.platform),
                            m.site.unwrap_or_else(|| "default".to_string()),
                            m.role.unwrap_or_else(|| "unknown".to_string()),
                            true,
                        )
                    } else {
                        (kind, "default".to_string(), "unknown".to_string(), false)
                    };
                let new_src = LazyDeviceSource {
                    device_name: dev_name.clone(),
                    rel_path: rel.clone(),
                    path: Some(abs),
                    kind: resolved_kind,
                    site: site.clone(),
                    role,
                    inventory_pinned: pinned,
                    byte_len,
                    mtime_secs,
                    mtime_nanos,
                };
                skel_devices.insert(dev_name.clone(), scan_single_source_skeleton(&new_src));
                sites.insert(dev_name.clone(), site);
                sources.insert(dev_name.clone(), new_src);
                hashes.insert(dev_name, raw_hash);
            }
            delta_count += 1;
        }
        let fleet = FleetRoutingSkeleton::assemble(skel_devices, &sites, None);
        return Some((sources, hashes, fleet, Some(delta.head_oid), delta_count));
    }

    // 2. Non-Git metadata-only stat() validation (zero config file open()/read() when unchanged).
    let mut all_match = true;
    for rec in &sidecar.devices {
        let abs = canon_root.join(&rec.rel_path);
        let Ok(meta) = fs::metadata(&abs) else {
            all_match = false;
            break;
        };
        let (secs, nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        if meta.len() != rec.byte_len || secs != rec.mtime_secs || nanos != rec.mtime_nanos {
            all_match = false;
            break;
        }
    }
    if all_match {
        let head = git_head_oid(canon_root);
        let fleet = FleetRoutingSkeleton::assemble(skel_devices, &sites, None);
        return Some((sources, hashes, fleet, head, 0));
    }

    None
}

#[cfg(test)]
mod sidecar_and_git_tests {
    use super::*;
    use std::process::Command;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let dir = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn warm_sidecar_load_sets_flag_and_corrupt_sidecar_records_warning() {
        let tmp = TempDirGuard::new("hier_lazy_sidecar");
        for i in 0..5 {
            fs::write(
                tmp.path().join(format!("r{i}.cfg")),
                format!("hostname r{i}\ninterface Ethernet1\n ip address 10.0.{i}.1/30\n"),
            )
            .expect("write cfg");
        }

        // Default ReadOnly never writes .hier_index into the repo.
        let ro = LazySnapshot::from_dir(tmp.path()).expect("open ro");
        assert!(!tmp.path().join(DEFAULT_INDEX_FILENAME).exists());
        assert!(!ro.stats().index_loaded_from_sidecar);

        // Explicit write_index_sidecar creates .hier_index atomically.
        let idx_path = tmp.path().join(DEFAULT_INDEX_FILENAME);
        ro.write_index_sidecar(&idx_path).expect("write sidecar");
        assert!(idx_path.is_file());

        // Warm load reads directly from .hier_index with zero skeleton scans!
        let warm = LazySnapshot::from_dir(tmp.path()).expect("open warm");
        assert!(warm.stats().index_loaded_from_sidecar);
        assert_eq!(warm.stats().ip_index_scans, 0);
        assert_eq!(warm.device_names().len(), 5);
        assert!(warm.index_warnings().is_empty());

        // Corrupt the sidecar -> records structured IndexWarning and auto-recovers cleanly.
        fs::write(&idx_path, b"HCIDX001truncated_corrupt_payload").expect("corrupt");
        let recovered = LazySnapshot::from_dir(tmp.path()).expect("recover");
        assert!(!recovered.stats().index_loaded_from_sidecar);
        assert_eq!(recovered.device_names().len(), 5);
        assert_eq!(recovered.index_warnings().len(), 1);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn git_diff_tree_incremental_reload_evicts_only_changed_devices() {
        let tmp = TempDirGuard::new("hier_lazy_git_reload");
        if !run_git(tmp.path(), &["init"]) {
            return; // git unavailable in environment
        }
        let _ = run_git(tmp.path(), &["config", "user.email", "test@example.com"]);
        let _ = run_git(tmp.path(), &["config", "user.name", "Test"]);

        for i in 0..6 {
            fs::write(
                tmp.path().join(format!("r{i}.cfg")),
                format!("hostname r{i}\ninterface Ethernet1\n ip address 10.1.{i}.1/30\n"),
            )
            .expect("write cfg");
        }
        assert!(run_git(tmp.path(), &["add", "."]));
        assert!(run_git(tmp.path(), &["commit", "-m", "initial"]));

        // Open in ReadOnly mode (never writes into repo).
        let snap = LazySnapshot::from_dir(tmp.path()).expect("open git repo");
        for i in 0..6 {
            let _ = snap
                .hydrate_single_device(&format!("r{i}"))
                .expect("hydrate");
        }
        assert_eq!(snap.stats().hydrated_devices, 6);

        // Clean reload does zero work and evicts nothing.
        let clean = snap.reload().expect("clean reload");
        assert_eq!(clean.modified, 0);
        assert_eq!(clean.unchanged, 6);
        for i in 0..6 {
            assert!(snap.is_hydrated(&format!("r{i}")));
        }

        // Modify 2 files (1 committed, 1 uncommitted) and reload.
        fs::write(
            tmp.path().join("r1.cfg"),
            "hostname r1\ninterface Ethernet1\n ip address 10.1.1.1/30\n description committed-edit\n",
        )
        .expect("edit r1");
        assert!(run_git(tmp.path(), &["add", "r1.cfg"]));
        assert!(run_git(tmp.path(), &["commit", "-m", "edit r1"]));

        fs::write(
            tmp.path().join("r4.cfg"),
            "hostname r4\ninterface Ethernet1\n ip address 10.1.4.1/30\n description dirty-edit\n",
        )
        .expect("edit r4");

        let delta = snap.reload().expect("delta reload");
        assert_eq!(delta.modified, 2);
        assert_eq!(delta.added, 0);
        assert_eq!(delta.removed, 0);
        assert_eq!(delta.unchanged, 4);

        // Only r1 and r4 were evicted; the other 4 remain hydrated!
        assert!(!snap.is_hydrated("r1"));
        assert!(!snap.is_hydrated("r4"));
        for unchanged in ["r0", "r2", "r3", "r5"] {
            assert!(
                snap.is_hydrated(unchanged),
                "{unchanged} should stay cached"
            );
        }
        // ReadOnly never wrote .hier_index into the repo!
        assert!(!tmp.path().join(DEFAULT_INDEX_FILENAME).exists());
    }
}
