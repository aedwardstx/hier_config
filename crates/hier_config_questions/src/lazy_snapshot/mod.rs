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

mod internals;
mod lifecycle;
mod queries;

pub use internals::detect_platform_from_text;
#[allow(clippy::wildcard_imports)]
use internals::*;
