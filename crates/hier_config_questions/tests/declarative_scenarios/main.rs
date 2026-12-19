//! Native JSON declarative test-scenario runner (v2) for `hier_config`.
//!
//! Recursively auto-discovers and executes every `*.json` scenario under
//! `testdata/scenarios/` (including `native/` and `batfish_imported/`, while
//! skipping `manifest.json` and `*.override.json` files) in deterministic
//! sorted order with zero external Batfish dependency.
//!
//! Schema v2 scenarios additionally support `perturbations` (single-condition
//! MC/DC flips), `layer1_edges`, `cloud`, `external_bgp_announcements`,
//! `operational_facts`, and the automatic **5x Invariant Multiplier**:
//! 1. Strict `NeutralConfig`-only identical CLI emission (empty residual +
//!    zero `WorkflowRemediation` diff)
//! 2. Explicit domain assertions (`checks`)
//! 3. Concrete <-> Symbolic witness replay (`BDD == Trace`)
//! 4. Fast-path <-> Reference-path equivalence (`ActiveOnly` + `from_snapshot_lazy`
//!    + test-mode parallel threshold `2`)
//! 5. Incremental `fork_with_snapshot()` <-> cold `Dataplane::from_snapshot()` equivalence

#![forbid(unsafe_code)]
#![allow(unused_imports)]

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Default)]
struct ScenarioProfiler {
    phases: BTreeMap<&'static str, Duration>,
    questions: BTreeMap<String, (usize, Duration)>,
    scenarios: Vec<(String, Duration)>,
}

fn profiler() -> Option<&'static Mutex<ScenarioProfiler>> {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    static PROF: OnceLock<Mutex<ScenarioProfiler>> = OnceLock::new();
    if *ENABLED.get_or_init(|| std::env::var_os("SCENARIO_PROFILE").is_some()) {
        Some(PROF.get_or_init(|| Mutex::new(ScenarioProfiler::default())))
    } else {
        None
    }
}

fn prof_phase(name: &'static str, dur: Duration) {
    if let Some(p) = profiler() {
        *p.lock().expect("prof").phases.entry(name).or_default() += dur;
    }
}

fn prof_question(q: &str, dur: Duration) {
    if let Some(p) = profiler() {
        let mut g = p.lock().expect("prof");
        let e = g.questions.entry(q.to_string()).or_default();
        e.0 += 1;
        e.1 += dur;
    }
}

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    OpenConfigError, codec_for_platform, detect_platform_override, emit_a10_slb, emit_f5_bigip_lb,
    emit_haproxy_lb, emit_linux_network_config, emit_openconfig_json, emit_palo_alto_set,
    flatten_fortimanager_all, flatten_panorama_all, lower_tree, lower_tree_model_only,
    lower_tree_model_only_ref, lower_tree_model_only_ref_with_opts, lower_tree_with_opts,
    parse_a10_slb, parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb,
    parse_f5_tmsh_config, parse_fastpath_config, parse_fortimanager_adom_json,
    parse_frr_cumulus_sonic_config, parse_haproxy_lb, parse_linux_network_config, parse_mrv_config,
    parse_nokia_sros_config, parse_openconfig_json, parse_openconfig_json_into,
    parse_palo_alto_config, parse_panorama_export_json, preprocess_config_text,
    redact_line_for_platform, render_tree,
};
use hier_config_core::{
    Arena, Children, ConstructorError, Driver, DriverRules, FormatError, FullTextSubRule,
    IdempotentCommandsAvoidRule, IdempotentCommandsRule, InterfaceDot1qMode, InterfaceDuplex,
    Ipv4Interface, MatchRule, NacHostMode, NegationDefaultWhenRule, NegationDefaultWithRule,
    NegationRule, NegationStrategy, Node, Platform, ReferenceLocation, SectionalExitingRule,
    SectionalOverwriteNoNegateRule, SectionalOverwriteRule, StructuredFormat, TagRule, TextMatch,
    TextStyle, Tree, TreeError, UnusedObjectRule, WorkflowError, WorkflowRemediation,
    config_from_text, config_preprocessor, config_view, convert_to_set_commands, core_version,
    detect_structured_format, from_dump, from_json, from_json_value, from_xml, load_fast,
    load_fast_with_callbacks, load_from_str, parse_fast, parse_fast_with_callbacks,
    platforms::functions::expand_range, regex_cache, reject_structured_format, remediation,
    to_gnmi_json, to_json, to_netconf_xml, to_xml, view::helpers as view_helpers,
};
use hier_config_dataplane::{
    BddArena, BgpPathAttrs, BgpRoute, BgpRouteConstraints, BmpFeedIngestor, BmpOracleDiff,
    BmpStoreConfig, BmpStoreError, Dataplane, FddArena, FddField, Flow, FlowDisposition,
    HybridBitSet, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, L7FlowContext,
    PackedVpnTable, PortRange as HsPortRange, RouteArena, RouteDistinguisher, RouteProtocol,
    RouteTarget, SlaEvaluator, StartLocation, SymbolicReachabilityEngine, TcpFlags, TcpFlagsMatch,
    TracerouteEngine, compile_acl_to_bdds, compile_acl_to_bdds_with_config,
    compile_ipv6_acl_to_bdds, filter_line_reachability_with_config,
    ipv6_filter_line_reachability_with_config, pack_community, set_test_parallel_threshold,
    test_filter_with_config, test_ipv6_filter_with_config, test_soa_filter, unpack_community,
};
use hier_config_ir::{
    AclAction, AclStore, BgpOrigin, CatalogMap, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix,
    IsisLevel, LinkSlaMetrics, LowerError, LoweringMode, LoweringOptions, NeutralConfig,
    NeutralDeviceConfig, PortRange, REDACTION_PLACEHOLDER, RenderError, RenderMode,
    RoutePolicyAction, RoutePolicyContext, SdWanOverlayConfig, SecretValue, SharedStrSet,
    StructureKind, TransparentBridgeChain, format_as_path, format_ospf_area_dotted, is_private_as,
    matches_as_path_regex, parse_ospf_area, redact_lineage, redact_secret_line,
    serialize_with_secrets,
};
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AdjacencyProtocol,
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, Assertion,
    AssertionResult, BgpEdgesQuestion, BgpPeerConfigurationQuestion,
    BgpProcessConfigurationQuestion, BgpRibQuestion, BgpSessionCompatibilityQuestion,
    BgpSessionStatusQuestion, BidirectionalReachabilityQuestion, BidirectionalTracerouteQuestion,
    CompareFiltersQuestion, ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, DifferentialReachabilityQuestion, DifferentialRoutesQuestion, EdgeType,
    EdgesQuestion, EigrpEdgesQuestion, EndpointSelector, EpistemicVerdict,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, F5BigipVipConfigurationQuestion,
    FileParseStatusQuestion, FilterLineReachabilityQuestion, FilterTableQuestion,
    FindMatchingFilterLinesQuestion, FleetUnknownsSummaryQuestion, HeaderConstraint,
    InitIssuesQuestion, InterfaceMtuQuestion, InterfacePropertiesQuestion, IpOwnersQuestion,
    IpsecEdgesQuestion, IpsecSessionStatusQuestion, IsisEdgesQuestion,
    IsisSessionCompatibilityQuestion, Layer3EdgesQuestion, LinuxTcQosQuestion,
    LoopbackMultipathConsistencyQuestion, LpmRoutesQuestion, MlagPropertiesQuestion, MtuComparator,
    MultipathConsistencyQuestion, NamedStructuresQuestion, NatRulesQuestion, NetworkAssertion,
    NetworkAuditSuite, NfvChainsQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion,
    OspfEdgesQuestion, OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, OutliersQuestion, ParseWarningQuestion, PrefixTracerQuestion,
    QuestionError, ReachabilityQuestion, ReferencedStructuresQuestion, ResidualCategory,
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutePolicyDirection, RoutesQuestion, SdWanPathsQuestion,
    SearchFiltersQuestion, SearchRoutePoliciesQuestion, SnmpCommunityClientsQuestion,
    StpTopologyQuestion, SubnetMultipathConsistencyQuestion, SwitchedVlanPropertiesQuestion,
    TableFilterOp, TablePredicate, TestFiltersQuestion, TestRoutePoliciesQuestion,
    TracerouteQuestion, TransferBddValidationQuestion, UndefinedReferencesQuestion,
    UniqueIpAssignmentsQuestion, UnknownsLedger, UnknownsLedgerQuestion, UnusedStructuresQuestion,
    UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
    ViModelQuestion, VirtualServersQuestion, VrrpHsrpPropertiesQuestion, VrrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion, ZonePoliciesQuestion,
    assert_all_flows_accepted, assert_no_flows_accepted, assert_no_shadowed_filter_lines,
    assert_qos_class, assert_stateful_bidirectional_reachability, assert_stp_port_state,
    assert_stp_root_bridge, assert_traffic_traverses_nfv, assert_vip_reaches_backends,
    assert_zero_undefined_references, epistemic_verdict_for_devices, parse_specifier,
};
use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, OperationalFactBundle, SnapshotAclCache,
    SnapshotFileParseStatus, StpPortRole, apply_isp_configuration_json,
};
use serde::Deserialize;

mod boost3_hooks;

macro_rules! opt_set {
    ($q:ident, $val:expr, $setter:ident) => {
        if let Some(v) = $val {
            $q = $q.$setter(v);
        }
    };
}

macro_rules! opt_list {
    ($q:ident, $list:expr, $setter:ident) => {{
        let vals = $list;
        if !vals.is_empty() {
            $q = $q.$setter(vals);
        }
    }};
}

macro_rules! exec_nodes {
    ($q:expr, $nodes:expr, $target:expr) => {{
        let mut q = $q;
        opt_list!(q, $nodes, with_nodes);
        q.execute($target)
    }};
}

macro_rules! exec_nodes_list {
    ($q:expr, $nodes:expr, $list:expr, $setter:ident, $target:expr) => {{
        let mut q = $q;
        opt_list!(q, $nodes, with_nodes);
        opt_list!(q, $list, $setter);
        q.execute($target)
    }};
}

mod checks_routing;
mod checks_security;
mod schema;
mod snapshot;

use checks_routing::*;
use schema::*;
use snapshot::*;

struct ParallelThresholdState {
    active_users: usize,
}

static PARALLEL_THRESHOLD_LOCK: Mutex<ParallelThresholdState> =
    Mutex::new(ParallelThresholdState { active_users: 0 });

struct ParallelThresholdGuard;

impl ParallelThresholdGuard {
    fn set(threshold: usize) -> Self {
        let mut state = PARALLEL_THRESHOLD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active_users == 0 {
            set_test_parallel_threshold(threshold);
        }
        state.active_users += 1;
        Self
    }
}

impl Drop for ParallelThresholdGuard {
    fn drop(&mut self) {
        let mut state = PARALLEL_THRESHOLD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_users = state.active_users.saturating_sub(1);
        if state.active_users == 0 {
            set_test_parallel_threshold(0);
        }
    }
}

fn prof_scenario(name: &str, dur: Duration) {
    if let Some(p) = profiler() {
        p.lock()
            .expect("prof")
            .scenarios
            .push((name.to_string(), dur));
    }
}

fn build_dataplane_arc(snapshot: &Arc<NetworkSnapshot>, lazy_fibs: bool) -> Dataplane {
    let t_syn = Instant::now();
    let topology = Arc::new(snapshot.synthesize());
    prof_phase(
        if lazy_fibs {
            "2a_fast_synthesize"
        } else {
            "2a_ref_synthesize"
        },
        t_syn.elapsed(),
    );
    let t_dp = Instant::now();
    let dp = Dataplane::from_snapshot_arc_with_topology(Arc::clone(snapshot), topology, lazy_fibs);
    prof_phase(
        if lazy_fibs {
            "2b_fast_converge_fib"
        } else {
            "2b_ref_converge_fib"
        },
        t_dp.elapsed(),
    );
    dp
}

type FastPreparedState = (Arc<NetworkSnapshot>, Vec<NeutralDeviceConfig>, Dataplane);

struct PreparedScenario {
    scenario: DeclarativeScenario,
    base_devices: Vec<ResolvedDevice>,
    base_emit: bool,
    base_ref_snapshot: Arc<NetworkSnapshot>,
    base_ref_neutrals: Vec<NeutralDeviceConfig>,
    base_ref_trees: Vec<Option<(Platform, Tree)>>,
    base_fast_state: OnceLock<Option<FastPreparedState>>,
    has_fast_work: bool,
    force_lazy_fast_path: bool,
    active_device_mask: Vec<bool>,
    base_dp: Dataplane,
    priority: u64,
}

enum WorkItem {
    PrepareScenario {
        scen_idx: usize,
    },
    BaseFastPrepare {
        scen_idx: usize,
    },
    BaseRefVerify {
        scen_idx: usize,
    },
    BaseDeviceWorkflow {
        scen_idx: usize,
        dev_idx: usize,
    },
    BaseRefCheck {
        scen_idx: usize,
        check_idx: usize,
    },
    BaseRefChecksAll {
        scen_idx: usize,
    },
    BaseFastCheck {
        scen_idx: usize,
        check_idx: usize,
    },
    BaseFastChecksAll {
        scen_idx: usize,
    },
    PertWorkflow {
        scen_idx: usize,
        pert_idx: usize,
    },
    PertRefAndFork {
        scen_idx: usize,
        pert_idx: usize,
    },
    PertForkAndDiff {
        scen_idx: usize,
        pert_idx: usize,
        ref_snapshot: Arc<NetworkSnapshot>,
        ref_dataplane: Arc<Dataplane>,
    },
    PertFast {
        scen_idx: usize,
        pert_idx: usize,
    },
}

struct ScheduledWork {
    priority: u64,
    seq: usize,
    item: WorkItem,
}

impl PartialEq for ScheduledWork {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}

impl Eq for ScheduledWork {}

impl PartialOrd for ScheduledWork {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledWork {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct WorkQueueState {
    heap: BinaryHeap<ScheduledWork>,
    in_flight: usize,
    next_seq: usize,
    panicked: bool,
}

struct WorkQueue {
    state: Mutex<WorkQueueState>,
    cvar: Condvar,
}

impl WorkQueue {
    const fn new() -> Self {
        Self {
            state: Mutex::new(WorkQueueState {
                heap: BinaryHeap::new(),
                in_flight: 0,
                next_seq: 0,
                panicked: false,
            }),
            cvar: Condvar::new(),
        }
    }

    fn push_many(&self, items: impl IntoIterator<Item = (u64, WorkItem)>) {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pushed = false;
        for (priority, item) in items {
            let seq = g.next_seq;
            g.next_seq += 1;
            g.heap.push(ScheduledWork {
                priority,
                seq,
                item,
            });
            pushed = true;
        }
        if pushed {
            self.cvar.notify_all();
        }
    }

    fn pop(&self) -> Option<WorkItem> {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if g.panicked {
                return None;
            }
            if let Some(work) = g.heap.pop() {
                g.in_flight += 1;
                return Some(work.item);
            }
            if g.in_flight == 0 {
                return None;
            }
            g = self
                .cvar
                .wait(g)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn finish_one(&self, panicked: bool) {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.in_flight = g.in_flight.saturating_sub(1);
        if panicked {
            g.panicked = true;
            self.cvar.notify_all();
        } else if g.in_flight == 0 && g.heap.is_empty() {
            self.cvar.notify_all();
        }
    }
}

struct InFlightGuard<'a> {
    queue: &'a WorkQueue,
    active: bool,
}

impl<'a> InFlightGuard<'a> {
    const fn new(queue: &'a WorkQueue) -> Self {
        Self {
            queue,
            active: true,
        }
    }

    fn complete(mut self) {
        self.active = false;
        self.queue.finish_one(false);
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.queue.finish_one(true);
        }
    }
}

fn prepare_scenario(path: &Path) -> PreparedScenario {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let scenario: DeclarativeScenario = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
    assert_eq!(
        scenario.schema_version,
        1,
        "unsupported schema_version {} in {} (expected 1)",
        scenario.schema_version,
        path.display()
    );

    let base_devices = resolve_device_configs(path, &scenario);
    let base_emit = scenario.require_identical_emit_default();
    let collect_trees = true;

    let t_ref_snap = Instant::now();
    let (base_ref_snapshot, base_ref_neutrals, base_ref_trees) = build_snapshot_with_cache(
        &scenario.name,
        &scenario,
        &base_devices,
        &scenario.layer1_edges,
        LoweringMode::Full,
        base_emit,
        None,
        None,
        collect_trees,
    );
    prof_phase("1_ref_snapshot", t_ref_snap.elapsed());
    let base_ref_snapshot = Arc::new(base_ref_snapshot);

    let force_lazy_fast_path = is_parallel_threshold_path(path)
        || matches!(
            scenario.name.as_str(),
            "scale_columnar_and_fib_paths" | "clos_shared_fib_and_ipv6_routing"
        );
    let active_device_mask: Vec<bool> = base_ref_neutrals
        .iter()
        .map(|nd| {
            let active = nd
                .neutral
                .compute_active_structure_closure_with_ext(nd.vendor_ext.as_deref());
            hier_config_ir::StructureGraph::from_device(nd)
                .defined
                .iter()
                .any(|id| !active.contains(id))
        })
        .collect();
    let has_fast_work = active_device_mask.iter().any(|&d| d) || force_lazy_fast_path;

    let t_ref_dp = Instant::now();
    let base_dp = build_dataplane_arc(&base_ref_snapshot, false);
    prof_phase("2_ref_dataplane", t_ref_dp.elapsed());

    PreparedScenario {
        scenario,
        base_devices,
        base_emit,
        base_ref_snapshot,
        base_ref_neutrals,
        base_ref_trees,
        base_fast_state: OnceLock::new(),
        has_fast_work,
        force_lazy_fast_path,
        active_device_mask,
        base_dp,
        priority: scenario_lpt_priority(path),
    }
}

fn collect_modified_core_devices(ps: &PreparedScenario) -> BTreeSet<usize> {
    let mut modified_core_devs = BTreeSet::new();
    for pert in &ps.scenario.perturbations {
        for rep in pert.replace_cli.iter().chain(pert.replace_clis.iter()) {
            if let Some(dev_idx) = ps
                .base_devices
                .iter()
                .position(|d| d.name == rep.device && matches!(d.platform, DevicePlatform::Core(_)))
            {
                modified_core_devs.insert(dev_idx);
            }
        }
    }
    modified_core_devs
}

fn build_scenario_work_items(scen_idx: usize, ps: &PreparedScenario) -> Vec<(u64, WorkItem)> {
    let mut work: Vec<(u64, WorkItem)> = Vec::new();
    let base_prio = ps.priority;
    let is_heavy = base_prio >= 3_000_000 || ps.scenario.checks.len() >= 15;
    let boost = if is_heavy { 15_000_000 } else { 0 };

    work.push((boost + base_prio + 50, WorkItem::BaseRefVerify { scen_idx }));
    if ps.has_fast_work {
        work.push((
            boost + base_prio + 900,
            WorkItem::BaseFastPrepare { scen_idx },
        ));
    }
    if is_heavy {
        for (check_idx, check) in ps.scenario.checks.iter().enumerate() {
            let q = check.question.as_str();
            let bonus = if is_self_contained_check(q) {
                2_000
            } else if q == "reachability" {
                500
            } else {
                100
            };
            work.push((
                boost + base_prio + bonus,
                WorkItem::BaseRefCheck {
                    scen_idx,
                    check_idx,
                },
            ));
        }
    } else {
        work.push((
            boost + base_prio + 100,
            WorkItem::BaseRefChecksAll { scen_idx },
        ));
    }

    if !ps.scenario.perturbations.is_empty() {
        for dev_idx in collect_modified_core_devices(ps) {
            work.push((
                boost + base_prio + 30,
                WorkItem::BaseDeviceWorkflow { scen_idx, dev_idx },
            ));
        }
    }

    for pert_idx in 0..ps.scenario.perturbations.len() {
        work.push((
            boost + base_prio + 20,
            WorkItem::PertWorkflow { scen_idx, pert_idx },
        ));
        work.push((
            boost + base_prio + 300,
            WorkItem::PertFast { scen_idx, pert_idx },
        ));
        work.push((
            boost + base_prio + 600,
            WorkItem::PertRefAndFork { scen_idx, pert_idx },
        ));
    }

    work
}

#[derive(Clone, Copy)]
enum CheckRunKind {
    Ref { replay_witnesses: bool },
    Fast,
    Fork,
}

fn run_single_check_profiled(
    label: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
    kind: CheckRunKind,
) {
    let (replay_witnesses, skip_self_contained, phase_name, question_suffix) = match kind {
        CheckRunKind::Ref { replay_witnesses } => (replay_witnesses, false, "4_ref_checks", ""),
        CheckRunKind::Fast => (false, true, "7_fast_checks", "[fast]"),
        CheckRunKind::Fork => (false, true, "9_fork_checks", "[fork]"),
    };
    if skip_self_contained && is_self_contained_check(&check.question) {
        return;
    }
    let t_check = Instant::now();
    run_check(label, snapshot, dataplane, check, replay_witnesses);
    let d = t_check.elapsed();
    prof_phase(phase_name, d);
    if question_suffix.is_empty() {
        prof_question(&check.question, d);
    } else {
        prof_question(&format!("{}{question_suffix}", check.question), d);
    }
}

fn is_parallel_threshold_path(p: &Path) -> bool {
    matches!(
        p.file_stem().and_then(|s| s.to_str()),
        Some("clos_scale_fast_paths_mcdc")
    )
}

fn with_base_tree(
    ps: &PreparedScenario,
    dev_idx: usize,
    platform: Platform,
    label: &str,
    dev_name: &str,
    base_text: &str,
    f: impl FnOnce(&Tree),
) {
    if let Some(Some((p, tree))) = ps.base_ref_trees.get(dev_idx)
        && *p == platform
    {
        f(tree);
    } else {
        let owned = Tree::from_str(platform, base_text).unwrap_or_else(|err| {
            panic!("scenario '{label}': base Tree::from_str failed for '{dev_name}': {err}")
        });
        f(&owned);
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn execute_work_item(
    files: &[PathBuf],
    prepared_slots: &[OnceLock<PreparedScenario>],
    queue: &WorkQueue,
    item: WorkItem,
) {
    match item {
        WorkItem::PrepareScenario { scen_idx } => {
            let path = &files[scen_idx];
            let t_prep = Instant::now();
            let ps = prepare_scenario(path);
            prof_scenario(&ps.scenario.name, t_prep.elapsed());
            let items = build_scenario_work_items(scen_idx, &ps);
            assert!(
                prepared_slots[scen_idx].set(ps).is_ok(),
                "scenario {scen_idx} prepared twice"
            );
            queue.push_many(items);
        }
        WorkItem::BaseFastPrepare { scen_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            if !ps.has_fast_work {
                return;
            }
            let t_fast_snap = Instant::now();
            let fast_devices_for_cache: Vec<ResolvedDevice> = ps
                .base_devices
                .iter()
                .enumerate()
                .map(|(i, dev)| {
                    let mut d = dev.clone();
                    if ps.active_device_mask.get(i).copied().unwrap_or(false) {
                        d.text = String::new();
                    }
                    d
                })
                .collect();
            let cache = BaseDeviceCache {
                base_devices: &fast_devices_for_cache,
                neutrals: &ps.base_ref_neutrals,
                base_require_identical_emit: false,
            };
            let (snap, neutrals, _) = build_snapshot_with_cache(
                &format!("{}[fast]", ps.scenario.name),
                &ps.scenario,
                &ps.base_devices,
                &ps.scenario.layer1_edges,
                LoweringMode::ActiveOnly,
                false,
                Some(&cache),
                Some(&ps.base_ref_trees),
                false,
            );
            prof_phase("5_fast_snapshot", t_fast_snap.elapsed());
            if neutrals == ps.base_ref_neutrals && !ps.force_lazy_fast_path {
                let _ = ps.base_fast_state.set(None);
                return;
            }
            let fast_snapshot = Arc::new(snap);
            let t_fast_dp = Instant::now();
            let used_cold_lazy = ps.force_lazy_fast_path || ps.base_devices.len() <= 3;
            let dp = if used_cold_lazy {
                build_dataplane_arc(&fast_snapshot, true)
            } else {
                ps.base_dp.fork_with_snapshot(&fast_snapshot)
            };
            prof_phase("6_fast_dataplane", t_fast_dp.elapsed());
            let skip_checks = !used_cold_lazy && ps.base_dp.shares_routing_inputs(&fast_snapshot);
            let _ = ps.base_fast_state.set(Some((fast_snapshot, neutrals, dp)));
            if skip_checks {
                return;
            }
            if let Some(Some((fsnap, _, fdp))) = ps.base_fast_state.get() {
                let fast_label = format!("{}[fast]", ps.scenario.name);
                verify_connectivity_probes(
                    &fast_label,
                    fsnap,
                    fdp,
                    &ps.scenario.connectivity_probes,
                );
            }
            let base_prio = ps.priority;
            let is_heavy = base_prio >= 3_000_000 || ps.scenario.checks.len() >= 15;
            let boost = if is_heavy { 15_000_000 } else { 0 };
            let mut fast_work = Vec::new();
            if is_heavy {
                for (check_idx, check) in ps.scenario.checks.iter().enumerate() {
                    let q = check.question.as_str();
                    if is_self_contained_check(q) {
                        continue;
                    }
                    let bonus = if q == "reachability" { 450 } else { 50 };
                    fast_work.push((
                        boost + base_prio + bonus,
                        WorkItem::BaseFastCheck {
                            scen_idx,
                            check_idx,
                        },
                    ));
                }
            } else {
                fast_work.push((
                    boost + base_prio + 90,
                    WorkItem::BaseFastChecksAll { scen_idx },
                ));
            }
            queue.push_many(fast_work);
        }
        WorkItem::BaseRefVerify { scen_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            let t_acl = Instant::now();
            verify_snapshot_acl_store(&ps.scenario.name, &ps.base_ref_snapshot);
            prof_phase("3a_verify_acl_store", t_acl.elapsed());
            let t_ir = Instant::now();
            verify_dataplane_and_ir_engines(&ps.scenario.name, &ps.base_ref_snapshot, &ps.base_dp);
            prof_phase("3b_verify_dp_ir_engines", t_ir.elapsed());
            verify_connectivity_probes(
                &ps.scenario.name,
                &ps.base_ref_snapshot,
                &ps.base_dp,
                &ps.scenario.connectivity_probes,
            );
        }
        WorkItem::BaseDeviceWorkflow { scen_idx, dev_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            let base_dev = &ps.base_devices[dev_idx];
            if let DevicePlatform::Core(platform) = base_dev.platform {
                let t_wf = Instant::now();
                with_base_tree(
                    ps,
                    dev_idx,
                    platform,
                    &ps.scenario.name,
                    &base_dev.name,
                    &base_dev.text,
                    |base_tree| {
                        verify_base_device_workflow(
                            &ps.scenario.name,
                            &base_dev.name,
                            platform,
                            &base_dev.text,
                            base_tree,
                        );
                    },
                );
                prof_phase("11_pert_workflow", t_wf.elapsed());
            }
        }
        WorkItem::BaseRefCheck {
            scen_idx,
            check_idx,
        } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            run_single_check_profiled(
                &ps.scenario.name,
                &ps.base_ref_snapshot,
                &ps.base_dp,
                &ps.scenario.checks[check_idx],
                CheckRunKind::Ref {
                    replay_witnesses: true,
                },
            );
        }
        WorkItem::BaseRefChecksAll { scen_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            for check in &ps.scenario.checks {
                run_single_check_profiled(
                    &ps.scenario.name,
                    &ps.base_ref_snapshot,
                    &ps.base_dp,
                    check,
                    CheckRunKind::Ref {
                        replay_witnesses: true,
                    },
                );
            }
        }
        WorkItem::BaseFastCheck {
            scen_idx,
            check_idx,
        } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            let Some(Some((fast_snapshot, _, fast_dataplane))) = ps.base_fast_state.get() else {
                return;
            };
            let fast_label = format!("{}[fast]", ps.scenario.name);
            run_single_check_profiled(
                &fast_label,
                fast_snapshot,
                fast_dataplane,
                &ps.scenario.checks[check_idx],
                CheckRunKind::Fast,
            );
        }
        WorkItem::BaseFastChecksAll { scen_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            let Some(Some((fast_snapshot, _, fast_dataplane))) = ps.base_fast_state.get() else {
                return;
            };
            let fast_label = format!("{}[fast]", ps.scenario.name);
            for check in &ps.scenario.checks {
                run_single_check_profiled(
                    &fast_label,
                    fast_snapshot,
                    fast_dataplane,
                    check,
                    CheckRunKind::Fast,
                );
            }
        }
        WorkItem::PertWorkflow { scen_idx, pert_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            if ps.base_devices.len() > 8 && pert_idx > 0 {
                return;
            }
            let pert = &ps.scenario.perturbations[pert_idx];
            let (pert_devices, _) = apply_perturbation(
                &ps.scenario.name,
                &ps.base_devices,
                &ps.scenario.layer1_edges,
                pert,
            );
            let pert_label = format!("{}::{}", ps.scenario.name, pert.id);
            let t_wf = Instant::now();
            for (dev_idx, (base_dev, pert_dev)) in
                ps.base_devices.iter().zip(pert_devices.iter()).enumerate()
            {
                if base_dev.text != pert_dev.text
                    && let DevicePlatform::Core(platform) = pert_dev.platform
                {
                    with_base_tree(
                        ps,
                        dev_idx,
                        platform,
                        &pert_label,
                        &pert_dev.name,
                        &base_dev.text,
                        |base_tree| {
                            verify_perturbation_workflow_diff(
                                &pert_label,
                                &pert_dev.name,
                                platform,
                                base_tree,
                                &pert_dev.text,
                            );
                        },
                    );
                }
            }
            prof_phase("11_pert_workflow", t_wf.elapsed());
        }
        WorkItem::PertRefAndFork { scen_idx, pert_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            let pert = &ps.scenario.perturbations[pert_idx];
            let (pert_devices, pert_edges) = apply_perturbation(
                &ps.scenario.name,
                &ps.base_devices,
                &ps.scenario.layer1_edges,
                pert,
            );
            let pert_label = format!("{}::{}", ps.scenario.name, pert.id);
            let pert_emit = pert.require_identical_neutral_emit.unwrap_or(ps.base_emit);
            let cache = BaseDeviceCache {
                base_devices: &ps.base_devices,
                neutrals: &ps.base_ref_neutrals,
                base_require_identical_emit: ps.base_emit,
            };

            let t_snap = Instant::now();
            let (ref_snapshot, _, _) = build_snapshot_with_cache(
                &pert_label,
                &ps.scenario,
                &pert_devices,
                &pert_edges,
                LoweringMode::Full,
                pert_emit,
                Some(&cache),
                None,
                false,
            );
            prof_phase("1_ref_snapshot", t_snap.elapsed());
            let ref_snapshot = Arc::new(ref_snapshot);
            let used_fast_fork =
                ps.base_devices.len() > 20 && ps.base_dp.shares_routing_inputs(&ref_snapshot);
            let t_dp = Instant::now();
            let ref_dataplane = Arc::new(if used_fast_fork {
                ps.base_dp.fork_with_snapshot(&ref_snapshot)
            } else {
                build_dataplane_arc(&ref_snapshot, false)
            });
            prof_phase("2_ref_dataplane", t_dp.elapsed());

            let is_heavy = ps.priority >= 3_000_000 || ps.scenario.checks.len() >= 15;
            let boost = if is_heavy { 15_000_000 } else { 0 };
            queue.push_many([(
                boost + ps.priority + 700,
                WorkItem::PertForkAndDiff {
                    scen_idx,
                    pert_idx,
                    ref_snapshot: Arc::clone(&ref_snapshot),
                    ref_dataplane: Arc::clone(&ref_dataplane),
                },
            )]);
            if pert_idx == 0 && ps.base_devices.len() <= 8 {
                let t_acl = Instant::now();
                verify_snapshot_acl_store(&pert_label, &ref_snapshot);
                prof_phase("3a_verify_acl_store", t_acl.elapsed());
            }
            let t_ir = Instant::now();
            verify_dataplane_and_ir_engines(&pert_label, &ref_snapshot, &ref_dataplane);
            prof_phase("3b_verify_dp_ir_engines", t_ir.elapsed());

            for check in &pert.checks {
                run_single_check_profiled(
                    &pert_label,
                    &ref_snapshot,
                    &ref_dataplane,
                    check,
                    CheckRunKind::Ref {
                        replay_witnesses: true,
                    },
                );
            }
        }
        WorkItem::PertForkAndDiff {
            scen_idx,
            pert_idx,
            ref_snapshot,
            ref_dataplane,
        } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            let pert = &ps.scenario.perturbations[pert_idx];
            let pert_label = format!("{}::{}", ps.scenario.name, pert.id);
            let fork_label = format!("{pert_label}[fork]");
            if ps.base_devices.len() <= 5
                || (ps.base_devices.len() <= 20 && ps.base_dp.shares_routing_inputs(&ref_snapshot))
            {
                let t_fork = Instant::now();
                let forked_dp = ps.base_dp.fork_with_snapshot(&ref_snapshot);
                prof_phase("8_fork_dataplane", t_fork.elapsed());
                for check in &pert.checks {
                    run_single_check_profiled(
                        &fork_label,
                        &ref_snapshot,
                        &forked_dp,
                        check,
                        CheckRunKind::Fork,
                    );
                }
            }

            let t_diff = Instant::now();
            let _diff_routes =
                DifferentialRoutesQuestion::new().execute(&ref_dataplane, &ps.base_dp);
            let _diff_filters = CompareFiltersQuestion::new()
                .execute_differential(&ps.base_ref_snapshot, &ref_snapshot);
            for check in &pert.checks {
                if check.question == "reachability" {
                    let start = parse_start_location(&check.params);
                    let headers = parse_header_constraint(&check.params);
                    let _diff_reach = DifferentialReachabilityQuestion::new()
                        .with_start_location(start)
                        .with_headers(headers)
                        .execute(&ps.base_dp, &ref_dataplane)
                        .expect("differential_reachability execute");
                }
            }
            prof_phase("10_diff_routes_reach", t_diff.elapsed());
        }
        WorkItem::PertFast { scen_idx, pert_idx } => {
            let ps = prepared_slots[scen_idx].get().expect("prepared scenario");
            if !ps.has_fast_work || ps.base_devices.len() > 8 {
                return;
            }
            let pert = &ps.scenario.perturbations[pert_idx];
            let (pert_devices, pert_edges) = apply_perturbation(
                &ps.scenario.name,
                &ps.base_devices,
                &ps.scenario.layer1_edges,
                pert,
            );
            let pert_label = format!("{}::{}[fast]", ps.scenario.name, pert.id);
            let cache_neutrals = ps
                .base_fast_state
                .get()
                .and_then(|opt| opt.as_ref().map(|(_, n, _)| n.as_slice()));
            let cache = cache_neutrals.map(|neutrals| BaseDeviceCache {
                base_devices: &ps.base_devices,
                neutrals,
                base_require_identical_emit: false,
            });
            let t_fast_snap = Instant::now();
            let (fast_snapshot, _, _) = build_snapshot_with_cache(
                &pert_label,
                &ps.scenario,
                &pert_devices,
                &pert_edges,
                LoweringMode::ActiveOnly,
                false,
                cache.as_ref(),
                None,
                false,
            );
            prof_phase("5_fast_snapshot", t_fast_snap.elapsed());
            let fast_snapshot = Arc::new(fast_snapshot);
            let t_fast_dp = Instant::now();
            let fast_dataplane = build_dataplane_arc(&fast_snapshot, true);
            prof_phase("6_fast_dataplane", t_fast_dp.elapsed());
            for check in &pert.checks {
                run_single_check_profiled(
                    &pert_label,
                    &fast_snapshot,
                    &fast_dataplane,
                    check,
                    CheckRunKind::Fast,
                );
            }
        }
    }
}

fn print_scenario_profile(total_wall: Duration) {
    let Some(p) = profiler() else {
        return;
    };
    eprintln!(
        "\n=== SCENARIO PROFILE: WALL ===\n  unified_pipeline: {:.1} ms",
        total_wall.as_secs_f64() * 1000.0,
    );
    let g = p.lock().expect("prof");
    eprintln!("\n=== SCENARIO PROFILE: PHASES ===");
    let mut phases: Vec<_> = g.phases.iter().collect();
    phases.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (name, dur) in phases {
        eprintln!("  {:>8.1} ms | {name}", dur.as_secs_f64() * 1000.0);
    }
    eprintln!("\n=== SCENARIO PROFILE: TOP 25 SCENARIOS ===");
    let mut scens = g.scenarios.clone();
    scens.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (name, dur) in scens.iter().take(25) {
        eprintln!("  {:>8.1} ms | {name}", dur.as_secs_f64() * 1000.0);
    }
    eprintln!("\n=== SCENARIO PROFILE: TOP 25 QUESTIONS ===");
    let mut qs: Vec<_> = g.questions.iter().collect();
    qs.sort_by_key(|a| std::cmp::Reverse(a.1.1));
    for (name, (cnt, dur)) in qs.iter().take(25) {
        let avg_ms =
            dur.as_secs_f64() * 1000.0 / u32::try_from(*cnt).map_or(f64::INFINITY, f64::from);
        eprintln!(
            "  {:>8.1} ms ({:>4} calls, {:>6.2} ms/call) | {name}",
            dur.as_secs_f64() * 1000.0,
            cnt,
            avg_ms,
        );
    }
}

/// Exercises cross-cutting engine invariants for `HybridBitSet` (all 3 chunk
/// encodings + SIMD bitset ops), `RouteDistinguisher`/`RouteTarget`/`PackedVpnTable`,
/// `CatalogMap` (`Owned` + `Overlay`) & `SharedStrSet`, `SecretValue` / secret
/// redaction & codec error formatting, `AnswerValue` conversions, and all
/// `Assertion` / `AssertionResult` passing and failing branches.
fn verify_connectivity_probes(
    scenario_label: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    probes: &[ScenarioConnectivityProbe],
) {
    for probe in probes {
        let vrf = probe
            .vrf
            .clone()
            .or_else(|| {
                probe.source_interface.as_deref().and_then(|ifname| {
                    snapshot
                        .device(&probe.source_node)
                        .and_then(|d| d.neutral.interfaces.get(ifname))
                        .and_then(|i| i.vrf().map(str::to_owned))
                })
            })
            .unwrap_or_else(|| hier_config_ir::DEFAULT_VRF.to_string());
        let start = if probe.enter_interface
            && let Some(iface) = &probe.source_interface
        {
            StartLocation::interface(&probe.source_node, iface)
        } else {
            StartLocation::node_vrf(&probe.source_node, vrf)
        };
        let (ip_protocol, dst_port, icmp_type, tcp_flags) =
            match probe.protocol.trim().to_ascii_lowercase().as_str() {
                "tcp" => (
                    6_u8,
                    probe.dst_port.unwrap_or(80),
                    0_u8,
                    TcpFlags::from_bits(TcpFlags::SYN),
                ),
                "udp" => (17_u8, probe.dst_port.unwrap_or(53), 0_u8, TcpFlags::NONE),
                _ => (1_u8, 0_u16, 8_u8, TcpFlags::NONE),
            };
        let flow = Flow {
            src_ip: probe.src_ip,
            dst_ip: probe.dst_ip,
            ip_protocol,
            src_port: 49_152,
            dst_port,
            icmp_type,
            icmp_code: 0,
            tcp_flags,
        };
        let traces =
            BidirectionalTracerouteQuestion::new(start, flow).execute_bidirectional(dataplane);
        let actual_success = traces.iter().any(|bt| {
            matches!(
                bt.forward_trace.disposition,
                FlowDisposition::Accepted
                    | FlowDisposition::DeliveredToSubnet
                    | FlowDisposition::ExitsNetwork
            ) && bt.reverse_traces.iter().any(|rt| {
                matches!(
                    rt.disposition,
                    FlowDisposition::Accepted
                        | FlowDisposition::DeliveredToSubnet
                        | FlowDisposition::ExitsNetwork
                )
            })
        });
        assert_eq!(
            actual_success, probe.expected_success,
            "scenario '{scenario_label}' connectivity_probe '{}' ({} -> {}, {}): expected_success={}, got {actual_success}; traces={traces:?}",
            probe.command, probe.src_ip, probe.dst_ip, probe.protocol, probe.expected_success,
        );
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn execute_scenario_directory(scenarios_dir: &Path, exercise_parallel_threshold: bool) {
    let mut files = Vec::new();
    collect_scenario_files(scenarios_dir, &mut files);
    files.sort();
    assert!(
        !files.is_empty(),
        "expected at least one .json scenario under {}",
        scenarios_dir.display()
    );

    // LPT (Longest Processing Time first) ordering so heavy scenarios start first.
    files.sort_by(|a, b| {
        scenario_lpt_priority(b)
            .cmp(&scenario_lpt_priority(a))
            .then_with(|| a.cmp(b))
    });

    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(files.len());

    let total_t0 = Instant::now();
    let prepared_slots: Vec<OnceLock<PreparedScenario>> =
        (0..files.len()).map(|_| OnceLock::new()).collect();
    let queue = WorkQueue::new();
    let mut initial_work: Vec<(u64, WorkItem)> = Vec::with_capacity(files.len() + 1);
    for (scen_idx, path) in files.iter().enumerate() {
        let prio = 10_000_000 + scenario_lpt_priority(path);
        initial_work.push((prio, WorkItem::PrepareScenario { scen_idx }));
    }
    queue.push_many(initial_work);

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while let Some(item) = queue.pop() {
                    let guard = InFlightGuard::new(&queue);
                    execute_work_item(&files, &prepared_slots, &queue, item);
                    guard.complete();
                }
            });
        }
    });
    let total_wall = total_t0.elapsed();

    if exercise_parallel_threshold {
        let _guard = ParallelThresholdGuard::set(2);
        let mut unpacked_evpn_once = false;
        for (idx, path) in files.iter().enumerate() {
            if is_parallel_threshold_path(path)
                && let Some(ps) = prepared_slots[idx].get()
                && let Some(Some((snap, _, _))) = ps.base_fast_state.get()
            {
                let t0 = Instant::now();
                let dp_lazy = Dataplane::from_snapshot_lazy(snap);
                let _ = DetectLoopsQuestion::new().execute(&dp_lazy);
                let _dp_eager = Dataplane::from_snapshot(&ps.base_ref_snapshot);
                prof_phase("6_fast_dataplane", t0.elapsed());
            } else if !unpacked_evpn_once
                && let Some(ps) = prepared_slots[idx].get()
                && ps.base_dp.compact_evpn_tables().devices.len() >= 2
            {
                unpacked_evpn_once = true;
                let _ = ps.base_dp.compact_evpn_tables().unpack_all();
            }
        }
    }

    print_scenario_profile(total_wall);
}

#[test]
fn run_all_native_declarative_json_scenarios() {
    let scenarios_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("scenarios");
    assert!(
        scenarios_dir.is_dir(),
        "expected native scenarios directory at {}",
        scenarios_dir.display()
    );
    execute_scenario_directory(&scenarios_dir, true);
}

#[test]
#[allow(clippy::too_many_lines)]
fn run_cached_lab_validation_scenarios() {
    let cached_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(".cache")
        .join("lab-validation-scenarios");
    if !cached_dir.is_dir() {
        return;
    }
    let mut files = Vec::new();
    collect_scenario_files(&cached_dir, &mut files);
    if files.is_empty() {
        return;
    }
    files.sort();

    let failures: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(files.len());

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= files.len() {
                        break;
                    }
                    let path = &files[idx];
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let raw = fs::read_to_string(path).expect("read cached scenario");
                        let scenario: DeclarativeScenario =
                            serde_json::from_str(&raw).expect("parse cached scenario");
                        let devices = resolve_device_configs(path, &scenario);
                        let (ref_snap, _, _) = build_snapshot_with_cache(
                            &scenario.name,
                            &scenario,
                            &devices,
                            &scenario.layer1_edges,
                            LoweringMode::Full,
                            false,
                            None,
                            None,
                            false,
                        );
                        let ref_snap = Arc::new(ref_snap);
                        let ref_dp = build_dataplane_arc(&ref_snap, false);
                        for check in &scenario.checks {
                            run_single_check_profiled(
                                &scenario.name,
                                &ref_snap,
                                &ref_dp,
                                check,
                                CheckRunKind::Ref {
                                    replay_witnesses: true,
                                },
                            );
                        }
                        verify_connectivity_probes(
                            &scenario.name,
                            &ref_snap,
                            &ref_dp,
                            &scenario.connectivity_probes,
                        );
                        let (fast_snap, _, _) = build_snapshot_with_cache(
                            &format!("{}[fast]", scenario.name),
                            &scenario,
                            &devices,
                            &scenario.layer1_edges,
                            LoweringMode::ActiveOnly,
                            false,
                            None,
                            None,
                            false,
                        );
                        let fast_snap = Arc::new(fast_snap);
                        let fast_dp = build_dataplane_arc(&fast_snap, true);
                        for check in &scenario.checks {
                            run_single_check_profiled(
                                &format!("{}[fast]", scenario.name),
                                &fast_snap,
                                &fast_dp,
                                check,
                                CheckRunKind::Fast,
                            );
                        }
                        verify_connectivity_probes(
                            &format!("{}[fast]", scenario.name),
                            &fast_snap,
                            &fast_dp,
                            &scenario.connectivity_probes,
                        );
                    }));
                    if let Err(payload) = res {
                        let msg = payload
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| {
                                payload
                                    .downcast_ref::<&str>()
                                    .map(|msg_s| (*msg_s).to_string())
                            })
                            .unwrap_or_else(|| "unknown panic".to_string());
                        failures
                            .lock()
                            .expect("lock failures")
                            .push((path.file_name().unwrap().to_string_lossy().to_string(), msg));
                    }
                }
            });
        }
    });

    let mut failed = failures.into_inner().expect("into_inner");
    failed.sort_by(|a, b| a.0.cmp(&b.0));
    eprintln!(
        "\n=== LAB-VALIDATION REPLAY: {}/{} passed ({} failed) ===",
        files.len() - failed.len(),
        files.len(),
        failed.len()
    );
    for (fname, msg) in &failed {
        let short: String = msg.lines().take(6).collect::<Vec<_>>().join(" | ");
        eprintln!("  FAIL {fname}: {short}");
    }
    assert!(
        failed.is_empty(),
        "{} cached lab-validation scenarios failed",
        failed.len()
    );
}

#[test]
fn scenario_discovery_skips_manifest_and_override_files() {
    assert!(is_scenario_json_file(Path::new(
        "testdata/scenarios/native/ebgp_acl_reachability.json"
    )));
    assert!(is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_imported/basic_routes.json"
    )));
    assert!(!is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_imported/manifest.json"
    )));
    assert!(!is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_overrides/basic_routes.override.json"
    )));
    assert!(!is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_imported/README.md"
    )));
}

#[test]
fn extended_platform_parsing_and_ipv6_header_constraints() {
    let cases = [
        ("CISCO_ASA", DevicePlatform::CiscoAsa),
        ("PALO_ALTO", DevicePlatform::PaloAlto),
        ("CHECKPOINT", DevicePlatform::CheckPoint),
        ("FRR", DevicePlatform::FrrCumulusSonic),
        ("CUMULUS", DevicePlatform::FrrCumulusSonic),
        ("SONIC", DevicePlatform::FrrCumulusSonic),
        ("LINUX", DevicePlatform::Linux),
        ("F5_BIGIP", DevicePlatform::F5Bigip),
        ("F5_TMSH", DevicePlatform::F5Tmsh),
        ("A10_ACOS", DevicePlatform::A10Acos),
        ("HAPROXY", DevicePlatform::HaProxy),
        ("NOKIA_SROS", DevicePlatform::NokiaSros),
        ("FASTPATH", DevicePlatform::Fastpath),
        ("MRV", DevicePlatform::Mrv),
    ];
    for (raw, expected) in cases {
        assert_eq!(parse_platform(raw), expected);
    }

    let v6_params = serde_json::json!({
        "family": "ipv6",
        "src_ipv6": "2001:db8:1::/64",
        "dst_ipv6": "2001:db8:2::/64",
        "ip_protocol": "tcp",
        "dst_port": 443
    });
    let h = parse_header_constraint(&v6_params);
    let mut arena = BddArena::new();
    let bdd = h.encode(&mut arena).expect("encode ipv6 header constraint");
    assert_ne!(bdd, BddArena::FALSE);
}

#[test]
fn firewall_manager_and_render_targets_schema_hooks() {
    let raw = serde_json::json!({
        "schema_version": 1,
        "name": "fwm_and_render_targets_smoke",
        "devices": [
            {
                "name": "r1",
                "platform": "CISCO_IOS",
                "config": "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
                "render_targets": ["ARISTA_EOS", "JUNIPER_JUNOS"]
            }
        ],
        "firewall_manager": {
            "panorama_json": {
                "device_groups": {
                    "Shared": {
                        "addresses": [
                            { "name": "corp-net", "ip_netmask": "10.10.0.0/16" }
                        ],
                        "pre_rules": [
                            {
                                "name": "allow-https",
                                "from_zones": ["trust"],
                                "to_zones": ["untrust"],
                                "source_addresses": ["corp-net"],
                                "destination_addresses": ["any"],
                                "services": ["tcp/443"],
                                "action": "allow"
                            }
                        ]
                    }
                },
                "devices": {
                    "pan-fw1": {
                        "device_group": "Shared",
                        "zones": ["trust", "untrust"]
                    }
                }
            },
            "fortimanager_json": {
                "name": "root",
                "addresses": [
                    { "name": "branch-net", "subnet": "10.20.0.0/16" }
                ],
                "policy_packages": {
                    "BranchPkg": {
                        "policies": [
                            {
                                "name": "branch-allow",
                                "srcintf": ["lan"],
                                "dstintf": ["wan"],
                                "srcaddr": ["branch-net"],
                                "dstaddr": ["all"],
                                "service": ["HTTPS"],
                                "action": "accept"
                            }
                        ]
                    }
                },
                "devices": {
                    "fgt-fw1": {
                        "policy_package": "BranchPkg",
                        "zones": ["lan", "wan"]
                    }
                }
            }
        },
        "checks": []
    });
    let scenario: DeclarativeScenario =
        serde_json::from_value(raw).expect("parse DeclarativeScenario with firewall_manager");
    let resolved = resolve_device_configs(Path::new("."), &scenario);
    let snapshot = build_snapshot_from_resolved(
        &scenario.name,
        &scenario,
        &resolved,
        &scenario.layer1_edges,
        LoweringMode::Full,
        false,
    );
    assert!(snapshot.devices().contains_key("r1"));
    assert!(snapshot.devices().contains_key("pan-fw1"));
    assert!(snapshot.devices().contains_key("fgt-fw1"));
    verify_snapshot_acl_store(&scenario.name, &snapshot);
}

#[test]
#[allow(clippy::too_many_lines)]
fn isp_nfv_sdwan_assertions_and_epistemic_schema_hooks() {
    let raw = serde_json::json!({
        "schema_version": 1,
        "name": "isp_nfv_sdwan_assertions_smoke",
        "require_identical_neutral_emit": false,
        "devices": [
            {
                "name": "r1",
                "platform": "CISCO_IOS",
                "config": "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.252\n no shutdown\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n no shutdown\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65500\n",
                "transparent_bridges": [
                    {
                        "name": "inline-fw",
                        "ingress_iface": "GigabitEthernet0/1",
                        "egress_iface": "GigabitEthernet0/2",
                        "fail_open": true
                    }
                ],
                "sdwan_overlay": {
                    "system_ip": "192.0.2.1",
                    "site_id": 1,
                    "topology_mode": { "mode": "full_mesh" },
                    "tunnel_colors": {
                        "GigabitEthernet0/0": "mpls"
                    }
                }
            }
        ],
        "isp_configuration": {
            "borderInterfaces": [
                {
                    "borderInterface": {
                        "hostname": "r1",
                        "interface": "GigabitEthernet0/0"
                    }
                }
            ]
        },
        "checks": [
            {
                "question": "resolve_filter_specifier",
                "params": { "filters": "/.*/" },
                "expect": { "row_count": 0 }
            },
            {
                "question": "resolve_location_specifier",
                "params": { "locations": "r1" },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "resolve_ips_of_location_specifier",
                "params": { "locations": "r1" },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "layer1_edges",
                "params": { "limit": 10 },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "layer2_edges",
                "params": { "limit": 10 },
                "expect": { "min_rows": 0 }
            },
            {
                "question": "layer2_summary_edges",
                "params": { "limit": 10 },
                "expect": { "min_rows": 0 }
            },
            {
                "question": "traceroute_question",
                "params": {
                    "start_node": "r1",
                    "src_ip": "192.0.2.1",
                    "dst_ip": "10.0.0.2"
                },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "reachability_epistemic",
                "params": {
                    "start_node": "r1",
                    "dst_ip": "10.0.0.2/32"
                },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "assertions",
                "params": {
                    "kind": "all_flows_accepted",
                    "start_node": "r1",
                    "dst_ip": "10.0.0.2/32"
                },
                "expect": { "passed": true }
            },
            {
                "question": "assertions",
                "params": { "kind": "no_shadowed_filter_lines" },
                "expect": { "passed": true }
            },
            {
                "question": "assertions",
                "params": { "kind": "zero_undefined_references" },
                "expect": { "passed": true }
            }
        ]
    });
    let scenario: DeclarativeScenario =
        serde_json::from_value(raw).expect("parse DeclarativeScenario with new schema hooks");
    let resolved = resolve_device_configs(Path::new("."), &scenario);
    let snapshot = build_snapshot_from_resolved(
        &scenario.name,
        &scenario,
        &resolved,
        &scenario.layer1_edges,
        LoweringMode::Full,
        false,
    );
    assert!(snapshot.devices().contains_key("r1"));
    assert!(snapshot.devices().contains_key("isp_65500"));
    assert_eq!(
        snapshot.devices()["r1"]
            .neutral
            .switching
            .as_deref()
            .map_or(0, |s| s.transparent_bridges.len()),
        1
    );
    assert!(
        snapshot.devices()["r1"]
            .neutral
            .overlays
            .as_deref()
            .and_then(|o| o.sdwan_overlay.as_ref())
            .is_some()
    );
    let dp = Dataplane::from_snapshot(&snapshot);
    for check in &scenario.checks {
        run_check(&scenario.name, &snapshot, &dp, check, false);
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn neutral_intent_merge_diff_registry_and_translate_hooks() {
    use hier_config_codecs::{
        CodecRegistry, InterfaceNamingPolicy, MigrationSpec, PlatformId, device_from_text,
        device_to_text, registered_codec_ids, translate_device,
    };

    assert!(NeutralConfig::json_schema().contains("\"$schema\""));

    let ids = registered_codec_ids();
    assert!(ids.len() >= 24);
    let registry = CodecRegistry::with_builtins();
    for name in [
        "arista_eos",
        "cisco_ios",
        "cisco_nxos",
        "juniper_junos",
        "cisco_xr",
        "aruba_aoscx",
        "vyos",
        "nokia_srl",
        "fortinet_fortios",
        "huawei_vrp",
        "hp_procurve",
        "hp_comware5",
        "ruckus_fastiron",
        "generic",
        "openconfig",
        "palo_alto",
        "linux",
        "nokia_sros",
        "cisco_asa",
        "checkpoint",
        "f5_tmsh",
        "frr",
        "fastpath",
        "mrv",
    ] {
        let pid = PlatformId::parse(name);
        let codec = registry.get(&pid).expect("registered platform codec");
        assert!(codec.capabilities().lower);
    }
    let missing = PlatformId::parse("nonexistent_nos_xyz");
    assert!(
        registry
            .lower_text(&missing, "", LoweringOptions::default())
            .is_err()
    );
    assert!(
        registry
            .emit_text(
                &missing,
                &NeutralDeviceConfig::default(),
                RenderMode::Strict
            )
            .is_err()
    );

    let base_eos = "\
hostname leaf-base
vrf instance TENANT_A
vlan 10
  name USERS
ip prefix-list BASE_PL seq 10 permit 10.10.0.0/24
ip access-list MGMT_IN
  10 permit tcp 192.0.2.0/24 any eq 22
  20 deny ip any any
route-map TO_SPINE permit 10
  match ip address prefix-list BASE_PL
  set local-preference 200
interface Ethernet1
  no switchport
  ip address 10.0.12.1/30
  ip access-group MGMT_IN in
  ip pim sparse-mode
interface Loopback0
  ip address 10.255.0.1/32
router bgp 65001
  router-id 10.255.0.1
  neighbor 10.0.12.2 remote-as 65000
  neighbor 10.0.12.2 route-map TO_SPINE out
  network 10.10.0.0/24
router ospf 1
  router-id 10.255.0.1
  network 10.0.12.0/30 area 0.0.0.0
ip route 10.99.0.0/16 10.0.12.2
ntp server 192.0.2.10
logging host 192.0.2.20
snmp-server community READONLY ro
";

    let overlay_eos = "\
hostname leaf-merged
vrf instance TENANT_B
vlan 20
  name SERVERS
ip prefix-list OVERLAY_PL seq 10 permit 10.20.0.0/24
ip access-list EDGE_OUT
  10 permit tcp any any eq 443
route-map FROM_SPINE permit 10
  match ip address prefix-list OVERLAY_PL
  set metric 50
interface Ethernet1
  description uplink-to-spine
  mtu 9000
interface Ethernet2
  no switchport
  vrf TENANT_B
  ip address 10.20.0.1/24
  ip helper-address 10.20.0.254
router bgp 65001
  neighbor 10.0.12.6 remote-as 65000
  network 10.20.0.0/24
router multicast
  ipv4
    routing
    multipath deterministic
ip route 10.88.0.0/16 10.0.12.2
ntp server 192.0.2.11
";

    let base_dev = device_from_text(Platform::AristaEos, base_eos, LoweringOptions::default())
        .expect("lower base EOS");
    let overlay_dev =
        device_from_text(Platform::AristaEos, overlay_eos, LoweringOptions::default())
            .expect("lower overlay EOS");

    let emitted_eos = device_to_text(
        &base_dev,
        Platform::AristaEos,
        RenderMode::AuditDropResidual,
    )
    .expect("emit EOS");
    assert!(emitted_eos.contains("hostname leaf-base"));

    let merged = base_dev.neutral.merge(&overlay_dev.neutral);
    assert_eq!(merged.hostname(), Some("leaf-merged"));
    assert!(merged.interfaces.contains_key("Ethernet1"));
    assert!(merged.interfaces.contains_key("Ethernet2"));
    assert!(merged.vrfs.contains_key("TENANT_A"));
    assert!(merged.vrfs.contains_key("TENANT_B"));

    // Idempotent self-merge produces empty semantic diff.
    let idempotent = merged.merge(&merged);
    let self_diff = merged.semantic_diff(&idempotent);
    assert!(self_diff.is_empty());

    // Base vs merged produces non-empty semantic diff across multiple domains.
    let diff = base_dev.neutral.semantic_diff(&merged);
    assert!(!diff.is_empty());

    // Exercise cross-vendor translation (EOS -> IOS, NX-OS, Junos) via translate_device.
    for target in [
        Platform::CiscoIos,
        Platform::CiscoNxos,
        Platform::JuniperJunos,
    ] {
        let mut spec = MigrationSpec::new(target);
        spec.vrf_map
            .insert("TENANT_A".to_string(), "CORP_A".to_string());
        let translated = translate_device(&base_dev, &spec, RenderMode::AuditDropResidual)
            .expect("translate EOS to target");
        assert_eq!(translated.report.target_platform, target.as_str());
        assert_ne!(
            translated
                .rendered
                .lines(translated.rendered.root, false)
                .len(),
            0
        );
    }
    let mut preserve_spec = MigrationSpec::new(Platform::CiscoIos);
    preserve_spec.naming_policy = InterfaceNamingPolicy::PreserveNames;
    preserve_spec
        .interface_map
        .insert("Ethernet1".to_string(), "GigabitEthernet0/1".to_string());
    let preserved = translate_device(&base_dev, &preserve_spec, RenderMode::AuditDropResidual)
        .expect("translate with explicit interface_map");
    assert!(
        preserved
            .config
            .neutral
            .interfaces
            .contains_key("GigabitEthernet0/1")
    );

    // Exercise extended CodecRegistry adapters (OpenConfig, Palo Alto, Linux) lower + emit.
    for (id, check_hostname) in [("openconfig", true), ("palo_alto", false), ("linux", false)] {
        let pid = PlatformId::parse(id);
        let text = registry
            .emit_text(&pid, &base_dev, RenderMode::AuditDropResidual)
            .expect(id);
        let dev = registry
            .lower_text(&pid, &text, LoweringOptions::default())
            .expect(id);
        if check_hostname {
            assert_eq!(dev.neutral.hostname(), Some("leaf-base"));
        } else {
            assert!(!dev.neutral.interfaces.is_empty());
        }
    }

    // Wave B cohesion: AOS-CX multicast/active-gateway/vendor_ext, NX-OS HSRP auth/FEX, IOS extra flags, EOS PIM local-interface.
    let aoscx_pid = PlatformId::parse("aruba_aoscx");
    let aoscx_raw = "\
hostname aoscx-sw1
interface vlan 10
 ip mtu 1500
 ip address 192.0.2.1/24
 ip helper-address 198.51.100.67
 ip pim-sparse enable
 ip igmp enable
 active-gateway ip 192.0.2.254
 active-gateway ip mac 00:00:5e:00:53:01
 vsx-sync active-gateways policies
interface lag 10
 no routing
 loop-protect
 loop-protect vlan 10-20
 qos trust dscp
";
    let aoscx_dev = registry
        .lower_text(&aoscx_pid, aoscx_raw, LoweringOptions::default())
        .expect("lower AOS-CX");
    let aoscx_out = registry
        .emit_text(&aoscx_pid, &aoscx_dev, RenderMode::Strict)
        .expect("emit AOS-CX");
    assert!(aoscx_out.contains("active-gateway ip 192.0.2.254"));
    assert!(aoscx_out.contains("ip pim-sparse enable"));

    let nxos_pid = PlatformId::parse("cisco_nxos");
    let nxos_raw = "\
hostname nxos-sw1
interface Ethernet1/1
 speed 10000
 switchport mode fex-fabric
 fex associate 101
 bind interface Ethernet1/2
 logging event port link-status
interface Vlan10
 ip address 192.0.2.1/24
 hsrp version 2
 hsrp 10
  preempt
  priority 110
  ip 192.0.2.254
  authentication text s3cr3t
";
    let nxos_dev = registry
        .lower_text(&nxos_pid, nxos_raw, LoweringOptions::default())
        .expect("lower NX-OS");
    let nxos_out = registry
        .emit_text(&nxos_pid, &nxos_dev, RenderMode::Strict)
        .expect("emit NX-OS");
    assert!(nxos_out.contains("fex associate 101"));
    assert!(nxos_out.contains("authentication text s3cr3t"));

    let ios_pid = PlatformId::parse("cisco_ios");
    let ios_raw = "\
hostname ios-sw1
interface GigabitEthernet1/0/1
 switchport
 negotiation auto
 nmsp attachment suppress
";
    let ios_dev = registry
        .lower_text(&ios_pid, ios_raw, LoweringOptions::default())
        .expect("lower IOS");
    let ios_out = registry
        .emit_text(&ios_pid, &ios_dev, RenderMode::Strict)
        .expect("emit IOS");
    assert!(ios_out.contains("nmsp attachment suppress"));

    // Extended parse-only codec returns UnsupportedOperation on emit_text.
    let asa_pid = PlatformId::parse("cisco_asa");
    assert!(
        registry
            .emit_text(&asa_pid, &base_dev, RenderMode::Strict)
            .is_err()
    );
}

#[test]
fn qos_class_map_evaluation_hooks() {
    use hier_config_ir::{QosClassMap, QosClassMatchClause, QosClassMatchMode, QosMatchCriterion};
    let mut cm_all = QosClassMap {
        name: "VOICE".to_string(),
        match_mode: QosClassMatchMode::MatchAll,
        class_type: Some("qos".to_string()),
        description: Some("Voice traffic".to_string()),
        clauses: vec![
            QosClassMatchClause::positive(QosMatchCriterion::Dscp(vec![46])),
            QosClassMatchClause::positive(QosMatchCriterion::Cos(vec![5])),
            QosClassMatchClause::positive(QosMatchCriterion::Precedence(vec![5])),
            QosClassMatchClause::positive(QosMatchCriterion::Protocol(IpProtocol::Udp)),
            QosClassMatchClause::positive(QosMatchCriterion::QosGroup(vec![1])),
            QosClassMatchClause::negated(QosMatchCriterion::Ipv4AccessGroup("DENY_VOICE".into())),
            QosClassMatchClause::negated(QosMatchCriterion::Ipv6AccessGroup("DENY_V6".into())),
        ],
    };
    let no_acl = |_name: &str, _is_v6: bool| false;
    assert!(cm_all.matches(46, Some(5), None, 17, Some(1), no_acl));
    assert!(!cm_all.matches(0, Some(5), None, 17, Some(1), no_acl));
    cm_all.match_mode = QosClassMatchMode::MatchAny;
    assert!(cm_all.matches(0, Some(5), None, 6, None, no_acl));
    let empty_cm = QosClassMap::new("class-default", QosClassMatchMode::MatchAny);
    assert!(empty_cm.matches(0, None, None, 6, None, no_acl));
}

#[test]
fn neutral_v2_builders_merge_diff_and_multicast_codec_hooks() {
    use hier_config_codecs::{device_from_text, device_to_text};
    use hier_config_core::Platform;
    use hier_config_ir::{
        AclAction, AclLine, BgpNeighbor, BgpProcess, FhrpProtocol, FirstHopRedundancyGroup,
        IpAccessList, Ipv4Prefix, Ipv6Prefix, IsisProcess, LoweringOptions, NeutralConfig,
        NeutralInterface, NeutralVrf, OspfArea, OspfProcess, RenderMode,
    };
    use std::net::{IpAddr, Ipv4Addr};

    // 1. Fluent builders + deep identity-keyed merge + keyed semantic_diff + JSON schema.
    let vrf_a = NeutralVrf::new("CORP")
        .with_description("Corp VRF")
        .with_route_distinguisher("65001:100")
        .with_import_route_target("65001:100")
        .with_export_route_target("65001:100");
    let iface_a = NeutralInterface::new("Ethernet1")
        .with_description("base-uplink")
        .with_mtu(9000)
        .with_vrf("CORP")
        .with_enabled(false)
        .with_ipv4_address("10.0.0.1/30".parse::<Ipv4Prefix>().expect("v4"))
        .with_ipv6_address("2001:db8::1/64".parse::<Ipv6Prefix>().expect("v6"));
    let mut nbr1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    nbr1.remote_as = Some(65002);
    let bgp_a = BgpProcess::new(65001)
        .with_vrf("CORP")
        .with_router_id(Ipv4Addr::new(10, 255, 0, 1))
        .with_neighbor(nbr1);
    let mut base = NeutralConfig::new()
        .with_hostname("r1-base")
        .with_vrf(vrf_a)
        .with_interface(iface_a)
        .with_bgp_process(bgp_a);
    let mut ospf_a = OspfProcess::new("1");
    ospf_a.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    base.routing.ospf_processes.push(ospf_a);
    base.routing.isis_processes.push(IsisProcess::new("CORE"));
    base.interfaces
        .get_mut("Ethernet1")
        .expect("eth1")
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            priority: 100,
            preempt: false,
            auth: None,
            virtual_mac: None,
        });
    base.security_mut().ipv4_acls.insert(
        "nft_input".to_string(),
        IpAccessList {
            name: "nft_input".to_string(),
            lines: vec![
                AclLine {
                    sequence: Some(10),
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some("10.0.0.0/24".parse::<Ipv4Prefix>().expect("v4")),
                    dst_prefix: Some("192.0.2.0/24".parse::<Ipv4Prefix>().expect("v4")),
                    dst_ports: vec![PortRange::single(443)],
                    ..AclLine::new(AclAction::Permit)
                },
                AclLine {
                    sequence: Some(20),
                    name: Some("nft_policy:drop".to_string()),
                    log: true,
                    ..AclLine::new(AclAction::Deny)
                },
            ],
        },
    );
    base.security_mut().ipv6_acls.insert(
        "nft_input".to_string(),
        hier_config_ir::Ipv6AccessList {
            name: "nft_input".to_string(),
            lines: vec![
                hier_config_ir::Ipv6AclLine {
                    sequence: Some(10),
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some("2001:db8::/32".parse::<Ipv6Prefix>().expect("v6")),
                    dst_ports: vec![PortRange::single(443)],
                    ..hier_config_ir::Ipv6AclLine::new(AclAction::Permit)
                },
                hier_config_ir::Ipv6AclLine {
                    sequence: Some(20),
                    ..hier_config_ir::Ipv6AclLine::new(AclAction::Deny)
                },
            ],
        },
    );
    let nft = hier_config_codecs::linux_codecs::emit_nftables_ruleset(&base);
    assert!(nft.contains("table inet filter"));

    let mut overlay = NeutralConfig::new().with_hostname("r1-overlay");
    let mut ov_if = NeutralInterface::new("Ethernet1").with_mtu(9216);
    ov_if
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            priority: 120,
            preempt: true,
            auth: None,
            virtual_mac: None,
        });
    overlay.interfaces.insert("Ethernet1".to_string(), ov_if);
    let mut nbr2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)));
    nbr2.remote_as = Some(65003);
    overlay
        .routing
        .bgp_processes
        .push(BgpProcess::new(65001).with_vrf("CORP").with_neighbor(nbr2));
    let mut ospf_b = OspfProcess::new("1");
    ospf_b.areas.insert(
        1,
        OspfArea {
            id: 1,
            stub: true,
            nssa: false,
        },
    );
    overlay.routing.ospf_processes.push(ospf_b);
    overlay
        .routing
        .isis_processes
        .push(IsisProcess::new("CORE"));
    overlay.security_mut().ipv4_acls.insert(
        "EDGE".to_string(),
        IpAccessList {
            name: "EDGE".to_string(),
            lines: vec![AclLine {
                sequence: Some(20),
                ..AclLine::new(AclAction::Deny)
            }],
        },
    );

    let merged = base.merge(&overlay);
    assert!(!merged.interfaces["Ethernet1"].is_enabled());
    assert_eq!(merged.interfaces["Ethernet1"].mtu, Some(9216));
    assert_eq!(merged.routing.bgp_processes.len(), 1);
    assert_eq!(merged.routing.bgp_processes[0].neighbors.len(), 2);
    assert_eq!(merged.routing.ospf_processes.len(), 1);
    assert_eq!(merged.routing.isis_processes.len(), 1);
    assert!(base.semantic_diff(&base).is_empty());
    assert!(!base.semantic_diff(&merged).is_empty());
    assert!(hier_config_ir::NEUTRAL_CONFIG_SCHEMA_V1.contains("\"$defs\""));

    // 2. Multi-vendor multicast codec lowering + strict/audit emission coverage.
    let samples: &[(Platform, &str)] = &[
        (
            Platform::CiscoIos,
            "\
hostname ios-mc
ip multicast-routing
ip pim rp-address 10.255.0.1
ip pim ssm default
ip pim bsr-candidate Loopback0 0 100
ip pim rp-candidate Loopback0 interval 60 priority 192
ip pim send-rp-announce Loopback0 scope 16
ip pim send-rp-discovery Loopback0 scope 16
ip msdp peer 10.255.0.2 connect-source Loopback0
ip msdp originator-id Loopback0
ip igmp snooping
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip pim sparse-mode
interface GigabitEthernet0/1
 ip address 10.0.1.1 255.255.255.0
 ip pim sparse-mode
 ip igmp version 3
 ip igmp join-group 239.1.1.1
 ip igmp static-group 239.2.2.2 source 192.0.2.10
 ipv6 pim
 ipv6 mld join-group ff3e::1
",
        ),
        (
            Platform::CiscoNxos,
            "\
hostname nxos-mc
feature pim
ip pim rp-address 10.255.0.1 group-list 224.0.0.0/4
ip pim ssm range 232.0.0.0/8
ip pim anycast-rp 10.255.0.10 10.255.0.1
ip pim anycast-rp 10.255.0.10 10.255.0.2
ip igmp snooping
interface Ethernet1/1
 no switchport
 ip address 10.0.1.1/24
 ip pim sparse-mode
 ip igmp version 3
 ip igmp static-oif 239.1.1.1 source 192.0.2.10
",
        ),
        (
            Platform::CiscoXr,
            "\
hostname xr-mc
multicast-routing
 address-family ipv4
  interface all enable
  multipath
 !
 address-family ipv6
  interface all enable
 !
!
router pim
 address-family ipv4
  rp-address 10.255.0.1
  ssm range 232.0.0.0/8
  bsr candidate-bsr 10.255.0.1 hash-mask-len 30 priority 100
  bsr candidate-rp 10.255.0.1 priority 192
  interface GigabitEthernet0/0/0/0
   enable
   dr-priority 200
  !
 !
!
router igmp
 interface GigabitEthernet0/0/0/0
  version 3
  static-group 239.1.1.1 192.0.2.10
 !
!
router msdp
 originator-id Loopback0
 peer 10.255.0.2
  connect-source Loopback0
 !
!
",
        ),
        (
            Platform::AristaEos,
            "\
hostname eos-mc
ip routing
router multicast
 ipv4
  routing
  multipath deterministic
router pim sparse-mode
 ipv4
  rp address 10.255.0.1 224.0.0.0/4
  ssm range standard
  anycast-rp 10.255.0.10 10.255.0.1
interface Ethernet1
 no switchport
 ip address 10.0.1.1/24
 pim ipv4 sparse-mode
 ip igmp version 3
 ip igmp static-group 239.1.1.1 source 192.0.2.10
",
        ),
        (
            Platform::JuniperJunos,
            "\
set system host-name junos-mc
set protocols pim rp local address 10.255.0.1
set protocols pim rp static address 10.255.0.2 group-ranges 239.0.0.0/8
set protocols pim interface ge-0/0/0.0 mode sparse
set protocols pim interface ge-0/0/0.0 priority 150
set protocols igmp interface ge-0/0/0.0 version 3
set protocols igmp interface ge-0/0/0.0 static group 239.1.1.1 source 192.0.2.10
set protocols mld interface ge-0/0/0.0 version 2
set protocols msdp local-address 10.255.0.1
set protocols msdp peer 10.255.0.2 local-address 10.255.0.1
set protocols igmp-snooping vlan all
",
        ),
        (
            Platform::FortinetFortios,
            "\
config system global
 set hostname fortios-mc
end
config router multicast
 set multicast-routing enable
 config pim-sm-global
  config rp-address
   edit 1
    set ip-address 10.255.0.1
   next
  end
 end
 config interface
  edit \"port1\"
   set pim-mode sparse-mode
   set dr-priority 100
  next
 end
end
",
        ),
    ];
    for &(platform, cfg) in samples {
        let dev = device_from_text(platform, cfg, LoweringOptions::default())
            .unwrap_or_else(|e| panic!("lower {platform:?} multicast: {e}"));
        let text = device_to_text(&dev, platform, RenderMode::AuditDropResidual)
            .unwrap_or_else(|e| panic!("emit {platform:?} multicast: {e}"));
        assert!(!text.is_empty(), "empty multicast emit for {platform:?}");
    }

    // 3. MVPN, mLDP, BIER, EVPN-SMET, FRR, SROS, VRP, and VyOS multicast lowering + emission.
    let extra_multicast: &[(Platform, &str)] = &[
        (
            Platform::CiscoIos,
            "\
ip multicast-routing
ip multicast multipath s-g-hash
ip pim rp-address 10.255.0.1 RP_ACL override
ip pim ssm default
ip pim bsr-candidate Loopback0 30 64
ip pim rp-candidate Loopback0 group-list RP_ACL priority 100
ip pim anycast-rp 10.255.0.1 10.0.0.2
ip mroute 192.168.10.0/24 10.0.12.2 GigabitEthernet0/1 10
ip msdp originator-id Loopback0
ip msdp peer 10.0.0.2 connect-source Loopback0
ip msdp mesh-group ANYCAST 10.0.0.2
ip msdp password peer 10.0.0.2 msdp-secret-key
ip igmp snooping vlan 100 querier address 10.100.0.1
ip igmp snooping vlan 100 mrouter interface GigabitEthernet0/1
mpls mldp
interface GigabitEthernet0/1
 ip pim sparse-mode
 ip pim dr-priority 100
 ip pim bfd
 ip multicast boundary BOUNDARY_ACL
 ip igmp version 3
 ip igmp static-group 232.1.1.1 source 192.168.10.5
vrf definition CUST_A
 mdt default mpls mldp
 mdt overlay use-bgp
 mdt data ingress-replication threshold 500 list HIGH_RATE
router bgp 65001
 address-family ipv4 multicast
  network 192.168.10.0/24
  neighbor 10.0.12.2 activate
  neighbor 10.0.12.2 route-map MBGP_IN in
 address-family ipv4 mvpn
  retain route-target all
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.2 route-reflector-client
",
        ),
        (
            Platform::CiscoXr,
            "\
multicast-routing
 address-family ipv4
 vrf CUST_B
  address-family ipv4
   mdt default bier sub-domain 0 bsl 256
   mdt overlay use-bgp
mpls ldp
 mldp
  mofrr
  recursive-forwarding
bier
 sub-domain 0
  bfr-id 1
  bfr-prefix 10.0.0.1/32
  bit-string-length 256
  encapsulation mpls 16000 16015
",
        ),
        (
            Platform::CiscoNxos,
            "\
feature pim
feature ngmvpn
ip pim rp-address 10.255.0.1
evpn
 igmp-snooping proxy smet
 oism
",
        ),
        (
            Platform::JuniperJunos,
            "\
set routing-instances CUST_C protocols mvpn
set routing-instances CUST_C provider-tunnel ldp-p2mp
set protocols bier sub-domain 0 bfr-id 1
",
        ),
        (
            Platform::HuaweiVrp,
            "\
sysname vrp-mc
multicast routing-enable
pim
 static-rp 10.255.0.1
interface GigabitEthernet0/0/1
 ip address 10.0.1.1 255.255.255.0
 pim sm
 igmp enable
 igmp version 3
",
        ),
        (
            Platform::Vyos,
            "\
set system host-name vyos-mc
set protocols pim rp address 10.255.0.1 group 224.0.0.0/4
set protocols pim interface eth0
set protocols igmp interface eth0 version 3
set protocols igmp interface eth0 join 239.1.1.1
",
        ),
    ];
    for &(platform, cfg) in extra_multicast {
        let dev = device_from_text(platform, cfg, LoweringOptions::default())
            .unwrap_or_else(|e| panic!("lower {platform:?} extra multicast: {e}"));
        let text = device_to_text(&dev, platform, RenderMode::AuditDropResidual)
            .unwrap_or_else(|e| panic!("emit {platform:?} extra multicast: {e}"));
        assert!(
            !text.is_empty(),
            "empty extra multicast emit for {platform:?}"
        );
    }
    let mut frr_model = NeutralConfig::new();
    hier_config_codecs::multicast_codecs::lower_frr_multicast_lines(
        "ip pim rp-address 10.255.0.1\ninterface eth0\n ip pim\n ip igmp\n ip igmp join 239.1.1.1\n",
        &mut frr_model,
    );
    let frr_out = hier_config_codecs::multicast_codecs::emit_frr_multicast_lines(&frr_model);
    assert!(!frr_out.is_empty());
    let mut sros_model = NeutralConfig::new();
    hier_config_codecs::multicast_codecs::lower_sros_multicast_lines(
        "vprn 100\n pim\n  address 10.255.0.1\n exit\n mvpn\n  mldp\n exit\n",
        &mut sros_model,
    );
    assert!(sros_model.multicast().is_some());

    // 4. Cisco IOS AAA + SNMP + Junos virtual-gateway-address + XR OSPF interface timers.
    let aaa_ios = "\
hostname ios-aaa
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa accounting exec default start-stop group tacacs+
tacacs server TAC1
 address ipv4 10.255.1.10
 key 7 01100F175804
radius server RAD1
 address ipv4 10.255.1.20 auth-port 1812 acct-port 1813
 key 7 01100F175804
snmp-server community PUBLIC RO 10
snmp-server community PRIVATE RW
snmp-server host 10.255.1.30 version 2c PUBLIC
";
    let aaa_dev =
        device_from_text(Platform::CiscoIos, aaa_ios, LoweringOptions::default()).expect("aaa");
    let aaa_out =
        device_to_text(&aaa_dev, Platform::CiscoIos, RenderMode::AuditDropResidual).expect("emit");
    assert!(aaa_out.contains("snmp-server community"));
    let junos_vga = "\
set interfaces irb unit 10 family inet address 10.10.10.2/24 virtual-gateway-address 10.10.10.1
set interfaces irb unit 10 virtual-gateway-v4-mac 00:00:5e:00:01:01
";
    let jv_dev = device_from_text(
        Platform::JuniperJunos,
        junos_vga,
        LoweringOptions::default(),
    )
    .expect("junos vga");
    assert!(!jv_dev.neutral.interfaces.is_empty());
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn neutral_v3_validate_deep_merge_tombstones_and_af_symmetry_hooks() {
    use hier_config_ir::{
        AclAction, AclLine, BgpInterfaceNeighbor, BgpIpv6Neighbor, BgpIpv6UnicastConfig,
        BgpMaximumPrefix, BgpNeighbor, BgpPeerGroup, BgpProcess, DiagnosticSeverity, FhrpProtocol,
        FirstHopRedundancyGroup, InterfaceConfig, IpAccessList, Ipv6AccessList, Ipv6AclLine,
        MergeOptions, NeutralVlan, NeutralVrf, OspfArea, OspfProcess, QosClassMap,
        QosClassMatchClause, QosClassMatchMode, QosMatchCriterion, SwitchportMode,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // 1. Strict serde(deny_unknown_fields) rejects typos while preserving custom.
    assert!(
        serde_json::from_str::<NeutralConfig>(
            r#"{"interfaces": {"Ethernet1": {"name": "Ethernet1", "mtuu": 9000}}}"#,
        )
        .is_err()
    );
    let custom_cfg: NeutralConfig =
        serde_json::from_str(r#"{"custom": {"site": "dc1"}}"#).expect("custom");
    assert!(custom_cfg.validate().is_empty());

    // 2. Semantic validator exercises every invariant branch.
    let mut bad = NeutralConfig::new();
    bad.switching_mut().vlans.insert(0, NeutralVlan::new(0));
    bad.switching_mut().vlans.insert(10, NeutralVlan::new(4095));

    let mut v4_acl = IpAccessList {
        name: "ACL4".to_string(),
        lines: Vec::new(),
    };
    let mut l4 = AclLine::new(AclAction::Permit);
    l4.dscps.push(64);
    v4_acl.lines.push(l4);
    bad.security_mut()
        .ipv4_acls
        .insert("ACL4".to_string(), v4_acl);

    let mut v6_acl = Ipv6AccessList {
        name: "ACL6".to_string(),
        lines: Vec::new(),
    };
    let mut l6 = Ipv6AclLine::new(AclAction::Permit);
    l6.dscps.push(99);
    v6_acl.lines.push(l6);
    bad.security_mut()
        .ipv6_acls
        .insert("ACL6".to_string(), v6_acl);

    let mut qm = QosClassMap::new("QM1", QosClassMatchMode::MatchAll);
    qm.clauses
        .push(QosClassMatchClause::positive(QosMatchCriterion::Dscp(
            vec![70],
        )));
    bad.services_mut()
        .qos_class_maps
        .insert("QM1".to_string(), qm);

    let mut e1 = InterfaceConfig::new("Ethernet1");
    e1.l2_mut().mode = Some(SwitchportMode::Access);
    e1.l2_mut().access_vlan = Some(0);
    e1.l2_mut().native_vlan = Some(4095);
    e1.services_mut().voice_vlan = Some(0);
    e1.l3_mut()
        .ipv4_addresses
        .push("10.1.0.1/24".parse().expect("v4"));
    e1.l3_mut()
        .ipv6_addresses
        .push("2001:db8:1::1/64".parse().expect("v6"));
    e1.bundle_id = Some(Box::new("Ethernet1".to_string()));
    e1.security_mut().ingress_ipv4_acl = Some("MISSING_ACL".to_string());
    bad.interfaces.insert("Ethernet1".to_string(), e1);

    let mut e2 = InterfaceConfig::new("Ethernet2");
    e2.l3_mut()
        .ipv4_addresses
        .push("10.1.0.2/24".parse().expect("v4"));
    e2.l3_mut()
        .ipv6_addresses
        .push("2001:db8:1::2/64".parse().expect("v6"));
    e2.bundle_id = Some(Box::new("Po99".to_string()));
    bad.interfaces.insert("Ethernet2".to_string(), e2);

    let mut e3 = InterfaceConfig::new("Ethernet3");
    e3.l3_mut().unnumbered_donor = Some("Ethernet4".to_string());
    bad.interfaces.insert("Ethernet3".to_string(), e3);
    let mut e4 = InterfaceConfig::new("Ethernet4");
    e4.l3_mut().unnumbered_donor = Some("Ethernet3".to_string());
    bad.interfaces.insert("Ethernet4".to_string(), e4);

    let mut bad_bgp = BgpProcess::new(65001);
    bad_bgp.neighbors.insert(
        IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)),
        BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1))),
    );
    bad.routing.bgp_processes.push(bad_bgp);

    let mut bad_ospf = OspfProcess::new("1");
    bad_ospf.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            nssa: true,
        },
    );
    bad.routing.ospf_processes.push(bad_ospf);

    let diags = bad.validate();
    assert!(
        diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
    );
    assert!(
        diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Warning)
    );

    // 3. Second-order deep merge, tombstones, boolean overrides, and BgpAfPeerSettings projection.
    let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let v6_peer: Ipv6Addr = "2001:db8::1".parse().expect("v6");

    let mut pod = NeutralConfig::new()
        .with_vrf(NeutralVrf::new("TENANT"))
        .with_vlan(NeutralVlan::new(100))
        .with_vlan(NeutralVlan::new(200));

    let mut if1 = InterfaceConfig::new("Ethernet1");
    if1.l3_mut().local_proxy_arp = true;
    if1.l3_mut().ipv4_forwarding_enabled = true;
    if1.l3_mut().urpf_allow_default = true;
    if1.services_mut().loop_protect = true;
    if1.services_mut().ipv6_enabled = true;
    if1.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 254)),
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    pod.interfaces.insert("Ethernet1".to_string(), if1);
    pod.interfaces
        .insert("Ethernet9".to_string(), InterfaceConfig::new("Ethernet9"));

    let mut bgp_pod = BgpProcess::new(65001);
    bgp_pod.multipath_relax = true;
    bgp_pod.deterministic_med = true;
    bgp_pod.always_compare_med = true;
    bgp_pod.redistribute_connected = true;
    bgp_pod.redistribute_static = true;
    bgp_pod.redistribute_ospf = true;
    bgp_pod.redistribute_rip = true;
    bgp_pod.redistribute_eigrp = true;
    bgp_pod.auto_summary = true;

    let mut pg_pod = BgpPeerGroup::new("SPINE");
    pg_pod.remote_as = Some(65000);
    pg_pod.as_override = true;
    assert!(pg_pod.af_settings().as_override);
    bgp_pod.peer_groups.insert("SPINE".to_string(), pg_pod);

    let mut nbr1 = BgpNeighbor::new(peer1);
    nbr1.remote_as = Some(65000);
    nbr1.peer_group = Some("SPINE".to_string());
    nbr1.next_hop_self = true;
    nbr1.route_reflector_client = true;
    nbr1.send_community = true;
    nbr1.send_extended_community = true;
    nbr1.default_originate = true;
    nbr1.as_override = true;
    nbr1.maximum_prefix = Some(BgpMaximumPrefix::new(5000));
    assert_eq!(
        nbr1.af_settings().maximum_prefix.map(|m| m.limit),
        Some(5000)
    );
    bgp_pod.neighbors.insert(peer1, nbr1);
    bgp_pod.neighbors.insert(peer2, BgpNeighbor::new(peer2));

    bgp_pod.interface_neighbors.insert(
        "Ethernet1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet1".to_string(),
            peer_group: Some("SPINE".to_string()),
            remote_as: Some(65000),
            remote_as_external: false,
            extended_nexthop: false,
            enabled: None,
        },
    );

    let mut v6_nbr_pod = BgpIpv6Neighbor::new(v6_peer);
    v6_nbr_pod.allowas_in = Some(2);
    v6_nbr_pod.as_override = true;
    assert!(v6_nbr_pod.af_settings().as_override);
    let mut v6_af_pod = BgpIpv6UnicastConfig::default();
    v6_af_pod.activated_neighbors.push(v6_nbr_pod);
    bgp_pod.ipv6_unicast = Some(v6_af_pod);
    pod.routing.bgp_processes.push(bgp_pod);

    let mut ospf_pod = OspfProcess::new("1");
    ospf_pod.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            nssa: false,
        },
    );
    pod.routing.ospf_processes.push(ospf_pod);

    let mut leaf = NeutralConfig::new();
    let mut bgp_leaf = BgpProcess::new(65001);
    let mut pg_leaf = BgpPeerGroup::new("SPINE");
    pg_leaf.description = Some("spine-pg".to_string());
    bgp_leaf.peer_groups.insert("SPINE".to_string(), pg_leaf);
    let mut nbr1_leaf = BgpNeighbor::new(peer1);
    nbr1_leaf.description = Some("spine-01".to_string());
    bgp_leaf.neighbors.insert(peer1, nbr1_leaf);
    bgp_leaf.interface_neighbors.insert(
        "Ethernet1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet1".to_string(),
            peer_group: None,
            remote_as: None,
            remote_as_external: false,
            extended_nexthop: true,
            enabled: None,
        },
    );
    let mut v6_af_leaf = BgpIpv6UnicastConfig::default();
    let mut v6_nbr_leaf = BgpIpv6Neighbor::new(v6_peer);
    v6_nbr_leaf.import_policy = Some("V6_IN".to_string());
    v6_af_leaf.activated_neighbors.push(v6_nbr_leaf);
    bgp_leaf.ipv6_unicast = Some(v6_af_leaf);
    leaf.routing.bgp_processes.push(bgp_leaf);
    let mut ospf_leaf = OspfProcess::new("1");
    ospf_leaf.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: false,
            nssa: false,
        },
    );
    leaf.routing.ospf_processes.push(ospf_leaf);

    let opts = MergeOptions::default()
        .without_interface("Ethernet9")
        .without_vrf("TENANT")
        .without_vlan(200)
        .without_bgp_neighbor("default", peer2)
        .with_bool_override("interfaces.Ethernet1.l3.local_proxy_arp", false)
        .with_bool_override("interfaces.Ethernet1.l3.ipv4_forwarding_enabled", false)
        .with_bool_override("interfaces.Ethernet1.l3.urpf_allow_default", false)
        .with_bool_override("interfaces.Ethernet1.services.loop_protect", false)
        .with_bool_override("interfaces.Ethernet1.services.ipv6_enabled", false)
        .with_bool_override("interfaces.Ethernet1.fhrp.hsrp.1.preempt", false)
        .with_bool_override("routing.bgp.default.65001.multipath_relax", false)
        .with_bool_override("routing.bgp.default.65001.deterministic_med", false)
        .with_bool_override("routing.bgp.default.65001.always_compare_med", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_connected", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_static", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_ospf", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_rip", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_eigrp", false)
        .with_bool_override("routing.bgp.default.65001.auto_summary", false)
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.1.enabled",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.1.next_hop_self",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.1.route_reflector_client",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.1.send_community",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.1.send_extended_community",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.1.default_originate",
            false,
        );

    let merged = pod.merge_with_opts(&leaf, opts);
    assert!(!merged.interfaces.contains_key("Ethernet9"));
    assert!(!merged.vrfs.contains_key("TENANT"));
    assert_eq!(
        merged.routing.bgp_processes[0].neighbors[&peer1].remote_as,
        Some(65000)
    );
    assert!(!merged.routing.bgp_processes[0].neighbors[&peer1].is_enabled());
    assert!(merged.routing.ospf_processes[0].areas[&10].stub);
}
