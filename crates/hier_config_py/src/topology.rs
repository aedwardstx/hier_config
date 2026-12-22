//! `PyO3` bindings for multi-device network topology snapshots (`hier_config_topology`)
//! and snapshot-scoped verification questions (`hier_config_questions`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use hier_config_auditors::{
    ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyScannerQuestion, RouteLeakScenario,
    RouteLeakSimulationQuestion, SiteSymmetryQuestion,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, SlaEvaluator, StartLocation};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, LowerError, LoweringMode,
    LoweringOptions, NeutralDeviceConfig, PortRange, RoutePolicyAction, StructureKind,
};
use hier_config_minesweeper::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, CompareFiltersQuestion, CompareRoutePoliciesQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, DetectLoopsQuestion, EvpnRibQuestion,
    FileParseStatusQuestion, FindMatchingFilterLinesQuestion, IpsecEdgesQuestion,
    IsisEdgesQuestion, IsisSessionCompatibilityQuestion, LinuxTcQosQuestion,
    MlagPropertiesQuestion, MultipathConsistencyQuestion, NatRulesQuestion, NfvChainsQuestion,
    NodePropertiesQuestion, OspfSessionCompatibilityQuestion, OutliersQuestion, PolicyPathQuestion,
    PrefixTracerQuestion, ReferencedStructuresQuestion, SdWanPathsQuestion,
    SearchRoutePoliciesQuestion, StpTopologyQuestion, VirtualServersQuestion,
    VrrpHsrpPropertiesQuestion, VxlanEdgesQuestion, VxlanVniPropertiesQuestion,
    ZonePoliciesQuestion,
};
use hier_config_questions_core::{
    AnswerTable, BgpRibQuestion, BidirectionalTracerouteQuestion, DifferentialReachabilityQuestion,
    EdgesQuestion, EigrpEdgesQuestion, FilterLineReachabilityQuestion,
    FleetUnknownsSummaryQuestion, IpOwnersQuestion, LpmRoutesQuestion, QuestionError,
    ReachabilityQuestion, ResolveInterfaceSpecifierQuestion, ResolveNodeSpecifierQuestion,
    RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UnknownsLedger, UnknownsLedgerQuestion, UnusedStructuresQuestion,
};
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::{
    DeviceSource, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot,
    NodeInterface, SynthesizedTopology,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::base::PyHConfigBase;
use crate::errors::lower_err_to_py;
use crate::neutral::{PyNeutralConfig, parse_platform_arg};
use crate::questions::{
    PyAnswerTable, PyFlow, PyTrace, build_header_constraint, parse_disposition, parse_edge_type,
    parse_ir_prefix, parse_route_protocol, question_err_to_py,
};
use crate::root::PyHConfig;
use crate::tree::PyRwLockExt;

type L1EdgeTuple = (String, String, String, String);
type L2EdgeTuple = (String, String, Option<u16>, String, String, Option<u16>);
type L3EdgeTuple = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

fn build_start_location(node: String, vrf: String, interface: Option<String>) -> StartLocation {
    match interface {
        Some(iface) => StartLocation::interface(node, iface),
        None => StartLocation::node_vrf(node, vrf),
    }
}

fn build_traceroute_question(
    start_node: &str,
    flow: Flow,
    start_vrf: &str,
    start_interface: Option<String>,
    max_hops: Option<usize>,
) -> TracerouteQuestion {
    let start = build_start_location(start_node.to_owned(), start_vrf.to_owned(), start_interface);
    let mut question = TracerouteQuestion::new(start, flow);
    if let Some(hops) = max_hops {
        question = question.with_max_hops(hops);
    }
    question
}

fn parse_u32_range_tuple(
    bounds: (u32, u32),
    label: &str,
) -> PyResult<std::ops::RangeInclusive<u32>> {
    if bounds.0 > bounds.1 {
        return Err(PyValueError::new_err(format!(
            "{label} range start ({}) must be <= end ({})",
            bounds.0, bounds.1
        )));
    }
    Ok(bounds.0..=bounds.1)
}

fn parse_u32_range_py(
    val: &Bound<'_, PyAny>,
    label: &str,
) -> PyResult<std::ops::RangeInclusive<u32>> {
    if let Ok(single) = val.extract::<u32>() {
        return Ok(single..=single);
    }
    if let Ok((lo, hi)) = val.extract::<(u32, u32)>() {
        return parse_u32_range_tuple((lo, hi), label);
    }
    if let Ok(vec) = val.extract::<Vec<u32>>()
        && vec.len() == 2
    {
        return parse_u32_range_tuple((vec[0], vec[1]), label);
    }
    Err(PyValueError::new_err(format!(
        "{label} must be an int or (min, max) tuple of ints"
    )))
}

#[allow(clippy::too_many_arguments)]
fn build_bgp_route_constraints(
    prefix: Option<String>,
    min_prefix_len: Option<u8>,
    max_prefix_len: Option<u8>,
    communities: Option<Vec<String>>,
    forbidden_communities: Option<Vec<String>>,
    as_path_regex: Option<String>,
    local_preference: Option<(u32, u32)>,
    med: Option<(u32, u32)>,
    tag: Option<(u32, u32)>,
    next_hop_prefix: Option<String>,
) -> PyResult<BgpRouteConstraints> {
    let mut constraints = BgpRouteConstraints::new();
    if let Some(raw_prefix) = prefix {
        constraints = constraints.with_prefix(PrefixSpaceConstraint::new(
            parse_ir_prefix(&raw_prefix)?,
            min_prefix_len,
            max_prefix_len,
        ));
    } else if min_prefix_len.is_some() || max_prefix_len.is_some() {
        let any_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        constraints = constraints.with_prefix(PrefixSpaceConstraint::new(
            IpPrefix::V4(any_v4),
            min_prefix_len,
            max_prefix_len,
        ));
    }
    if let Some(comms) = communities {
        for c in comms {
            constraints = constraints.with_required_community(c);
        }
    }
    if let Some(fcomms) = forbidden_communities {
        for c in fcomms {
            constraints = constraints.with_forbidden_community(c);
        }
    }
    if let Some(re) = as_path_regex {
        constraints = constraints.with_as_path_regex(re);
    }
    if let Some(lp) = local_preference {
        constraints =
            constraints.with_local_preference(parse_u32_range_tuple(lp, "local_preference")?);
    }
    if let Some(m) = med {
        constraints = constraints.with_med(parse_u32_range_tuple(m, "med")?);
    }
    if let Some(t) = tag {
        constraints = constraints.with_tag(parse_u32_range_tuple(t, "tag")?);
    }
    if let Some(nh) = next_hop_prefix {
        constraints =
            constraints.with_next_hop_prefix(PrefixSpaceConstraint::subtree(parse_ir_prefix(&nh)?));
    }
    Ok(constraints)
}

fn apply_prefix_and_comm_dict_fields(
    dict: &Bound<'_, PyDict>,
    mut constraints: BgpRouteConstraints,
) -> PyResult<BgpRouteConstraints> {
    if let Some(v) = dict.get_item("prefix")? {
        let raw: String = v.extract()?;
        constraints =
            constraints.with_prefix(PrefixSpaceConstraint::subtree(parse_ir_prefix(&raw)?));
    }
    if let Some(v) = dict.get_item("prefixes")? {
        for raw in v.extract::<Vec<String>>()? {
            constraints =
                constraints.with_prefix(PrefixSpaceConstraint::subtree(parse_ir_prefix(&raw)?));
        }
    }
    for key in ["communities", "required_communities"] {
        if let Some(v) = dict.get_item(key)? {
            for c in v.extract::<Vec<String>>()? {
                constraints = constraints.with_required_community(c);
            }
        }
    }
    if let Some(v) = dict.get_item("forbidden_communities")? {
        for c in v.extract::<Vec<String>>()? {
            constraints = constraints.with_forbidden_community(c);
        }
    }
    if let Some(v) = dict.get_item("next_hop_prefix")? {
        let raw: String = v.extract()?;
        constraints = constraints
            .with_next_hop_prefix(PrefixSpaceConstraint::subtree(parse_ir_prefix(&raw)?));
    }
    if let Some(v) = dict.get_item("next_hop_prefixes")? {
        for raw in v.extract::<Vec<String>>()? {
            constraints = constraints
                .with_next_hop_prefix(PrefixSpaceConstraint::subtree(parse_ir_prefix(&raw)?));
        }
    }
    if let Some(v) = dict.get_item("next_hop_self")? {
        constraints = constraints.with_next_hop_self(v.extract::<bool>()?);
    }
    Ok(constraints)
}

fn apply_scalar_dict_fields(
    dict: &Bound<'_, PyDict>,
    mut constraints: BgpRouteConstraints,
) -> PyResult<BgpRouteConstraints> {
    if let Some(v) = dict.get_item("as_path_regex")? {
        constraints = constraints.with_as_path_regex(v.extract::<String>()?);
    }
    if let Some(v) = dict.get_item("as_path_length")? {
        constraints = constraints.with_as_path_length(parse_u32_range_py(&v, "as_path_length")?);
    }
    if let Some(v) = dict.get_item("as_path_prefix")? {
        constraints = constraints.with_as_path_prefix(v.extract::<Vec<u32>>()?);
    }
    if let Some(v) = dict.get_item("local_preference")? {
        constraints =
            constraints.with_local_preference(parse_u32_range_py(&v, "local_preference")?);
    }
    if let Some(v) = dict.get_item("med")? {
        constraints = constraints.with_med(parse_u32_range_py(&v, "med")?);
    }
    if let Some(v) = dict.get_item("tag")? {
        constraints = constraints.with_tag(parse_u32_range_py(&v, "tag")?);
    }
    if let Some(v) = dict.get_item("weight")? {
        constraints = constraints.with_weight(parse_u32_range_py(&v, "weight")?);
    }
    if let Some(v) = dict.get_item("color")? {
        constraints = constraints.with_color(parse_u32_range_py(&v, "color")?);
    }
    if let Some(v) = dict.get_item("color2")? {
        constraints = constraints.with_color2(parse_u32_range_py(&v, "color2")?);
    }
    Ok(constraints)
}

fn parse_bgp_route_constraints_dict(dict: &Bound<'_, PyDict>) -> PyResult<BgpRouteConstraints> {
    let constraints = apply_prefix_and_comm_dict_fields(dict, BgpRouteConstraints::new())?;
    apply_scalar_dict_fields(dict, constraints)
}

fn parse_ip_addr(raw: &str, label: &str) -> PyResult<IpAddr> {
    raw.trim()
        .parse()
        .map_err(|e| PyValueError::new_err(format!("invalid {label} '{raw}': {e}")))
}

fn parse_ip_protocol_name(raw: &str) -> PyResult<u8> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmp" => Ok(1),
        "icmpv6" => Ok(58),
        other => other.parse::<u8>().map_err(|_| {
            PyValueError::new_err(format!(
                "unknown protocol '{raw}': expected 'tcp', 'udp', 'icmp', 'icmpv6', or 0..=255"
            ))
        }),
    }
}

fn parse_permit_deny<T>(raw: &str, kind: &str, permit: T, deny: T) -> PyResult<T> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "permit" => Ok(permit),
        "deny" => Ok(deny),
        other => Err(PyValueError::new_err(format!(
            "unknown {kind} '{other}': expected 'permit' or 'deny'"
        ))),
    }
}

#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct BatchLoadOptions {
    retain_residual: bool,
    active_only: bool,
    preprocess: bool,
    detect_platform: bool,
}

fn parse_and_lower_single(
    platform: Platform,
    raw_text: &str,
    opts: BatchLoadOptions,
) -> Result<NeutralDeviceConfig, String> {
    let effective_platform = if opts.detect_platform {
        hier_config_codecs::detect_platform_override(platform, raw_text)
    } else {
        platform
    };
    let preprocessed;
    let text_to_parse = if opts.preprocess {
        preprocessed = hier_config_codecs::preprocess_config_text(effective_platform, raw_text);
        preprocessed.as_str()
    } else {
        raw_text
    };
    let codec = hier_config_codecs::codec_for_platform(effective_platform)
        .ok_or_else(|| LowerError::UnsupportedPlatform(effective_platform).to_string())?;
    let lower_opts = LoweringOptions {
        mode: if opts.active_only {
            LoweringMode::ActiveOnly
        } else {
            LoweringMode::Full
        },
        retain_provenance: false,
        retain_residual: opts.retain_residual,
    };
    let tree = Tree::from_str(effective_platform, text_to_parse).map_err(|err| err.to_string())?;
    if opts.retain_residual {
        hier_config_ir::lower_tree_with_codec_opts(&tree, codec, lower_opts)
            .map_err(|err| err.to_string())
    } else {
        let device = hier_config_ir::lower_tree_model_only_with_codec_opts(tree, codec, lower_opts)
            .map_err(|err| err.to_string())?;
        Ok(device)
    }
}

const MAX_BATCH_WORKERS: usize = 8;

fn load_batch_parallel_inner(
    snap: &mut NetworkSnapshot,
    work: &[(String, Platform, String)],
    from_files: bool,
    opts: BatchLoadOptions,
    strict: bool,
) -> (bool, BTreeMap<String, String>) {
    if work.is_empty() {
        return (false, BTreeMap::new());
    }
    let num_workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(work.len())
        .min(MAX_BATCH_WORKERS);

    let mut order: Vec<usize> = (0..work.len()).collect();
    if from_files {
        order.sort_by_cached_key(|&idx| {
            std::cmp::Reverse(std::fs::metadata(&work[idx].2).map_or(0, |m| m.len()))
        });
    } else {
        order.sort_by_cached_key(|&idx| std::cmp::Reverse(work[idx].2.len()));
    }

    let next_pos = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let mut failed = BTreeMap::new();
    let mut inserted_any = false;

    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(
            usize,
            String,
            Result<(NeutralDeviceConfig, Option<usize>), String>,
        )>(num_workers * 2);

        for _ in 0..num_workers {
            let tx_worker = tx.clone();
            let next_ref = &next_pos;
            let abort_ref = &abort;
            let order_ref = order.as_slice();
            scope.spawn(move || {
                loop {
                    if abort_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    let pos = next_ref.fetch_add(1, Ordering::Relaxed);
                    if pos >= order_ref.len() {
                        break;
                    }
                    let idx = order_ref[pos];
                    let (name, platform, payload) = &work[idx];
                    let res = if from_files {
                        std::fs::read_to_string(payload)
                            .map_err(|err| format!("failed to read '{payload}': {err}"))
                            .and_then(|text| {
                                let raw_lines = DeviceSource::count_non_comment_lines(&text);
                                parse_and_lower_single(*platform, &text, opts)
                                    .map(|cfg| (cfg, Some(raw_lines)))
                            })
                    } else {
                        parse_and_lower_single(*platform, payload, opts).map(|cfg| (cfg, None))
                    };
                    if tx_worker.send((idx, name.clone(), res)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);

        for (idx, name, res) in rx {
            match res {
                Ok((cfg, raw_lines)) => {
                    if from_files {
                        let path = &work[idx].2;
                        let mut source =
                            DeviceSource::new(cfg.residual.tree.driver.platform, path.clone());
                        if let Some(count) = raw_lines {
                            source = source.with_raw_non_comment_lines(count);
                        }
                        snap.set_device_source(name.clone(), source);
                    }
                    snap.insert_devices(std::iter::once((name, cfg)));
                    inserted_any = true;
                }
                Err(msg) => {
                    failed.insert(name, msg);
                    if strict {
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        }
    });

    if inserted_any {
        crate::purge_allocator();
    }

    (inserted_any, failed)
}

fn format_batch_load_errors(failed: &BTreeMap<String, String>) -> String {
    use std::fmt::Write as _;
    let mut msg = format!("failed to load {} device(s):", failed.len());
    for (idx, (name, err)) in failed.iter().take(5).enumerate() {
        if idx > 0 {
            msg.push(';');
        }
        let _ = write!(msg, " {name}: {err}");
    }
    if failed.len() > 5 {
        let remaining = failed.len() - 5;
        let _ = write!(msg, "; ... (+{remaining} more)");
    }
    msg
}

fn hydrate_single_device_in_snapshot(
    snap: &mut NetworkSnapshot,
    device_name: &str,
) -> Result<usize, String> {
    snap.hydrate_device_from_residual_or_source::<_, _, String>(
        device_name,
        |device| {
            let platform = device.residual.tree.driver.platform;
            let codec = hier_config_codecs::codec_for_platform(platform)
                .ok_or_else(|| LowerError::UnsupportedPlatform(platform).to_string())?;
            hier_config_ir::lower_tree_with_codec_opts(
                &device.residual.tree,
                codec,
                LoweringOptions::full(),
            )
            .map_err(|err| err.to_string())
        },
        |source| {
            let text = std::fs::read_to_string(&source.file_path)
                .map_err(|err| format!("failed to read '{}': {err}", source.file_path))?;
            parse_and_lower_single(
                source.platform,
                &text,
                BatchLoadOptions {
                    retain_residual: false,
                    active_only: false,
                    preprocess: true,
                    detect_platform: true,
                },
            )
        },
    )
}

/// Multi-device network snapshot holding vendor-neutral device configurations,
/// end-host definitions, and optional explicit Layer 1 physical wiring.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "NetworkSnapshot")]
#[derive(Debug)]
pub struct PyNetworkSnapshot {
    inner: RwLock<Arc<NetworkSnapshot>>,
    cached_topology: RwLock<Option<Arc<SynthesizedTopology>>>,
    cached_dataplane: RwLock<Option<Dataplane>>,
}

impl PyNetworkSnapshot {
    pub(crate) fn from_snapshot(snapshot: NetworkSnapshot) -> Self {
        Self {
            inner: RwLock::new(Arc::new(snapshot)),
            cached_topology: RwLock::new(None),
            cached_dataplane: RwLock::new(None),
        }
    }

    pub(crate) fn snapshot_clone(&self) -> PyResult<Arc<NetworkSnapshot>> {
        self.inner.read_py().map(|guard| Arc::clone(&*guard))
    }

    fn mutate_snapshot<T>(
        &self,
        f: impl FnOnce(&mut NetworkSnapshot) -> PyResult<T>,
    ) -> PyResult<T> {
        let mut guard = self.inner.write_py()?;
        let out = f(Arc::make_mut(&mut *guard))?;
        drop(guard);
        self.invalidate_cache()?;
        Ok(out)
    }

    fn replace_snapshot(&self, f: impl FnOnce(NetworkSnapshot) -> NetworkSnapshot) -> PyResult<()> {
        self.mutate_snapshot(|snap| {
            let updated = f(std::mem::take(snap));
            *snap = updated;
            Ok(())
        })
    }

    fn snapshot_with_hydrated_structures(
        &self,
        py: Python<'_>,
        nodes: Option<&[String]>,
        names: &[&str],
        kinds: &[StructureKind],
    ) -> PyResult<Arc<NetworkSnapshot>> {
        let snapshot = self.snapshot_clone()?;
        if names.is_empty() || kinds.is_empty() {
            return Ok(snapshot);
        }
        let has_matching_dormant = |device: &NeutralDeviceConfig| {
            device
                .neutral
                .dormant_structures
                .as_deref()
                .is_some_and(|ds| {
                    ds.iter()
                        .any(|s| kinds.contains(&s.kind) && names.iter().any(|n| *n == s.name))
                })
        };
        let to_hydrate: Vec<String> = match nodes {
            Some(target_nodes) => target_nodes
                .iter()
                .filter(|name| snapshot.device(name).is_some_and(has_matching_dormant))
                .cloned()
                .collect(),
            None => snapshot
                .devices()
                .iter()
                .filter(|(_, device)| has_matching_dormant(device))
                .map(|(name, _)| name.clone())
                .collect(),
        };
        if to_hydrate.is_empty() {
            return Ok(snapshot);
        }
        let mut snap = NetworkSnapshot::clone(&snapshot);
        let (updated_snap, promoted_total) = py
            .detach(move || {
                let mut total = 0usize;
                for device_name in &to_hydrate {
                    total += hydrate_single_device_in_snapshot(&mut snap, device_name)?;
                }
                Ok::<(NetworkSnapshot, usize), String>((snap, total))
            })
            .map_err(PyValueError::new_err)?;
        if promoted_total > 0 {
            let arc_snap = Arc::new(updated_snap);
            *self.inner.write_py()? = Arc::clone(&arc_snap);
            self.invalidate_cache()?;
            return Ok(arc_snap);
        }
        Ok(snapshot)
    }

    fn hydrate_acls_if_filtered(
        &self,
        py: Python<'_>,
        nodes: Option<&[String]>,
        filters: Option<&[String]>,
    ) -> PyResult<Arc<NetworkSnapshot>> {
        if let Some(flist) = filters {
            let refs: Vec<&str> = flist.iter().map(String::as_str).collect();
            self.snapshot_with_hydrated_structures(
                py,
                nodes,
                &refs,
                &[StructureKind::Ipv4Acl, StructureKind::Ipv6Acl],
            )
        } else {
            self.snapshot_clone()
        }
    }

    pub(crate) fn synthesized_topology(
        &self,
        py: Python<'_>,
    ) -> PyResult<Arc<SynthesizedTopology>> {
        if let Some(topo) = self.cached_topology.read_py()?.as_ref() {
            return Ok(Arc::clone(topo));
        }
        let snapshot = self.snapshot_clone()?;
        let topo = Arc::new(py.detach(move || snapshot.synthesize()));
        *self.cached_topology.write_py()? = Some(Arc::clone(&topo));
        Ok(topo)
    }

    pub(crate) fn dataplane(&self, py: Python<'_>) -> PyResult<Dataplane> {
        self.dataplane_with_mode(py, true)
    }

    pub(crate) fn dataplane_with_mode(
        &self,
        py: Python<'_>,
        lazy_fibs: bool,
    ) -> PyResult<Dataplane> {
        if let Some(dp) = self.cached_dataplane.read_py()?.as_ref() {
            return Ok(dp.clone());
        }
        let snapshot = self.snapshot_clone()?;
        let topology = self.synthesized_topology(py)?;
        let dp = py.detach(move || {
            Dataplane::from_snapshot_arc_with_topology(snapshot, topology, lazy_fibs)
        });
        *self.cached_dataplane.write_py()? = Some(dp.clone());
        Ok(dp)
    }

    fn invalidate_cache(&self) -> PyResult<()> {
        *self.cached_topology.write_py()? = None;
        *self.cached_dataplane.write_py()? = None;
        Ok(())
    }

    fn run_snap_table(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&NetworkSnapshot) -> AnswerTable + Send,
    ) -> PyResult<PyAnswerTable> {
        let snapshot = self.snapshot_clone()?;
        Ok(PyAnswerTable::from_table(py.detach(move || f(&snapshot))))
    }

    fn run_snap_table_err(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&NetworkSnapshot) -> Result<AnswerTable, QuestionError> + Send,
    ) -> PyResult<PyAnswerTable> {
        let snapshot = self.snapshot_clone()?;
        let table = py
            .detach(move || f(&snapshot))
            .map_err(question_err_to_py)?;
        Ok(PyAnswerTable::from_table(table))
    }

    fn run_dp_table(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Dataplane) -> AnswerTable + Send,
    ) -> PyResult<PyAnswerTable> {
        let dp = self.dataplane(py)?;
        Ok(PyAnswerTable::from_table(py.detach(move || f(&dp))))
    }

    fn run_dp_table_err(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Dataplane) -> Result<AnswerTable, QuestionError> + Send,
    ) -> PyResult<PyAnswerTable> {
        let dp = self.dataplane(py)?;
        let table = py.detach(move || f(&dp)).map_err(question_err_to_py)?;
        Ok(PyAnswerTable::from_table(table))
    }

    fn run_batch_load(
        &self,
        py: Python<'_>,
        items: Vec<(String, Py<PyAny>, String)>,
        from_files: bool,
        opts: BatchLoadOptions,
        strict: bool,
    ) -> PyResult<BTreeMap<String, String>> {
        let mut work = Vec::with_capacity(items.len());
        for (name, platform_obj, payload) in items {
            let platform = parse_platform_arg(platform_obj.bind(py))?;
            work.push((name, platform, payload));
        }
        if work.is_empty() {
            return Ok(BTreeMap::new());
        }
        let snap_arc = self.snapshot_clone()?;
        let mut snap = NetworkSnapshot::clone(&snap_arc);
        let (updated_snap, inserted_any, failed) = py.detach(move || {
            let (inserted_any, failed) =
                load_batch_parallel_inner(&mut snap, &work, from_files, opts, strict);
            (snap, inserted_any, failed)
        });
        if strict && !failed.is_empty() {
            return Err(PyValueError::new_err(format_batch_load_errors(&failed)));
        }
        if inserted_any {
            *self.inner.write_py()? = Arc::new(updated_snap);
            self.invalidate_cache()?;
        }
        Ok(failed)
    }
}

macro_rules! impl_network_snapshot_pymethods {
    (@acc [ $($out:tt)* ]) => {
        #[allow(
            trivial_casts,
            unsafe_op_in_unsafe_fn,
            clippy::ptr_as_ptr,
            clippy::borrow_as_ptr,
            clippy::ref_as_ptr
        )]
        const _: () = {
            #[pyo3_stub_gen::derive::gen_stub_pymethods]
            #[pymethods]
            impl PyNetworkSnapshot {
                $($out)*
            }
        };
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* batch_load $name:ident ($from_files:expr); $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (
                items,
                *,
                retain_residual = false,
                active_only = true,
                preprocess = true,
                detect_platform = true,
                strict = true,
            ))]
            #[allow(clippy::fn_params_excessive_bools, clippy::too_many_arguments)]
            #[gen_stub(override_return_type(type_repr="dict[str, str]", imports=()))]
            fn $name(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="list[tuple[str, hier_config.models.Platform | str, str]]", imports=("hier_config.models")))]
                items: Vec<(String, Py<PyAny>, String)>,
                #[gen_stub(override_type(type_repr="bool", imports=()))] retain_residual: bool,
                #[gen_stub(override_type(type_repr="bool", imports=()))] active_only: bool,
                #[gen_stub(override_type(type_repr="bool", imports=()))] preprocess: bool,
                #[gen_stub(override_type(type_repr="bool", imports=()))] detect_platform: bool,
                #[gen_stub(override_type(type_repr="bool", imports=()))] strict: bool,
            ) -> PyResult<BTreeMap<String, String>> {
                self.run_batch_load(
                    py,
                    items,
                    $from_files,
                    BatchLoadOptions {
                        retain_residual,
                        active_only,
                        preprocess,
                        detect_platform,
                    },
                    strict,
                )
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* snap_nodes $name:ident => $q:ty; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (*, nodes = None))]
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="list[str] | None", imports=()))]
                nodes: Option<Vec<String>>,
            ) -> PyResult<PyAnswerTable> {
                let mut question = <$q>::new();
                if let Some(n) = nodes {
                    question = question.with_nodes(n);
                }
                self.run_snap_table(py, move |s| question.execute(s))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* dp_nodes $name:ident => $q:ty; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (*, nodes = None))]
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="list[str] | None", imports=()))]
                nodes: Option<Vec<String>>,
            ) -> PyResult<PyAnswerTable> {
                let mut question = <$q>::new();
                if let Some(n) = nodes {
                    question = question.with_nodes(n);
                }
                self.run_dp_table(py, move |dp| question.execute(dp))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* dp_zero $name:ident => $q:ty; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(&self, py: Python<'_>) -> PyResult<PyAnswerTable> {
                let question = <$q>::new();
                self.run_dp_table(py, move |dp| question.execute(dp))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* dp_zero_err $name:ident => $q:ty; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(&self, py: Python<'_>) -> PyResult<PyAnswerTable> {
                let question = <$q>::new();
                self.run_dp_table_err(py, move |dp| question.execute(dp))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* snap_zero $name:ident => $q:ty; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(&self, py: Python<'_>) -> PyResult<PyAnswerTable> {
                let question = <$q>::new();
                self.run_snap_table(py, move |s| question.execute(s))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* specifier $name:ident => $q:ty; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (specifier))]
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="str", imports=()))] specifier: &str,
            ) -> PyResult<PyAnswerTable> {
                let question = <$q>::new(specifier);
                self.run_snap_table_err(py, move |s| question.execute(s))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* cloud_json $name:ident => $loader:path; $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (json_str))]
            fn $name(
                &self,
                #[gen_stub(override_type(type_repr="str", imports=()))] json_str: &str,
            ) -> PyResult<()> {
                self.mutate_snapshot(|snap| {
                    $loader(snap, json_str)
                        .map(|_| ())
                        .map_err(|err| PyValueError::new_err(err.to_string()))
                })
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* trace_table $name:ident ($body:expr); $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None, max_hops = None))]
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="str", imports=()))] start_node: &str,
                #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
                #[gen_stub(override_type(type_repr="str", imports=()))] start_vrf: &str,
                #[gen_stub(override_type(type_repr="str | None", imports=()))] start_interface: Option<String>,
                #[gen_stub(override_type(type_repr="int | None", imports=()))] max_hops: Option<usize>,
            ) -> PyResult<PyAnswerTable> {
                let runner: fn(&Self, Python<'_>, &str, Flow, &str, Option<String>, Option<usize>) -> PyResult<PyAnswerTable> = $body;
                runner(self, py, start_node, flow.inner, start_vrf, start_interface, max_hops)
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] raw { $($item:tt)* } $($rest:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [ $($out)* $($item)* ] $($rest)*);
    };
    ($($body:tt)*) => {
        impl_network_snapshot_pymethods!(@acc [] $($body)*);
    };
}

impl_network_snapshot_pymethods! {
    raw {
        /// Creates an empty `NetworkSnapshot`.
        #[new]
        fn new() -> Self {
            Self::from_snapshot(NetworkSnapshot::new())
        }

        /// Returns an `O(1)` copy-on-write fork of this snapshot for incremental change modeling.
        #[gen_stub(override_return_type(type_repr="NetworkSnapshot", imports=()))]
        fn fork(&self) -> PyResult<Self> {
            Ok(Self {
                inner: RwLock::new(self.snapshot_clone()?),
                cached_topology: RwLock::new(None),
                cached_dataplane: RwLock::new(None),
            })
        }

        /// Inserts a named `NeutralConfig` device into this snapshot.
        #[pyo3(signature = (name, neutral_config))]
        #[gen_stub(override_return_type(type_repr="None", imports=()))]
        fn add_device(
            &self,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))]
            neutral_config: &PyNeutralConfig,
        ) -> PyResult<()> {
            self.replace_snapshot(|snap| {
                snap.with_device(name, (*neutral_config.to_device_config()).clone())
            })
        }

        /// Lowers a vendor `HConfig` to `NeutralConfig` and inserts it under `name`.
        #[pyo3(signature = (name, hconfig))]
        #[gen_stub(override_return_type(type_repr="None", imports=()))]
        fn add_hconfig(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="HConfig", imports=()))] hconfig: &Bound<'_, PyAny>,
        ) -> PyResult<()> {
            let hconfig_ref = hconfig.extract::<PyRef<'_, PyHConfig>>()?;
            let base: &PyHConfigBase = hconfig_ref.as_ref();
            base.tree.sync_rules(py)?;
            let shared = Arc::clone(&base.tree);
            let device = py.detach(move || {
                let tree = shared.tree.read_py()?;
                hier_config_codecs::lower_tree(&tree).map_err(lower_err_to_py)
            })?;
            self.replace_snapshot(|snap| snap.with_device(name, device))
        }
    }

    /// Parses and lowers a batch of `(device_name, platform, config_text)` tuples in
    /// parallel across native Rust worker threads (releasing the GIL) and inserts all
    /// succeeded devices into this snapshot in a single batch mutation.
    ///
    /// Returns a dict mapping failed `device_name -> error_message`, or raises
    /// `ValueError` if `strict=True` and any device failed.
    batch_load load_devices_parallel (false);

    /// Reads, parses, and lowers a batch of `(device_name, platform, file_path)` tuples
    /// directly in native Rust worker threads (releasing the GIL and avoiding Python
    /// string allocations for raw config files), then inserts all succeeded devices in a
    /// single batch mutation.
    ///
    /// Returns a dict mapping failed `device_name -> error_message`, or raises
    /// `ValueError` if `strict=True` and any device failed.
    batch_load load_files_parallel (true);

    raw {
        /// Promotes dormant structures for `device_name` into its active `NeutralConfig`
        /// model (from `residual.tree` when retained, or by re-reading its registered
        /// `DeviceSource` file in full lowering mode), invalidates cached topology and
        /// dataplane state, and returns the number of dormant structures promoted.
        #[pyo3(signature = (device_name))]
        #[gen_stub(override_return_type(type_repr="int", imports=()))]
        fn hydrate_device(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_name: &str,
        ) -> PyResult<usize> {
            let snap_arc = self.snapshot_clone()?;
            let mut snap = NetworkSnapshot::clone(&snap_arc);
            let name = device_name.to_owned();
            let (updated_snap, count) = py
                .detach(move || {
                    let promoted = hydrate_single_device_in_snapshot(&mut snap, &name)?;
                    Ok::<(NetworkSnapshot, usize), String>((snap, promoted))
                })
                .map_err(PyValueError::new_err)?;
            if count > 0 {
                *self.inner.write_py()? = Arc::new(updated_snap);
                self.invalidate_cache()?;
            }
            Ok(count)
        }

        /// Registers offline point-in-time FQDN / wildcard-FQDN -> IP CIDR prefix
        /// resolutions on this snapshot and invalidates cached dataplane state.
        #[pyo3(signature = (resolutions))]
        #[gen_stub(override_return_type(type_repr="None", imports=()))]
        fn set_fqdn_resolutions(
            &self,
            #[gen_stub(override_type(type_repr="dict[str, list[str]]", imports=()))]
            resolutions: BTreeMap<String, Vec<String>>,
        ) -> PyResult<()> {
            let mut parsed = Vec::with_capacity(resolutions.len());
            for (fqdn, raw_prefixes) in resolutions {
                let prefixes = raw_prefixes
                    .into_iter()
                    .map(|raw| {
                        raw.trim().parse::<IpPrefix>().map_err(|e| {
                            PyValueError::new_err(format!(
                                "invalid prefix '{raw}' for FQDN '{fqdn}': {e}"
                            ))
                        })
                    })
                    .collect::<PyResult<Vec<_>>>()?;
                parsed.push((fqdn, prefixes));
            }
            self.replace_snapshot(|snap| snap.with_fqdn_resolutions(parsed))
        }

        /// Registers offline point-in-time ISDB service -> `(prefix, protocol, port_range)`
        /// endpoint resolutions on this snapshot and invalidates cached dataplane state.
        #[pyo3(signature = (resolutions))]
        #[gen_stub(override_return_type(type_repr="None", imports=()))]
        #[allow(clippy::type_complexity)]
        fn set_isdb_resolutions(
            &self,
            #[gen_stub(override_type(type_repr="dict[str, list[tuple[str, str, tuple[int, int] | None]]]", imports=()))]
            resolutions: BTreeMap<String, Vec<(String, String, Option<(u16, u16)>)>>,
        ) -> PyResult<()> {
            let mut parsed = Vec::with_capacity(resolutions.len());
            for (service, raw_eps) in resolutions {
                let mut eps = Vec::with_capacity(raw_eps.len());
                for (raw_pfx, raw_proto, raw_port) in raw_eps {
                    let prefix: IpPrefix = raw_pfx.trim().parse().map_err(|e| {
                        PyValueError::new_err(format!(
                            "invalid prefix '{raw_pfx}' for ISDB '{service}': {e}"
                        ))
                    })?;
                    let protocol = parse_isdb_protocol(&raw_proto)?;
                    let dst_port = raw_port
                        .map(|(start, end)| {
                            PortRange::new(start, end).map_err(|e| {
                                PyValueError::new_err(format!(
                                    "invalid port range ({start}, {end}) for ISDB '{service}': {e}"
                                ))
                            })
                        })
                        .transpose()?;
                    eps.push(IsdbServiceEndpoint::new(prefix, protocol, dst_port));
                }
                parsed.push((service, eps));
            }
            self.replace_snapshot(|snap| snap.with_isdb_resolutions(parsed))
        }

        /// Binds `acl_name` to `interface_name` on `device_name` (for what-if `fork()`
        /// workflows), automatically hydrating `device_name` first if `acl_name` is
        /// currently dormant. Returns the number of dormant structures promoted.
        #[pyo3(signature = (device_name, interface_name, acl_name, *, direction = "in", ip_version = 4))]
        #[gen_stub(override_return_type(type_repr="int", imports=()))]
        fn bind_and_hydrate(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] interface_name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] acl_name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] direction: &str,
            #[gen_stub(override_type(type_repr="int", imports=()))] ip_version: u8,
        ) -> PyResult<usize> {
            let is_ingress = match direction.to_ascii_lowercase().as_str() {
                "in" | "ingress" => true,
                "out" | "egress" => false,
                other => {
                    return Err(PyValueError::new_err(format!(
                        "unsupported direction '{other}'; expected 'in' or 'out'"
                    )));
                }
            };
            let acl_kind = match ip_version {
                4 => StructureKind::Ipv4Acl,
                6 => StructureKind::Ipv6Acl,
                other => {
                    return Err(PyValueError::new_err(format!(
                        "unsupported ip_version {other}; expected 4 or 6"
                    )));
                }
            };
            let snap_arc = self.snapshot_clone()?;
            let mut snap = NetworkSnapshot::clone(&snap_arc);
            let dev_name = device_name.to_owned();
            let if_name = interface_name.to_owned();
            let acl = acl_name.to_owned();
            let (updated_snap, promoted) = py
                .detach(move || {
                    let needs_hydration = snap.device(&dev_name).is_some_and(|device| {
                        device
                            .neutral
                            .dormant_structures
                            .as_deref()
                            .is_some_and(|ds| ds.iter().any(|s| s.kind == acl_kind && s.name == acl))
                    });
                    let promoted = if needs_hydration {
                        hydrate_single_device_in_snapshot(&mut snap, &dev_name)?
                    } else {
                        0
                    };
                    let device = snap
                        .devices_mut()
                        .get_mut(&dev_name)
                        .ok_or_else(|| format!("device '{dev_name}' not found in snapshot"))?;
                    let iface = device.neutral.interfaces.get_mut(&if_name).ok_or_else(|| {
                        format!("interface '{if_name}' not found on device '{dev_name}'")
                    })?;
                    match (ip_version, is_ingress) {
                        (4, true) => iface.security_mut().ingress_ipv4_acl = Some(acl),
                        (4, false) => iface.security_mut().egress_ipv4_acl = Some(acl),
                        (_, true) => iface.security_mut().ingress_ipv6_acl = Some(acl),
                        (_, false) => iface.security_mut().egress_ipv6_acl = Some(acl),
                    }
                    snap.intern_device_policies();
                    Ok::<(NetworkSnapshot, usize), String>((snap, promoted))
                })
                .map_err(PyValueError::new_err)?;
            *self.inner.write_py()? = Arc::new(updated_snap);
            self.invalidate_cache()?;
            Ok(promoted)
        }

        /// Adds an explicit Layer 1 physical link between `(node1, interface1)` and
        /// `(node2, interface2)`.
        #[pyo3(signature = (node1, interface1, node2, interface2, *, bidirectional = true))]
        #[gen_stub(override_return_type(type_repr="None", imports=()))]
        fn add_layer1_edge(
            &self,
            #[gen_stub(override_type(type_repr="str", imports=()))] node1: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] interface1: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] node2: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] interface2: &str,
            #[gen_stub(override_type(type_repr="bool", imports=()))] bidirectional: bool,
        ) -> PyResult<()> {
            let ep1 = NodeInterface::new(node1, interface1);
            let ep2 = NodeInterface::new(node2, interface2);
            self.replace_snapshot(|snap| {
                let mut l1 = snap.raw_layer1().cloned().unwrap_or_else(Layer1Topology::new);
                if bidirectional {
                    l1.add_bidirectional_edge(ep1, ep2);
                } else {
                    l1.add_edge(Layer1Edge::new(ep1, ep2));
                }
                snap.with_layer1(l1)
            })
        }

        /// Adds an end-host endpoint (analogous to Batfish `hosts/*.json`) to this snapshot.
        #[pyo3(signature = (
            name,
            *,
            interface = "eth0",
            ipv4_addresses = None,
            ipv6_addresses = None,
            gateway_ipv4 = None,
            gateway_ipv6 = None,
            vrf = None,
            enabled = true,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="None", imports=()))]
        fn add_host(
            &self,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] interface: &str,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] ipv4_addresses: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] ipv6_addresses: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] gateway_ipv4: Option<String>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] gateway_ipv6: Option<String>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] vrf: Option<String>,
            #[gen_stub(override_type(type_repr="bool", imports=()))] enabled: bool,
        ) -> PyResult<()> {
            let mut host = HostEndpoint::new(name, interface).with_enabled(enabled);
            for raw in ipv4_addresses.into_iter().flatten() {
                let prefix: Ipv4Prefix = raw.trim().parse().map_err(|e| {
                    PyValueError::new_err(format!("invalid IPv4 prefix '{raw}': {e}"))
                })?;
                host = host.with_ipv4(prefix);
            }
            for raw in ipv6_addresses.into_iter().flatten() {
                let prefix: Ipv6Prefix = raw.trim().parse().map_err(|e| {
                    PyValueError::new_err(format!("invalid IPv6 prefix '{raw}': {e}"))
                })?;
                host = host.with_ipv6(prefix);
            }
            if let Some(gw4) = gateway_ipv4 {
                let addr: Ipv4Addr = gw4.trim().parse().map_err(|e| {
                    PyValueError::new_err(format!("invalid gateway_ipv4 '{gw4}': {e}"))
                })?;
                host = host.with_gateway_ipv4(addr);
            }
            if let Some(gw6) = gateway_ipv6 {
                let addr: Ipv6Addr = gw6.trim().parse().map_err(|e| {
                    PyValueError::new_err(format!("invalid gateway_ipv6 '{gw6}': {e}"))
                })?;
                host = host.with_gateway_ipv6(addr);
            }
            if let Some(vrf_name) = vrf {
                host = host.with_vrf(vrf_name);
            }
            self.replace_snapshot(|snap| snap.with_host(host))
        }

        /// Returns the sorted list of device names registered in this snapshot.
        #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
        fn device_names(&self) -> PyResult<Vec<String>> {
            Ok(self.inner.read_py()?.devices().keys().cloned().collect())
        }

        /// Returns the sorted list of host endpoint names registered in this snapshot.
        #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
        fn host_names(&self) -> PyResult<Vec<String>> {
            Ok(self.inner.read_py()?.hosts().keys().cloned().collect())
        }

        /// Synthesizes active Layer 1 edges as `(node1, interface1, node2, interface2)` tuples.
        #[gen_stub(override_return_type(type_repr="list[tuple[str, str, str, str]]", imports=()))]
        fn layer1_edges(&self, py: Python<'_>) -> PyResult<Vec<L1EdgeTuple>> {
            let snapshot = self.snapshot_clone()?;
            Ok(py.detach(move || {
                snapshot.synthesize_layer1().map_or_default(|l1| {
                    l1.edges()
                        .iter()
                        .map(|e| (
                            e.node1.node.clone(),
                            e.node1.interface.clone(),
                            e.node2.node.clone(),
                            e.node2.interface.clone(),
                        ))
                        .collect()
                })
            }))
        }

        /// Synthesizes Layer 2 edges as `(node1, interface1, vlan1, node2, interface2, vlan2)` tuples.
        #[gen_stub(override_return_type(type_repr="list[tuple[str, str, int | None, str, str, int | None]]", imports=()))]
        fn layer2_edges(&self, py: Python<'_>) -> PyResult<Vec<L2EdgeTuple>> {
            let snapshot = self.snapshot_clone()?;
            Ok(py.detach(move || {
                snapshot
                    .synthesize_layer2()
                    .edges()
                    .iter()
                    .map(|e| (
                        e.node1.node.clone(),
                        e.node1.interface.clone(),
                        e.node1.vlan,
                        e.node2.node.clone(),
                        e.node2.interface.clone(),
                        e.node2.vlan,
                    ))
                    .collect()
            }))
        }

        /// Synthesizes Layer 3 edges as `(node1, interface1, ip1, node2, interface2, ip2, prefix, vrf)` tuples.
        #[gen_stub(override_return_type(type_repr="list[tuple[str, str, str, str, str, str, str, str]]", imports=()))]
        fn layer3_edges(&self, py: Python<'_>) -> PyResult<Vec<L3EdgeTuple>> {
            let snapshot = self.snapshot_clone()?;
            Ok(py.detach(move || {
                snapshot
                    .synthesize_layer3()
                    .edges()
                    .iter()
                    .map(|e| (
                        e.node1.node.clone(),
                        e.node1.interface.clone(),
                        e.ip1.to_string(),
                        e.node2.node.clone(),
                        e.node2.interface.clone(),
                        e.ip2.to_string(),
                        e.prefix.to_string(),
                        e.vrf.clone(),
                    ))
                    .collect()
            }))
        }

        /// Traces a concrete `Flow` hop-by-hop from `start_node` and returns all ECMP `Trace` branches.
        #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None, max_hops = None))]
        #[gen_stub(override_return_type(type_repr="list[Trace]", imports=()))]
        fn traceroute(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] start_node: &str,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
            #[gen_stub(override_type(type_repr="str", imports=()))] start_vrf: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] start_interface: Option<String>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_hops: Option<usize>,
        ) -> PyResult<Vec<PyTrace>> {
            let dp = self.dataplane(py)?;
            let question = build_traceroute_question(start_node, flow.inner, start_vrf, start_interface, max_hops);
            let traces = py.detach(move || question.execute_traces(&dp));
            Ok(traces.into_iter().map(PyTrace::from_trace).collect())
        }
    }

    /// Traces a concrete `Flow` and returns the tabular `AnswerTable` suitable for assertions.
    trace_table traceroute_table (|slf, py, start_node, flow, start_vrf, start_interface, max_hops| {
        let q = build_traceroute_question(start_node, flow, start_vrf, start_interface, max_hops);
        slf.run_dp_table(py, move |dp| q.execute(dp))
    });

    /// Traces a concrete `Flow` forward and (when accepted) traces its stateful
    /// return flow back to the source, returning a tabular `AnswerTable`.
    trace_table bidirectional_traceroute (|slf, py, start_node, flow, start_vrf, start_interface, max_hops| {
        let start = build_start_location(start_node.to_owned(), start_vrf.to_owned(), start_interface);
        let mut q = BidirectionalTracerouteQuestion::new(start, flow);
        if let Some(hops) = max_hops {
            q = q.with_max_hops(hops);
        }
        slf.run_dp_table(py, move |dp| q.execute(dp))
    });

    raw {
        /// Runs symbolic BDD all-packets reachability over this snapshot.
        #[pyo3(signature = (
            *,
            start_node = None,
            start_vrf = "default",
            start_interface = None,
            src_ips = None,
            dst_ips = None,
            ip_protocols = None,
            src_ports = None,
            dst_ports = None,
            ip_version = None,
            actions = None,
            max_hops = None,
            max_bdd_nodes = None,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn reachability(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] start_node: Option<String>,
            #[gen_stub(override_type(type_repr="str", imports=()))] start_vrf: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] start_interface: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] ip_version: Option<u8>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] actions: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_hops: Option<usize>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_bdd_nodes: Option<usize>,
        ) -> PyResult<PyAnswerTable> {
            let headers = build_header_constraint(src_ips, dst_ips, ip_protocols, src_ports, dst_ports, ip_version)?;
            let mut question = ReachabilityQuestion::new().with_headers(headers);
            if let Some(node) = start_node {
                question = question.with_start_location(build_start_location(node, start_vrf.to_owned(), start_interface));
            }
            if let Some(action_names) = actions {
                let parsed = action_names.iter().map(|a| parse_disposition(a)).collect::<PyResult<Vec<_>>>()?;
                question = question.with_actions(parsed);
            }
            if let Some(hops) = max_hops {
                question = question.with_max_hops(hops);
            }
            if let Some(limit) = max_bdd_nodes {
                question = question.with_max_bdd_nodes(limit);
            }
            self.run_dp_table_err(py, move |dp| question.execute(dp))
        }

        /// Compares symbolic reachability between `self` (reference) and `other_snapshot` (candidate).
        #[pyo3(signature = (
            other_snapshot,
            *,
            start_node = None,
            start_vrf = "default",
            start_interface = None,
            src_ips = None,
            dst_ips = None,
            ip_protocols = None,
            src_ports = None,
            dst_ports = None,
            ip_version = None,
            max_hops = None,
            max_bdd_nodes = None,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn differential_reachability(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="NetworkSnapshot", imports=()))] other_snapshot: &Self,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] start_node: Option<String>,
            #[gen_stub(override_type(type_repr="str", imports=()))] start_vrf: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] start_interface: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] ip_version: Option<u8>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_hops: Option<usize>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_bdd_nodes: Option<usize>,
        ) -> PyResult<PyAnswerTable> {
            let headers = build_header_constraint(src_ips, dst_ips, ip_protocols, src_ports, dst_ports, ip_version)?;
            let mut question = DifferentialReachabilityQuestion::new().with_headers(headers);
            if let Some(node) = start_node {
                question = question.with_start_location(build_start_location(node, start_vrf.to_owned(), start_interface));
            }
            if let Some(hops) = max_hops {
                question = question.with_max_hops(hops);
            }
            if let Some(limit) = max_bdd_nodes {
                question = question.with_max_bdd_nodes(limit);
            }
            let ref_dp = self.dataplane(py)?;
            let cand_dp = other_snapshot.dataplane(py)?;
            let table = py
                .detach(move || question.execute(&ref_dp, &cand_dp))
                .map_err(question_err_to_py)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Evaluates matching IPv4/IPv6 ACLs across this snapshot against a concrete `Flow`.
        #[pyo3(signature = (flow, *, nodes = None, filters = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn test_filters(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] filters: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let snapshot = self.hydrate_acls_if_filtered(py, nodes.as_deref(), filters.as_deref())?;
            let mut question = TestFiltersQuestion::new(flow.inner);
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(f) = filters {
                question = question.with_filters(f);
            }
            Ok(PyAnswerTable::from_table(py.detach(move || question.execute(&snapshot))))
        }

        /// Returns topology-wide NAT rules (IPv4, IPv6, NAT64, NAT66, L4 port-forwarding)
        /// and optionally load-balancer destination-translation VIPs (`virtual_servers`).
        #[pyo3(signature = (*, nodes = None, direction = None, include_virtual_servers = true))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn nat_rules(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] direction: Option<String>,
            include_virtual_servers: bool,
        ) -> PyResult<PyAnswerTable> {
            let parsed_dir = direction
                .as_deref()
                .map(|d| match d.to_ascii_lowercase().as_str() {
                    "source" | "snat" => Ok(hier_config_ir::NatDirection::Source),
                    "destination" | "dnat" => Ok(hier_config_ir::NatDirection::Destination),
                    other => Err(PyValueError::new_err(format!(
                        "invalid NAT direction {other:?}; expected 'source'/'snat' or 'destination'/'dnat'"
                    ))),
                })
                .transpose()?;
            let mut question = NatRulesQuestion::new().with_include_virtual_servers(include_virtual_servers);
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(dir) = parsed_dir {
                question = question.with_direction(dir);
            }
            self.run_snap_table(py, move |s| question.execute(s))
        }

        /// Traces a concrete `Flow` and reports every firewall/router enforcement hop,
        /// zone pair, pre-/post-NAT 5-tuple, stateful asymmetric return risk, and minimal
        /// enforcement cut-set as an `AnswerTable`.
        #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None, bidirectional = true, max_hops = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        #[allow(clippy::too_many_arguments)]
        fn policy_path(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] start_node: &str,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
            #[gen_stub(override_type(type_repr="str", imports=()))] start_vrf: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] start_interface: Option<String>,
            bidirectional: bool,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_hops: Option<usize>,
        ) -> PyResult<PyAnswerTable> {
            let start = build_start_location(start_node.to_owned(), start_vrf.to_owned(), start_interface);
            let mut question = PolicyPathQuestion::new(start, flow.inner).with_bidirectional(bidirectional);
            if let Some(hops) = max_hops {
                question = question.with_max_hops(hops);
            }
            self.run_dp_table(py, move |dp| question.execute_table(dp))
        }

        /// Runs the zero-config resiliency scanner (SPOFs, MLAG orphans, untracked static
        /// routes, FHRP/STP trombones, asymmetric failover, timer SLOs, and post-failover
        /// capacity bottlenecks) and returns ranked findings as an `AnswerTable`.
        #[pyo3(signature = (*, nodes = None, min_bandwidth_bps = None, max_detection_ms = None, max_recovery_ms = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn find_resiliency_issues(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] min_bandwidth_bps: Option<u64>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_detection_ms: Option<u64>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_recovery_ms: Option<u64>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = ResiliencyScannerQuestion::new();
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(bw) = min_bandwidth_bps {
                question = question.with_min_bandwidth_bps(bw);
            }
            if let (Some(det), Some(rec)) = (max_detection_ms, max_recovery_ms) {
                question = question.with_recovery_policy(RecoverySloPolicy::new("default_slo", det, rec));
            }
            self.run_dp_table(py, move |dp| question.execute_table(dp))
        }

        /// Audits control-plane security hygiene (BGP `maximum-prefix`, peer authentication
        /// presence and symmetry, eBGP import/export policies, and `CoPP`) as an `AnswerTable`.
        #[pyo3(signature = (*, nodes = None, require_max_prefix_on_ibgp = true, require_auth_on_ibgp = true, check_copp = true))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn control_plane_security(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            require_max_prefix_on_ibgp: bool,
            require_auth_on_ibgp: bool,
            check_copp: bool,
        ) -> PyResult<PyAnswerTable> {
            let mut question = ControlPlaneSecurityQuestion::new()
                .with_require_max_prefix_on_ibgp(require_max_prefix_on_ibgp)
                .with_require_auth_on_ibgp(require_auth_on_ibgp)
                .with_check_copp(check_copp);
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            self.run_snap_table(py, move |s| question.execute_table(s))
        }

        /// Simulates an accidental BGP route leak (`rfc1918`, `default`, or `hijack`)
        /// injected at `target_node` and returns the blast radius and containment verdict.
        #[pyo3(signature = (target_node, *, scenario = "rfc1918", prefix = None, vrf = "default", origin_as = 65500, quarantine_nodes = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        #[allow(clippy::too_many_arguments)]
        fn simulate_route_leak(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] target_node: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] scenario: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] prefix: Option<String>,
            #[gen_stub(override_type(type_repr="str", imports=()))] vrf: &str,
            origin_as: u32,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] quarantine_nodes: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let parsed_scenario = match scenario.to_ascii_lowercase().as_str() {
                "rfc1918" | "rfc1918_leak" => match prefix {
                    Some(p) => RouteLeakScenario::Rfc1918Leak { prefix: parse_ir_prefix(&p)? },
                    None => RouteLeakScenario::rfc1918_default(),
                },
                "default" | "default_route" | "default_route_leak" => RouteLeakScenario::DefaultRouteLeak,
                "hijack" | "more_specific" | "more_specific_hijack" => {
                    let p = prefix.ok_or_else(|| {
                        PyValueError::new_err("scenario='hijack' requires an explicit prefix")
                    })?;
                    RouteLeakScenario::MoreSpecificHijack { prefix: parse_ir_prefix(&p)? }
                }
                other => {
                    return Err(PyValueError::new_err(format!(
                        "invalid route-leak scenario {other:?}; expected 'rfc1918', 'default', or 'hijack'"
                    )));
                }
            };
            let mut question = RouteLeakSimulationQuestion::new(target_node, parsed_scenario)
                .with_vrf(vrf)
                .with_origin_as(origin_as);
            if let Some(q_nodes) = quarantine_nodes {
                question = question.with_quarantine_nodes(q_nodes.into_iter().collect());
            }
            self.run_dp_table(py, move |dp| question.execute_table(dp))
        }

        /// Clusters structurally isomorphic sites into canonical Bonsai cohorts and flags
        /// drifted "snowflake" sites with exact structural deltas as an `AnswerTable`.
        #[pyo3(signature = (*, nodes = None, site_map = None, site_delimiter = "-", snowflake_max_size = 1))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn site_symmetry(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="dict[str, str] | None", imports=()))] site_map: Option<BTreeMap<String, String>>,
            #[gen_stub(override_type(type_repr="str", imports=()))] site_delimiter: &str,
            snowflake_max_size: usize,
        ) -> PyResult<PyAnswerTable> {
            let mut question = SiteSymmetryQuestion::new()
                .with_site_delimiter(site_delimiter)
                .with_snowflake_max_size(snowflake_max_size);
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(map) = site_map {
                question = question.with_site_map(map);
            }
            self.run_snap_table(py, move |s| question.execute_table(s))
        }

        /// Detects shadowed or independently unmatchable ACL lines via BDD analysis.
        #[pyo3(signature = (*, nodes = None, filters = None, max_bdd_nodes = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn filter_line_reachability(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] filters: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_bdd_nodes: Option<usize>,
        ) -> PyResult<PyAnswerTable> {
            let snapshot = self.hydrate_acls_if_filtered(py, nodes.as_deref(), filters.as_deref())?;
            let mut question = FilterLineReachabilityQuestion::new();
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(f) = filters {
                question = question.with_filters(f);
            }
            if let Some(limit) = max_bdd_nodes {
                question = question.with_max_bdd_nodes(limit);
            }
            let table = py.detach(move || question.execute(&snapshot)).map_err(question_err_to_py)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Queries compiled per-VRF RIB entries across this snapshot.
        #[pyo3(signature = (*, nodes = None, vrfs = None, prefix = None, protocols = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn routes(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] vrfs: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] prefix: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] protocols: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = RoutesQuestion::new();
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(v) = vrfs {
                question = question.with_vrfs(v);
            }
            if let Some(raw_prefix) = prefix {
                question = question.with_prefix(parse_ir_prefix(&raw_prefix)?);
            }
            if let Some(protos) = protocols {
                let parsed = protos.iter().map(|p| parse_route_protocol(p)).collect::<PyResult<Vec<_>>>()?;
                question = question.with_protocols(parsed);
            }
            self.run_dp_table(py, move |dp| question.execute(dp))
        }

        /// Returns Layer 1, Layer 2, or Layer 3 topology edges as a sorted `AnswerTable`.
        #[pyo3(signature = (edge_type = "layer3", *, nodes = None, limit = None, summary = false))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn edges(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] edge_type: &str,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] limit: Option<usize>,
            #[gen_stub(override_type(type_repr="bool", imports=()))] summary: bool,
        ) -> PyResult<PyAnswerTable> {
            let mut question = EdgesQuestion::new(parse_edge_type(edge_type)?).with_summary(summary);
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(lim) = limit {
                question = question.with_limit(lim);
            }
            let snapshot = self.snapshot_clone()?;
            let topology = self.synthesized_topology(py)?;
            Ok(PyAnswerTable::from_table(py.detach(move || {
                question.execute_with_topology(&snapshot, &topology)
            })))
        }
    }

    /// Scans devices in this snapshot for undefined structure references.
    snap_nodes undefined_references => UndefinedReferencesQuestion;
    /// Scans devices in this snapshot for defined structures that are never referenced.
    snap_nodes unused_structures => UnusedStructuresQuestion;
    /// Evaluates BGP peer session compatibility across this snapshot.
    dp_nodes bgp_session_compatibility => BgpSessionCompatibilityQuestion;
    /// Evaluates OSPF interface adjacency compatibility across this snapshot.
    dp_nodes ospf_session_compatibility => OspfSessionCompatibilityQuestion;
    /// Returns established L1/L2 IS-IS neighbor adjacencies across this snapshot.
    dp_nodes isis_edges => IsisEdgesQuestion;
    /// Evaluates IS-IS interface adjacency compatibility across this snapshot.
    dp_nodes isis_session_compatibility => IsisSessionCompatibilityQuestion;
    /// Returns active IP-to-`(node, vrf, interface)` ownership across this snapshot,
    /// including elected VRRP/HSRP virtual IP owners.
    dp_zero ip_owners => IpOwnersQuestion;

    raw {
        /// Performs longest-prefix-match lookup for `ip` across `(node, vrf)` main RIBs.
        #[pyo3(signature = (ip, *, node = None, vrf = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn lpm_routes(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] ip: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] node: Option<String>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] vrf: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = LpmRoutesQuestion::new(parse_ip_addr(ip, "IP address")?);
            if let Some(n) = node {
                question = question.with_nodes(vec![n]);
            }
            if let Some(v) = vrf {
                question = question.with_vrfs(vec![v]);
            }
            self.run_dp_table(py, move |dp| question.execute(dp))
        }

        /// Returns converged BGP Loc-RIB best and backup routes across `(node, vrf)`.
        #[pyo3(signature = (*, node = None, vrf = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn bgp_rib(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] node: Option<String>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] vrf: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = BgpRibQuestion::new();
            if let Some(n) = node {
                question = question.with_nodes(vec![n]);
            }
            if let Some(v) = vrf {
                question = question.with_vrfs(vec![v]);
            }
            self.run_dp_table(py, move |dp| question.execute(dp))
        }
    }

    /// Returns directed VXLAN L2/L3 VNI overlay edges across this snapshot.
    dp_zero vxlan_edges => VxlanEdgesQuestion;

    raw {
        /// Returns converged EVPN Type-2, Type-3, and Type-5 routes across VTEPs.
        #[pyo3(signature = (*, node = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn evpn_rib(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] node: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = EvpnRibQuestion::new();
            if let Some(n) = node {
                question = question.with_nodes(vec![n]);
            }
            self.run_dp_table(py, move |dp| question.execute(dp))
        }
    }

    /// Returns configured L2/L3 VXLAN VNI properties across this snapshot.
    dp_zero vxlan_vni_properties => VxlanVniPropertiesQuestion;
    /// Returns MLAG/vPC domain properties and synthesized peer pairing across this snapshot.
    dp_zero mlag_properties => MlagPropertiesQuestion;
    /// Returns VRRP/HSRP group configuration and active election state across this snapshot.
    dp_zero vrrp_hsrp_properties => VrrpHsrpPropertiesQuestion;
    /// Returns directed `IPsec` tunnel overlay edges across this snapshot.
    dp_zero ipsec_edges => IpsecEdgesQuestion;

    raw {
        /// Returns per-VLAN Spanning Tree Protocol (STP/RSTP/MSTP) root bridge election
        /// and switchport roles (`root`, `designated`, `blocked`) across this snapshot.
        #[pyo3(signature = (*, vlans = None, nodes = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn stp_topology(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] vlans: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = StpTopologyQuestion::new();
            if let Some(v) = vlans {
                question = question.with_vlans(v);
            }
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            self.run_snap_table(py, move |s| question.execute(s))
        }

        /// Returns modeled security-zone firewall policy rules across this snapshot.
        #[pyo3(signature = (*, nodes = None, src_zones = None, dst_zones = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn zone_policies(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_zones: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_zones: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = ZonePoliciesQuestion::new();
            for node in nodes.into_iter().flatten() {
                question = question.with_node(node);
            }
            for zone in src_zones.into_iter().flatten() {
                question = question.with_src_zone(zone);
            }
            for zone in dst_zones.into_iter().flatten() {
                question = question.with_dst_zone(zone);
            }
            self.run_snap_table(py, move |s| question.execute(s))
        }

        /// Returns configured load-balancer virtual servers (VIPs), pools, SNAT modes,
        /// and live healthy backend members across this snapshot.
        #[pyo3(signature = (*, nodes = None, vips = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn virtual_servers(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] vips: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = VirtualServersQuestion::new();
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(raw_vips) = vips {
                let parsed = raw_vips
                    .iter()
                    .map(|raw| parse_ip_addr(raw, "VIP address"))
                    .collect::<PyResult<Vec<_>>>()?;
                question = question.with_vips(parsed);
            }
            self.run_dp_table(py, move |dp| question.execute(dp))
        }
    }

    /// Returns synthesized transparent L2/SFC inline NFV chains attached to L3 edges.
    dp_nodes nfv_chains => NfvChainsQuestion;

    raw {
        /// Returns active SD-WAN overlay path selections across site pairs in this snapshot.
        #[pyo3(signature = (*, src_nodes = None, dst_nodes = None, dst_ip = None, dscp = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn sdwan_paths(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] dst_ip: Option<String>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] dscp: Option<u8>,
        ) -> PyResult<PyAnswerTable> {
            let mut question = SdWanPathsQuestion::new();
            if let Some(s) = src_nodes {
                question = question.with_src_nodes(s);
            }
            if let Some(d) = dst_nodes {
                question = question.with_dst_nodes(d);
            }
            if let Some(raw_ip) = dst_ip {
                question = question.with_dst_ip(parse_ip_addr(&raw_ip, "dst_ip")?);
            }
            if let Some(codepoint) = dscp {
                question = question.with_dscp(codepoint);
            }
            self.run_dp_table(py, move |dp| {
                let evaluator = SlaEvaluator::new();
                question.execute(dp, &evaluator)
            })
        }

        /// Classifies a concrete packet flow through a Linux device interface's egress
        /// `tc` qdisc/class/filter hierarchy.
        #[pyo3(signature = (
            node,
            egress_iface,
            src_ip,
            dst_ip,
            protocol = "tcp",
            src_port = None,
            dst_port = None,
            dscp = 0,
            fwmark = 0,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn linux_tc_qos(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] node: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] egress_iface: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] src_ip: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] dst_ip: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] protocol: &str,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] src_port: Option<u16>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] dst_port: Option<u16>,
            #[gen_stub(override_type(type_repr="int", imports=()))] dscp: u8,
            #[gen_stub(override_type(type_repr="int", imports=()))] fwmark: u32,
        ) -> PyResult<PyAnswerTable> {
            let flow = Flow {
                src_ip: parse_ip_addr(src_ip, "src_ip")?,
                dst_ip: parse_ip_addr(dst_ip, "dst_ip")?,
                ip_protocol: parse_ip_protocol_name(protocol)?,
                src_port: src_port.unwrap_or(0),
                dst_port: dst_port.unwrap_or(0),
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::NONE,
            };
            let question = LinuxTcQosQuestion::new(node, egress_iface, flow)
                .with_dscp(dscp)
                .with_fwmark(fwmark);
            self.run_dp_table(py, move |dp| question.execute(dp))
        }
    }

    /// Returns established directed EIGRP neighbor adjacencies across this snapshot.
    dp_zero eigrp_edges => EigrpEdgesQuestion;
    /// Detects Layer 3 forwarding loops across this snapshot via symbolic BDD reachability.
    dp_zero_err detect_loops => DetectLoopsQuestion;
    /// Detects ECMP multipath forwarding inconsistencies across this snapshot.
    dp_zero_err multipath_consistency => MultipathConsistencyQuestion;

    raw {
        /// Compares two IPv4 ACLs (`filter_a` vs `filter_b`) on `node` via symbolic BDD equivalence.
        #[pyo3(signature = (node, filter_a, filter_b))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn compare_filters(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] node: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] filter_a: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] filter_b: &str,
        ) -> PyResult<PyAnswerTable> {
            let target_nodes = [node.to_owned()];
            let snapshot = self.snapshot_with_hydrated_structures(
                py,
                Some(&target_nodes),
                &[filter_a, filter_b],
                &[StructureKind::Ipv4Acl, StructureKind::Ipv6Acl],
            )?;
            let question = CompareFiltersQuestion::pair(filter_a, filter_b).with_nodes(vec![node.to_owned()]);
            let table = py
                .detach(move || question.execute_same_snapshot(&snapshot))
                .map_err(question_err_to_py)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Eagerly converges the control plane and compiles forwarding tables (FIBs)
        /// for this snapshot, caching the resulting dataplane for subsequent queries.
        /// Pre-converges and caches the [`Dataplane`] for this snapshot.
        ///
        /// Pass `eager_fibs=True` to eagerly compile all per-`(device, vrf)` FIB tries
        /// during convergence rather than lazily on first forwarding query.
        #[pyo3(signature = (*, eager_fibs = false))]
        fn converge_dataplane(&self, py: Python<'_>, eager_fibs: bool) -> PyResult<()> {
            let _ = self.dataplane_with_mode(py, !eager_fibs)?;
            Ok(())
        }

        /// Compares matching IPv4 ACLs in `candidate` against this reference snapshot
        /// via symbolic BDD equivalence.
        #[pyo3(signature = (candidate, *, nodes = None, filters = None, max_bdd_nodes = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn differential_compare_filters(
            &self,
            py: Python<'_>,
            candidate: &Self,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] filters: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_bdd_nodes: Option<usize>,
        ) -> PyResult<PyAnswerTable> {
            let reference = self.snapshot_clone()?;
            let current = candidate.snapshot_clone()?;
            let mut question = CompareFiltersQuestion::new();
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(f) = filters {
                question = question.with_filters(f);
            }
            if let Some(limit) = max_bdd_nodes {
                question = question.with_max_bdd_nodes(limit);
            }
            let table = py
                .detach(move || question.execute_differential(&current, &reference))
                .map_err(question_err_to_py)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Searches ACLs across this snapshot for concrete flows matching `action`
        /// (`"permit"` or `"deny"`) within the supplied header space via symbolic BDD analysis.
        #[pyo3(signature = (
            action = "permit",
            *,
            nodes = None,
            filters = None,
            src_ips = None,
            dst_ips = None,
            ip_protocols = None,
            src_ports = None,
            dst_ports = None,
            max_bdd_nodes = None,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn search_filters(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] action: &str,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] filters: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_bdd_nodes: Option<usize>,
        ) -> PyResult<PyAnswerTable> {
            let parsed_action = parse_permit_deny(action, "ACL action", AclAction::Permit, AclAction::Deny)?;
            let snapshot = self.hydrate_acls_if_filtered(py, nodes.as_deref(), filters.as_deref())?;
            let headers = build_header_constraint(src_ips, dst_ips, ip_protocols, src_ports, dst_ports, None)?;
            let mut question = SearchFiltersQuestion::new(parsed_action).with_headers(headers);
            if let Some(n) = nodes {
                question = question.with_nodes(n);
            }
            if let Some(f) = filters {
                question = question.with_filters(f);
            }
            if let Some(limit) = max_bdd_nodes {
                question = question.with_max_bdd_nodes(limit);
            }
            let table = py.detach(move || question.execute(&snapshot)).map_err(question_err_to_py)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Finds ACL lines matching the supplied header and action constraints via BDD analysis.
        #[pyo3(signature = (
            node = None,
            filter_name = None,
            dst_ips = None,
            ip_protocols = None,
            dst_ports = None,
            action = None,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn find_matching_filter_lines(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] node: Option<String>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] filter_name: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] action: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            let target_nodes = node.as_ref().map(|n| vec![n.clone()]);
            let target_filters = filter_name.as_ref().map(|f| vec![f.clone()]);
            let snapshot = self.hydrate_acls_if_filtered(
                py,
                target_nodes.as_deref(),
                target_filters.as_deref(),
            )?;
            let headers = build_header_constraint(None, dst_ips, ip_protocols, None, dst_ports, None)?;
            let mut question = FindMatchingFilterLinesQuestion::new().with_headers(headers);
            if let Some(n) = node {
                question = question.with_nodes(vec![n]);
            }
            if let Some(f) = filter_name {
                question = question.with_filters(vec![f]);
            }
            if let Some(raw_action) = action {
                question = question.with_action(parse_permit_deny(
                    &raw_action,
                    "ACL action",
                    AclAction::Permit,
                    AclAction::Deny,
                )?);
            }
            let table = py.detach(move || question.execute(&snapshot)).map_err(question_err_to_py)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Traces routing installation and BGP propagation decisions for `prefix` across all nodes.
        #[pyo3(signature = (prefix))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn prefix_tracer(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] prefix: &str,
        ) -> PyResult<PyAnswerTable> {
            let question = PrefixTracerQuestion::new(parse_ir_prefix(prefix)?);
            self.run_dp_table(py, move |dp| question.execute(dp))
        }

        /// Symbolically searches `policy_name` via the pure-Rust Minesweeper engine for a BGP route
        /// witness producing `action` (`"permit"` or `"deny"`).
        #[pyo3(signature = (
            policy_name,
            action = "permit",
            prefix = None,
            min_prefix_len = None,
            max_prefix_len = None,
            node = None,
            *,
            communities = None,
            forbidden_communities = None,
            as_path_regex = None,
            local_preference = None,
            med = None,
            tag = None,
            next_hop_prefix = None,
            output_constraints = None,
            invert_output = false,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn search_route_policies(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] policy_name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] action: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] prefix: Option<String>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] min_prefix_len: Option<u8>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_prefix_len: Option<u8>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] node: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] communities: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] forbidden_communities: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] as_path_regex: Option<String>,
            #[gen_stub(override_type(type_repr="tuple[int, int] | None", imports=()))] local_preference: Option<(u32, u32)>,
            #[gen_stub(override_type(type_repr="tuple[int, int] | None", imports=()))] med: Option<(u32, u32)>,
            #[gen_stub(override_type(type_repr="tuple[int, int] | None", imports=()))] tag: Option<(u32, u32)>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] next_hop_prefix: Option<String>,
            #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] output_constraints: Option<&Bound<'_, PyDict>>,
            #[gen_stub(override_type(type_repr="bool", imports=()))] invert_output: bool,
        ) -> PyResult<PyAnswerTable> {
            let parsed_action = parse_permit_deny(
                action,
                "route policy action",
                RoutePolicyAction::Permit,
                RoutePolicyAction::Deny,
            )?;
            let constraints = build_bgp_route_constraints(
                prefix,
                min_prefix_len,
                max_prefix_len,
                communities,
                forbidden_communities,
                as_path_regex,
                local_preference,
                med,
                tag,
                next_hop_prefix,
            )?;
            let parsed_output = output_constraints
                .map(parse_bgp_route_constraints_dict)
                .transpose()?;
            let target_nodes = node.as_ref().map(|n| vec![n.clone()]);
            let snapshot = self.snapshot_with_hydrated_structures(
                py,
                target_nodes.as_deref(),
                &[policy_name],
                &[StructureKind::RoutePolicy],
            )?;
            let mut question = SearchRoutePoliciesQuestion::new(constraints, parsed_action)
                .with_policies(vec![policy_name.to_owned()]);
            if let Some(n) = node {
                question = question.with_nodes(vec![n]);
            }
            if let Some(out) = parsed_output {
                question = if invert_output {
                    question.with_violated_output_constraints(out)
                } else {
                    question.with_output_constraints(out)
                };
            }
            Ok(PyAnswerTable::from_table(py.detach(move || question.execute(&snapshot))))
        }

        /// Symbolically proves semantic equivalence of `policy_a` and `policy_b` on `node`
        /// (returning an empty `AnswerTable` when equivalent, or a concrete divergence witness).
        #[pyo3(signature = (
            node,
            policy_a,
            policy_b,
            prefix = None,
            *,
            communities = None,
            forbidden_communities = None,
            as_path_regex = None,
            local_preference = None,
            med = None,
            tag = None,
            next_hop_prefix = None,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn compare_route_policies(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="str", imports=()))] node: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] policy_a: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] policy_b: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] prefix: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] communities: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] forbidden_communities: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] as_path_regex: Option<String>,
            #[gen_stub(override_type(type_repr="tuple[int, int] | None", imports=()))] local_preference: Option<(u32, u32)>,
            #[gen_stub(override_type(type_repr="tuple[int, int] | None", imports=()))] med: Option<(u32, u32)>,
            #[gen_stub(override_type(type_repr="tuple[int, int] | None", imports=()))] tag: Option<(u32, u32)>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] next_hop_prefix: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            let constraints = build_bgp_route_constraints(
                prefix,
                None,
                None,
                communities,
                forbidden_communities,
                as_path_regex,
                local_preference,
                med,
                tag,
                next_hop_prefix,
            )?;
            let target_nodes = [node.to_owned()];
            let snapshot = self.snapshot_with_hydrated_structures(
                py,
                Some(&target_nodes),
                &[policy_a, policy_b],
                &[StructureKind::RoutePolicy],
            )?;
            let question = CompareRoutePoliciesQuestion::new(policy_a, policy_b)
                .with_nodes(vec![node.to_owned()])
                .with_input_constraints(constraints);
            Ok(PyAnswerTable::from_table(py.detach(move || question.execute(&snapshot))))
        }
    }

    /// Reports per-device parse status, detected format, and residual unmodeled line counts.
    snap_zero file_parse_status => FileParseStatusQuestion;
    /// Reports per-node configuration properties (DNS/NTP/logging servers, VRFs, counts).
    snap_zero node_properties => NodePropertiesQuestion;
    /// Lists all named configuration structures defined across devices in this snapshot.
    snap_zero defined_structures => DefinedStructuresQuestion;
    /// Lists all structure references across devices and whether each resolves to a definition.
    snap_zero referenced_structures => ReferencedStructuresQuestion;
    /// Detects devices whose global configuration properties deviate from the fleet majority.
    snap_zero outliers => OutliersQuestion;
    /// Compares same-named structures across devices to detect inconsistent definitions.
    snap_zero compare_same_name => CompareSameNameQuestion;
    /// Resolves a Batfish node specifier expression (e.g. `"/r.*/ \\ r3"`) against this snapshot.
    specifier resolve_node_specifier => ResolveNodeSpecifierQuestion;
    /// Resolves a Batfish interface specifier expression (e.g. `"r1[/Gi.*/]"`) against this snapshot.
    specifier resolve_interface_specifier => ResolveInterfaceSpecifierQuestion;
    /// Returns the Unknowns Ledger (`Verdict`, `Device`, `Platform`, `Category`, `Impact`, `Interface`, `Lineage`)
    /// for the entire snapshot or an optional subset of `nodes`.
    snap_nodes unknowns_ledger => UnknownsLedgerQuestion;

    raw {
        /// Returns the epistemic verdict (`"proven"`, `"conditional"`, or `"unverifiable"`)
        /// for the snapshot or an optional subset of `nodes`.
        #[pyo3(signature = (*, nodes = None))]
        #[gen_stub(override_return_type(type_repr="str", imports=()))]
        fn unknowns_verdict(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
        ) -> PyResult<String> {
            let mut question = UnknownsLedgerQuestion::new();
            if let Some(node_list) = nodes {
                question = question.with_nodes(node_list);
            }
            let snapshot = self.snapshot_clone()?;
            Ok(py.detach(move || question.evaluate(&snapshot).verdict.as_str().to_owned()))
        }

        /// Aggregates and ranks unmodeled residual patterns across the fleet by impact severity and device count.
        #[pyo3(signature = (*, include_benign = false))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn fleet_unknowns_summary(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="bool", imports=()))] include_benign: bool,
        ) -> PyResult<PyAnswerTable> {
            let question = FleetUnknownsSummaryQuestion::new().with_include_benign(include_benign);
            self.run_snap_table(py, move |s| question.execute(s))
        }
    }

    /// Traces a concrete `Flow` and returns the path-scoped Unknowns Ledger covering only
    /// traversed devices and interfaces.
    trace_table traceroute_unknowns (|slf, py, start_node, flow, start_vrf, start_interface, max_hops| {
        let snapshot = slf.snapshot_clone()?;
        let dp = slf.dataplane(py)?;
        let q = build_traceroute_question(start_node, flow, start_vrf, start_interface, max_hops);
        Ok(PyAnswerTable::from_table(py.detach(move || {
            let traces = q.execute_traces(&dp);
            UnknownsLedger::for_traces(&snapshot, &traces).to_answer_table()
        })))
    });

    raw {
        /// Synthesizes virtual ISP routers, inter-ISP peerings, and an `internet` transit node
        /// into this snapshot from a Batfish `isp_config.json` document.
        #[pyo3(signature = (json_str))]
        #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
        fn apply_isp_configuration(
            &self,
            #[gen_stub(override_type(type_repr="str", imports=()))] json_str: &str,
        ) -> PyResult<Vec<String>> {
            self.mutate_snapshot(|snap| {
                hier_config_topology::apply_isp_configuration_json(snap, json_str)
                    .map(|summary| summary.isp_nodes)
                    .map_err(|err| PyValueError::new_err(err.to_string()))
            })
        }
    }

    /// Lowers an AWS cloud JSON snapshot (VPCs, Subnets, Route Tables, IGW/NAT/TGW,
    /// Peering, NACLs, Security Groups, ALBs/NLBs, EC2 instances) into this snapshot.
    cloud_json load_aws_json => hier_config_cloud::load_aws_json_into_snapshot;
    /// Lowers an Azure cloud JSON snapshot (`VNets`, Subnets, NSGs, UDRs, VMs) into this snapshot.
    cloud_json load_azure_json => hier_config_cloud::load_azure_json_into_snapshot;
    /// Lowers a GCP cloud JSON snapshot (VPC Networks, Subnetworks, Firewalls, Routes,
    /// VPC Peerings, Cloud Routers/BGP/Cloud NAT, VPN Tunnels, Forwarding Rules, Instances)
    /// into this snapshot.
    cloud_json load_gcp_json => hier_config_cloud::load_gcp_json_into_snapshot;

    raw {
        /// Applies a canonical vendor-neutral `OperationalFactBundle` JSON document
        /// (LLDP L1 links, live interface oper-status overrides, and ARP/MAC endpoint
        /// bindings) to this snapshot and returns summary counters.
        #[pyo3(signature = (json_str, *, apply_oper_status = true))]
        #[gen_stub(override_return_type(type_repr="dict[str, int]", imports=()))]
        fn apply_fact_bundle_json(
            &self,
            #[gen_stub(override_type(type_repr="str", imports=()))] json_str: &str,
            #[gen_stub(override_type(type_repr="bool", imports=()))] apply_oper_status: bool,
        ) -> PyResult<BTreeMap<String, usize>> {
            let mut bundle = hier_config_topology::OperationalFactBundle::from_json(json_str)
                .map_err(|err| PyValueError::new_err(err.to_string()))?;
            bundle.apply_oper_status = apply_oper_status;
            let report = self.mutate_snapshot(|snap| Ok(snap.apply_fact_bundle(&bundle)))?;
            Ok(BTreeMap::from([
                ("lldp_links_added".to_owned(), report.lldp_links_added),
                ("lldp_entries_unresolved".to_owned(), report.lldp_entries_unresolved),
                ("interfaces_marked_down".to_owned(), report.interfaces_marked_down),
                ("interface_status_unresolved".to_owned(), report.interface_status_unresolved),
                ("endpoints_correlated".to_owned(), report.endpoint_locations.len()),
            ]))
        }

        /// Returns deterministic memory and deduplication statistics covering
        /// interned routes, shared relative FIBs, cold BMP segments, and canonical ACLs.
        #[gen_stub(override_return_type(type_repr="dict[str, int]", imports=()))]
        fn memory_stats(&self, py: Python<'_>) -> PyResult<BTreeMap<String, u64>> {
            let snap = self.snapshot_clone()?;
            let dp = self.dataplane(py)?;
            Ok(py.detach(move || {
                let dp_stats = dp.memory_stats();
                let acl_stats = if snap.acl_memory_stats().total_bindings > 0 {
                    snap.acl_memory_stats()
                } else {
                    let mut cache = hier_config_topology::SnapshotAclCache::new();
                    cache.intern_devices(snap.devices());
                    cache.memory_stats()
                };
                let policy_stats = snap.policy_memory_stats();
                BTreeMap::from([
                    ("unique_prefixes".to_owned(), dp_stats.unique_prefixes as u64),
                    ("unique_path_attrs".to_owned(), dp_stats.unique_path_attrs as u64),
                    ("unique_next_hop_groups".to_owned(), dp_stats.unique_next_hop_groups as u64),
                    ("total_rib_routes".to_owned(), dp_stats.total_rib_routes as u64),
                    ("total_bmp_routes".to_owned(), dp_stats.total_bmp_routes as u64),
                    ("packed_route_bytes".to_owned(), dp_stats.packed_route_bytes as u64),
                    ("arena_bytes".to_owned(), dp_stats.arena_bytes as u64),
                    ("compiled_vrf_fibs".to_owned(), dp_stats.compiled_vrf_fibs as u64),
                    ("unique_shared_fibs".to_owned(), dp_stats.unique_shared_fibs as u64),
                    ("adj_rib_in_bytes".to_owned(), dp_stats.adj_rib_in_bytes as u64),
                    ("unique_acls".to_owned(), acl_stats.unique_acls as u64),
                    ("total_acl_bindings".to_owned(), acl_stats.total_bindings as u64),
                    ("total_deployed_acl_lines".to_owned(), acl_stats.total_deployed_lines as u64),
                    ("unique_acl_lines".to_owned(), acl_stats.unique_lines as u64),
                    ("interned_acl_bytes".to_owned(), acl_stats.interned_bytes as u64),
                    ("dormant_structures_count".to_owned(), policy_stats.dormant_structures_count as u64),
                    ("unique_object_groups".to_owned(), policy_stats.unique_object_groups as u64),
                    ("total_object_group_bindings".to_owned(), policy_stats.total_object_group_bindings as u64),
                    ("unique_service_groups".to_owned(), policy_stats.unique_service_groups as u64),
                    ("total_service_group_bindings".to_owned(), policy_stats.total_service_group_bindings as u64),
                    ("unique_zone_policy_sets".to_owned(), policy_stats.unique_zone_policy_sets as u64),
                    ("interned_policy_bytes".to_owned(), policy_stats.interned_policy_bytes as u64),
                ])
            }))
        }

        #[gen_stub(override_return_type(type_repr="str", imports=()))]
        fn __repr__(&self) -> PyResult<String> {
            let guard = self.inner.read_py()?;
            Ok(format!(
                "NetworkSnapshot(devices={}, hosts={})",
                guard.devices().len(),
                guard.hosts().len(),
            ))
        }
    }
}

fn parse_isdb_protocol(raw: &str) -> PyResult<IpProtocol> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "" | "any" | "ip" => Ok(IpProtocol::Any),
        "tcp" => Ok(IpProtocol::Tcp),
        "udp" => Ok(IpProtocol::Udp),
        "icmp" => Ok(IpProtocol::Icmp),
        "icmpv6" => Ok(IpProtocol::Icmpv6),
        "gre" => Ok(IpProtocol::Gre),
        "esp" => Ok(IpProtocol::Esp),
        "ah" => Ok(IpProtocol::Ah),
        "ospf" => Ok(IpProtocol::Ospf),
        other => other
            .parse::<u8>()
            .map(IpProtocol::Number)
            .map_err(|_| PyValueError::new_err(format!("unsupported ISDB protocol '{trimmed}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_batch_load_from_strings_and_files() {
        let r1_cfg = "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.252\n no shutdown\n";
        let r2_cfg = "hostname r2\ninterface GigabitEthernet0/0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\n";
        let xr_cfg = "hostname xr1\nroute-policy PASS\n pass\nend-set\n";

        let opts = BatchLoadOptions {
            retain_residual: false,
            active_only: true,
            preprocess: true,
            detect_platform: true,
        };
        let work = vec![
            ("r1".to_owned(), Platform::CiscoIos, r1_cfg.to_owned()),
            ("r2".to_owned(), Platform::CiscoIos, r2_cfg.to_owned()),
            ("xr1".to_owned(), Platform::CiscoIos, xr_cfg.to_owned()),
        ];

        let mut snap = NetworkSnapshot::new();
        let (inserted_any, failed) = load_batch_parallel_inner(&mut snap, &work, false, opts, true);
        assert!(inserted_any);
        assert!(failed.is_empty(), "unexpected failures: {failed:?}");
        assert_eq!(snap.devices().len(), 3);
        assert!(snap.device("r1").is_some());
        assert!(snap.device("r2").is_some());
        assert_eq!(
            snap.device("xr1")
                .expect("xr1 present")
                .residual
                .tree
                .driver
                .platform,
            Platform::CiscoXr
        );

        let tmp_dir = std::env::temp_dir().join(format!(
            "hier_config_parallel_load_test_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let r1_path = tmp_dir.join("r1.cfg");
        let r2_path = tmp_dir.join("r2.cfg");
        let missing_path = tmp_dir.join("missing.cfg");
        std::fs::write(&r1_path, r1_cfg).expect("write r1.cfg");
        std::fs::write(
            &r2_path,
            format!("{r2_cfg}\n! padding for larger file size\n"),
        )
        .expect("write r2.cfg");

        let file_work = vec![
            (
                "r1".to_owned(),
                Platform::CiscoIos,
                r1_path.to_string_lossy().into_owned(),
            ),
            (
                "missing".to_owned(),
                Platform::CiscoIos,
                missing_path.to_string_lossy().into_owned(),
            ),
            (
                "r2".to_owned(),
                Platform::CiscoIos,
                r2_path.to_string_lossy().into_owned(),
            ),
        ];
        let mut file_snap = NetworkSnapshot::new();
        let (file_inserted, file_err) = load_batch_parallel_inner(
            &mut file_snap,
            &file_work,
            true,
            BatchLoadOptions {
                retain_residual: true,
                active_only: true,
                preprocess: true,
                detect_platform: true,
            },
            false,
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);

        assert!(file_inserted);
        assert_eq!(file_snap.devices().len(), 2);
        assert_eq!(
            file_snap
                .device_source("r1")
                .expect("r1 DeviceSource")
                .file_path,
            r1_path.to_string_lossy()
        );
        assert_eq!(
            file_snap
                .device_source("r2")
                .expect("r2 DeviceSource")
                .file_path,
            r2_path.to_string_lossy()
        );
        assert_eq!(file_err.len(), 1);
        assert!(file_err.contains_key("missing"));
        let summary = format_batch_load_errors(&file_err);
        assert!(summary.contains("failed to load 1 device(s): missing:"));
    }

    #[test]
    fn parallel_batch_load_strict_abort_and_empty() {
        let opts = BatchLoadOptions {
            retain_residual: false,
            active_only: true,
            preprocess: true,
            detect_platform: true,
        };
        let mut empty_snap = NetworkSnapshot::new();
        let (empty_inserted, empty_err) =
            load_batch_parallel_inner(&mut empty_snap, &[], false, opts, true);
        assert!(!empty_inserted);
        assert!(empty_err.is_empty());

        let tmp_dir = std::env::temp_dir().join(format!(
            "hier_config_parallel_strict_test_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let valid_path = tmp_dir.join("valid.cfg");
        let missing_path = tmp_dir.join("missing.cfg");
        std::fs::write(&valid_path, "hostname r1\n").expect("write valid.cfg");

        let mut strict_work = Vec::with_capacity(40);
        for i in 0..40 {
            let (name, path) = if i == 0 {
                ("missing".to_owned(), &missing_path)
            } else {
                (format!("dev-{i}"), &valid_path)
            };
            strict_work.push((
                name,
                Platform::CiscoIos,
                path.to_string_lossy().into_owned(),
            ));
        }

        let mut strict_snap = NetworkSnapshot::new();
        let (_strict_inserted, strict_err) =
            load_batch_parallel_inner(&mut strict_snap, &strict_work, true, opts, true);
        let _ = std::fs::remove_dir_all(&tmp_dir);

        assert!(!strict_err.is_empty());
        assert!(strict_err.contains_key("missing"));
    }
}
