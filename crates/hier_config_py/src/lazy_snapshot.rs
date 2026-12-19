//! `PyO3` bindings for demand-driven [`LazySnapshot`] ("working in reverse").

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;

use hier_config_dataplane::StartLocation;
use hier_config_ir::{AclAction, DEFAULT_VRF};
use hier_config_questions::{AnswerTable, LazySnapshot, QuestionError};
use hier_config_topology::OperationalFactBundle;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::neutral::{PyNeutralConfig, platform_to_py_enum};
use crate::questions::{
    PyAnswerTable, PyAuditReport, PyFlow, PyNetworkAuditSuite, PyTrace, build_header_constraint,
};
use crate::topology::PyNetworkSnapshot;

fn map_q_err(err: QuestionError) -> PyErr {
    PyValueError::new_err(err.to_string())
}

fn lock_err<T>(err: std::sync::PoisonError<T>) -> PyErr {
    PyValueError::new_err(format!("lazy snapshot lock poisoned: {err}"))
}

fn build_start_location(
    start_node: &str,
    start_vrf: &str,
    start_interface: Option<String>,
) -> StartLocation {
    if let Some(interface) = start_interface {
        StartLocation::Interface {
            node: start_node.to_string(),
            interface,
        }
    } else {
        StartLocation::NodeVrf {
            node: start_node.to_string(),
            vrf: if start_vrf.is_empty() {
                DEFAULT_VRF.to_string()
            } else {
                start_vrf.to_string()
            },
        }
    }
}

/// Demand-driven snapshot that reads and parses device configs only when
/// required by a question (Tier 0 node-local through Tier 3 fleet-wide).
#[gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "LazySnapshot")]
#[derive(Debug)]
pub struct PyLazySnapshot {
    inner: Mutex<LazySnapshot>,
}

impl PyLazySnapshot {
    fn run_table(
        &self,
        f: impl FnOnce(&mut LazySnapshot) -> Result<AnswerTable, QuestionError>,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = f(&mut guard).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    fn run_nodes_table(
        &self,
        nodes: Option<Vec<String>>,
        f: impl FnOnce(&mut LazySnapshot, &[String]) -> Result<AnswerTable, QuestionError>,
    ) -> PyResult<PyAnswerTable> {
        let target = nodes.unwrap_or_default();
        self.run_table(|guard| f(guard, &target))
    }
}

macro_rules! impl_lazy_snapshot_pymethods {
    (@acc [ $($out:tt)* ]) => {
        #[allow(
            trivial_casts,
            unsafe_op_in_unsafe_fn,
            clippy::ptr_as_ptr,
            clippy::borrow_as_ptr,
            clippy::ref_as_ptr
        )]
        const _: () = {
            #[gen_stub_pymethods]
            #[pymethods]
            impl PyLazySnapshot {
                $($out)*
            }
        };
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* nodes $name:ident; $($rest:tt)*) => {
        impl_lazy_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (*, nodes = None))]
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(
                &self,
                #[gen_stub(override_type(type_repr="list[str] | None", imports=()))]
                nodes: Option<Vec<String>>,
            ) -> PyResult<PyAnswerTable> {
                self.run_nodes_table(nodes, |g, t| g.$name(t))
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* zero $name:ident; $($rest:tt)*) => {
        impl_lazy_snapshot_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
            fn $name(&self) -> PyResult<PyAnswerTable> {
                self.run_table(LazySnapshot::$name)
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] raw { $($item:tt)* } $($rest:tt)*) => {
        impl_lazy_snapshot_pymethods!(@acc [ $($out)* $($item)* ] $($rest)*);
    };
    ($($body:tt)*) => {
        impl_lazy_snapshot_pymethods!(@acc [] $($body)*);
    };
}

impl_lazy_snapshot_pymethods! {
    raw {
        /// Registers device configs from a local directory without reading or
        /// parsing any config file upfront.
        #[classmethod]
        #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
        fn from_dir(_cls: &Bound<'_, pyo3::types::PyType>, path: &str) -> PyResult<Self> {
            let snap = LazySnapshot::from_dir(&PathBuf::from(path)).map_err(map_q_err)?;
            Ok(Self { inner: Mutex::new(snap) })
        }

        /// Registers an explicit list of config file paths without reading or
        /// parsing them upfront.
        #[classmethod]
        #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
        fn from_files(_cls: &Bound<'_, pyo3::types::PyType>, paths: Vec<String>) -> PyResult<Self> {
            let buf_paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
            let snap = LazySnapshot::from_files(&buf_paths).map_err(map_q_err)?;
            Ok(Self { inner: Mutex::new(snap) })
        }

        /// Registers an in-memory ``{hostname: raw_config_text}`` map without
        /// parsing any config upfront.
        #[classmethod]
        #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
        fn from_configs(
            _cls: &Bound<'_, pyo3::types::PyType>,
            configs: BTreeMap<String, String>,
        ) -> Self {
            let mapped = configs.into_iter().map(|(n, t)| (n, (None, t))).collect();
            Self { inner: Mutex::new(LazySnapshot::from_map(mapped)) }
        }

        /// Returns the sorted list of registered device names.
        #[getter]
        fn device_names(&self) -> PyResult<Vec<String>> {
            Ok(self.inner.lock().map_err(lock_err)?.device_names())
        }

        /// Returns current hydration and pull-tier telemetry as a JSON string.
        fn stats_json(&self) -> PyResult<String> {
            let guard = self.inner.lock().map_err(lock_err)?;
            serde_json::to_string(&guard.stats())
                .map_err(|err| PyValueError::new_err(format!("failed to serialize stats: {err}")))
        }

        /// Returns ``True`` if ``name`` has already been read and parsed into memory.
        fn is_hydrated(&self, name: &str) -> PyResult<bool> {
            Ok(self.inner.lock().map_err(lock_err)?.is_hydrated(name))
        }

        /// Reads the raw configuration text and detected ``Platform`` for a single
        /// registered device without reading or hydrating any other device.
        #[gen_stub(override_return_type(type_repr="tuple[hier_config.models.Platform, str]", imports=("hier_config.models",)))]
        fn read_device_source(&self, py: Python<'_>, name: &str) -> PyResult<(Py<PyAny>, String)> {
            let guard = self.inner.lock().map_err(lock_err)?;
            let (platform, text) = guard.read_device_source(name).map_err(map_q_err)?;
            Ok((platform_to_py_enum(py, platform)?, text))
        }

        /// Creates a lazy Copy-on-Write fork overlaying ``overrides`` on top of this
        /// snapshot without reading any unchanged device files from disk.
        #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
        fn fork_with_overrides(&self, overrides: BTreeMap<String, String>) -> PyResult<Self> {
            let guard = self.inner.lock().map_err(lock_err)?;
            let mapped = overrides.into_iter().map(|(n, t)| (n, (None, t))).collect();
            Ok(Self { inner: Mutex::new(guard.fork_with_overrides(mapped)) })
        }

        /// Creates a lazy Copy-on-Write fork overlaying pre-lowered ``NeutralConfig``
        /// objects directly into the hydrated cache without reading unchanged devices.
        #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
        fn fork_with_neutral_overrides(
            &self,
            #[gen_stub(override_type(type_repr="dict[str, NeutralConfig]", imports=()))]
            overrides: BTreeMap<String, Py<PyNeutralConfig>>,
            py: Python<'_>,
        ) -> PyResult<Self> {
            let guard = self.inner.lock().map_err(lock_err)?;
            let mapped = overrides
                .into_iter()
                .map(|(name, py_cfg)| (name, (*py_cfg.borrow(py).to_device_config()).clone()))
                .collect();
            Ok(Self { inner: Mutex::new(guard.fork_with_neutral_overrides(mapped)) })
        }

        /// Adds an explicit Layer 1 physical edge in-place for Tier 1/2/3 queries.
        #[pyo3(signature = (node1, interface1, node2, interface2, *, bidirectional = true))]
        fn add_layer1_edge(
            &self,
            node1: &str,
            interface1: &str,
            node2: &str,
            interface2: &str,
            bidirectional: bool,
        ) -> PyResult<()> {
            self.inner
                .lock()
                .map_err(lock_err)?
                .add_layer1_edge(node1, interface1, node2, interface2, bidirectional);
            Ok(())
        }

        /// Applies an ``OperationalFactBundle`` JSON document in-place for Tier 1/2/3 queries.
        fn apply_fact_bundle_json(&self, json_str: &str) -> PyResult<()> {
            let bundle: OperationalFactBundle = serde_json::from_str(json_str)
                .map_err(|err| PyValueError::new_err(format!("invalid fact bundle JSON: {err}")))?;
            self.inner.lock().map_err(lock_err)?.set_facts(bundle);
            Ok(())
        }

        /// Executes concrete ``traceroute`` over the scoped Cone of Influence (Tier 2)
        /// and returns ``(traces, accepted, verdict, unknowns_table, trace_table)``.
        #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None))]
        #[gen_stub(override_return_type(type_repr="tuple[list[Trace], bool, str, AnswerTable, AnswerTable]", imports=()))]
        fn traceroute_detailed(
            &self,
            start_node: &str,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
            start_vrf: &str,
            start_interface: Option<String>,
        ) -> PyResult<(Vec<PyTrace>, bool, String, PyAnswerTable, PyAnswerTable)> {
            let start = build_start_location(start_node, start_vrf, start_interface);
            let mut guard = self.inner.lock().map_err(lock_err)?;
            let report = guard.traceroute_detailed_at(start, flow.inner).map_err(map_q_err)?;
            let traces = report.traces.into_iter().map(PyTrace::from_trace).collect();
            Ok((
                traces,
                report.accepted,
                report.verdict.as_str().to_string(),
                PyAnswerTable::from_table(report.unknowns),
                PyAnswerTable::from_table(report.table),
            ))
        }

        /// Executes scoped Copy-on-Write differential reachability between ``self``
        /// (baseline) and ``candidate``, hydrating only the connected routing Cone
        /// of Influence around ``scope_nodes`` and any IP constraints.
        #[pyo3(signature = (candidate, *, scope_nodes = None, src_ips = None, dst_ips = None, ip_protocols = None, dst_ports = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        #[allow(clippy::too_many_arguments)]
        fn differential_reachability_scoped(
            &self,
            #[gen_stub(override_type(type_repr="LazySnapshot", imports=()))] candidate: &Self,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] scope_nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
        ) -> PyResult<PyAnswerTable> {
            let headers = build_header_constraint(src_ips, dst_ips, ip_protocols, None, dst_ports, None)?;
            let mut base_guard = self.inner.lock().map_err(lock_err)?;
            let mut cand_guard = candidate.inner.lock().map_err(lock_err)?;
            let scope = scope_nodes.unwrap_or_default();
            let table = base_guard
                .differential_reachability(&mut cand_guard, &scope, headers)
                .map_err(map_q_err)?;
            Ok(PyAnswerTable::from_table(table))
        }

        /// Evaluates a declarative ``NetworkAuditSuite`` lazily by unioning the
        /// minimal demand scopes of all assertions in the suite.
        #[gen_stub(override_return_type(type_repr="AuditReport", imports=()))]
        fn evaluate_audit(
            &self,
            #[gen_stub(override_type(type_repr="NetworkAuditSuite", imports=()))]
            suite: &PyNetworkAuditSuite,
        ) -> PyResult<PyAuditReport> {
            let suite_inner = suite.clone_inner()?;
            let mut guard = self.inner.lock().map_err(lock_err)?;
            let report = guard.evaluate_audit(&suite_inner).map_err(map_q_err)?;
            Ok(PyAuditReport::from_report(report))
        }

        /// Evaluates a declarative ``NetworkAuditSuite`` differentially between ``self``
        /// (baseline) and ``candidate`` lazily around ``scope_nodes``.
        #[pyo3(signature = (candidate, suite, *, scope_nodes = None))]
        #[gen_stub(override_return_type(type_repr="AuditReport", imports=()))]
        fn evaluate_differential_audit(
            &self,
            #[gen_stub(override_type(type_repr="LazySnapshot", imports=()))] candidate: &Self,
            #[gen_stub(override_type(type_repr="NetworkAuditSuite", imports=()))]
            suite: &PyNetworkAuditSuite,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] scope_nodes: Option<Vec<String>>,
        ) -> PyResult<PyAuditReport> {
            let suite_inner = suite.clone_inner()?;
            let mut base_guard = self.inner.lock().map_err(lock_err)?;
            let mut cand_guard = candidate.inner.lock().map_err(lock_err)?;
            let scope = scope_nodes.unwrap_or_default();
            let report = base_guard
                .evaluate_differential_audit(&mut cand_guard, &scope, &suite_inner)
                .map_err(map_q_err)?;
            Ok(PyAuditReport::from_report(report))
        }

        /// Hydrates all remaining unread devices and returns an eager ``NetworkSnapshot``.
        #[gen_stub(override_return_type(type_repr="NetworkSnapshot", imports=()))]
        fn materialize(&self) -> PyResult<PyNetworkSnapshot> {
            let mut guard = self.inner.lock().map_err(lock_err)?;
            let snap = guard.materialize().map_err(map_q_err)?;
            Ok(PyNetworkSnapshot::from_snapshot(snap))
        }
    }

    /// Evaluates shadowed/unreachable ACL lines (Tier 0 when ``nodes`` is given).
    nodes filter_line_reachability;

    raw {
        /// Tests configured filters against a concrete ``Flow`` (Tier 0 when ``nodes`` is given).
        #[pyo3(signature = (flow, *, nodes = None, filter_name = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn test_filters(
            &self,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            filter_name: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            self.run_nodes_table(nodes, |g, t| g.test_filters(t, filter_name.as_deref(), flow.inner))
        }
    }

    /// Lists defined named structures (Tier 0 when ``nodes`` is given).
    nodes defined_structures;
    /// Lists unused named structures (Tier 0 when ``nodes`` is given).
    nodes unused_structures;
    /// Lists undefined structure references (Tier 0 when ``nodes`` is given).
    nodes undefined_references;

    raw {
        /// Evaluates Ring 1b management-plane security & operational posture (Tier 0 when ``nodes`` is given).
        #[pyo3(signature = (*, nodes = None, failures_only = false))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn management_posture(
            &self,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="bool", imports=()))] failures_only: bool,
        ) -> PyResult<PyAnswerTable> {
            self.run_nodes_table(nodes, |g, t| g.management_posture(t, failures_only))
        }
    }

    /// Inventories programmatic APIs, flow exporters, streaming telemetry, and Ring 2 telemetry agents.
    nodes telemetry_and_flow;
    /// Inventories Ring 2 vendor extensions and cross-vendor portability dispositions.
    nodes vendor_extensions;
    /// Evaluates BGP session compatibility (Tier 1 when ``nodes`` is given).
    nodes bgp_session_compatibility;
    /// Evaluates OSPF session compatibility (Tier 1 when ``nodes`` is given).
    nodes ospf_session_compatibility;
    /// Synthesizes Layer 3 adjacencies (Tier 1 when ``nodes`` is given).
    nodes layer3_edges;

    raw {
        /// Executes concrete ``traceroute`` over the scoped Cone of Influence (Tier 2).
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn traceroute(
            &self,
            start_node: &str,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
        ) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.traceroute(start_node, flow.inner))
        }

        /// Executes ``policy_path`` over the scoped Cone of Influence (Tier 2) and
        /// returns the serialized JSON report.
        #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None))]
        fn policy_path_json(
            &self,
            start_node: &str,
            #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
            start_vrf: &str,
            start_interface: Option<String>,
        ) -> PyResult<String> {
            let start = build_start_location(start_node, start_vrf, start_interface);
            let mut guard = self.inner.lock().map_err(lock_err)?;
            let report = guard.policy_path_at(start, flow.inner).map_err(map_q_err)?;
            serde_json::to_string(&report)
                .map_err(|err| PyValueError::new_err(format!("failed to serialize policy_path: {err}")))
        }

        /// Executes symbolic ``reachability`` (Tier 2 when ``start_node`` is given).
        #[pyo3(signature = (*, start_node = None, src_ips = None, dst_ips = None, ip_protocols = None, dst_ports = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn reachability(
            &self,
            start_node: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
        ) -> PyResult<PyAnswerTable> {
            let headers = build_header_constraint(src_ips, dst_ips, ip_protocols, None, dst_ports, None)?;
            self.run_table(|g| g.reachability(start_node.as_deref(), headers))
        }

        /// Evaluates converged RIB routes (Tier 3; reuses already-hydrated devices).
        #[pyo3(signature = (*, nodes = None, vrfs = None, prefix = None, protocols = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn routes(
            &self,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] vrfs: Option<Vec<String>>,
            prefix: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] protocols: Option<Vec<String>>,
        ) -> PyResult<PyAnswerTable> {
            let vrf_list = vrfs.unwrap_or_default();
            let proto_list = protocols.unwrap_or_default();
            self.run_nodes_table(nodes, |g, t| {
                g.routes_filtered(t, &vrf_list, prefix.as_deref(), &proto_list)
            })
        }
    }

    /// Detects forwarding loops across the fleet (Tier 3).
    zero detect_loops;
    /// Lists configured NAT rules (Tier 0 when ``nodes`` is given).
    nodes nat_rules;

    raw {
        /// Symbolically searches filters for headers matching ``action`` (Tier 0 when ``nodes`` is given).
        #[pyo3(signature = (action = "permit", *, nodes = None, filter_name = None, src_ips = None, dst_ips = None, ip_protocols = None, src_ports = None, dst_ports = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        #[allow(clippy::too_many_arguments)]
        fn search_filters(
            &self,
            action: &str,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
            filter_name: Option<String>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<Vec<String>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
        ) -> PyResult<PyAnswerTable> {
            let acl_action = match action.to_ascii_lowercase().as_str() {
                "permit" => AclAction::Permit,
                "deny" => AclAction::Deny,
                other => {
                    return Err(PyValueError::new_err(format!(
                        "invalid filter action '{other}': expected 'permit' or 'deny'"
                    )));
                }
            };
            let headers = build_header_constraint(src_ips, dst_ips, ip_protocols, src_ports, dst_ports, None)?;
            self.run_nodes_table(nodes, |g, t| {
                g.search_filters(t, filter_name.as_deref(), acl_action, headers)
            })
        }
    }

    /// Returns interface properties (Tier 0 when ``nodes`` is given).
    nodes interface_properties;
    /// Returns Spanning Tree Protocol topology (Tier 1 when ``nodes`` is given).
    nodes stp_topology;
    /// Returns the Unknowns Ledger of unmodeled residual commands (Tier 0 when ``nodes`` is given).
    nodes unknowns_ledger;

    raw {
        /// Returns the epistemic verdict (``"proven"``, ``"conditional"``, or ``"unverifiable"``)
        /// for ``nodes`` (Tier 0 when ``nodes`` is given).
        #[pyo3(signature = (*, nodes = None))]
        fn unknowns_verdict(
            &self,
            #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<Vec<String>>,
        ) -> PyResult<String> {
            let mut guard = self.inner.lock().map_err(lock_err)?;
            let target = nodes.unwrap_or_default();
            let verdict = guard.unknowns_verdict(&target).map_err(map_q_err)?;
            Ok(verdict.as_str().to_string())
        }

        /// Performs longest-prefix-match lookup for ``ip`` (Tier 3; reuses hydrated devices).
        #[pyo3(signature = (ip, *, node = None, vrf = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn lpm_routes(
            &self,
            ip: &str,
            node: Option<String>,
            vrf: Option<String>,
        ) -> PyResult<PyAnswerTable> {
            let parsed: IpAddr = ip
                .parse()
                .map_err(|err| PyValueError::new_err(format!("invalid IP address '{ip}': {err}")))?;
            self.run_table(|g| g.lpm_routes(parsed, node.as_deref(), vrf.as_deref()))
        }
    }

    /// Returns modeled security-zone firewall policies (Tier 0 when ``nodes`` is given).
    nodes zone_policies;

    raw {
        /// Compares two IPv4 ACLs on ``node`` via symbolic BDD equivalence (Tier 0).
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn compare_filters(
            &self,
            node: &str,
            filter_a: &str,
            filter_b: &str,
        ) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.compare_filters(node, filter_a, filter_b))
        }
    }

    /// Reports per-node configuration properties (Tier 0 when ``nodes`` is given).
    nodes node_properties;
    /// Evaluates IS-IS session compatibility (Tier 1 when ``nodes`` is given).
    nodes isis_session_compatibility;
    /// Returns established IS-IS neighbor adjacencies (Tier 1 when ``nodes`` is given).
    nodes isis_edges;
    /// Returns IS-IS process configuration including SR-MPLS, SRGB, Flex-Algos, and TI-LFA.
    nodes isis_process_config;
    /// Returns converged MPLS LFIB entries (SR-MPLS, LDP, RSVP-TE, SR-TE BSID).
    nodes mpls_lfib;
    /// Returns pre-computed RFC 9855 TI-LFA backup paths and loop-freedom verification.
    nodes ti_lfa_backups;
    /// Returns resolved RSVP-TE tunnels, SR-TE policies, and ODN tunnels.
    nodes mpls_te_tunnels;
    /// Returns configured `SRv6` locators across devices.
    nodes srv6_locators;
    /// Returns converged `SRv6` Local SID Table (`MySID`) entries.
    nodes srv6_sid_table;
    /// Returns resolved `SRv6` SR-TE policies and compressed `uSID` carriers.
    nodes srv6_te_policies;
    /// Returns pre-computed RFC 9855 `SRv6` TI-LFA backups and loop-freedom verification.
    nodes srv6_ti_lfa_backups;

    raw {
        /// Traces a 1-to-N multicast replication tree (`ReplicationDag`) for (source, group).
        #[pyo3(signature = (start_node, source, group, *, vrf = None, phase = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn multicast_tree(
            &self,
            start_node: &str,
            source: &str,
            group: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] vrf: Option<&str>,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] phase: Option<&str>,
        ) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.multicast_tree(start_node, source, group, vrf, phase))
        }
    }

    /// Audits multicast RPF failures, unicast-vs-PIM blackholes, and BIER anomalies.
    nodes multicast_rpf_audit;
    /// Audits elected RP mappings, BSR/Auto-RP/Static conflicts, and MSDP SA counts.
    nodes multicast_rp_status;
    /// Audits BGP NG-MVPN (SAFI 5) PMSI tunnel bindings (I-PMSI / S-PMSI) and leaf PEs.
    nodes mvpn_pmsi_status;
    /// Compares EVPN Type-3 IMET flood VTEPs against Type-6 SMET selective VTEPs.
    nodes evpn_multicast_smet;
    /// Returns active IP-to-interface ownership (Tier 1 when ``nodes`` is given).
    nodes ip_owners;
    /// Returns MLAG/vPC domain properties (Tier 1 when ``nodes`` is given).
    nodes mlag_properties;
    /// Returns VRRP/HSRP group configuration and election state (Tier 1 when ``nodes`` is given).
    nodes vrrp_hsrp_properties;
    /// Returns configured load-balancer virtual servers (Tier 0 when ``nodes`` is given).
    nodes virtual_servers;
    /// Returns established EIGRP neighbor adjacencies (Tier 3).
    zero eigrp_edges;
    /// Returns directed `IPsec` tunnel overlay edges (Tier 1 when ``nodes`` is given).
    nodes ipsec_edges;

    raw {
        /// Returns converged EVPN RIB routes (Tier 3).
        #[pyo3(signature = (*, node = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn evpn_rib(&self, node: Option<String>) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.evpn_rib(node.as_deref()))
        }
    }

    /// Returns directed VXLAN overlay edges (Tier 3).
    zero vxlan_edges;

    raw {
        /// Returns converged BGP Loc-RIB routes (Tier 3).
        #[pyo3(signature = (*, node = None, vrf = None))]
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn bgp_rib(&self, node: Option<String>, vrf: Option<String>) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.bgp_rib(node.as_deref(), vrf.as_deref()))
        }
    }

    /// Returns active SD-WAN overlay paths (Tier 3).
    zero sdwan_paths;

    raw {
        /// Traces routing installation and BGP propagation decisions for ``prefix`` (Tier 3).
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn prefix_tracer(&self, prefix: &str) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.prefix_tracer(prefix))
        }

        /// Symbolically proves semantic equivalence of two BGP route policies on ``node`` (Tier 0).
        #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
        fn compare_route_policies(
            &self,
            node: &str,
            policy_a: &str,
            policy_b: &str,
        ) -> PyResult<PyAnswerTable> {
            self.run_table(|g| g.compare_route_policies(node, policy_a, policy_b))
        }
    }

    /// Detects devices whose global configuration properties deviate from fleet majority (Tier 3).
    zero outliers;
}
