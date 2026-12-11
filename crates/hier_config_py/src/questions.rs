//! `PyO3` bindings for dataplane flows, traces, tabular question answers,
//! and declarative verification assertions (`hier_config_dataplane`, `hier_config_questions`).

use std::net::IpAddr;

use hier_config_dataplane::{
    Flow, FlowDisposition, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange, RouteProtocol, TcpFlags, Trace,
};
use hier_config_ir::IpPrefix as IrIpPrefix;
use hier_config_questions::{
    AnswerRow, AnswerTable, AnswerValue, AssertionResult, EdgeType, HeaderConstraint,
    QuestionError, assert_all_flows_accepted, assert_no_flows_accepted,
    assert_no_shadowed_filter_lines, assert_zero_undefined_references, disposition_name,
};
use pyo3::exceptions::{PyAssertionError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

/// Converts an [`AnswerValue`] recursively into a native Python object.
pub(crate) fn answer_value_to_py(py: Python<'_>, value: &AnswerValue) -> PyResult<Py<PyAny>> {
    match value {
        AnswerValue::Null => Ok(py.None()),
        AnswerValue::Bool(v) => Ok(v.into_pyobject(py)?.to_owned().into_any().unbind()),
        AnswerValue::UInt(v) => Ok(v.into_pyobject(py)?.into_any().unbind()),
        AnswerValue::Int(v) => Ok(v.into_pyobject(py)?.into_any().unbind()),
        AnswerValue::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        AnswerValue::List(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(answer_value_to_py(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        AnswerValue::Map(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, answer_value_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

/// Converts an [`AnswerRow`] into a Python `dict[str, object]`.
pub(crate) fn answer_row_to_py(py: Python<'_>, row: &AnswerRow) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    for (k, v) in row.values() {
        dict.set_item(k, answer_value_to_py(py, v)?)?;
    }
    Ok(dict.unbind())
}

/// Maps a [`QuestionError`] into a Python exception.
pub(crate) fn question_err_to_py(err: QuestionError) -> PyErr {
    match err {
        QuestionError::BddLimit(e) => PyRuntimeError::new_err(e.to_string()),
        QuestionError::Header(e) => PyValueError::new_err(e.to_string()),
        QuestionError::InvalidParameter(msg) => PyValueError::new_err(msg),
    }
}

/// Parses an IP address or CIDR prefix string into a header-space [`HsIpPrefix`].
pub(crate) fn parse_hs_prefix(raw: &str) -> PyResult<HsIpPrefix> {
    let trimmed = raw.trim();
    if let Some((addr_str, len_str)) = trimmed.split_once('/') {
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|e| PyValueError::new_err(format!("invalid IP prefix '{raw}': {e}")))?;
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|e| PyValueError::new_err(format!("invalid prefix length in '{raw}': {e}")))?;
        return match addr {
            IpAddr::V4(v4) => HsIpv4Prefix::new(v4, prefix_len)
                .map(HsIpPrefix::V4)
                .map_err(|e| PyValueError::new_err(e.to_string())),
            IpAddr::V6(v6) => HsIpv6Prefix::new(v6, prefix_len)
                .map(HsIpPrefix::V6)
                .map_err(|e| PyValueError::new_err(e.to_string())),
        };
    }

    let addr: IpAddr = trimmed
        .parse()
        .map_err(|e| PyValueError::new_err(format!("invalid IP address '{raw}': {e}")))?;
    match addr {
        IpAddr::V4(v4) => HsIpv4Prefix::new(v4, 32)
            .map(HsIpPrefix::V4)
            .map_err(|e| PyValueError::new_err(e.to_string())),
        IpAddr::V6(v6) => HsIpv6Prefix::new(v6, 128)
            .map(HsIpPrefix::V6)
            .map_err(|e| PyValueError::new_err(e.to_string())),
    }
}

/// Parses a CIDR prefix string into an IR [`IrIpPrefix`].
pub(crate) fn parse_ir_prefix(raw: &str) -> PyResult<IrIpPrefix> {
    let trimmed = raw.trim();
    if let Ok(v4) = trimmed.parse::<hier_config_ir::Ipv4Prefix>() {
        return Ok(IrIpPrefix::V4(v4.canonical()));
    }
    if let Ok(v6) = trimmed.parse::<hier_config_ir::Ipv6Prefix>() {
        return Ok(IrIpPrefix::V6(v6.canonical()));
    }
    Err(PyValueError::new_err(format!(
        "invalid CIDR prefix '{raw}'"
    )))
}

/// Parses a `snake_case` flow disposition string into [`FlowDisposition`].
pub(crate) fn parse_disposition(raw: &str) -> PyResult<FlowDisposition> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "accepted" => Ok(FlowDisposition::Accepted),
        "delivered_to_subnet" => Ok(FlowDisposition::DeliveredToSubnet),
        "exits_network" => Ok(FlowDisposition::ExitsNetwork),
        "denied_in" => Ok(FlowDisposition::DeniedIn),
        "denied_out" => Ok(FlowDisposition::DeniedOut),
        "no_route" => Ok(FlowDisposition::NoRoute),
        "null_routed" => Ok(FlowDisposition::NullRouted),
        "neighbor_unreachable" => Ok(FlowDisposition::NeighborUnreachable),
        "loop" => Ok(FlowDisposition::Loop),
        "insufficient_info" => Ok(FlowDisposition::InsufficientInfo),
        other => Err(PyValueError::new_err(format!(
            "unknown flow disposition '{other}'"
        ))),
    }
}

/// Parses an edge layer name into [`EdgeType`].
pub(crate) fn parse_edge_type(raw: &str) -> PyResult<EdgeType> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "layer1" | "l1" => Ok(EdgeType::Layer1),
        "layer2" | "l2" => Ok(EdgeType::Layer2),
        "layer3" | "l3" => Ok(EdgeType::Layer3),
        other => Err(PyValueError::new_err(format!(
            "unknown edge_type '{other}': expected 'layer1', 'layer2', or 'layer3'"
        ))),
    }
}

/// Parses a route protocol label into [`RouteProtocol`].
pub(crate) fn parse_route_protocol(raw: &str) -> PyResult<RouteProtocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "connected" => Ok(RouteProtocol::Connected),
        "static" => Ok(RouteProtocol::Static),
        other => Err(PyValueError::new_err(format!(
            "unknown route protocol '{other}': expected 'connected' or 'static'"
        ))),
    }
}

/// Builds a [`HeaderConstraint`] from optional Python filter arguments.
pub(crate) fn build_header_constraint(
    src_ips: Option<Vec<String>>,
    dst_ips: Option<Vec<String>>,
    ip_protocols: Option<Vec<u8>>,
    src_ports: Option<Vec<u16>>,
    dst_ports: Option<Vec<u16>>,
    ip_version: Option<u8>,
) -> PyResult<HeaderConstraint> {
    let mut hc = match ip_version {
        None => HeaderConstraint::any(),
        Some(4) => HeaderConstraint::ipv4(),
        Some(6) => HeaderConstraint::ipv6(),
        Some(other) => {
            return Err(PyValueError::new_err(format!(
                "invalid ip_version {other}: expected 4 or 6"
            )));
        }
    };

    if let Some(srcs) = src_ips {
        for raw in srcs {
            hc.src_prefixes.push(parse_hs_prefix(&raw)?);
        }
    }
    if let Some(dsts) = dst_ips {
        for raw in dsts {
            hc.dst_prefixes.push(parse_hs_prefix(&raw)?);
        }
    }
    if let Some(protos) = ip_protocols {
        for proto in protos {
            hc = hc.with_ip_protocol(proto);
        }
    }
    if let Some(ports) = src_ports {
        for port in ports {
            hc = hc.with_src_port(HsPortRange::single(port));
        }
    }
    if let Some(ports) = dst_ports {
        for port in ports {
            hc = hc.with_dst_port(HsPortRange::single(port));
        }
    }
    Ok(hc)
}

/// Concrete packet header used for traceroute and ACL evaluation.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "Flow")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PyFlow {
    pub(crate) inner: Flow,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyFlow {
    /// Constructs a concrete packet [`Flow`] from IPv4/IPv6 addresses and L4 header fields.
    #[new]
    #[pyo3(signature = (
        src_ip,
        dst_ip,
        *,
        ip_protocol = 6,
        src_port = 0,
        dst_port = 0,
        icmp_type = 0,
        icmp_code = 0,
        tcp_flags = 0,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        #[gen_stub(override_type(type_repr="str", imports=()))] src_ip: &str,
        #[gen_stub(override_type(type_repr="str", imports=()))] dst_ip: &str,
        #[gen_stub(override_type(type_repr="int", imports=()))] ip_protocol: u8,
        #[gen_stub(override_type(type_repr="int", imports=()))] src_port: u16,
        #[gen_stub(override_type(type_repr="int", imports=()))] dst_port: u16,
        #[gen_stub(override_type(type_repr="int", imports=()))] icmp_type: u8,
        #[gen_stub(override_type(type_repr="int", imports=()))] icmp_code: u8,
        #[gen_stub(override_type(type_repr="int", imports=()))] tcp_flags: u8,
    ) -> PyResult<Self> {
        let src: IpAddr = src_ip
            .trim()
            .parse()
            .map_err(|e| PyValueError::new_err(format!("invalid src_ip '{src_ip}': {e}")))?;
        let dst: IpAddr = dst_ip
            .trim()
            .parse()
            .map_err(|e| PyValueError::new_err(format!("invalid dst_ip '{dst_ip}': {e}")))?;
        Ok(Self {
            inner: Flow {
                src_ip: src,
                dst_ip: dst,
                ip_protocol,
                src_port,
                dst_port,
                icmp_type,
                icmp_code,
                tcp_flags: TcpFlags::from_bits(tcp_flags),
            },
        })
    }

    /// Source IP address string.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn src_ip(&self) -> String {
        self.inner.src_ip.to_string()
    }

    /// Destination IP address string.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn dst_ip(&self) -> String {
        self.inner.dst_ip.to_string()
    }

    /// IP protocol number (e.g. `1` = ICMP, `6` = TCP, `17` = UDP).
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn ip_protocol(&self) -> u8 {
        self.inner.ip_protocol
    }

    /// Source Layer 4 port.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn src_port(&self) -> u16 {
        self.inner.src_port
    }

    /// Destination Layer 4 port.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn dst_port(&self) -> u16 {
        self.inner.dst_port
    }

    /// ICMP or `ICMPv6` message type.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn icmp_type(&self) -> u8 {
        self.inner.icmp_type
    }

    /// ICMP or `ICMPv6` message code.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn icmp_code(&self) -> u8 {
        self.inner.icmp_code
    }

    /// Raw 8-bit TCP header flags value.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn tcp_flags(&self) -> u8 {
        self.inner.tcp_flags.bits()
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "Flow(src_ip='{}', dst_ip='{}', ip_protocol={}, src_port={}, dst_port={})",
            self.inner.src_ip,
            self.inner.dst_ip,
            self.inner.ip_protocol,
            self.inner.src_port,
            self.inner.dst_port,
        )
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        #[gen_stub(override_type(type_repr="builtins.object", imports=("builtins")))] other: &Bound<
            '_,
            PyAny,
        >,
    ) -> bool {
        other
            .extract::<PyRef<'_, Self>>()
            .is_ok_and(|rhs| self.inner == rhs.inner)
    }
}

/// Single-path packet trace returned by `NetworkSnapshot.traceroute()`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "Trace")]
#[derive(Debug, Clone)]
pub struct PyTrace {
    pub(crate) inner: Trace,
}

impl PyTrace {
    pub(crate) const fn from_trace(inner: Trace) -> Self {
        Self { inner }
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyTrace {
    /// Final packet disposition (`"accepted"`, `"denied_in"`, `"no_route"`, etc.).
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    const fn disposition(&self) -> &'static str {
        disposition_name(self.inner.disposition)
    }

    /// Ordered hop labels formatted as `"<node>(<vrf>)"`.
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn hops(&self) -> Vec<String> {
        self.inner
            .hops
            .iter()
            .map(|h| format!("{}({})", h.node, h.vrf))
            .collect()
    }

    /// Number of hops traversed along this trace branch.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn hop_count(&self) -> usize {
        self.inner.hops.len()
    }

    /// Whether the final disposition is `"accepted"`.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn is_accepted(&self) -> bool {
        self.inner.disposition == FlowDisposition::Accepted
    }

    /// Whether the final disposition represents successful delivery.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn is_successful(&self) -> bool {
        self.inner.disposition.is_successful()
    }

    /// Serializes this trace (including detailed hop steps) to JSON.
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string_pretty(&self.inner).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "Trace(disposition='{}', hop_count={})",
            disposition_name(self.inner.disposition),
            self.inner.hops.len(),
        )
    }
}

/// Deterministic tabular result returned by network verification questions.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "AnswerTable")]
#[derive(Debug, Clone)]
pub struct PyAnswerTable {
    pub(crate) inner: AnswerTable,
}

impl PyAnswerTable {
    pub(crate) const fn from_table(inner: AnswerTable) -> Self {
        Self { inner }
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyAnswerTable {
    /// Canonical question name that produced this table.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn question(&self) -> String {
        self.inner.question().to_owned()
    }

    /// Ordered column names in the table schema.
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn columns(&self) -> Vec<String> {
        self.inner
            .columns()
            .iter()
            .map(|c| c.name.clone())
            .collect()
    }

    /// Deterministically sorted rows as a list of dictionaries keyed by column name.
    #[gen_stub(override_return_type(type_repr="list[dict[str, builtins.object]]", imports=("builtins")))]
    fn rows(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        self.inner
            .rows()
            .iter()
            .map(|row| answer_row_to_py(py, row))
            .collect()
    }

    /// Serializes this answer table to pretty-printed JSON.
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_json(&self) -> PyResult<String> {
        self.inner
            .to_json()
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn __len__(&self) -> usize {
        self.inner.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn __bool__(&self) -> bool {
        !self.inner.is_empty()
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "AnswerTable(question='{}', rows={})",
            self.inner.question(),
            self.inner.len(),
        )
    }
}

/// Outcome of evaluating a verification assertion against an `AnswerTable`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "AssertionResult")]
#[derive(Debug, Clone)]
pub struct PyAssertionResult {
    inner: AssertionResult,
}

impl PyAssertionResult {
    const fn from_result(inner: AssertionResult) -> Self {
        Self { inner }
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyAssertionResult {
    /// Whether the assertion passed.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn passed(&self) -> bool {
        self.inner.passed
    }

    /// Canonical assertion identifier (e.g. `"assert_all_flows_accepted"`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn assertion(&self) -> String {
        self.inner.assertion.clone()
    }

    /// Human-readable diagnostic summary of the assertion outcome.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn message(&self) -> String {
        self.inner.message.clone()
    }

    /// Rows from the evaluated `AnswerTable` that violated the assertion, if any.
    #[gen_stub(override_return_type(type_repr="list[dict[str, builtins.object]]", imports=("builtins")))]
    fn failing_rows(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        self.inner
            .failing_rows
            .iter()
            .map(|row| answer_row_to_py(py, row))
            .collect()
    }

    /// Raises `AssertionError` if the assertion failed; otherwise returns `None`.
    #[gen_stub(override_return_type(type_repr="None", imports=()))]
    fn raise_for_failure(&self) -> PyResult<()> {
        if self.inner.passed {
            Ok(())
        } else {
            Err(PyAssertionError::new_err(self.inner.to_string()))
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn __bool__(&self) -> bool {
        self.inner.passed
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "AssertionResult(passed={}, assertion='{}', message={:?})",
            self.inner.passed, self.inner.assertion, self.inner.message,
        )
    }
}

/// Asserts that `table` is non-empty and every flow row has disposition `"accepted"`.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(name = "assert_all_flows_accepted")]
#[gen_stub(override_return_type(type_repr="AssertionResult", imports=()))]
pub(crate) fn py_assert_all_flows_accepted(
    #[gen_stub(override_type(type_repr="AnswerTable", imports=()))] table: &PyAnswerTable,
) -> PyAssertionResult {
    PyAssertionResult::from_result(assert_all_flows_accepted(&table.inner))
}

/// Asserts that zero rows in `table` have disposition `"accepted"`.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(name = "assert_no_flows_accepted")]
#[gen_stub(override_return_type(type_repr="AssertionResult", imports=()))]
pub(crate) fn py_assert_no_flows_accepted(
    #[gen_stub(override_type(type_repr="AnswerTable", imports=()))] table: &PyAnswerTable,
) -> PyAssertionResult {
    PyAssertionResult::from_result(assert_no_flows_accepted(&table.inner))
}

/// Asserts that a `filter_line_reachability` table reports zero shadowed ACL lines.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(name = "assert_no_shadowed_filter_lines")]
#[gen_stub(override_return_type(type_repr="AssertionResult", imports=()))]
pub(crate) fn py_assert_no_shadowed_filter_lines(
    #[gen_stub(override_type(type_repr="AnswerTable", imports=()))] table: &PyAnswerTable,
) -> PyAssertionResult {
    PyAssertionResult::from_result(assert_no_shadowed_filter_lines(&table.inner))
}

/// Asserts that an `undefined_references` table reports zero undefined structure references.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(name = "assert_zero_undefined_references")]
#[gen_stub(override_return_type(type_repr="AssertionResult", imports=()))]
pub(crate) fn py_assert_zero_undefined_references(
    #[gen_stub(override_type(type_repr="AnswerTable", imports=()))] table: &PyAnswerTable,
) -> PyAssertionResult {
    PyAssertionResult::from_result(assert_zero_undefined_references(&table.inner))
}
