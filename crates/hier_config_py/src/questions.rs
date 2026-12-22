//! `PyO3` bindings for dataplane flows, traces, tabular question answers,
//! and declarative verification assertions (`hier_config_dataplane`, `hier_config_questions`).

use std::net::IpAddr;
use std::sync::RwLock;

use hier_config_dataplane::{FlowDisposition, Trace};
use hier_config_ir::{IpPrefix as IrIpPrefix, IsisLevel};
use hier_config_questions::{
    AdjacencyProtocol, AuditFinding, AuditReport, EndpointSelector, NetworkAuditSuite,
};
use hier_config_questions_core::{
    AnswerRow, AnswerTable, AnswerValue, AssertionResult, EdgeType, HeaderConstraint,
    QuestionError, assert_all_flows_accepted, assert_no_flows_accepted,
    assert_no_shadowed_filter_lines, assert_zero_undefined_references, disposition_name,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_symbolic::{
    Flow, IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags,
};
use pyo3::exceptions::{PyAssertionError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use crate::topology::PyNetworkSnapshot;
use crate::tree::PyRwLockExt;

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

fn ip_to_hs_prefix(addr: IpAddr, v4_len: u8, v6_len: u8) -> PyResult<HsIpPrefix> {
    match addr {
        IpAddr::V4(v4) => HsIpv4Prefix::new(v4, v4_len)
            .map(HsIpPrefix::V4)
            .map_err(|e| PyValueError::new_err(e.to_string())),
        IpAddr::V6(v6) => HsIpv6Prefix::new(v6, v6_len)
            .map(HsIpPrefix::V6)
            .map_err(|e| PyValueError::new_err(e.to_string())),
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
        return ip_to_hs_prefix(addr, prefix_len, prefix_len);
    }

    let addr: IpAddr = trimmed
        .parse()
        .map_err(|e| PyValueError::new_err(format!("invalid IP address '{raw}': {e}")))?;
    ip_to_hs_prefix(addr, 32, 128)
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
        "mtu_exceeded" => Ok(FlowDisposition::MtuExceeded),
        "mpls_lsp_broken" => Ok(FlowDisposition::MplsLspBroken),
        "ttl_exceeded" => Ok(FlowDisposition::TtlExceeded),
        "asymmetric_firewall_drop" => Ok(FlowDisposition::AsymmetricFirewallDrop),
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
        "ospf" => Ok(RouteProtocol::Ospf),
        "ospf_inter_area" => Ok(RouteProtocol::OspfInterArea),
        "ospf_e1" => Ok(RouteProtocol::OspfE1),
        "ospf_e2" => Ok(RouteProtocol::OspfE2),
        "isis_l1" => Ok(RouteProtocol::IsisL1),
        "isis_l2" => Ok(RouteProtocol::IsisL2),
        "ebgp" => Ok(RouteProtocol::Ebgp),
        "ibgp" => Ok(RouteProtocol::Ibgp),
        "evpn_type5" => Ok(RouteProtocol::EvpnType5),
        "eigrp" | "eigrp_internal" => Ok(RouteProtocol::EigrpInternal),
        "eigrp_external" | "eigrpex" => Ok(RouteProtocol::EigrpExternal),
        "rip" => Ok(RouteProtocol::Rip),
        other => Err(PyValueError::new_err(format!(
            "unknown route protocol '{other}': expected 'connected', 'static', 'ospf', \
             'ospf_inter_area', 'ospf_e1', 'ospf_e2', 'isis_l1', 'isis_l2', 'ebgp', \
             'ibgp', 'evpn_type5', 'eigrp', 'eigrp_external', or 'rip'"
        ))),
    }
}

fn parse_colon_pair<'a>(
    rest: &'a str,
    raw: &str,
    label: &str,
    expected: &str,
    rhs_name: &str,
) -> PyResult<(&'a str, &'a str)> {
    let Some((lhs, rhs)) = rest.split_once(':') else {
        return Err(PyValueError::new_err(format!(
            "invalid {label} selector '{raw}': expected '{expected}'"
        )));
    };
    let (lhs, rhs) = (lhs.trim(), rhs.trim());
    if lhs.is_empty() || rhs.is_empty() {
        return Err(PyValueError::new_err(format!(
            "invalid {label} selector '{raw}': node and {rhs_name} must not be empty"
        )));
    }
    Ok((lhs, rhs))
}

/// Parses an audit endpoint selector string into [`EndpointSelector`].
///
/// Accepted forms:
/// - CIDR prefix (e.g. `"192.0.2.0/24"` or `"2001:db8::/32"`) or `"network:<cidr>"`
/// - Bare IP address (e.g. `"192.0.2.1"` -> `/32`, `"2001:db8::1"` -> `/128`)
/// - `"device:<name>"`
/// - `"vrf:<node>:<vrf>"`
/// - `"iface:<node>:<interface>"` or `"interface:<node>:<interface>"`
pub(crate) fn parse_endpoint_selector(raw: &str) -> PyResult<EndpointSelector> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("device:") {
        let name = rest.trim();
        if name.is_empty() {
            return Err(PyValueError::new_err(format!(
                "invalid device selector '{raw}': device name must not be empty"
            )));
        }
        return Ok(EndpointSelector::device(name));
    }
    if let Some(rest) = trimmed.strip_prefix("vrf:") {
        let (node, vrf) = parse_colon_pair(rest, raw, "VRF", "vrf:<node>:<vrf>", "vrf")?;
        return Ok(EndpointSelector::device_vrf(node, vrf));
    }
    if let Some(rest) = trimmed
        .strip_prefix("iface:")
        .or_else(|| trimmed.strip_prefix("interface:"))
    {
        let (node, iface) = parse_colon_pair(
            rest,
            raw,
            "interface",
            "iface:<node>:<interface>",
            "interface",
        )?;
        return Ok(EndpointSelector::interface(node, iface));
    }
    if let Some(rest) = trimmed.strip_prefix("network:") {
        return parse_ir_prefix(rest).map(EndpointSelector::network);
    }
    if let Ok(prefix) = parse_ir_prefix(trimmed) {
        return Ok(EndpointSelector::network(prefix));
    }
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        let prefix = match addr {
            IpAddr::V4(v4) => hier_config_ir::Ipv4Prefix::new(v4, 32)
                .map(IrIpPrefix::V4)
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
            IpAddr::V6(v6) => hier_config_ir::Ipv6Prefix::new(v6, 128)
                .map(IrIpPrefix::V6)
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
        };
        return Ok(EndpointSelector::network(prefix));
    }
    Err(PyValueError::new_err(format!(
        "invalid endpoint selector '{raw}': expected CIDR prefix (e.g. '192.0.2.0/24'), \
         'device:<name>', 'vrf:<node>:<vrf>', or 'iface:<node>:<interface>'"
    )))
}

/// Parses an IS-IS level label into [`IsisLevel`].
pub(crate) fn parse_isis_level(raw: &str) -> PyResult<IsisLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "level_1" | "level-1" | "l1" => Ok(IsisLevel::Level1),
        "level_2" | "level-2" | "l2" => Ok(IsisLevel::Level2),
        "level_1_2" | "level-1-2" | "l1_2" | "l1-2" | "l1l2" => Ok(IsisLevel::Level1_2),
        other => Err(PyValueError::new_err(format!(
            "unknown IS-IS level '{other}': expected 'level_1', 'level_2', or 'level_1_2'"
        ))),
    }
}

/// Parses an adjacency protocol label into [`AdjacencyProtocol`].
pub(crate) fn parse_adjacency_protocol(raw: &str) -> PyResult<AdjacencyProtocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bgp" => Ok(AdjacencyProtocol::Bgp),
        "ospf" => Ok(AdjacencyProtocol::Ospf),
        "isis" | "is-is" => Ok(AdjacencyProtocol::Isis),
        "l3" | "layer3" => Ok(AdjacencyProtocol::L3),
        other => Err(PyValueError::new_err(format!(
            "unknown adjacency protocol '{other}': expected 'bgp', 'ospf', 'isis', or 'l3'"
        ))),
    }
}

/// Builds an optional [`HeaderConstraint`] when any L3/L4 header filter is supplied.
fn build_optional_header_constraint(
    ip_protocols: Option<Vec<u8>>,
    src_ports: Option<Vec<u16>>,
    dst_ports: Option<Vec<u16>>,
    ip_version: Option<u8>,
) -> PyResult<Option<HeaderConstraint>> {
    if ip_protocols.is_none() && src_ports.is_none() && dst_ports.is_none() && ip_version.is_none()
    {
        return Ok(None);
    }
    build_header_constraint(None, None, ip_protocols, src_ports, dst_ports, ip_version).map(Some)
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

    for raw in src_ips.into_iter().flatten() {
        hc.src_prefixes.push(parse_hs_prefix(&raw)?);
    }
    for raw in dst_ips.into_iter().flatten() {
        hc.dst_prefixes.push(parse_hs_prefix(&raw)?);
    }
    for proto in ip_protocols.into_iter().flatten() {
        hc = hc.with_ip_protocol(proto);
    }
    for port in src_ports.into_iter().flatten() {
        hc = hc.with_src_port(HsPortRange::single(port));
    }
    for port in dst_ports.into_iter().flatten() {
        hc = hc.with_dst_port(HsPortRange::single(port));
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

macro_rules! impl_flow_pymethods {
    (
        int_getters: [ $( $(#[$doc:meta])* $name:ident : $ret:ty ),* $(,)? ],
    ) => {
        #[allow(unsafe_op_in_unsafe_fn)]
        const _: () = {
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

                $(
                    $(#[$doc])*
                    #[getter]
                    #[gen_stub(override_return_type(type_repr="int", imports=()))]
                    const fn $name(&self) -> $ret {
                        self.inner.$name
                    }
                )*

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
                    #[gen_stub(override_type(type_repr="builtins.object", imports=("builtins")))]
                    other: &Bound<'_, PyAny>,
                ) -> bool {
                    other
                        .extract::<PyRef<'_, Self>>()
                        .is_ok_and(|rhs| self.inner == rhs.inner)
                }
            }
        };
    };
}

impl_flow_pymethods!(
    int_getters: [
        /// IP protocol number (e.g. `1` = ICMP, `6` = TCP, `17` = UDP).
        ip_protocol: u8,
        /// Source Layer 4 port.
        src_port: u16,
        /// Destination Layer 4 port.
        dst_port: u16,
        /// ICMP or `ICMPv6` message type.
        icmp_type: u8,
        /// ICMP or `ICMPv6` message code.
        icmp_code: u8,
    ],
);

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

    /// Returns a column-oriented dict mapping each column name to a list of cell values
    /// (compatible with ``polars.DataFrame(tbl.to_columns())`` and ``pandas.DataFrame(tbl.to_columns())``).
    #[gen_stub(override_return_type(type_repr="dict[str, list[builtins.object]]", imports=("builtins")))]
    fn to_columns(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let out = PyDict::new(py);
        let rows = self.inner.rows();
        for col in self.inner.columns() {
            let mut values = Vec::with_capacity(rows.len());
            for row in rows {
                let cell = row
                    .get(&col.name)
                    .map_or_else(|| Ok(py.None()), |v| answer_value_to_py(py, v))?;
                values.push(cell);
            }
            out.set_item(&col.name, values)?;
        }
        Ok(out.unbind())
    }

    /// Raises `AssertionError` if this table contains any rows; otherwise returns `None`.
    #[pyo3(signature = (message = None))]
    #[gen_stub(override_return_type(type_repr="None", imports=()))]
    fn assert_empty(&self, message: Option<&str>) -> PyResult<()> {
        if !self.inner.is_empty() {
            let detail = message.map_or_else(
                || {
                    format!(
                        "expected 0 rows in '{}' table, found {}",
                        self.inner.question(),
                        self.inner.len()
                    )
                },
                str::to_owned,
            );
            return Err(PyAssertionError::new_err(detail));
        }
        Ok(())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, builtins.object]", imports=("builtins")))]
    fn __getitem__(&self, py: Python<'_>, index: isize) -> PyResult<Py<PyDict>> {
        let len = self.inner.len();
        let resolved = if index < 0 {
            let abs = index.unsigned_abs();
            if abs > len {
                return Err(pyo3::exceptions::PyIndexError::new_err(
                    "AnswerTable index out of range",
                ));
            }
            len - abs
        } else {
            let pos = index.cast_unsigned();
            if pos >= len {
                return Err(pyo3::exceptions::PyIndexError::new_err(
                    "AnswerTable index out of range",
                ));
            }
            pos
        };
        answer_row_to_py(py, &self.inner.rows()[resolved])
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

macro_rules! define_table_assertions {
    ($( $(#[$doc:meta])* $py_fn:ident => $py_name:literal => $rust_fn:ident ),* $(,)?) => {
        $(
            $(#[$doc])*
            #[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
            #[pyfunction]
            #[pyo3(name = $py_name)]
            #[gen_stub(override_return_type(type_repr="AssertionResult", imports=()))]
            pub(crate) fn $py_fn(
                #[gen_stub(override_type(type_repr="AnswerTable", imports=()))] table: &PyAnswerTable,
            ) -> PyAssertionResult {
                PyAssertionResult::from_result($rust_fn(&table.inner))
            }
        )*
    };
}

define_table_assertions!(
    /// Asserts that `table` is non-empty and every flow row has disposition `"accepted"`.
    py_assert_all_flows_accepted => "assert_all_flows_accepted" => assert_all_flows_accepted,
    /// Asserts that zero rows in `table` have disposition `"accepted"`.
    py_assert_no_flows_accepted => "assert_no_flows_accepted" => assert_no_flows_accepted,
    /// Asserts that a `filter_line_reachability` table reports zero shadowed ACL lines.
    py_assert_no_shadowed_filter_lines => "assert_no_shadowed_filter_lines" => assert_no_shadowed_filter_lines,
    /// Asserts that an `undefined_references` table reports zero undefined structure references.
    py_assert_zero_undefined_references => "assert_zero_undefined_references" => assert_zero_undefined_references,
);

/// Single assertion evaluation outcome inside an `AuditReport`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "AuditFinding")]
#[derive(Debug, Clone)]
pub struct PyAuditFinding {
    inner: AuditFinding,
}

impl PyAuditFinding {
    pub(crate) const fn from_finding(inner: AuditFinding) -> Self {
        Self { inner }
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyAuditFinding {
    /// Human-readable assertion name.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.inner.name.clone()
    }

    /// Whether the assertion passed.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn passed(&self) -> bool {
        self.inner.passed
    }

    /// Concise diagnostic explanation of the outcome.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn summary(&self) -> String {
        self.inner.summary.clone()
    }

    /// Optional concrete packet witness (reachability proof or counterexample).
    #[getter]
    #[gen_stub(override_return_type(type_repr="Flow | None", imports=()))]
    fn witness_flow(&self) -> Option<PyFlow> {
        self.inner.witness_flow.map(|flow| PyFlow { inner: flow })
    }

    /// Optional concrete hop-by-hop trace for `witness_flow`.
    #[getter]
    #[gen_stub(override_return_type(type_repr="Trace | None", imports=()))]
    fn witness_trace(&self) -> Option<PyTrace> {
        self.inner.witness_trace.clone().map(PyTrace::from_trace)
    }

    /// Serializes this finding to pretty-printed JSON.
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_json(&self) -> PyResult<String> {
        self.inner
            .to_json()
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn __bool__(&self) -> bool {
        self.inner.passed
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "AuditFinding(name='{}', passed={}, summary={:?})",
            self.inner.name, self.inner.passed, self.inner.summary,
        )
    }
}

/// Deterministic summary report returned by `NetworkAuditSuite.evaluate()`
/// and `NetworkAuditSuite.evaluate_differential()`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "AuditReport")]
#[derive(Debug, Clone)]
pub struct PyAuditReport {
    inner: AuditReport,
}

impl PyAuditReport {
    pub(crate) const fn from_report(inner: AuditReport) -> Self {
        Self { inner }
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyAuditReport {
    /// Count of passing assertions.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn passed_count(&self) -> usize {
        self.inner.passed_count
    }

    /// Count of failing assertions.
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn failed_count(&self) -> usize {
        self.inner.failed_count
    }

    /// Whether every assertion in the suite passed.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn all_passed(&self) -> bool {
        self.inner.all_passed()
    }

    /// Ordered per-assertion `AuditFinding` entries.
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[AuditFinding]", imports=()))]
    fn findings(&self) -> Vec<PyAuditFinding> {
        self.inner
            .findings
            .iter()
            .cloned()
            .map(PyAuditFinding::from_finding)
            .collect()
    }

    /// Looks up a finding by assertion name, returning `None` if not present.
    #[pyo3(signature = (name))]
    #[gen_stub(override_return_type(type_repr="AuditFinding | None", imports=()))]
    fn finding(
        &self,
        #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
    ) -> Option<PyAuditFinding> {
        self.inner
            .finding(name)
            .cloned()
            .map(PyAuditFinding::from_finding)
    }

    /// Raises `AssertionError` if any assertion in this report failed; otherwise returns `None`.
    #[gen_stub(override_return_type(type_repr="None", imports=()))]
    fn raise_for_failure(&self) -> PyResult<()> {
        if self.inner.all_passed() {
            Ok(())
        } else {
            Err(PyAssertionError::new_err(self.inner.to_string()))
        }
    }

    /// Serializes this report to pretty-printed JSON.
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_json(&self) -> PyResult<String> {
        self.inner
            .to_json()
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn __len__(&self) -> usize {
        self.inner.findings.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn __bool__(&self) -> bool {
        self.inner.all_passed()
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "AuditReport(passed_count={}, failed_count={})",
            self.inner.passed_count, self.inner.failed_count,
        )
    }
}

/// Composable declarative network audit suite backed by `hier_config_questions::NetworkAuditSuite`.
///
/// Endpoint selector strings (`src`, `dst`) accept CIDR prefixes (e.g. `"192.0.2.0/24"`),
/// `"device:<name>"`, `"vrf:<node>:<vrf>"`, or `"iface:<node>:<interface>"`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "NetworkAuditSuite")]
#[derive(Debug)]
pub struct PyNetworkAuditSuite {
    inner: RwLock<NetworkAuditSuite>,
}

impl PyNetworkAuditSuite {
    pub(crate) fn clone_inner(&self) -> PyResult<NetworkAuditSuite> {
        self.inner.read_py().map(|guard| guard.clone())
    }

    fn update_suite(&self, f: impl FnOnce(NetworkAuditSuite) -> NetworkAuditSuite) -> PyResult<()> {
        let mut guard = self.inner.write_py()?;
        let current = std::mem::take(&mut *guard);
        *guard = f(current);
        Ok(())
    }
}

macro_rules! impl_audit_suite_pymethods {
    (@acc [ $($out:tt)* ]) => {
        #[allow(unsafe_op_in_unsafe_fn)]
        const _: () = {
            #[pyo3_stub_gen::derive::gen_stub_pymethods]
            #[pymethods]
            impl PyNetworkAuditSuite {
                $($out)*
            }
        };
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* header_assert $name:ident; $($rest:tt)*) => {
        impl_audit_suite_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (
                name,
                src,
                dst,
                *,
                ip_protocols = None,
                src_ports = None,
                dst_ports = None,
                ip_version = None,
            ))]
            #[allow(clippy::too_many_arguments)]
            #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
            fn $name<'py>(
                slf: PyRef<'py, Self>,
                #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
                #[gen_stub(override_type(type_repr="str", imports=()))] src: &str,
                #[gen_stub(override_type(type_repr="str", imports=()))] dst: &str,
                #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
                #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<Vec<u16>>,
                #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
                #[gen_stub(override_type(type_repr="int | None", imports=()))] ip_version: Option<u8>,
            ) -> PyResult<PyRef<'py, Self>> {
                let src_sel = parse_endpoint_selector(src)?;
                let dst_sel = parse_endpoint_selector(dst)?;
                let headers = build_optional_header_constraint(ip_protocols, src_ports, dst_ports, ip_version)?;
                let name_owned = name.to_owned();
                slf.update_suite(|s| s.$name(name_owned, src_sel, dst_sel, headers))?;
                Ok(slf)
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* name_assert $name:ident; $($rest:tt)*) => {
        impl_audit_suite_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (name))]
            #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
            fn $name<'py>(
                slf: PyRef<'py, Self>,
                #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            ) -> PyResult<PyRef<'py, Self>> {
                let name_owned = name.to_owned();
                slf.update_suite(|s| s.$name(name_owned))?;
                Ok(slf)
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] $(#[$doc:meta])* adj_opt $name:ident ($opt_arg:ident : $opt_ty:ty, $opt_py:literal); $($rest:tt)*) => {
        impl_audit_suite_pymethods!(@acc [
            $($out)*
            $(#[$doc])*
            #[pyo3(signature = (name, device_a, device_b, *, $opt_arg = None))]
            #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
            fn $name<'py>(
                slf: PyRef<'py, Self>,
                #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
                #[gen_stub(override_type(type_repr="str", imports=()))] device_a: &str,
                #[gen_stub(override_type(type_repr="str", imports=()))] device_b: &str,
                #[gen_stub(override_type(type_repr = $opt_py, imports = ()))] $opt_arg: $opt_ty,
            ) -> PyResult<PyRef<'py, Self>> {
                slf.update_suite(|s| {
                    s.$name(name.to_owned(), device_a.to_owned(), device_b.to_owned(), $opt_arg)
                })?;
                Ok(slf)
            }
        ] $($rest)*);
    };
    (@acc [ $($out:tt)* ] raw { $($item:tt)* } $($rest:tt)*) => {
        impl_audit_suite_pymethods!(@acc [ $($out)* $($item)* ] $($rest)*);
    };
    ($($body:tt)*) => {
        impl_audit_suite_pymethods!(@acc [] $($body)*);
    };
}

impl_audit_suite_pymethods! {
    raw {
        /// Creates an empty `NetworkAuditSuite` with optional hop and BDD node budgets.
        #[new]
        #[pyo3(signature = (*, max_hops = None, max_bdd_nodes = None))]
        const fn new(
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_hops: Option<usize>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] max_bdd_nodes: Option<usize>,
        ) -> Self {
            let mut suite = NetworkAuditSuite::new();
            if let Some(hops) = max_hops {
                suite = suite.with_max_hops(hops);
            }
            if let Some(nodes) = max_bdd_nodes {
                suite = suite.with_max_bdd_nodes(nodes);
            }
            Self { inner: RwLock::new(suite) }
        }

        /// Asserts that `src` can reach `dst` under optional L3/L4 header constraints.
        #[pyo3(signature = (
            name,
            src,
            dst,
            *,
            ip_protocols = None,
            src_ports = None,
            dst_ports = None,
            ip_version = None,
            require_all_headers = false,
        ))]
        #[allow(clippy::too_many_arguments)]
        #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
        fn assert_network_can_reach<'py>(
            slf: PyRef<'py, Self>,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] src: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] dst: &str,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<Vec<u8>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<Vec<u16>>,
            #[gen_stub(override_type(type_repr="int | None", imports=()))] ip_version: Option<u8>,
            #[gen_stub(override_type(type_repr="bool", imports=()))] require_all_headers: bool,
        ) -> PyResult<PyRef<'py, Self>> {
            let src_sel = parse_endpoint_selector(src)?;
            let dst_sel = parse_endpoint_selector(dst)?;
            let headers = build_optional_header_constraint(ip_protocols, src_ports, dst_ports, ip_version)?;
            let name_owned = name.to_owned();
            slf.update_suite(|s| {
                s.assert_network_can_reach(name_owned, src_sel, dst_sel, headers, require_all_headers)
            })?;
            Ok(slf)
        }
    }

    /// Asserts that `src` cannot reach `dst` under optional L3/L4 header constraints.
    header_assert assert_network_cannot_reach;
    /// Asserts that `device_a` and `device_b` have a compatible BGP session.
    adj_opt assert_bgp_adjacency (expected_as_pair: Option<(u32, u32)>, "tuple[int, int] | None");
    /// Asserts that `device_a` and `device_b` have a compatible OSPF adjacency.
    adj_opt assert_ospf_adjacency (expected_area: Option<u32>, "int | None");

    raw {
        /// Asserts that `device_a` and `device_b` have an established IS-IS adjacency.
        #[pyo3(signature = (name, device_a, device_b, *, expected_level = None))]
        #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
        fn assert_isis_adjacency<'py>(
            slf: PyRef<'py, Self>,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_a: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_b: &str,
            #[gen_stub(override_type(type_repr="str | None", imports=()))] expected_level: Option<String>,
        ) -> PyResult<PyRef<'py, Self>> {
            let parsed_level = expected_level.as_deref().map(parse_isis_level).transpose()?;
            slf.update_suite(|s| {
                s.assert_isis_adjacency(name.to_owned(), device_a.to_owned(), device_b.to_owned(), parsed_level)
            })?;
            Ok(slf)
        }

        /// Asserts that `device_a` and `device_b` share at least one Layer 3 adjacency.
        #[pyo3(signature = (name, device_a, device_b))]
        #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
        fn assert_l3_adjacency<'py>(
            slf: PyRef<'py, Self>,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_a: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_b: &str,
        ) -> PyResult<PyRef<'py, Self>> {
            slf.update_suite(|s| {
                s.assert_l3_adjacency(name.to_owned(), device_a.to_owned(), device_b.to_owned())
            })?;
            Ok(slf)
        }

        /// Asserts that `device_a` and `device_b` have no compatible adjacency on `protocol`
        /// (`"bgp"`, `"ospf"`, `"isis"`, or `"l3"`).
        #[pyo3(signature = (name, protocol, device_a, device_b))]
        #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
        fn assert_no_protocol_adjacency<'py>(
            slf: PyRef<'py, Self>,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] protocol: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_a: &str,
            #[gen_stub(override_type(type_repr="str", imports=()))] device_b: &str,
        ) -> PyResult<PyRef<'py, Self>> {
            let proto = parse_adjacency_protocol(protocol)?;
            slf.update_suite(|s| {
                s.assert_no_protocol_adjacency(name.to_owned(), proto, device_a.to_owned(), device_b.to_owned())
            })?;
            Ok(slf)
        }
    }

    /// Asserts that zero forwarding loops exist across the network.
    name_assert assert_no_forwarding_loops;
    /// Asserts that all ECMP paths between `src` and `dst` agree on success/failure.
    header_assert assert_multipath_consistency;
    /// Asserts that zero shadowed or unreachable ACL lines exist.
    name_assert assert_no_shadowed_acls;
    /// Asserts that zero undefined structure references exist.
    name_assert assert_zero_undefined_references;

    raw {
        /// Asserts that none of the `(src, dst)` `protected_flows` lose reachability
        /// during `evaluate_differential()`.
        #[pyo3(signature = (name, protected_flows))]
        #[gen_stub(override_return_type(type_repr="NetworkAuditSuite", imports=()))]
        fn assert_no_connectivity_regression<'py>(
            slf: PyRef<'py, Self>,
            #[gen_stub(override_type(type_repr="str", imports=()))] name: &str,
            #[gen_stub(override_type(type_repr="list[tuple[str, str]]", imports=()))]
            protected_flows: Vec<(String, String)>,
        ) -> PyResult<PyRef<'py, Self>> {
            let parsed = protected_flows
                .into_iter()
                .map(|(src, dst)| Ok((parse_endpoint_selector(&src)?, parse_endpoint_selector(&dst)?, None)))
                .collect::<PyResult<Vec<_>>>()?;
            slf.update_suite(|s| s.assert_no_connectivity_regression(name.to_owned(), parsed))?;
            Ok(slf)
        }

        /// Evaluates every assertion in this suite against `snapshot`.
        #[pyo3(signature = (snapshot))]
        #[gen_stub(override_return_type(type_repr="AuditReport", imports=()))]
        fn evaluate(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="NetworkSnapshot", imports=()))]
            snapshot: &PyNetworkSnapshot,
        ) -> PyResult<PyAuditReport> {
            let suite = self.clone_inner()?;
            let snap = snapshot.snapshot_clone()?;
            let dp = snapshot.dataplane(py)?;
            Ok(PyAuditReport::from_report(py.detach(move || suite.evaluate(&snap, &dp))))
        }

        /// Evaluates this suite differentially against `reference_snapshot` and `candidate_snapshot`.
        #[pyo3(signature = (reference_snapshot, candidate_snapshot))]
        #[gen_stub(override_return_type(type_repr="AuditReport", imports=()))]
        fn evaluate_differential(
            &self,
            py: Python<'_>,
            #[gen_stub(override_type(type_repr="NetworkSnapshot", imports=()))]
            reference_snapshot: &PyNetworkSnapshot,
            #[gen_stub(override_type(type_repr="NetworkSnapshot", imports=()))]
            candidate_snapshot: &PyNetworkSnapshot,
        ) -> PyResult<PyAuditReport> {
            let suite = self.clone_inner()?;
            let ref_dp = reference_snapshot.dataplane(py)?;
            let cand_dp = candidate_snapshot.dataplane(py)?;
            Ok(PyAuditReport::from_report(
                py.detach(move || suite.evaluate_differential(&ref_dp, &cand_dp)),
            ))
        }

        #[gen_stub(override_return_type(type_repr="int", imports=()))]
        fn __len__(&self) -> PyResult<usize> {
            self.inner.read_py().map(|guard| guard.len())
        }

        #[gen_stub(override_return_type(type_repr="str", imports=()))]
        fn __repr__(&self) -> PyResult<String> {
            let count = self.inner.read_py()?.len();
            Ok(format!("NetworkAuditSuite(assertions={count})"))
        }
    }
}
