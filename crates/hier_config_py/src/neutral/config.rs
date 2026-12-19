//! `PyO3` bindings for frozen Ring 1 [`hier_config_ir::NeutralConfig`].
//!
//! Zero Pydantic dependencies: `from_dict` and keyword construction validate
//! directly in Rust via `serde` with path-qualified `ValueError` messages.

use std::sync::Arc;

use hier_config_ir::{
    DeviceConfig, ListMergePolicy, MergeOptions, NeutralConfig, StructureGraph, StructureKind,
    serialize_with_secrets,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyType};
use serde_json::{Map, Value};

use super::diff::PySemanticDiff;
use super::{
    impl_device_envelope_pymethods, json_to_py_any, parse_platform_arg, platform_to_py_enum,
    py_any_to_json,
};

fn serialize_domain_to_py<T: serde::Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let json = serialize_with_secrets(false, || serde_json::to_value(value))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    json_to_py_any(py, &json)
}

fn serialize_opt_domain_to_py<T: serde::Serialize>(
    py: Python<'_>,
    value: Option<&T>,
) -> PyResult<Py<PyAny>> {
    match value {
        Some(v) => serialize_domain_to_py(py, v),
        None => Ok(py.None()),
    }
}

fn structure_kind_label(kind: StructureKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{kind:?}"))
}

/// Vendor-neutral intermediate representation of a network device configuration.
///
/// Supports zero-Pydantic construction via keyword arguments or `from_dict()`,
/// hierarchical AVD-style deep-merging (`merge()`), vendor-independent
/// `semantic_diff()`, derived structure hygiene (`undefined_references()` /
/// `unused_structures()`), Draft 2020-12 `json_schema()`, and bidirectional
/// vendor codec lowering/rendering.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "NeutralConfig"
)]
#[derive(Debug)]
pub struct PyNeutralConfig {
    pub(crate) inner: Arc<DeviceConfig>,
}

macro_rules! impl_neutral_config_pymethods {
    (
        vendor_parsers: [ $( $(#[$vp_doc:meta])* $vp_fn:ident => $vp_parser:path ),* $(,)? ],
        domain_getters: [ $( $(#[$dg_doc:meta])* $dg_fn:ident ),* $(,)? ],
        opt_domain_getters: [ $( $(#[$odg_doc:meta])* $odg_fn:ident ),* $(,)? ],
    ) => {
        impl_device_envelope_pymethods!(
            PyNeutralConfig,
            py_name = "NeutralConfig",
            before_from: {
                /// Constructs a `NeutralConfig` from optional keyword domain dictionaries.
                ///
                /// Validated directly in Rust via `serde` with zero Pydantic overhead.
                #[new]
                #[allow(clippy::too_many_arguments)]
                #[pyo3(signature = (*, hostname = None, system = None, vrfs = None, interfaces = None, routing = None, policy = None, switching = None, security = None, overlays = None, services = None, management = None, custom = None))]
                fn new(
                    #[gen_stub(override_type(type_repr="str | None", imports=()))] hostname: Option<String>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] system: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] vrfs: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] interfaces: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] routing: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] policy: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] switching: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] security: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] overlays: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] services: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] management: Option<&Bound<'_, PyAny>>,
                    #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] custom: Option<&Bound<'_, PyAny>>,
                ) -> PyResult<Self> {
                    let mut root = Map::new();
                    if let Some(sys) = system {
                        root.insert("system".to_string(), py_any_to_json(sys, "system")?);
                    }
                    if let Some(host) = hostname {
                        let sys_entry = root
                            .entry("system".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Value::Object(sys_map) = sys_entry {
                            sys_map.insert("hostname".to_string(), Value::String(host));
                        }
                    }
                    for (key, opt) in [
                        ("vrfs", vrfs),
                        ("interfaces", interfaces),
                        ("routing", routing),
                        ("policy", policy),
                        ("switching", switching),
                        ("security", security),
                        ("overlays", overlays),
                        ("services", services),
                        ("management", management),
                        ("custom", custom),
                    ] {
                        if let Some(val) = opt {
                            root.insert(key.to_string(), py_any_to_json(val, key)?);
                        }
                    }
                    let model: NeutralConfig = serde_json::from_value(Value::Object(root))
                        .map_err(|err| PyValueError::new_err(format!("NeutralConfig validation error: {err}")))?;
                    Ok(Self { inner: Arc::new(DeviceConfig::from_model(model)) })
                }

                /// Constructs and validates a `NeutralConfig` from a plain Python `dict` in Rust.
                ///
                /// Zero Pydantic overhead; invalid fields or IP prefixes raise `ValueError`.
                #[classmethod]
                #[pyo3(signature = (data))]
                #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
                fn from_dict(
                    _cls: &Bound<'_, PyType>,
                    #[gen_stub(override_type(type_repr="dict[str, object]", imports=()))] data: &Bound<'_, PyAny>,
                ) -> PyResult<Self> {
                    let json_val = py_any_to_json(data, "NeutralConfig")?;
                    let model: NeutralConfig = serde_json::from_value(json_val)
                        .map_err(|err| PyValueError::new_err(format!("NeutralConfig.from_dict validation error: {err}")))?;
                    Ok(Self { inner: Arc::new(DeviceConfig::from_model(model)) })
                }

                /// Serializes this `NeutralConfig` (Ring 1 intent) to a plain Python `dict`.
                ///
                /// Modeled secrets are redacted by default unless `include_secrets=True`.
                #[pyo3(signature = (*, include_secrets = false))]
                #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
                fn to_dict(
                    &self,
                    py: Python<'_>,
                    #[gen_stub(override_type(type_repr="bool", imports=()))] include_secrets: bool,
                ) -> PyResult<Py<PyAny>> {
                    let json_val = serialize_with_secrets(include_secrets, || {
                        serde_json::to_value(&self.inner.neutral)
                    })
                    .map_err(|err| PyValueError::new_err(err.to_string()))?;
                    json_to_py_any(py, &json_val)
                }

                /// Returns the canonical Draft 2020-12 JSON Schema for `NeutralConfig` v1.
                #[staticmethod]
                #[gen_stub(override_return_type(type_repr="str", imports=()))]
                const fn json_schema() -> &'static str {
                    NeutralConfig::json_schema()
                }

                /// Returns all platform identifiers registered in the global `CodecRegistry`.
                #[staticmethod]
                #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
                fn registered_codecs() -> Vec<String> {
                    hier_config_codecs::registered_codec_ids()
                        .into_iter()
                        .map(|id| id.as_str().to_string())
                        .collect()
                }

                /// Deep-merges `overlay` onto this `NeutralConfig` (`fabric -> pod -> rack -> leaf`).
                ///
                /// `list_policy` may be `"append_unique"` (default) or `"replace"`.
                #[pyo3(signature = (overlay, *, list_policy = "append_unique"))]
                #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
                fn merge(
                    &self,
                    #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] overlay: &Self,
                    #[gen_stub(override_type(type_repr="str", imports=()))] list_policy: &str,
                ) -> PyResult<Self> {
                    let lp = match list_policy {
                        "append_unique" => ListMergePolicy::AppendUnique,
                        "replace" => ListMergePolicy::Replace,
                        other => {
                            return Err(PyValueError::new_err(format!(
                                "invalid list_policy '{other}': expected 'append_unique' or 'replace'"
                            )));
                        }
                    };
                    let merged = self.inner.neutral.merge_with_opts(
                        &overlay.inner.neutral,
                        MergeOptions::with_list_policy(lp),
                    );
                    Ok(Self { inner: Arc::new(DeviceConfig::from_model(merged)) })
                }

                /// Computes a deterministic, vendor-independent `SemanticDiff` from `self` to `other`.
                #[pyo3(signature = (other, *, include_secrets = false))]
                #[gen_stub(override_return_type(type_repr="SemanticDiff", imports=()))]
                fn semantic_diff(
                    &self,
                    #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] other: &Self,
                    #[gen_stub(override_type(type_repr="bool", imports=()))] include_secrets: bool,
                ) -> PySemanticDiff {
                    PySemanticDiff {
                        inner: self
                            .inner
                            .neutral
                            .semantic_diff_with_options(&other.inner.neutral, include_secrets),
                    }
                }

                /// Returns undefined structure references derived directly from `StructureGraph`.
                #[gen_stub(override_return_type(type_repr="list[dict[str, str]]", imports=()))]
                fn undefined_references(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
                    let graph = StructureGraph::from_device(&self.inner);
                    let list = PyList::empty(py);
                    for sref in graph.undefined_references() {
                        let d = PyDict::new(py);
                        d.set_item("kind", structure_kind_label(sref.target.kind))?;
                        d.set_item("name", &sref.target.name)?;
                        d.set_item("context", &sref.context)?;
                        list.append(d)?;
                    }
                    Ok(list.unbind())
                }

                /// Returns unused structure definitions derived directly from `StructureGraph`.
                #[gen_stub(override_return_type(type_repr="list[dict[str, str]]", imports=()))]
                fn unused_structures(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
                    let graph = StructureGraph::from_device(&self.inner);
                    let list = PyList::empty(py);
                    for sid in graph.unused_structures(self.inner.neutral.dormant_structures.as_deref()) {
                        let d = PyDict::new(py);
                        d.set_item("kind", structure_kind_label(sid.kind))?;
                        d.set_item("name", &sid.name)?;
                        list.append(d)?;
                    }
                    Ok(list.unbind())
                }
            },
            from_text_doc:
                /// Lowers raw vendor configuration text via the open `CodecRegistry`.
            ,
            from_hconfig_doc:
                /// Lowers a vendor `HConfig` into a vendor-neutral `NeutralConfig`.
            ,
            between_from_and_json: {
                /// Normalizes benign repeated sections, redaction placeholders, and
                /// unterminated banners in raw vendor configuration text before `HConfig.from_text`.
                #[staticmethod]
                #[pyo3(signature = (platform, text))]
                #[gen_stub(override_return_type(type_repr="str", imports=()))]
                fn preprocess_text(
                    #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
                    platform: &Bound<'_, PyAny>,
                    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
                ) -> PyResult<String> {
                    Ok(hier_config_codecs::preprocess_config_text(parse_platform_arg(platform)?, text))
                }

                /// Detects platform overrides from raw configuration text.
                #[staticmethod]
                #[pyo3(signature = (platform, text))]
                #[gen_stub(override_return_type(type_repr="hier_config.models.Platform", imports=("hier_config.models")))]
                fn detect_platform(
                    py: Python<'_>,
                    #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
                    platform: &Bound<'_, PyAny>,
                    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
                ) -> PyResult<Py<PyAny>> {
                    let detected = hier_config_codecs::detect_platform_override(parse_platform_arg(platform)?, text);
                    platform_to_py_enum(py, detected)
                }

                /// Parses a Linux networking snippet (`ip`, `iptables-save`, `nftables`, `tc`).
                #[classmethod]
                #[pyo3(signature = (text))]
                #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
                fn from_linux_text(
                    cls: &Bound<'_, PyType>,
                    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
                ) -> PyResult<Self> {
                    let owned = text.to_owned();
                    let device = cls
                        .py()
                        .detach(move || hier_config_codecs::parse_linux_network_config(&owned))
                        .map_err(|err| PyValueError::new_err(err.to_string()))?;
                    Ok(Self { inner: Arc::new(device) })
                }

                $(
                    $(#[$vp_doc])*
                    #[classmethod]
                    #[pyo3(signature = (text))]
                    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
                    fn $vp_fn(
                        cls: &Bound<'_, PyType>,
                        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
                    ) -> Self {
                        let owned = text.to_owned();
                        let model = cls.py().detach(move || $vp_parser(&owned));
                        Self { inner: Arc::new(DeviceConfig::from_model(model)) }
                    }
                )*
            },
            from_json_doc:
                /// Deserializes a `NeutralConfig` from JSON.
            ,
            before_render: {},
            to_hconfig_doc:
                /// Renders this neutral configuration into a target vendor `HConfig`.
            ,
            to_hconfig_with_audit_doc:
                /// Renders this neutral configuration into `(target_hconfig, dropped_residual_hconfig)`.
            ,
            to_text_doc:
                /// Renders this neutral configuration directly to target vendor CLI/JSON text via `CodecRegistry`.
            ,
            after_render_before_props: {},
            residual_config_doc:
                /// Copy of the attached residual `HConfig` containing unmodeled vendor commands.
            ,
            hostname_doc:
                /// The device hostname, if configured.
            ,
            after_props_before_json: {
                $(
                    $(#[$dg_doc])*
                    #[getter]
                    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
                    fn $dg_fn(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                        serialize_domain_to_py(py, &self.inner.neutral.$dg_fn)
                    }
                )*

                $(
                    $(#[$odg_doc])*
                    #[getter]
                    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
                    fn $odg_fn(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                        serialize_opt_domain_to_py(py, self.inner.neutral.$odg_fn.as_deref())
                    }
                )*
            },
            to_json_doc:
                /// Serializes this neutral configuration envelope to JSON.
            ,
            translate_to_doc:
                /// Translates this vendor-neutral device configuration to `target_platform`.
            ,
            after_translate: {
                #[gen_stub(override_return_type(type_repr="bool", imports=()))]
                fn __eq__(
                    &self,
                    #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
                ) -> bool {
                    other
                        .extract::<PyRef<'_, Self>>()
                        .is_ok_and(|o| self.inner.neutral == o.inner.neutral)
                }
            },
        );
    };
}

impl_neutral_config_pymethods!(
    vendor_parsers: [
        /// Parses a Palo Alto Networks PAN-OS / Strata Cloud Manager config.
        from_palo_alto_text => hier_config_codecs::parse_palo_alto_config,
        /// Parses a Cisco ASA configuration.
        from_cisco_asa_text => hier_config_codecs::parse_cisco_asa_config,
        /// Parses a Check Point Gaia CLI or Management JSON configuration.
        from_checkpoint_text => hier_config_codecs::parse_checkpoint_config,
        /// Parses an FRR, Cumulus Linux, or `SONiC` configuration.
        from_frr_text => hier_config_codecs::parse_frr_cumulus_sonic_config,
        /// Parses a Nokia SR OS configuration.
        from_nokia_sros_text => hier_config_codecs::parse_nokia_sros_config,
        /// Parses a Broadcom FASTPATH configuration.
        from_fastpath_text => hier_config_codecs::parse_fastpath_config,
        /// Parses an MRV `OptiSwitch` configuration.
        from_mrv_text => hier_config_codecs::parse_mrv_config,
        /// Parses an F5 BIG-IP `tmsh` configuration.
        from_f5_tmsh_text => hier_config_codecs::parse_f5_tmsh_config,
    ],
    domain_getters: [
        /// Core device system identity domain (`dict`).
        system,
        /// Defined VRF instances keyed by canonical VRF name (`dict`).
        vrfs,
        /// Configured interfaces keyed by canonical interface name (`dict`).
        interfaces,
        /// Routing protocol domain (`dict`).
        routing,
        /// Routing policy catalog (`dict`).
        policy,
    ],
    opt_domain_getters: [
        /// Optional Layer 2 switching domain (`dict | None`).
        switching,
        /// Optional security, packet filtering, NAT, and zone-firewall domain (`dict | None`).
        security,
        /// Optional overlay, MPLS/SRv6 TE, SD-WAN, and PBR domain (`dict | None`).
        overlays,
        /// Optional network services domain (`dict | None`).
        services,
        /// Optional Ring 1b management-plane domain (`dict | None`).
        management,
        /// Optional open extension namespace (`dict | None`).
        custom,
    ],
);
