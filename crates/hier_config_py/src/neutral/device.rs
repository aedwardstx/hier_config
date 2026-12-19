//! `PyO3` bindings for 3-Ring [`hier_config_ir::DeviceConfig`] (`neutral`, `vendor_ext`, `residual`).

use std::sync::Arc;

use hier_config_ir::DeviceConfig;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyType;

use super::config::PyNeutralConfig;
use super::{impl_device_envelope_pymethods, json_to_py_any};

/// 3-Ring device state envelope combining vendor-neutral intent (`neutral`),
/// typed vendor extensions (`vendor_ext`), and lossless unmodeled CLI lines (`residual_config`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "DeviceConfig"
)]
#[derive(Debug)]
pub struct PyDeviceConfig {
    pub(crate) inner: Arc<DeviceConfig>,
}

impl_device_envelope_pymethods!(
    PyDeviceConfig,
    py_name = "DeviceConfig",
    before_from: {},
    from_text_doc:
        /// Lowers raw vendor configuration text via the open `CodecRegistry`.
        ///
        /// Accepts any of the 14 built-in `Platform` enum members/strings as well as
        /// extended platform identifiers (`"palo_alto"`, `"cisco_asa"`, `"linux"`,
        /// `"frr"`, `"sonic"`, `"cumulus"`, `"checkpoint"`, `"nokia_sros"`,
        /// `"fastpath"`, `"mrv"`, `"f5_tmsh"`, `"openconfig"`).
    ,
    from_hconfig_doc:
        /// Lowers a parsed `HConfig` into a 3-Ring `DeviceConfig`.
    ,
    between_from_and_json: {
        /// Wraps a pure Ring 1 `NeutralConfig` into a residual-free `DeviceConfig`.
        #[classmethod]
        #[pyo3(signature = (neutral))]
        #[gen_stub(override_return_type(type_repr="DeviceConfig", imports=()))]
        fn from_neutral(
            _cls: &Bound<'_, PyType>,
            #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] neutral: &PyNeutralConfig,
        ) -> Self {
            Self {
                inner: Arc::new(DeviceConfig::from_model(neutral.inner.neutral.clone())),
            }
        }
    },
    from_json_doc:
        /// Deserializes a `DeviceConfig` from JSON.
    ,
    before_render: {
        /// Pure Ring 1 vendor-neutral intent (`NeutralConfig`) without residuals or vendor extensions.
        #[getter]
        #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
        fn neutral(&self) -> PyNeutralConfig {
            PyNeutralConfig {
                inner: Arc::new(DeviceConfig::from_model(self.inner.neutral.clone())),
            }
        }

        /// Typed Ring 2 vendor extensions serialized as a `dict`, or `None` when absent.
        #[getter]
        #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
        fn vendor_ext(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
            match self.inner.vendor_ext.as_deref() {
                Some(ext) => {
                    let val = serde_json::to_value(ext)
                        .map_err(|err| PyValueError::new_err(err.to_string()))?;
                    json_to_py_any(py, &val)
                }
                None => Ok(py.None()),
            }
        }
    },
    to_hconfig_doc:
        /// Renders this `DeviceConfig` into a target vendor `HConfig`.
    ,
    to_hconfig_with_audit_doc:
        /// Renders this `DeviceConfig` into `(target_hconfig, dropped_residual_hconfig)`.
    ,
    to_text_doc:
        /// Renders this `DeviceConfig` to target vendor CLI/JSON text via `CodecRegistry`.
    ,
    after_render_before_props: {},
    residual_config_doc:
        /// Copy of the attached Ring 3 residual `HConfig` tree.
    ,
    hostname_doc:
        /// Device hostname, if configured.
    ,
    after_props_before_json: {},
    to_json_doc:
        /// Serializes this `DeviceConfig` envelope to JSON (secrets redacted by default).
    ,
    translate_to_doc:
        /// Translates this `DeviceConfig` to `target_platform` with deterministic rewriting and audit.
    ,
    after_translate: {},
);
