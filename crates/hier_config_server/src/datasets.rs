//! First-class dataset loaders for:
//! 1. Standard snapshot directories (`configs/` + `layer1_topology.json` + `facts.json`)
//! 2. `examples/` self-contained multi-vendor example directories (`example:<dir>`)
//! 3. `testdata/scenarios/native/*.json` declarative JSON scenarios (`scenario:<stem>`)

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    flatten_fortimanager_all, flatten_panorama_all, parse_a10_slb, parse_checkpoint_config,
    parse_cisco_asa_config, parse_f5_bigip_lb, parse_fortimanager_adom_json,
    parse_frr_cumulus_sonic_config, parse_haproxy_lb, parse_linux_network_config,
    parse_nokia_sros_config, parse_openconfig_json, parse_palo_alto_config,
    parse_panorama_export_json,
};
use hier_config_core::Platform;
use hier_config_ir::{DeviceConfig, NeutralConfig, NeutralDeviceConfig};
use hier_config_questions::{Network, StagedNetwork};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface, OperationalFactBundle,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::ServerError;
use crate::sandbox::resolve_sandboxed_path;

/// Source category of a loaded or discoverable dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DatasetKind {
    /// Standard local snapshot directory (`configs/` + optional `layer1_topology.json`).
    SnapshotDir,
    /// Self-contained example directory under `--examples-dir` (`example:<dir>`).
    ExampleDir,
    /// Declarative `schema_version: 1` JSON scenario under `--scenarios-dir` (`scenario:<stem>`).
    DeclarativeScenario,
}

/// A preset question extracted from a declarative JSON scenario's `checks` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PresetQuery {
    /// Human-readable label for the preset query.
    pub name: String,
    /// Canonical question identifier (e.g., `"bgp_session_compatibility"`, `"routes"`).
    pub question: String,
    /// JSON parameters object from the scenario check.
    pub params: serde_json::Value,
    /// Optional description of the expected check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Catalog entry describing a discoverable dataset on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DatasetCatalogEntry {
    /// Canonical dataset/snapshot ID (`example:<dir>` or `scenario:<stem>`).
    pub id: String,
    /// Dataset kind.
    pub kind: DatasetKind,
    /// Human-readable name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Number of devices discovered in this dataset.
    pub device_count: usize,
    /// Number of preset workbench queries (from JSON scenario `checks`).
    pub preset_count: usize,
    /// `true` when already loaded into the active `SnapshotRegistry`.
    pub loaded: bool,
}

/// Wrapper holding either a direct [`Network`] or a [`StagedNetwork`] overlay
/// (used when mixing CLI configs with pre-lowered `NeutralDeviceConfig` JSON/cloud devices).
#[derive(Debug, Clone)]
pub enum NetworkHolder {
    /// Direct lazy [`Network`].
    Direct(Arc<Network>),
    /// [`StagedNetwork`] whose `.candidate()` is the live [`Network`].
    Staged(Arc<StagedNetwork>),
}

impl Deref for NetworkHolder {
    type Target = Network;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Direct(net) => net,
            Self::Staged(staged) => staged.candidate(),
        }
    }
}

/// A live loaded snapshot stored in [`crate::registry::SnapshotRegistry`].
#[derive(Debug, Clone)]
pub struct LoadedDataset {
    /// Canonical snapshot identifier.
    pub id: String,
    /// Origin kind.
    pub kind: DatasetKind,
    /// Human-readable display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Live `Send + Sync` network instance.
    pub network: NetworkHolder,
    /// Preset workbench queries (populated from declarative JSON scenario `checks`).
    pub preset_queries: Vec<PresetQuery>,
    /// End-host definitions attached to the dataset (e.g., from JSON scenarios).
    pub hosts: Vec<HostEndpoint>,
    /// Optional raw CLI texts keyed by device name (for provenance explorer).
    pub raw_sources: BTreeMap<String, (Option<Platform>, String)>,
    /// Canonical source path on disk, if loaded from disk.
    pub source_path: Option<PathBuf>,
}

/// Loads a standard snapshot directory (`configs/` or root + optional `layer1_topology.json`).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] or [`ServerError::NotFound`] if the directory cannot be opened.
pub fn load_snapshot_dir(id: impl Into<String>, dir: &Path) -> Result<LoadedDataset, ServerError> {
    let id = id.into();
    let canon = fs::canonicalize(dir).map_err(|err| {
        ServerError::NotFound(format!(
            "snapshot directory '{}' cannot be opened: {err}",
            dir.display()
        ))
    })?;
    let network = Network::open(&canon).map_err(|err| ServerError::BadRequest(err.to_string()))?;
    let name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&id)
        .to_string();

    Ok(LoadedDataset {
        id,
        kind: DatasetKind::SnapshotDir,
        name,
        description: Some(format!("Snapshot directory: {}", canon.display())),
        network: NetworkHolder::Direct(Arc::new(network)),
        preset_queries: Vec::new(),
        hosts: Vec::new(),
        raw_sources: BTreeMap::new(),
        source_path: Some(canon),
    })
}

fn is_config_cli_ext(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("cfg" | "conf" | "txt")
    )
}

fn is_metadata_json(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("layer1_topology.json" | "topology.json" | "facts.json" | "manifest.json")
    )
}

fn parse_layer1_file(path: &Path) -> Result<Layer1Topology, ServerError> {
    #[derive(Deserialize)]
    struct RawEndpoint {
        node: String,
        interface: String,
    }
    #[derive(Deserialize)]
    struct RawEdge {
        node1: RawEndpoint,
        node2: RawEndpoint,
    }
    #[derive(Deserialize)]
    struct RawL1Doc {
        #[serde(default)]
        edges: Vec<RawEdge>,
    }

    let text = fs::read_to_string(path).map_err(|err| {
        ServerError::Internal(format!("failed to read '{}': {err}", path.display()))
    })?;
    let doc: RawL1Doc = serde_json::from_str(&text).map_err(|err| {
        ServerError::BadRequest(format!(
            "invalid layer1 topology JSON '{}': {err}",
            path.display()
        ))
    })?;
    let mut l1 = Layer1Topology::new();
    for edge in doc.edges {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(edge.node1.node, edge.node1.interface),
            NodeInterface::new(edge.node2.node, edge.node2.interface),
        ));
    }
    Ok(l1)
}

fn scan_example_config_files(dir: &Path) -> Vec<PathBuf> {
    let scan_root = if dir.join("configs").is_dir() {
        dir.join("configs")
    } else {
        dir.to_path_buf()
    };
    let Ok(entries) = fs::read_dir(&scan_root) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || is_metadata_json(&path) {
            continue;
        }
        let is_json = path.extension().and_then(|s| s.to_str()) == Some("json");
        if is_config_cli_ext(&path) || is_json {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// Discovers self-contained example directories under `examples_root`.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if `examples_root` cannot be read.
pub fn discover_examples(examples_root: &Path) -> Result<Vec<DatasetCatalogEntry>, ServerError> {
    let entries = fs::read_dir(examples_root).map_err(|err| {
        ServerError::NotFound(format!(
            "examples directory '{}' cannot be read: {err}",
            examples_root.display()
        ))
    })?;
    let mut catalog = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if dir_name.starts_with('.') || dir_name.starts_with('_') {
            continue;
        }
        let files = scan_example_config_files(&path);
        if files.is_empty() {
            continue;
        }
        catalog.push(DatasetCatalogEntry {
            id: format!("example:{dir_name}"),
            kind: DatasetKind::ExampleDir,
            name: dir_name.to_string(),
            description: Some(format!(
                "Example directory '{dir_name}' ({} config files)",
                files.len()
            )),
            device_count: files.len(),
            preset_count: 0,
            loaded: false,
        });
    }
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

/// Loads a specific example directory `dir_name` inside `examples_root` as `example:<dir_name>`.
///
/// Supports mixed vendor CLI files (`*.cfg`, `*.conf`) AND `NeutralConfig` / `DeviceConfig`
/// JSON files (such as `fw1.json`, `lb1.json`, `nfv-ips1.json`, `sdwan1.json`), plus
/// optional `layer1_topology.json` / `topology.json`.
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing directory, or parse failure.
pub fn load_example_dir(
    examples_root: &Path,
    dir_name: &str,
) -> Result<LoadedDataset, ServerError> {
    let dir = resolve_sandboxed_path(examples_root, Path::new(dir_name))?;
    if !dir.is_dir() {
        return Err(ServerError::NotFound(format!(
            "example '{dir_name}' is not a directory"
        )));
    }
    let files = scan_example_config_files(&dir);
    if files.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "example '{dir_name}' contains no loadable config files"
        )));
    }

    let mut cli_configs: BTreeMap<String, String> = BTreeMap::new();
    let mut neutral_overrides: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut raw_sources: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();

    for path in files {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let text = fs::read_to_string(&path).map_err(|err| {
            ServerError::Internal(format!("failed to read '{}': {err}", path.display()))
        })?;
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let dev_cfg = parse_neutral_json(&text, stem)?;
            raw_sources.insert(stem.to_string(), (None, text));
            neutral_overrides.insert(stem.to_string(), dev_cfg);
        } else {
            raw_sources.insert(stem.to_string(), (None, text.clone()));
            cli_configs.insert(stem.to_string(), text);
        }
    }

    let mut net = Network::from_configs(cli_configs);
    for l1_name in ["layer1_topology.json", "topology.json"] {
        let candidate = dir.join(l1_name);
        if candidate.is_file() {
            let l1 = parse_layer1_file(&candidate)?;
            net = net.with_layer1(l1);
            break;
        }
    }

    let holder = if neutral_overrides.is_empty() {
        NetworkHolder::Direct(Arc::new(net))
    } else {
        let staged = net
            .stage_neutral(neutral_overrides)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        NetworkHolder::Staged(Arc::new(staged))
    };

    Ok(LoadedDataset {
        id: format!("example:{dir_name}"),
        kind: DatasetKind::ExampleDir,
        name: dir_name.to_string(),
        description: Some(format!("Loaded example directory '{dir_name}'")),
        network: holder,
        preset_queries: Vec::new(),
        hosts: Vec::new(),
        raw_sources,
        source_path: Some(dir),
    })
}

fn parse_neutral_json(text: &str, name: &str) -> Result<NeutralDeviceConfig, ServerError> {
    if let Ok(neutral) = serde_json::from_str::<NeutralConfig>(text) {
        return Ok(DeviceConfig::from_neutral(neutral));
    }
    serde_json::from_str::<DeviceConfig>(text).map_err(|err| {
        ServerError::BadRequest(format!(
            "failed to parse JSON config '{name}' as NeutralConfig or DeviceConfig: {err}"
        ))
    })
}

// ---------------------------------------------------------------------------
// Declarative JSON Scenario Loader (`testdata/scenarios/native/*.json`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ScenarioHeader {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    devices: Vec<serde_json::Value>,
    #[serde(default)]
    checks: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct DeclarativeScenarioDoc {
    schema_version: u32,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    devices: Vec<ScenarioDeviceDoc>,
    #[serde(default)]
    layer1_edges: Vec<ScenarioL1EdgeDoc>,
    #[serde(default)]
    hosts: Vec<ScenarioHostDoc>,
    #[serde(default)]
    cloud: Option<ScenarioCloudDoc>,
    #[serde(default)]
    firewall_manager: Option<ScenarioFirewallManagerDoc>,
    #[serde(default)]
    operational_facts: Option<OperationalFactBundle>,
    #[serde(default)]
    checks: Vec<ScenarioCheckDoc>,
}

#[derive(Debug, Deserialize)]
struct ScenarioDeviceDoc {
    name: String,
    platform: String,
    #[serde(default)]
    config: Option<String>,
    #[serde(default)]
    config_file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ScenarioL1EdgeDoc {
    node1: String,
    iface1: String,
    node2: String,
    iface2: String,
}

#[derive(Debug, Deserialize)]
struct ScenarioHostDoc {
    name: String,
    #[serde(default = "default_eth0")]
    interface: String,
    #[serde(default)]
    ipv4_addresses: Vec<String>,
    #[serde(default)]
    ipv6_addresses: Vec<String>,
    #[serde(default)]
    gateway_ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    gateway_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    vrf: Option<String>,
}

fn default_eth0() -> String {
    "eth0".to_string()
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_field_names)]
struct ScenarioCloudDoc {
    #[serde(default, alias = "aws")]
    aws_json: Option<serde_json::Value>,
    #[serde(default, alias = "azure")]
    azure_json: Option<serde_json::Value>,
    #[serde(default, alias = "gcp")]
    gcp_json: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ScenarioFirewallManagerDoc {
    #[serde(default)]
    panorama_json: Option<serde_json::Value>,
    #[serde(default)]
    fortimanager_json: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ScenarioCheckDoc {
    question: String,
    #[serde(default)]
    params: serde_json::Value,
}

fn parse_standard_platform(raw: &str) -> Option<Platform> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ARISTA_EOS" => Some(Platform::AristaEos),
        "ARUBA_AOSCX" => Some(Platform::ArubaAoscx),
        "CISCO_IOS" => Some(Platform::CiscoIos),
        "CISCO_NXOS" => Some(Platform::CiscoNxos),
        "CISCO_XR" => Some(Platform::CiscoXr),
        "FORTINET_FORTIOS" => Some(Platform::FortinetFortios),
        "GENERIC" => Some(Platform::Generic),
        "HP_COMWARE5" => Some(Platform::HpComware5),
        "HP_PROCURVE" => Some(Platform::HpProcurve),
        "HUAWEI_VRP" => Some(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" => Some(Platform::JuniperJunos),
        "NOKIA_SRL" => Some(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" => Some(Platform::RuckusFastiron),
        "VYOS" => Some(Platform::Vyos),
        _ => None,
    }
}

fn parse_standalone_codec(
    platform_raw: &str,
    text: &str,
) -> Result<NeutralDeviceConfig, ServerError> {
    let upper = platform_raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "LINUX" => parse_linux_network_config(text)
            .map_err(|err| ServerError::BadRequest(format!("linux parse error: {err}"))),
        "CISCO_ASA" => Ok(DeviceConfig::from_neutral(parse_cisco_asa_config(text))),
        "PALO_ALTO" | "PANOS" => Ok(DeviceConfig::from_neutral(parse_palo_alto_config(text))),
        "CHECKPOINT" => Ok(DeviceConfig::from_neutral(parse_checkpoint_config(text))),
        "FRR" | "FRR_CUMULUS_SONIC" | "CUMULUS" | "SONIC" => Ok(DeviceConfig::from_neutral(
            parse_frr_cumulus_sonic_config(text),
        )),
        "OPENCONFIG" => parse_openconfig_json(text, "device")
            .map(DeviceConfig::from_neutral)
            .map_err(|err| ServerError::BadRequest(format!("openconfig parse error: {err}"))),
        "NOKIA_SROS" => Ok(DeviceConfig::from_neutral(parse_nokia_sros_config(text))),
        "F5_BIGIP" => {
            let mut neutral = NeutralConfig::default();
            parse_f5_bigip_lb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "A10_SLB" => {
            let mut neutral = NeutralConfig::default();
            parse_a10_slb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "HAPROXY" => {
            let mut neutral = NeutralConfig::default();
            parse_haproxy_lb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "NEUTRAL_JSON" | "JSON" => parse_neutral_json(text, &upper),
        other => Err(ServerError::BadRequest(format!(
            "unsupported scenario platform '{other}'"
        ))),
    }
}

/// Discovers declarative `schema_version: 1` JSON scenarios under `scenarios_root`.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if `scenarios_root` cannot be read.
pub fn discover_scenarios(scenarios_root: &Path) -> Result<Vec<DatasetCatalogEntry>, ServerError> {
    let entries = fs::read_dir(scenarios_root).map_err(|err| {
        ServerError::NotFound(format!(
            "scenarios directory '{}' cannot be read: {err}",
            scenarios_root.display()
        ))
    })?;
    let mut catalog = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if file_name == "manifest.json" || file_name.ends_with(".override.json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(header) = serde_json::from_str::<ScenarioHeader>(&text) else {
            continue;
        };
        if header.schema_version != 1 {
            continue;
        }
        catalog.push(DatasetCatalogEntry {
            id: format!("scenario:{stem}"),
            kind: DatasetKind::DeclarativeScenario,
            name: if header.name.is_empty() {
                stem.to_string()
            } else {
                header.name
            },
            description: header.description,
            device_count: header.devices.len(),
            preset_count: header.checks.len(),
            loaded: false,
        });
    }
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

/// Loads a declarative JSON scenario by stem inside `scenarios_root` (sandboxed).
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing file, or invalid JSON schema.
pub fn load_scenario_by_stem(
    scenarios_root: &Path,
    stem: &str,
) -> Result<LoadedDataset, ServerError> {
    let rel_name = if Path::new(stem)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        stem.to_string()
    } else {
        format!("{stem}.json")
    };
    let path = resolve_sandboxed_path(scenarios_root, Path::new(&rel_name))?;
    load_scenario_file(&path)
}

fn load_cloud_into_neutrals(
    cloud: &ScenarioCloudDoc,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    let mut cloud_snap = NetworkSnapshot::new();
    if let Some(aws) = &cloud.aws_json {
        let s = serde_json::to_string(aws)
            .map_err(|err| ServerError::BadRequest(format!("aws json error: {err}")))?;
        load_aws_json_into_snapshot(&mut cloud_snap, &s)
            .map_err(|err| ServerError::BadRequest(format!("aws cloud load error: {err}")))?;
    }
    if let Some(azure) = &cloud.azure_json {
        let s = serde_json::to_string(azure)
            .map_err(|err| ServerError::BadRequest(format!("azure json error: {err}")))?;
        load_azure_json_into_snapshot(&mut cloud_snap, &s)
            .map_err(|err| ServerError::BadRequest(format!("azure cloud load error: {err}")))?;
    }
    if let Some(gcp) = &cloud.gcp_json {
        let s = serde_json::to_string(gcp)
            .map_err(|err| ServerError::BadRequest(format!("gcp json error: {err}")))?;
        load_gcp_json_into_snapshot(&mut cloud_snap, &s)
            .map_err(|err| ServerError::BadRequest(format!("gcp cloud load error: {err}")))?;
    }
    for (name, dev) in cloud_snap.devices() {
        neutral_overrides.insert(name.clone(), dev.clone());
    }
    Ok(())
}

fn load_fw_manager_into_neutrals(
    fwm: &ScenarioFirewallManagerDoc,
    neutral_overrides: &mut BTreeMap<String, NeutralDeviceConfig>,
) -> Result<(), ServerError> {
    if let Some(pan) = &fwm.panorama_json {
        let s = serde_json::to_string(pan)
            .map_err(|err| ServerError::BadRequest(format!("panorama json error: {err}")))?;
        let export = parse_panorama_export_json(&s)
            .map_err(|err| ServerError::BadRequest(format!("panorama parse error: {err}")))?;
        let flattened = flatten_panorama_all(&export).map_err(ServerError::BadRequest)?;
        neutral_overrides.extend(flattened);
    }
    if let Some(fmg) = &fwm.fortimanager_json {
        let s = serde_json::to_string(fmg)
            .map_err(|err| ServerError::BadRequest(format!("fortimanager json error: {err}")))?;
        let adom = parse_fortimanager_adom_json(&s)
            .map_err(|err| ServerError::BadRequest(format!("fortimanager parse error: {err}")))?;
        let flattened = flatten_fortimanager_all(&adom).map_err(ServerError::BadRequest)?;
        neutral_overrides.extend(flattened);
    }
    Ok(())
}

/// Loads a declarative `schema_version: 1` JSON scenario file into a live [`LoadedDataset`].
///
/// # Errors
///
/// Returns [`ServerError`] if reading or parsing the scenario fails.
#[allow(clippy::too_many_lines)]
pub fn load_scenario_file(path: &Path) -> Result<LoadedDataset, ServerError> {
    let canon = fs::canonicalize(path).map_err(|err| {
        ServerError::NotFound(format!("scenario '{}' not found: {err}", path.display()))
    })?;
    let base_dir = canon.parent().unwrap_or_else(|| Path::new("."));
    let stem = canon
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("scenario")
        .to_string();

    let text = fs::read_to_string(&canon).map_err(|err| {
        ServerError::Internal(format!("failed to read '{}': {err}", canon.display()))
    })?;
    let doc: DeclarativeScenarioDoc = serde_json::from_str(&text).map_err(|err| {
        ServerError::BadRequest(format!(
            "invalid declarative scenario JSON '{}': {err}",
            canon.display()
        ))
    })?;
    if doc.schema_version != 1 {
        return Err(ServerError::BadRequest(format!(
            "unsupported scenario schema_version {} (expected 1)",
            doc.schema_version
        )));
    }

    let mut typed_cli: BTreeMap<String, (Platform, String)> = BTreeMap::new();
    let mut neutral_overrides: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut raw_sources: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();

    for dev in &doc.devices {
        let cfg_text = match (&dev.config, &dev.config_file) {
            (Some(inline), _) => inline.clone(),
            (None, Some(rel)) => {
                let resolved = resolve_sandboxed_path(base_dir, Path::new(rel))?;
                fs::read_to_string(&resolved).map_err(|err| {
                    ServerError::Internal(format!(
                        "failed to read config_file '{}': {err}",
                        resolved.display()
                    ))
                })?
            }
            (None, None) => String::new(),
        };
        if let Some(plat) = parse_standard_platform(&dev.platform) {
            raw_sources.insert(dev.name.clone(), (Some(plat), cfg_text.clone()));
            typed_cli.insert(dev.name.clone(), (plat, cfg_text));
        } else {
            let neutral = parse_standalone_codec(&dev.platform, &cfg_text)?;
            raw_sources.insert(dev.name.clone(), (None, cfg_text));
            neutral_overrides.insert(dev.name.clone(), neutral);
        }
    }

    if let Some(cloud) = &doc.cloud {
        load_cloud_into_neutrals(cloud, &mut neutral_overrides)?;
    }
    if let Some(fwm) = &doc.firewall_manager {
        load_fw_manager_into_neutrals(fwm, &mut neutral_overrides)?;
    }

    let mut net = Network::from_typed_configs(typed_cli);
    if !doc.layer1_edges.is_empty() {
        let mut l1 = Layer1Topology::new();
        for edge in &doc.layer1_edges {
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(edge.node1.clone(), edge.iface1.clone()),
                NodeInterface::new(edge.node2.clone(), edge.iface2.clone()),
            ));
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(edge.node2.clone(), edge.iface2.clone()),
                NodeInterface::new(edge.node1.clone(), edge.iface1.clone()),
            ));
        }
        net = net.with_layer1(l1);
    }
    if let Some(facts) = doc.operational_facts {
        net = net.with_facts(facts);
    }

    let holder = if neutral_overrides.is_empty() {
        NetworkHolder::Direct(Arc::new(net))
    } else {
        let staged = net
            .stage_neutral(neutral_overrides)
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
        NetworkHolder::Staged(Arc::new(staged))
    };

    let hosts = doc
        .hosts
        .into_iter()
        .map(|h| {
            let mut ep = HostEndpoint::new(h.name, h.interface);
            for ip in h.ipv4_addresses {
                if let Ok(p) = ip.parse() {
                    ep.ipv4_addresses.push(p);
                }
            }
            for ip in h.ipv6_addresses {
                if let Ok(p) = ip.parse() {
                    ep.ipv6_addresses.push(p);
                }
            }
            ep.gateway_ipv4 = h.gateway_ipv4;
            ep.gateway_ipv6 = h.gateway_ipv6;
            ep.vrf = h.vrf;
            ep
        })
        .collect();

    let preset_queries = doc
        .checks
        .into_iter()
        .enumerate()
        .map(|(idx, check)| PresetQuery {
            name: format!("Check #{}: {}", idx + 1, check.question),
            question: check.question,
            params: check.params,
            description: Some(format!("Preset from scenario '{}'", doc.name)),
        })
        .collect();

    Ok(LoadedDataset {
        id: format!("scenario:{stem}"),
        kind: DatasetKind::DeclarativeScenario,
        name: if doc.name.is_empty() { stem } else { doc.name },
        description: doc.description,
        network: holder,
        preset_queries,
        hosts,
        raw_sources,
        source_path: Some(canon),
    })
}
