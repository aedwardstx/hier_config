//! First-class dataset loaders for:
//! 1. Standard snapshot directories (`configs/` + `layer1_topology.json` + `facts.json`)
//! 2. `examples/` self-contained multi-vendor example directories (`example:<dir>`)
//! 3. `testdata/scenarios/native/*.json` declarative JSON scenarios (`scenario:<stem>`)
//! 4. Generic local config directories and multi-snapshot repository trees (`config_dir` / `repo:<subpath>`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    detect_platform_override, flatten_fortimanager_all, flatten_panorama_all, parse_a10_slb,
    parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb, parse_f5_tmsh_config,
    parse_fastpath_config, parse_fortimanager_adom_json, parse_frr_cumulus_sonic_config,
    parse_haproxy_lb, parse_linux_network_config, parse_mrv_config, parse_nokia_sros_config,
    parse_openconfig_json, parse_palo_alto_config, parse_panorama_export_json,
};
use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_ir::{DeviceConfig, NeutralConfig, NeutralDeviceConfig};
use hier_config_questions::{Network, StagedNetwork, detect_platform_from_text};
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
    /// Generic local config directory or multi-snapshot repository subdirectory (`repo:<subpath>`).
    ConfigDir,
}

/// Scenario check definition preserved on a [`LoadedDataset`] for assertion evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioCheckRecord {
    /// Optional check identifier from the scenario JSON.
    #[serde(default)]
    pub id: Option<String>,
    /// Question name (e.g. `"routes"`, `"assertions"`, `"audit_suite"`).
    pub question: String,
    /// Raw JSON parameters object.
    #[serde(default)]
    pub params: serde_json::Value,
    /// Raw JSON expectation object (`expect`).
    #[serde(default)]
    pub expect: serde_json::Value,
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
    /// Scenario check definitions (with `expect` clauses) for `/assertions` evaluation.
    pub scenario_checks: Vec<ScenarioCheckRecord>,
    /// End-host definitions attached to the dataset (e.g., from JSON scenarios).
    pub hosts: Vec<HostEndpoint>,
    /// Optional raw CLI texts keyed by device name (for provenance explorer).
    pub raw_sources: BTreeMap<String, (Option<Platform>, String)>,
    /// Canonical source path on disk, if loaded from disk.
    pub source_path: Option<PathBuf>,
    /// Lazily materialized full [`NetworkSnapshot`] cache for repeated queries.
    snapshot_cache: Arc<OnceLock<Arc<NetworkSnapshot>>>,
    /// Lazily converged [`Dataplane`] cache for repeated queries.
    dataplane_cache: Arc<OnceLock<Arc<Dataplane>>>,
}

impl LoadedDataset {
    /// Returns the cached materialized [`NetworkSnapshot`], hydrating once on first call.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if hydrating the underlying [`Network`] fails.
    pub fn snapshot(&self) -> Result<Arc<NetworkSnapshot>, ServerError> {
        if let Some(snap) = self.snapshot_cache.get() {
            return Ok(Arc::clone(snap));
        }
        let mut snap = self
            .network
            .preload()
            .map_err(|err| ServerError::Internal(err.to_string()))?;
        for host in &self.hosts {
            snap = snap.with_host(host.clone());
        }
        let arc = Arc::new(snap);
        let _ = self.snapshot_cache.set(Arc::clone(&arc));
        Ok(arc)
    }

    /// Returns the cached converged [`Dataplane`], synthesizing once on first call.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if snapshot hydration fails.
    pub fn dataplane(&self) -> Result<Arc<Dataplane>, ServerError> {
        if let Some(dp) = self.dataplane_cache.get() {
            return Ok(Arc::clone(dp));
        }
        let snap = self.snapshot()?;
        let dp = Arc::new(Dataplane::from_snapshot(&snap));
        let _ = self.dataplane_cache.set(Arc::clone(&dp));
        Ok(dp)
    }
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
        scenario_checks: Vec::new(),
        hosts: Vec::new(),
        raw_sources: BTreeMap::new(),
        source_path: Some(canon),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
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
        scenario_checks: Vec::new(),
        hosts: Vec::new(),
        raw_sources,
        source_path: Some(dir),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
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
    #[serde(default)]
    id: Option<String>,
    question: String,
    #[serde(default)]
    params: serde_json::Value,
    #[serde(default)]
    expect: serde_json::Value,
}

fn parse_standard_platform(raw: &str) -> Option<Platform> {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "ARISTA_EOS" | "EOS" => Some(Platform::AristaEos),
        "ARUBA_AOSCX" | "AOSCX" => Some(Platform::ArubaAoscx),
        "CISCO_IOS" | "IOS" | "CISCO_IOSXE" | "IOSXE" => Some(Platform::CiscoIos),
        "CISCO_NXOS" | "NXOS" => Some(Platform::CiscoNxos),
        "CISCO_XR" | "IOSXR" | "IOS_XR" => Some(Platform::CiscoXr),
        "FORTINET_FORTIOS" | "FORTIOS" => Some(Platform::FortinetFortios),
        "GENERIC" => Some(Platform::Generic),
        "HP_COMWARE5" | "COMWARE" | "COMWARE5" => Some(Platform::HpComware5),
        "HP_PROCURVE" | "PROCURVE" => Some(Platform::HpProcurve),
        "HUAWEI_VRP" | "VRP" => Some(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" | "JUNOS" => Some(Platform::JuniperJunos),
        "NOKIA_SRL" | "SRL" | "SRLINUX" => Some(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" | "FASTIRON" => Some(Platform::RuckusFastiron),
        "VYOS" => Some(Platform::Vyos),
        _ => None,
    }
}

fn parse_standalone_codec(
    dev_name: &str,
    platform_raw: &str,
    text: &str,
) -> Result<NeutralDeviceConfig, ServerError> {
    let norm = platform_raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "LINUX" => parse_linux_network_config(text)
            .map_err(|err| ServerError::BadRequest(format!("linux parse error: {err}"))),
        "CISCO_ASA" | "ASA" => Ok(DeviceConfig::from_neutral(parse_cisco_asa_config(text))),
        "PALO_ALTO" | "PANOS" | "PALOALTO" => {
            Ok(DeviceConfig::from_neutral(parse_palo_alto_config(text)))
        }
        "CHECKPOINT" => Ok(DeviceConfig::from_neutral(parse_checkpoint_config(text))),
        "FRR" | "FRR_CUMULUS_SONIC" | "CUMULUS" | "SONIC" => Ok(DeviceConfig::from_neutral(
            parse_frr_cumulus_sonic_config(text),
        )),
        "OPENCONFIG" => parse_openconfig_json(dev_name, text)
            .map(DeviceConfig::from_neutral)
            .map_err(|err| ServerError::BadRequest(format!("openconfig parse error: {err}"))),
        "NOKIA_SROS" | "SROS" => Ok(DeviceConfig::from_neutral(parse_nokia_sros_config(text))),
        "F5_TMSH" => Ok(DeviceConfig::from_neutral(parse_f5_tmsh_config(text))),
        "F5_BIGIP" | "BIGIP" => {
            let mut neutral = NeutralConfig::default();
            parse_f5_bigip_lb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "A10_SLB" | "A10_ACOS" | "A10" | "ACOS" => {
            let mut neutral = NeutralConfig::default();
            parse_a10_slb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "HAPROXY" => {
            let mut neutral = NeutralConfig::default();
            parse_haproxy_lb(text, &mut neutral);
            Ok(DeviceConfig::from_neutral(neutral))
        }
        "FASTPATH" => Ok(DeviceConfig::from_neutral(parse_fastpath_config(text))),
        "MRV" => Ok(DeviceConfig::from_neutral(parse_mrv_config(text))),
        "NEUTRAL_JSON" | "JSON" => parse_neutral_json(text, dev_name),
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
            let neutral = parse_standalone_codec(&dev.name, &dev.platform, &cfg_text)?;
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

    let mut preset_queries = Vec::with_capacity(doc.checks.len());
    let mut scenario_checks = Vec::with_capacity(doc.checks.len());
    for (idx, check) in doc.checks.into_iter().enumerate() {
        let label = check
            .id
            .clone()
            .unwrap_or_else(|| format!("Check #{}: {}", idx + 1, check.question));
        preset_queries.push(PresetQuery {
            name: label,
            question: check.question.clone(),
            params: check.params.clone(),
            description: Some(format!("Preset from scenario '{}'", doc.name)),
        });
        scenario_checks.push(ScenarioCheckRecord {
            id: check.id,
            question: check.question,
            params: check.params,
            expect: check.expect,
        });
    }

    Ok(LoadedDataset {
        id: format!("scenario:{stem}"),
        kind: DatasetKind::DeclarativeScenario,
        name: if doc.name.is_empty() { stem } else { doc.name },
        description: doc.description,
        network: holder,
        preset_queries,
        scenario_checks,
        hosts,
        raw_sources,
        source_path: Some(canon),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
    })
}

// ---------------------------------------------------------------------------
// Generic Config-Directory & Multi-Snapshot Repo Loader
// ---------------------------------------------------------------------------

const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SCAN_DEPTH: usize = 4;

fn is_skipped_dir_name(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "node_modules" | "target" | "__pycache__" | ".git" | ".venv" | "venv"
        )
}

fn is_known_non_config_file(path: &Path) -> bool {
    if is_metadata_json(path) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        if name.starts_with('.') {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "readme"
                | "readme.md"
                | "readme.txt"
                | "license"
                | "license.txt"
                | "license.md"
                | "changelog.md"
                | "cargo.toml"
                | "cargo.lock"
                | "pyproject.toml"
                | "package.json"
                | "package-lock.json"
                | "makefile"
                | "dockerfile"
        ) {
            return true;
        }
    }
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some(
            "md" | "rst"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "svg"
                | "ico"
                | "pdf"
                | "zip"
                | "tar"
                | "gz"
                | "bz2"
                | "xz"
                | "7z"
                | "rar"
                | "pyc"
                | "pyo"
                | "so"
                | "dylib"
                | "dll"
                | "exe"
                | "bin"
                | "o"
                | "a"
                | "rlib"
                | "wasm"
                | "pcap"
                | "pcapng"
                | "db"
                | "sqlite"
                | "sqlite3"
                | "parquet"
                | "csv"
                | "tsv"
                | "xls"
                | "xlsx"
                | "lock"
                | "py"
                | "rs"
                | "js"
                | "ts"
                | "go"
                | "c"
                | "h"
                | "cpp"
                | "java"
                | "sh"
                | "bash"
                | "zsh"
                | "ps1"
                | "bat"
                | "html"
                | "htm"
                | "css"
        )
    )
}

fn is_preferred_config_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some(
            "cfg"
                | "conf"
                | "txt"
                | "set"
                | "ios"
                | "eos"
                | "nxos"
                | "xr"
                | "junos"
                | "cli"
                | "config"
        )
    )
}

fn is_utf8_text_without_nul(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CONFIG_FILE_BYTES {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 4096];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let sample = &buf[..n];
    if sample.contains(&0) {
        return false;
    }
    // Accept valid UTF-8 (allowing a partial trailing multi-byte sequence at buffer boundary).
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none(),
    }
}

fn is_candidate_config_file(path: &Path, check_contents: bool) -> bool {
    if !path.is_file() || is_known_non_config_file(path) {
        return false;
    }
    if is_preferred_config_ext(path) {
        return !check_contents || is_utf8_text_without_nul(path);
    }
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return true;
    }
    // Extensionless or other text files: verify UTF-8 without NUL bytes when checking contents,
    // or accept extensionless files during fast directory discovery.
    if path.extension().is_none() {
        return !check_contents || is_utf8_text_without_nul(path);
    }
    check_contents && is_utf8_text_without_nul(path)
}

fn collect_config_files_recursive(
    dir: &Path,
    depth: usize,
    check_contents: bool,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str())
                && is_skipped_dir_name(name)
            {
                continue;
            }
            collect_config_files_recursive(&path, depth + 1, check_contents, out);
        } else if is_candidate_config_file(&path, check_contents) {
            out.push(path);
        }
    }
}

fn count_dir_config_files_fast(dir: &Path) -> usize {
    let scan_root = if dir.join("configs").is_dir() {
        dir.join("configs")
    } else {
        dir.to_path_buf()
    };
    let mut files = Vec::new();
    collect_config_files_recursive(&scan_root, 0, false, &mut files);
    files.len()
}

/// Discovers loadable config-directory snapshots under one or more repository roots
/// (`--repos-dir`) without reading or parsing config files at startup.
///
/// Supports both 1-level (`<root>/<snapshot>/configs/*`) and 2-level
/// (`<root>/<group>/<snapshot>/configs/*`) layouts.
#[must_use]
pub fn discover_repo_dirs(repos_roots: &[PathBuf]) -> Vec<DatasetCatalogEntry> {
    let mut catalog = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for root in repos_roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();

        for child in children {
            if !child.is_dir() {
                continue;
            }
            let Some(child_name) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if is_skipped_dir_name(child_name) {
                continue;
            }

            // Check if this directory directly has configs/ or config files.
            let has_direct_configs = child.join("configs").is_dir()
                || fs::read_dir(&child).is_ok_and(|rd| {
                    rd.flatten()
                        .any(|e| is_candidate_config_file(&e.path(), false))
                });

            if has_direct_configs {
                let count = count_dir_config_files_fast(&child);
                if count > 0 {
                    let id = format!("repo:{child_name}");
                    if seen_ids.insert(id.clone()) {
                        catalog.push(DatasetCatalogEntry {
                            id,
                            kind: DatasetKind::ConfigDir,
                            name: child_name.to_string(),
                            description: Some(format!(
                                "Config directory '{child_name}' ({count} files)"
                            )),
                            device_count: count,
                            preset_count: 0,
                            loaded: false,
                        });
                    }
                }
                continue;
            }

            // Otherwise inspect 2nd-level subdirectories (e.g. snapshots/<org>/<snapshot>).
            let Ok(sub_entries) = fs::read_dir(&child) else {
                continue;
            };
            let mut sub_dirs: Vec<PathBuf> = sub_entries.flatten().map(|e| e.path()).collect();
            sub_dirs.sort();
            for sub in sub_dirs {
                if !sub.is_dir() {
                    continue;
                }
                let Some(sub_name) = sub.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if is_skipped_dir_name(sub_name) {
                    continue;
                }
                let count = count_dir_config_files_fast(&sub);
                if count == 0 {
                    continue;
                }
                let rel = format!("{child_name}/{sub_name}");
                let id = format!("repo:{rel}");
                if seen_ids.insert(id.clone()) {
                    catalog.push(DatasetCatalogEntry {
                        id,
                        kind: DatasetKind::ConfigDir,
                        name: rel.clone(),
                        description: Some(format!("Config directory '{rel}' ({count} files)")),
                        device_count: count,
                        preset_count: 0,
                        loaded: false,
                    });
                }
            }
        }
    }

    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    catalog
}

/// Loads a `repo:<subpath>` directory from the first matching root in `repos_roots`.
///
/// # Errors
///
/// Returns [`ServerError`] on sandbox violation, missing directory, or parse failure.
pub fn load_repo_subdir(
    repos_roots: &[PathBuf],
    rel_path: &str,
) -> Result<LoadedDataset, ServerError> {
    if repos_roots.is_empty() {
        return Err(ServerError::BadRequest(
            "repositories directory not configured (--repos-dir)".to_string(),
        ));
    }
    let mut last_err = None;
    for root in repos_roots {
        match resolve_sandboxed_path(root, Path::new(rel_path)) {
            Ok(dir) => {
                return load_config_dir(
                    format!("repo:{rel_path}"),
                    &dir,
                    Some(rel_path.to_string()),
                );
            }
            Err(ServerError::PathSandboxViolation(msg)) => {
                return Err(ServerError::PathSandboxViolation(msg));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ServerError::NotFound(format!("repository dataset '{rel_path}' not found"))
    }))
}

enum DetectedConfigKind {
    Core(Platform),
    Standalone(&'static str),
    Json,
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn detect_config_kind(path: &Path, text: &str) -> DetectedConfigKind {
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return DetectedConfigKind::Json;
    }

    let lower_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let sample = if text.len() > 8192 {
        let mut end = 8192;
        while !text.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };

    // Content heuristics for standalone codecs
    if sample.contains("ltm virtual ")
        || sample.contains("ltm pool ")
        || sample.contains("ltm node ")
        || sample.contains("net self ")
        || sample.contains("sys global-settings")
    {
        return DetectedConfigKind::Standalone("F5_TMSH");
    }
    if sample.contains("ASA Version ")
        || (sample.contains("nameif ") && sample.contains("security-level "))
    {
        return DetectedConfigKind::Standalone("CISCO_ASA");
    }
    if sample.contains("set deviceconfig ")
        || sample.contains("set rulebase ")
        || sample.contains("set network interface ")
        || (sample.contains("<config ") && sample.contains("<devices>"))
    {
        return DetectedConfigKind::Standalone("PALO_ALTO");
    }
    if sample.contains("add access-rule ")
        || (sample.contains("set interface ") && sample.contains("ipv4-address "))
    {
        return DetectedConfigKind::Standalone("CHECKPOINT");
    }
    if sample.contains("frr version ")
        || sample.contains("frr defaults ")
        || sample.contains("net add ")
    {
        return DetectedConfigKind::Standalone("FRR");
    }
    if sample.contains("slb server ")
        || sample.contains("slb service-group ")
        || sample.contains("slb virtual-server ")
    {
        return DetectedConfigKind::Standalone("A10_ACOS");
    }
    if (sample.contains("\nfrontend ") || sample.starts_with("frontend "))
        && (sample.contains("\nbackend ") || sample.contains("default_backend "))
    {
        return DetectedConfigKind::Standalone("HAPROXY");
    }
    if sample.contains("echo \"System Configuration\"")
        || (sample.contains("configure {") && sample.contains("router \"Base\""))
    {
        return DetectedConfigKind::Standalone("NOKIA_SROS");
    }
    if sample.contains("auto eth")
        || sample.contains("iface eth")
        || sample.contains("tc qdisc ")
        || sample.contains("ip route add ")
    {
        return DetectedConfigKind::Standalone("LINUX");
    }

    // Standard core platform detection + filename hints
    let mut plat = detect_platform_from_text(sample);
    plat = detect_platform_override(plat, sample);
    if plat == Platform::Generic || plat == Platform::CiscoIos {
        if lower_name.contains("junos") || lower_name.contains("juniper") {
            plat = Platform::JuniperJunos;
        } else if lower_name.contains("eos") || lower_name.contains("arista") {
            plat = Platform::AristaEos;
        } else if lower_name.contains("nxos") || lower_name.contains("nexus") {
            plat = Platform::CiscoNxos;
        } else if lower_name.contains("iosxr") || lower_name.contains("cisco_xr") {
            plat = Platform::CiscoXr;
        } else if lower_name.contains("fortios") || lower_name.contains("fortigate") {
            plat = Platform::FortinetFortios;
        } else if lower_name.contains("vyos") {
            plat = Platform::Vyos;
        } else if lower_name.contains("srl") {
            plat = Platform::NokiaSrl;
        } else if lower_name.contains("aoscx") || lower_name.contains("aruba") {
            plat = Platform::ArubaAoscx;
        } else if lower_name.contains("vrp") || lower_name.contains("huawei") {
            plat = Platform::HuaweiVrp;
        } else if lower_name.contains("comware") {
            plat = Platform::HpComware5;
        } else if lower_name.contains("procurve") {
            plat = Platform::HpProcurve;
        } else if lower_name.contains("fastiron") || lower_name.contains("ruckus") {
            plat = Platform::RuckusFastiron;
        }
    }

    DetectedConfigKind::Core(plat)
}

/// Loads any local directory of network configuration files (`*.cfg`, `*.conf`, `*.txt`,
/// `*.set`, or UTF-8 config files) with automatic per-file platform detection.
///
/// Supports both flat directories and nested `configs/` or multi-subdirectory layouts,
/// plus optional `layer1_topology.json` / `topology.json` / `facts.json`.
///
/// # Errors
///
/// Returns [`ServerError`] if `dir` does not exist, is not a directory, or contains no
/// loadable configuration files.
#[allow(clippy::too_many_lines)]
pub fn load_config_dir(
    id: impl Into<String>,
    dir: &Path,
    name_override: Option<String>,
) -> Result<LoadedDataset, ServerError> {
    let id = id.into();
    let canon = fs::canonicalize(dir).map_err(|err| {
        ServerError::NotFound(format!(
            "config directory '{}' cannot be opened: {err}",
            dir.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(ServerError::BadRequest(format!(
            "path '{}' is not a directory",
            canon.display()
        )));
    }

    let scan_root = if canon.join("configs").is_dir() {
        canon.join("configs")
    } else {
        canon.clone()
    };

    let mut files = Vec::new();
    collect_config_files_recursive(&scan_root, 0, true, &mut files);
    if files.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contains no loadable config files",
            canon.display()
        )));
    }

    // Count stem collisions so duplicate filenames across subdirectories are disambiguated.
    let mut stem_counts: BTreeMap<String, usize> = BTreeMap::new();
    for path in &files {
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            *stem_counts.entry(stem.to_string()).or_insert(0) += 1;
        }
    }

    let mut typed_cli: BTreeMap<String, (Platform, String)> = BTreeMap::new();
    let mut neutral_overrides: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut raw_sources: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();

    for path in files {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let dev_name = if stem_counts.get(stem).copied().unwrap_or(0) > 1 {
            path.strip_prefix(&scan_root)
                .ok()
                .and_then(|rel| rel.with_extension("").to_str().map(ToString::to_string))
                .unwrap_or_else(|| stem.to_string())
        } else {
            stem.to_string()
        };

        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if text.trim().is_empty() {
            continue;
        }

        match detect_config_kind(&path, &text) {
            DetectedConfigKind::Json => {
                if let Ok(dev_cfg) = parse_neutral_json(&text, &dev_name) {
                    raw_sources.insert(dev_name.clone(), (None, text));
                    neutral_overrides.insert(dev_name, dev_cfg);
                } else if let Ok(oc) = parse_openconfig_json(&dev_name, &text) {
                    raw_sources.insert(dev_name.clone(), (None, text));
                    neutral_overrides.insert(dev_name, DeviceConfig::from_neutral(oc));
                }
            }
            DetectedConfigKind::Standalone(plat_key) => {
                if let Ok(neutral) = parse_standalone_codec(&dev_name, plat_key, &text) {
                    raw_sources.insert(dev_name.clone(), (None, text));
                    neutral_overrides.insert(dev_name, neutral);
                }
            }
            DetectedConfigKind::Core(plat) => {
                raw_sources.insert(dev_name.clone(), (Some(plat), text.clone()));
                typed_cli.insert(dev_name, (plat, text));
            }
        }
    }

    if typed_cli.is_empty() && neutral_overrides.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "directory '{}' contained no parseable configuration files",
            canon.display()
        )));
    }

    let mut net = Network::from_typed_configs(typed_cli);
    for l1_name in ["layer1_topology.json", "topology.json"] {
        let candidate = canon.join(l1_name);
        if candidate.is_file() {
            let l1 = parse_layer1_file(&candidate)?;
            net = net.with_layer1(l1);
            break;
        }
    }
    let facts_path = canon.join("facts.json");
    if facts_path.is_file()
        && let Ok(facts_text) = fs::read_to_string(&facts_path)
        && let Ok(facts) = serde_json::from_str::<OperationalFactBundle>(&facts_text)
    {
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

    let name = name_override.unwrap_or_else(|| {
        canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&id)
            .to_string()
    });

    Ok(LoadedDataset {
        id,
        kind: DatasetKind::ConfigDir,
        name,
        description: Some(format!("Config directory: {}", canon.display())),
        network: holder,
        preset_queries: Vec::new(),
        scenario_checks: Vec::new(),
        hosts: Vec::new(),
        raw_sources,
        source_path: Some(canon),
        snapshot_cache: Arc::new(OnceLock::new()),
        dataplane_cache: Arc::new(OnceLock::new()),
    })
}
