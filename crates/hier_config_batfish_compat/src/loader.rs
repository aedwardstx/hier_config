//! Batfish snapshot directory loader with path confinement, resource budgets,
//! vendor platform detection, and `hier_config_ir` lowering.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::thread;

use hier_config_codecs::{lower_tree_model_only, parse_frr_cumulus_sonic_config};
use hier_config_core::{Driver, Platform, parse_tree, reject_structured_format};
use hier_config_ir::{
    AclAction, AclLine, BgpOrigin, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
    Ipv6Prefix, NeutralConfig, NeutralDeviceConfig, PortRange, PrefixList, PrefixListEntry,
    RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
};
use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot,
    NodeInterface,
};
use serde::Deserialize;
use serde_json::Value;

/// Default maximum number of files loaded from a single Batfish snapshot.
pub const DEFAULT_MAX_SNAPSHOT_FILES: usize = 1_024;

/// Default maximum cumulative byte budget loaded from a single Batfish snapshot (64 MiB).
pub const DEFAULT_MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

/// Resource limits enforced by [`BatfishSnapshotLoader`] while reading untrusted
/// Batfish snapshot directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotLoadConfig {
    /// Maximum number of files permitted across `configs/`, `hosts/`, and `batfish/`.
    pub max_files: usize,
    /// Maximum cumulative size in bytes permitted across all loaded files.
    pub max_total_bytes: u64,
}

impl Default for SnapshotLoadConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_SNAPSHOT_FILES,
            max_total_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
        }
    }
}

impl SnapshotLoadConfig {
    /// Creates a [`SnapshotLoadConfig`] with default resource limits.
    pub const fn new() -> Self {
        Self {
            max_files: DEFAULT_MAX_SNAPSHOT_FILES,
            max_total_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
        }
    }

    /// Overrides the maximum number of files allowed per snapshot.
    #[must_use]
    pub const fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files;
        self
    }

    /// Overrides the maximum cumulative byte budget allowed per snapshot.
    #[must_use]
    pub const fn with_max_total_bytes(mut self, max_total_bytes: u64) -> Self {
        self.max_total_bytes = max_total_bytes;
        self
    }
}

/// Typed errors returned by [`BatfishSnapshotLoader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotLoadError {
    /// Snapshot root directory does not exist, cannot be canonicalized, or is not a directory.
    InvalidSnapshotRoot {
        /// Supplied snapshot root path.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// A path escaped the canonicalized snapshot root via `..` or an external symlink.
    PathTraversal {
        /// Offending path.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// Snapshot exceeded [`SnapshotLoadConfig::max_files`].
    FileLimitExceeded {
        /// Configured file-count limit.
        limit: usize,
        /// Attempted file count.
        attempted: usize,
    },
    /// Snapshot exceeded [`SnapshotLoadConfig::max_total_bytes`].
    ByteBudgetExceeded {
        /// Configured cumulative byte limit.
        limit: u64,
        /// Attempted cumulative byte total.
        attempted: u64,
    },
    /// Filesystem I/O error while reading a snapshot file or directory.
    Io {
        /// Path being accessed.
        path: PathBuf,
        /// Error message.
        message: String,
    },
    /// JSON deserialization failure in `hosts/*.json` or `batfish/layer1_topology.json`.
    Json {
        /// Path to the JSON file.
        path: PathBuf,
        /// Error message.
        message: String,
    },
    /// Device configuration failed to parse with `hier_config_core`.
    ConfigParse {
        /// Path to the device config file.
        path: PathBuf,
        /// Detected vendor platform.
        platform: Platform,
        /// Error message.
        message: String,
    },
    /// Device configuration failed to lower with `hier_config_ir`.
    ConfigLower {
        /// Path to the device config file.
        path: PathBuf,
        /// Detected vendor platform.
        platform: Platform,
        /// Error message.
        message: String,
    },
    /// Host JSON file contained an invalid IP prefix or gateway definition.
    InvalidHostConfig {
        /// Path to the host JSON file.
        path: PathBuf,
        /// Error message.
        message: String,
    },
}

impl fmt::Display for SnapshotLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshotRoot { path, reason } => {
                write!(f, "invalid snapshot root '{}': {reason}", path.display())
            }
            Self::PathTraversal { path, reason } => {
                write!(
                    f,
                    "path traversal rejected for '{}': {reason}",
                    path.display()
                )
            }
            Self::FileLimitExceeded { limit, attempted } => {
                write!(
                    f,
                    "snapshot file limit exceeded: attempted {attempted} files (limit {limit})"
                )
            }
            Self::ByteBudgetExceeded { limit, attempted } => {
                write!(
                    f,
                    "snapshot byte budget exceeded: attempted {attempted} bytes (limit {limit})"
                )
            }
            Self::Io { path, message } => {
                write!(f, "I/O error reading '{}': {message}", path.display())
            }
            Self::Json { path, message } => {
                write!(f, "invalid JSON in '{}': {message}", path.display())
            }
            Self::ConfigParse {
                path,
                platform,
                message,
            } => {
                write!(
                    f,
                    "failed to parse '{}' as {}: {message}",
                    path.display(),
                    platform.as_str()
                )
            }
            Self::ConfigLower {
                path,
                platform,
                message,
            } => {
                write!(
                    f,
                    "failed to lower '{}' as {}: {message}",
                    path.display(),
                    platform.as_str()
                )
            }
            Self::InvalidHostConfig { path, message } => {
                write!(f, "invalid host config '{}': {message}", path.display())
            }
        }
    }
}

impl Error for SnapshotLoadError {}

/// Result of loading a Batfish snapshot directory via [`BatfishSnapshotLoader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSnapshot {
    /// Assembled multi-device [`NetworkSnapshot`].
    pub snapshot: NetworkSnapshot,
    /// Canonicalized snapshot root directory.
    pub root: PathBuf,
    /// Detected [`Platform`] per canonical device name.
    pub device_platforms: BTreeMap<String, Platform>,
    /// Additional host iptables chains beyond `INPUT`/`OUTPUT` (e.g. `filter::FORWARD`),
    /// keyed by host name.
    pub host_extra_filters: BTreeMap<String, Vec<IpAccessList>>,
    /// Total number of snapshot files read.
    pub files_loaded: usize,
    /// Cumulative number of bytes read across all snapshot files.
    pub bytes_loaded: u64,
}

/// Loader for standard Batfish snapshot directories (`configs/`, `hosts/*.json`,
/// `batfish/layer1_topology.json`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatfishSnapshotLoader {
    config: SnapshotLoadConfig,
}

impl BatfishSnapshotLoader {
    /// Creates a [`BatfishSnapshotLoader`] with default resource budgets.
    pub const fn new() -> Self {
        Self {
            config: SnapshotLoadConfig::new(),
        }
    }

    /// Creates a [`BatfishSnapshotLoader`] with custom [`SnapshotLoadConfig`] limits.
    pub const fn with_config(config: SnapshotLoadConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`SnapshotLoadConfig`].
    pub const fn config(&self) -> SnapshotLoadConfig {
        self.config
    }

    /// Canonicalizes `candidate` and verifies it is strictly confined inside
    /// `canonical_root`, rejecting `..` components and symlinks escaping `canonical_root`.
    ///
    /// # Errors
    /// Returns [`SnapshotLoadError::PathTraversal`] if `candidate` contains parent
    /// directory traversal segments or resolves outside `canonical_root`, or
    /// [`SnapshotLoadError::Io`] if the path cannot be resolved.
    pub fn confine_path(
        &self,
        canonical_root: &Path,
        candidate: &Path,
    ) -> Result<PathBuf, SnapshotLoadError> {
        let _ = self.config;
        if candidate
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(SnapshotLoadError::PathTraversal {
                path: candidate.to_path_buf(),
                reason: "path contains '..' parent directory component".to_string(),
            });
        }

        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            canonical_root.join(candidate)
        };

        let meta = fs::symlink_metadata(&joined).map_err(|err| SnapshotLoadError::Io {
            path: joined.clone(),
            message: err.to_string(),
        })?;

        let canonical = fs::canonicalize(&joined).map_err(|err| {
            if meta.file_type().is_symlink() {
                SnapshotLoadError::PathTraversal {
                    path: joined.clone(),
                    reason: format!("symlink could not be resolved inside snapshot root: {err}"),
                }
            } else {
                SnapshotLoadError::Io {
                    path: joined.clone(),
                    message: err.to_string(),
                }
            }
        })?;

        if !canonical.starts_with(canonical_root) {
            return Err(SnapshotLoadError::PathTraversal {
                path: joined,
                reason: format!(
                    "resolved path '{}' escapes snapshot root '{}'",
                    canonical.display(),
                    canonical_root.display()
                ),
            });
        }

        Ok(canonical)
    }

    /// Loads a Batfish snapshot directory into a [`LoadedSnapshot`].
    ///
    /// # Errors
    /// Returns [`SnapshotLoadError`] if the snapshot root is invalid, a path
    /// attempts traversal/symlink escape, file or byte budgets are exceeded,
    /// or any config/host/layer1 file is malformed.
    pub fn load(&self, snapshot_dir: &Path) -> Result<LoadedSnapshot, SnapshotLoadError> {
        let canonical_root = fs::canonicalize(snapshot_dir).map_err(|err| {
            SnapshotLoadError::InvalidSnapshotRoot {
                path: snapshot_dir.to_path_buf(),
                reason: err.to_string(),
            }
        })?;
        if !canonical_root.is_dir() {
            return Err(SnapshotLoadError::InvalidSnapshotRoot {
                path: canonical_root,
                reason: "snapshot root is not a directory".to_string(),
            });
        }

        let mut tracker = BudgetTracker::new(self.config);
        let mut snapshot = NetworkSnapshot::new();
        let mut device_platforms = BTreeMap::new();
        let mut host_extra_filters = BTreeMap::new();

        self.load_configs(
            &canonical_root,
            &mut tracker,
            &mut snapshot,
            &mut device_platforms,
        )?;
        self.load_hosts(
            &canonical_root,
            &mut tracker,
            &mut snapshot,
            &mut host_extra_filters,
        )?;
        self.load_layer1(&canonical_root, &mut tracker, &mut snapshot)?;
        self.load_isp_config(&canonical_root, &mut tracker, &mut snapshot)?;
        self.load_external_bgp_announcements(&canonical_root, &mut tracker, &mut snapshot)?;
        self.load_runtime_data(&canonical_root, &mut tracker, &mut snapshot)?;

        Ok(LoadedSnapshot {
            snapshot,
            root: canonical_root,
            device_platforms,
            host_extra_filters,
            files_loaded: tracker.files_loaded,
            bytes_loaded: tracker.bytes_loaded,
        })
    }

    /// Fast confinement check for a direct child entry of an already-canonicalized
    /// directory inside `canonical_root`.
    ///
    /// Regular non-symlink files avoid redundant `canonicalize` + `metadata` syscalls,
    /// while symlinks fall back to [`Self::confine_path`] for full traversal checks.
    fn confine_dir_entry(
        &self,
        canonical_root: &Path,
        entry_path: &Path,
    ) -> Result<Option<(PathBuf, u64)>, SnapshotLoadError> {
        let meta = fs::symlink_metadata(entry_path).map_err(|err| SnapshotLoadError::Io {
            path: entry_path.to_path_buf(),
            message: err.to_string(),
        })?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let confined = self.confine_path(canonical_root, entry_path)?;
            let target_meta = fs::metadata(&confined).map_err(|err| SnapshotLoadError::Io {
                path: confined.clone(),
                message: err.to_string(),
            })?;
            if !target_meta.is_file() {
                return Ok(None);
            }
            return Ok(Some((confined, target_meta.len())));
        }
        if !file_type.is_file() {
            return Ok(None);
        }
        Ok(Some((entry_path.to_path_buf(), meta.len())))
    }

    fn load_configs(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
        device_platforms: &mut BTreeMap<String, Platform>,
    ) -> Result<(), SnapshotLoadError> {
        let configs_dir = canonical_root.join("configs");
        if !configs_dir.exists() {
            return Ok(());
        }
        let confined_dir = self.confine_path(canonical_root, &configs_dir)?;
        if !confined_dir.is_dir() {
            return Ok(());
        }

        let entries = collect_sorted_entries(&confined_dir)?;
        let mut tasks = Vec::with_capacity(entries.len());
        let mut projected_files = tracker.files_loaded;
        let mut projected_bytes = tracker.bytes_loaded;

        for entry_path in entries {
            let Some((confined_file, file_len)) =
                self.confine_dir_entry(canonical_root, &entry_path)?
            else {
                continue;
            };
            let file_name = entry_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if file_name.starts_with('.') || file_name == "BUILD" || file_name == "BUILD.bazel" {
                continue;
            }

            let next_files = projected_files.saturating_add(1);
            if next_files > self.config.max_files {
                return Err(SnapshotLoadError::FileLimitExceeded {
                    limit: self.config.max_files,
                    attempted: next_files,
                });
            }
            let next_bytes = projected_bytes.saturating_add(file_len);
            if next_bytes > self.config.max_total_bytes {
                return Err(SnapshotLoadError::ByteBudgetExceeded {
                    limit: self.config.max_total_bytes,
                    attempted: next_bytes,
                });
            }
            projected_files = next_files;
            projected_bytes = next_bytes;

            tasks.push(ConfigLoadTask {
                entry_path,
                confined_file,
            });
        }

        if tasks.is_empty() {
            return Ok(());
        }

        let num_threads = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(tasks.len());

        let loaded_items: Vec<LoadedConfigItem> = if tasks.len() < 4 || num_threads <= 1 {
            let mut items = Vec::with_capacity(tasks.len());
            for task in &tasks {
                items.push(load_single_config_task(task)?);
            }
            items
        } else {
            let chunk_size = tasks.len().div_ceil(num_threads);
            let chunk_results: Vec<Result<Vec<LoadedConfigItem>, SnapshotLoadError>> =
                thread::scope(|scope| {
                    let handles: Vec<_> = tasks
                        .chunks(chunk_size)
                        .map(|chunk| {
                            scope.spawn(move || {
                                let mut out = Vec::with_capacity(chunk.len());
                                for task in chunk {
                                    out.push(load_single_config_task(task)?);
                                }
                                Ok(out)
                            })
                        })
                        .collect();

                    let mut results = Vec::with_capacity(handles.len());
                    for handle in handles {
                        match handle.join() {
                            Ok(res) => results.push(res),
                            Err(_) => results.push(Err(SnapshotLoadError::Io {
                                path: confined_dir.clone(),
                                message: "config loader worker thread panicked".to_string(),
                            })),
                        }
                    }
                    results
                });

            let mut items = Vec::with_capacity(tasks.len());
            for chunk_res in chunk_results {
                items.extend(chunk_res?);
            }
            items
        };

        for item in loaded_items {
            tracker.record_loaded_file(item.actual_len)?;
            device_platforms.insert(item.device_name.clone(), item.platform);
            snapshot.devices_mut().insert(item.device_name, item.device);
        }

        Ok(())
    }

    fn load_hosts(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
        host_extra_filters: &mut BTreeMap<String, Vec<IpAccessList>>,
    ) -> Result<(), SnapshotLoadError> {
        let hosts_dir = canonical_root.join("hosts");
        if !hosts_dir.exists() {
            return Ok(());
        }
        let confined_dir = self.confine_path(canonical_root, &hosts_dir)?;
        if !confined_dir.is_dir() {
            return Ok(());
        }

        for entry_path in collect_sorted_entries(&confined_dir)? {
            let confined_file = self.confine_path(canonical_root, &entry_path)?;
            if !confined_file.is_file() {
                continue;
            }
            let is_json = entry_path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
            if !is_json {
                continue;
            }

            let raw_json = tracker.read_utf8_file(&confined_file)?;
            if raw_json.trim().is_empty() {
                continue;
            }
            let parsed: BatfishHostFile =
                serde_json::from_str(&raw_json).map_err(|err| SnapshotLoadError::Json {
                    path: confined_file.clone(),
                    message: err.to_string(),
                })?;
            let iptables_rel = parsed.iptables_file.clone();
            let mut host = build_host_endpoint(&confined_file, parsed)?;
            if let Some(rel_path) = iptables_rel {
                let confined_ipt = self.confine_path(canonical_root, Path::new(&rel_path))?;
                if confined_ipt.is_file() {
                    let raw_ipt = tracker.read_utf8_file(&confined_ipt)?;
                    let mut chains = parse_iptables_filter_table(&raw_ipt);
                    if let Some(input_acl) = chains.remove("INPUT") {
                        host.ingress_ipv4_acl = Some(input_acl);
                    }
                    if let Some(output_acl) = chains.remove("OUTPUT") {
                        host.egress_ipv4_acl = Some(output_acl);
                    }
                    if !chains.is_empty() {
                        host_extra_filters
                            .entry(host.name.clone())
                            .or_default()
                            .extend(chains.into_values());
                    }
                }
            }
            *snapshot = std::mem::take(snapshot).with_host(host);
        }

        Ok(())
    }

    fn load_layer1(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
    ) -> Result<(), SnapshotLoadError> {
        let candidates = [
            canonical_root.join("batfish/layer1_topology.json"),
            canonical_root.join("layer1_topology.json"),
        ];
        let mut layer1 = Layer1Topology::new();
        let mut found = false;
        for l1_path in candidates {
            if !l1_path.exists() {
                continue;
            }
            let confined_l1 = self.confine_path(canonical_root, &l1_path)?;
            if !confined_l1.is_file() {
                continue;
            }
            let raw_json = tracker.read_utf8_file(&confined_l1)?;
            let parsed: BatfishLayer1File =
                serde_json::from_str(&raw_json).map_err(|err| SnapshotLoadError::Json {
                    path: confined_l1,
                    message: err.to_string(),
                })?;

            for edge in parsed.edges {
                layer1.add_edge(Layer1Edge::new(
                    NodeInterface::new(edge.node1.hostname, edge.node1.interface_name),
                    NodeInterface::new(edge.node2.hostname, edge.node2.interface_name),
                ));
            }
            found = true;
        }
        if found {
            *snapshot = std::mem::take(snapshot).with_layer1(layer1);
        }
        Ok(())
    }

    fn load_isp_config(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
    ) -> Result<(), SnapshotLoadError> {
        let candidates = [
            canonical_root.join("batfish/isp_config.json"),
            canonical_root.join("batfish/isp_configuration.json"),
            canonical_root.join("isp_config.json"),
        ];
        for isp_path in candidates {
            if !isp_path.exists() {
                continue;
            }
            let confined = self.confine_path(canonical_root, &isp_path)?;
            if !confined.is_file() {
                continue;
            }
            let raw_json = tracker.read_utf8_file(&confined)?;
            hier_config_topology::apply_isp_configuration_json(snapshot, &raw_json).map_err(
                |err| SnapshotLoadError::Json {
                    path: confined,
                    message: err.to_string(),
                },
            )?;
        }
        Ok(())
    }

    fn load_external_bgp_announcements(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
    ) -> Result<(), SnapshotLoadError> {
        let candidates = [
            canonical_root.join("batfish/external_bgp_announcements.json"),
            canonical_root.join("external_bgp_announcements.json"),
        ];
        for path in candidates {
            if !path.exists() {
                continue;
            }
            let confined = self.confine_path(canonical_root, &path)?;
            if !confined.is_file() {
                continue;
            }
            let raw_json = tracker.read_utf8_file(&confined)?;
            let parsed: BatfishBgpAnnouncementsFile =
                serde_json::from_str(&raw_json).map_err(|err| SnapshotLoadError::Json {
                    path: confined.clone(),
                    message: err.to_string(),
                })?;
            for entry in parsed.announcements {
                let ann = build_external_bgp_announcement(&confined, entry)?;
                *snapshot = std::mem::take(snapshot).with_external_bgp_announcement(ann);
            }
        }
        Ok(())
    }

    fn load_runtime_data(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
    ) -> Result<(), SnapshotLoadError> {
        let candidates = [
            canonical_root.join("batfish/runtime_data.json"),
            canonical_root.join("runtime_data.json"),
        ];
        for path in candidates {
            if !path.exists() {
                continue;
            }
            let confined = self.confine_path(canonical_root, &path)?;
            if !confined.is_file() {
                continue;
            }
            let raw_json = tracker.read_utf8_file(&confined)?;
            let parsed: BatfishRuntimeDataFile =
                serde_json::from_str(&raw_json).map_err(|err| SnapshotLoadError::Json {
                    path: confined,
                    message: err.to_string(),
                })?;
            apply_runtime_data(snapshot, &parsed);
        }
        Ok(())
    }
}

/// Detects the [`hier_config_core::Platform`] of a Batfish device configuration
/// from `! RANCID-CONTENT-TYPE:` headers and syntax/filename heuristics.
pub fn detect_platform(config_text: &str, filename: Option<&str>) -> Platform {
    for line in config_text.lines().take(12) {
        if let Some(vendor) = parse_rancid_header(line)
            && let Some(platform) = map_rancid_vendor(vendor)
        {
            return platform;
        }
    }

    let mut saw_xr = false;
    let mut saw_nxos = false;
    let mut saw_arista = false;

    for line in config_text.lines() {
        let trimmed = line.trim();
        if is_junos_line(trimmed) {
            return Platform::JuniperJunos;
        }
        if !saw_xr && is_xr_line(trimmed) {
            saw_xr = true;
        }
        if !saw_nxos && is_nxos_line(trimmed) {
            saw_nxos = true;
        }
        if !saw_arista && is_arista_line(trimmed) {
            saw_arista = true;
        }
    }

    if saw_xr {
        return Platform::CiscoXr;
    }
    if saw_nxos {
        return Platform::CiscoNxos;
    }
    if saw_arista {
        return Platform::AristaEos;
    }
    if let Some(name) = filename {
        let lower = name.to_ascii_lowercase();
        if lower.contains("junos") || lower.contains("juniper") {
            return Platform::JuniperJunos;
        }
        if lower.contains("eos") || lower.contains("arista") {
            return Platform::AristaEos;
        }
        if lower.contains("nxos") {
            return Platform::CiscoNxos;
        }
        if lower.contains("iosxr") || lower.contains("xr") {
            return Platform::CiscoXr;
        }
    }

    Platform::CiscoIos
}

fn parse_rancid_header(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let stripped = trimmed
        .strip_prefix('!')
        .or_else(|| trimmed.strip_prefix('#'))?
        .trim();
    let (key, value) = stripped.split_once(':')?;
    if key.trim().eq_ignore_ascii_case("RANCID-CONTENT-TYPE") {
        Some(value.trim())
    } else {
        None
    }
}

fn map_rancid_vendor(vendor: &str) -> Option<Platform> {
    match vendor.to_ascii_lowercase().as_str() {
        "cisco" | "cisco-ios" | "ios" => Some(Platform::CiscoIos),
        "cisco-nx" | "nxos" => Some(Platform::CiscoNxos),
        "cisco-xr" | "ios-xr" | "iosxr" => Some(Platform::CiscoXr),
        "arista" | "eos" => Some(Platform::AristaEos),
        "juniper" | "junos" => Some(Platform::JuniperJunos),
        "fortinet" | "fortios" => Some(Platform::FortinetFortios),
        "vyos" => Some(Platform::Vyos),
        "huawei" | "vrp" => Some(Platform::HuaweiVrp),
        "hp" | "procurve" => Some(Platform::HpProcurve),
        "comware" | "hp-comware" => Some(Platform::HpComware5),
        "aruba" | "aoscx" => Some(Platform::ArubaAoscx),
        "nokia" | "srl" | "srlinux" => Some(Platform::NokiaSrl),
        "ruckus" | "fastiron" | "foundry" => Some(Platform::RuckusFastiron),
        _ => None,
    }
}

fn is_junos_line(trimmed: &str) -> bool {
    trimmed.starts_with("set system ")
        || trimmed.starts_with("set interfaces ")
        || trimmed.starts_with("set routing-options ")
        || trimmed.starts_with("set firewall ")
        || trimmed.starts_with("set protocols ")
        || trimmed == "system {"
        || trimmed == "interfaces {"
        || trimmed == "protocols {"
        || trimmed == "routing-options {"
        || trimmed == "policy-options {"
}

fn is_xr_line(trimmed: &str) -> bool {
    trimmed.starts_with("!! IOS XR Configuration")
        || trimmed == "end-policy"
        || trimmed == "end-set"
        || trimmed.starts_with("ipv4 address ")
}

fn is_nxos_line(trimmed: &str) -> bool {
    trimmed == "feature bgp"
        || trimmed == "feature ospf"
        || trimmed == "feature isis"
        || trimmed == "feature vpc"
        || trimmed == "feature nv overlay"
        || trimmed == "feature fabric forwarding"
        || trimmed == "nv overlay evpn"
        || trimmed.starts_with("boot nxos ")
        || trimmed.starts_with("fabric forwarding ")
}

fn is_cumulus_nclu_config(config_text: &str) -> bool {
    config_text
        .lines()
        .any(|line| line.trim_start().starts_with("net add "))
}

fn is_arista_line(trimmed: &str) -> bool {
    trimmed.starts_with("vrf instance ")
        || trimmed.starts_with("ip routing vrf ")
        || trimmed == "transceiver qsfp default-mode 4x10G"
        || trimmed.contains("cEOS")
        || trimmed.contains("EOS-")
        || has_cidr_token_after(trimmed, "ip address ")
        || has_cidr_token_after(trimmed, "ip route ")
        || has_cidr_token_after(trimmed, "network ")
}

fn has_cidr_token_after(trimmed: &str, prefix: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix(prefix) else {
        return false;
    };
    let Some(first) = rest.split_whitespace().next() else {
        return false;
    };
    first.contains('/') && first.parse::<Ipv4Prefix>().is_ok()
}

#[derive(Default)]
struct JunosPolicySupplement {
    term_order: Vec<String>,
    term_local_pref: BTreeMap<String, u32>,
    term_metric: BTreeMap<String, u32>,
    term_actions: BTreeMap<String, RoutePolicyAction>,
    default_route_filters: Vec<Ipv4Prefix>,
    default_action: Option<RoutePolicyAction>,
}

/// Propagates unconditional `route-map <name> permit <seq>` / `set weight <w>`
/// clauses onto referencing BGP neighbors' `weight` field for EOS/IOS/NX-OS
/// Batfish configs where `RoutePolicyStatement` does not model per-clause weight.
fn normalize_route_map_weights(raw_text: &str, model: &mut NeutralConfig) {
    let mut rm_weights: BTreeMap<String, u32> = BTreeMap::new();
    let mut current_rm: Option<(String, bool, Option<u32>)> = None;

    let flush = |cur: &mut Option<(String, bool, Option<u32>)>, out: &mut BTreeMap<String, u32>| {
        if let Some((name, has_match, Some(weight))) = cur.take()
            && !has_match
        {
            out.entry(name).or_insert(weight);
        }
    };

    for line in raw_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        if line_indent_width(line) == 0 {
            flush(&mut current_rm, &mut rm_weights);
            if let Some(rest) = trimmed.strip_prefix("route-map ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() >= 2 && toks[1] == "permit" {
                    current_rm = Some((toks[0].to_string(), false, None));
                }
            }
        } else if let Some((_, has_match, weight_opt)) = &mut current_rm {
            if trimmed.starts_with("match ") {
                *has_match = true;
            } else if let Some(w_str) = trimmed.strip_prefix("set weight ")
                && let Ok(w) = w_str.trim().parse::<u32>()
            {
                *weight_opt = Some(w);
            }
        }
    }
    flush(&mut current_rm, &mut rm_weights);

    if rm_weights.is_empty() {
        return;
    }

    for proc in &mut model.routing.bgp_processes {
        for nbr in proc.neighbors.values_mut() {
            if nbr.weight.is_none()
                && let Some(pol) = nbr.import_policy.as_deref()
                && let Some(&w) = rm_weights.get(pol)
            {
                nbr.weight = Some(w);
            }
        }
    }
}

fn record_junos_term(entry: &mut JunosPolicySupplement, term_name: &str) {
    if !entry.term_order.iter().any(|t| t == term_name) {
        entry.term_order.push(term_name.to_string());
    }
}

fn collect_junos_policy_supplements(
    raw_text: &str,
) -> (
    BTreeMap<String, JunosPolicySupplement>,
    Option<u32>,
    Option<IpAddr>,
) {
    let mut policies: BTreeMap<String, JunosPolicySupplement> = BTreeMap::new();
    let mut proto_local_as: Option<u32> = None;
    let mut proto_local_addr: Option<IpAddr> = None;

    for line in raw_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("set protocols bgp local-as ")
            && let Some(asn_s) = rest.split_whitespace().next()
            && let Ok(asn) = asn_s.parse::<u32>()
        {
            proto_local_as = Some(asn);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("set protocols bgp local-address ")
            && let Some(ip_s) = rest.split_whitespace().next()
            && let Ok(ip) = ip_s.parse::<IpAddr>()
        {
            proto_local_addr = Some(ip);
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("set policy-options policy-statement ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        match toks.as_slice() {
            [pol, "term", term_name, "then", "local-preference", lp_s] => {
                if let Ok(lp) = lp_s.parse::<u32>() {
                    let entry = policies.entry((*pol).to_string()).or_default();
                    record_junos_term(entry, term_name);
                    entry.term_local_pref.insert((*term_name).to_string(), lp);
                }
            }
            [pol, "term", term_name, "then", "metric", med_s] => {
                if let Ok(med) = med_s.parse::<u32>() {
                    let entry = policies.entry((*pol).to_string()).or_default();
                    record_junos_term(entry, term_name);
                    entry.term_metric.insert((*term_name).to_string(), med);
                }
            }
            [pol, "term", term_name, "then", "accept"] => {
                let entry = policies.entry((*pol).to_string()).or_default();
                record_junos_term(entry, term_name);
                entry
                    .term_actions
                    .insert((*term_name).to_string(), RoutePolicyAction::Permit);
            }
            [pol, "term", term_name, "then", "reject"] => {
                let entry = policies.entry((*pol).to_string()).or_default();
                record_junos_term(entry, term_name);
                entry
                    .term_actions
                    .insert((*term_name).to_string(), RoutePolicyAction::Deny);
            }
            [pol, "from", "route-filter", cidr_s, "exact"] => {
                if let Ok(pfx) = cidr_s.parse::<Ipv4Prefix>() {
                    let entry = policies.entry((*pol).to_string()).or_default();
                    if !entry.default_route_filters.contains(&pfx) {
                        entry.default_route_filters.push(pfx);
                    }
                }
            }
            [pol, "then", "accept"] => {
                policies
                    .entry((*pol).to_string())
                    .or_default()
                    .default_action = Some(RoutePolicyAction::Permit);
            }
            [pol, "then", "reject"] => {
                policies
                    .entry((*pol).to_string())
                    .or_default()
                    .default_action = Some(RoutePolicyAction::Deny);
            }
            _ => {}
        }
    }

    (policies, proto_local_as, proto_local_addr)
}

fn build_junos_policy_statements(
    pol_name: &str,
    sup: &JunosPolicySupplement,
    default_action: RoutePolicyAction,
    model: &mut NeutralConfig,
) -> Vec<RoutePolicyStatement> {
    if !sup.term_order.is_empty() {
        return sup
            .term_order
            .iter()
            .map(|term_name| {
                let action = sup
                    .term_actions
                    .get(term_name)
                    .copied()
                    .unwrap_or(default_action);
                let mut stmt = RoutePolicyStatement::new(action);
                stmt.name = Some(term_name.clone());
                stmt.set_local_preference = sup.term_local_pref.get(term_name).copied();
                stmt.set_metric = sup.term_metric.get(term_name).copied();
                stmt
            })
            .collect();
    }
    if !sup.default_route_filters.is_empty() {
        let filter_list_name = format!("__junos_rf_{pol_name}");
        let entries = sup
            .default_route_filters
            .iter()
            .enumerate()
            .map(|(i, &prefix)| PrefixListEntry {
                sequence: u32::try_from((i + 1) * 10).ok(),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(prefix),
                min_prefix_len: None,
                max_prefix_len: None,
            })
            .collect();
        model.policy_mut().prefix_lists.insert(
            filter_list_name.clone(),
            PrefixList {
                name: filter_list_name.clone(),
                entries,
            },
        );
        let mut stmt = RoutePolicyStatement::new(default_action);
        stmt.match_prefix_lists.push(filter_list_name);
        return vec![stmt];
    }
    vec![RoutePolicyStatement::new(default_action)]
}

/// Normalizes Junos policy-level (`policy-statement <name> from/then ...`
/// without `term`) statements, term fallthrough to policy-level default
/// actions, protocol-level BGP `local-as`/`local-address`, and BGP
/// export-policy main-RIB route origination for Batfish snapshot configs.
fn normalize_junos_batfish_policies(raw_text: &str, model: &mut NeutralConfig) {
    let (policies, proto_local_as, proto_local_addr) = collect_junos_policy_supplements(raw_text);

    if proto_local_as.is_some() || proto_local_addr.is_some() {
        for proc in &mut model.routing.bgp_processes {
            if let Some(asn) = proto_local_as
                && proc.local_as == 0
            {
                proc.local_as = asn;
            }
            if let Some(ip) = proto_local_addr {
                for nbr in proc.neighbors.values_mut() {
                    if nbr.local_address.is_none() {
                        nbr.local_address = Some(ip);
                    }
                }
                if proc.router_id.is_none()
                    && let IpAddr::V4(v4) = ip
                {
                    proc.router_id = Some(v4);
                }
            }
        }
    }

    for (pol_name, sup) in policies {
        if !model.policy.route_policies.contains_key(&pol_name)
            && let Some(default_action) = sup.default_action
        {
            let statements = build_junos_policy_statements(&pol_name, &sup, default_action, model);
            model.policy_mut().route_policies.insert(
                pol_name.clone(),
                RoutePolicy {
                    name: pol_name.clone(),
                    statements,
                },
            );
        }

        // Junos BGP export policies originate matching main-RIB prefixes into BGP.
        if sup.default_action == Some(RoutePolicyAction::Permit)
            && !sup.default_route_filters.is_empty()
        {
            for proc in &mut model.routing.bgp_processes {
                let uses_export = proc.neighbors.values().any(|nbr| {
                    nbr.export_policy.as_deref() == Some(pol_name.as_str())
                        || nbr.export_policy_chain.iter().any(|p| p == &pol_name)
                });
                if uses_export {
                    for &cidr in &sup.default_route_filters {
                        let ip_pfx = IpPrefix::V4(cidr);
                        if !proc.networks.contains(&ip_pfx) {
                            proc.networks.push(ip_pfx);
                        }
                    }
                }
            }
        }
    }
}

fn should_strip_batfish_line(platform: Platform, line: &str) -> bool {
    if parse_rancid_header(line).is_some() {
        return true;
    }
    let trimmed = line.trim();
    if platform == Platform::JuniperJunos
        && (trimmed.starts_with('#') || trimmed.starts_with("set #"))
    {
        return true;
    }
    matches!(
        platform,
        Platform::CiscoIos | Platform::CiscoNxos | Platform::AristaEos
    ) && trimmed == "exit-address-family"
}

fn preprocess_batfish_config(platform: Platform, config_text: &str) -> Cow<'_, str> {
    if !config_text
        .lines()
        .any(|line| should_strip_batfish_line(platform, line))
    {
        return Cow::Borrowed(config_text);
    }

    let mut out = String::with_capacity(config_text.len());
    for line in config_text.lines() {
        if should_strip_batfish_line(platform, line) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    Cow::Owned(out)
}

#[derive(Debug)]
struct RawConfigSection {
    indent: isize,
    line: String,
    children: Vec<Self>,
}

fn merge_raw_section(siblings: &mut Vec<RawConfigSection>, incoming: RawConfigSection) {
    let incoming_key = incoming.line.trim();
    if let Some(existing) = siblings
        .iter_mut()
        .find(|sec| sec.line.trim() == incoming_key)
    {
        for child in incoming.children {
            merge_raw_section(&mut existing.children, child);
        }
    } else {
        siblings.push(incoming);
    }
}

fn render_raw_sections(sections: &[RawConfigSection], out: &mut String) {
    for sec in sections {
        out.push_str(&sec.line);
        out.push('\n');
        render_raw_sections(&sec.children, out);
    }
}

fn line_indent_width(line: &str) -> isize {
    let width: usize = line
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum();
    isize::try_from(width).unwrap_or(isize::MAX)
}

/// Merges duplicate hierarchical sections and deduplicates repeated lines while
/// preserving first-seen order. Used as a safe fallback when `parse_tree`
/// reports a duplicate section in multi-block Batfish corpus configs.
fn merge_duplicate_config_sections(platform: Platform, config_text: &str) -> String {
    if platform == Platform::JuniperJunos {
        let mut seen = BTreeSet::new();
        let mut out = String::with_capacity(config_text.len());
        let is_brace_style = config_text.contains('{') && config_text.contains('}');
        for line in config_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("set #") {
                continue;
            }
            if is_brace_style || seen.insert(trimmed.to_string()) {
                out.push_str(line);
                out.push('\n');
            }
        }
        return out;
    }

    let mut stack = vec![RawConfigSection {
        indent: -1,
        line: String::new(),
        children: Vec::new(),
    }];

    for line in config_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        let indent = line_indent_width(line);
        while stack.len() > 1 && stack.last().is_some_and(|top| top.indent >= indent) {
            if let Some(finished) = stack.pop()
                && let Some(parent) = stack.last_mut()
            {
                merge_raw_section(&mut parent.children, finished);
            }
        }
        stack.push(RawConfigSection {
            indent,
            line: line.to_string(),
            children: Vec::new(),
        });
    }

    while stack.len() > 1 {
        if let Some(finished) = stack.pop()
            && let Some(parent) = stack.last_mut()
        {
            merge_raw_section(&mut parent.children, finished);
        }
    }

    let mut out = String::with_capacity(config_text.len());
    if let Some(root) = stack.first() {
        render_raw_sections(&root.children, &mut out);
    }
    out
}

struct ConfigLoadTask {
    entry_path: PathBuf,
    confined_file: PathBuf,
}

struct LoadedConfigItem {
    device_name: String,
    platform: Platform,
    device: NeutralDeviceConfig,
    actual_len: u64,
}

fn load_single_config_task(task: &ConfigLoadTask) -> Result<LoadedConfigItem, SnapshotLoadError> {
    let bytes = fs::read(&task.confined_file).map_err(|err| SnapshotLoadError::Io {
        path: task.confined_file.clone(),
        message: err.to_string(),
    })?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let raw_text = String::from_utf8(bytes).map_err(|err| SnapshotLoadError::Io {
        path: task.confined_file.clone(),
        message: format!("file is not valid UTF-8: {err}"),
    })?;

    let file_name = task
        .entry_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let fallback_name = task
        .entry_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(file_name)
        .to_string();

    if is_cumulus_nclu_config(&raw_text) {
        let model = parse_frr_cumulus_sonic_config(&raw_text);
        let device = NeutralDeviceConfig::from_model(model);
        let device_name = device
            .neutral
            .system
            .hostname
            .as_deref()
            .filter(|name| !name.is_empty())
            .map_or(fallback_name, str::to_ascii_lowercase);
        return Ok(LoadedConfigItem {
            device_name,
            platform: Platform::Generic,
            device,
            actual_len,
        });
    }

    let platform = detect_platform(&raw_text, Some(file_name));
    let cleaned_text = preprocess_batfish_config(platform, &raw_text);
    reject_structured_format(&cleaned_text).map_err(|err| SnapshotLoadError::ConfigParse {
        path: task.confined_file.clone(),
        platform,
        message: err.to_string(),
    })?;
    let driver = (*Driver::cached_for_platform(platform)).clone();
    let tree = match parse_tree(driver.clone(), &cleaned_text) {
        Ok(tree) => tree,
        Err(err) if err.to_string().contains("Found a duplicate section") => {
            let merged = merge_duplicate_config_sections(platform, &cleaned_text);
            parse_tree(driver, &merged).map_err(|retry_err| SnapshotLoadError::ConfigParse {
                path: task.confined_file.clone(),
                platform,
                message: retry_err.to_string(),
            })?
        }
        Err(err) => {
            return Err(SnapshotLoadError::ConfigParse {
                path: task.confined_file.clone(),
                platform,
                message: err.to_string(),
            });
        }
    };
    let mut device = lower_tree_model_only(tree).map_err(|err| SnapshotLoadError::ConfigLower {
        path: task.confined_file.clone(),
        platform,
        message: err.to_string(),
    })?;
    if platform == Platform::JuniperJunos {
        normalize_junos_batfish_policies(&raw_text, &mut device.neutral);
    } else if matches!(
        platform,
        Platform::AristaEos | Platform::CiscoIos | Platform::CiscoNxos
    ) {
        normalize_route_map_weights(&raw_text, &mut device.neutral);
    }
    let device_name = device
        .neutral
        .system
        .hostname
        .clone()
        .filter(|name| !name.is_empty())
        .unwrap_or(fallback_name);

    Ok(LoadedConfigItem {
        device_name,
        platform,
        device,
        actual_len,
    })
}

fn collect_sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, SnapshotLoadError> {
    let read_dir = fs::read_dir(dir).map_err(|err| SnapshotLoadError::Io {
        path: dir.to_path_buf(),
        message: err.to_string(),
    })?;
    let mut paths = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| SnapshotLoadError::Io {
            path: dir.to_path_buf(),
            message: err.to_string(),
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

struct BudgetTracker {
    config: SnapshotLoadConfig,
    files_loaded: usize,
    bytes_loaded: u64,
}

impl BudgetTracker {
    const fn new(config: SnapshotLoadConfig) -> Self {
        Self {
            config,
            files_loaded: 0,
            bytes_loaded: 0,
        }
    }

    const fn record_loaded_file(&mut self, actual_len: u64) -> Result<(), SnapshotLoadError> {
        let next_files = self.files_loaded.saturating_add(1);
        if next_files > self.config.max_files {
            return Err(SnapshotLoadError::FileLimitExceeded {
                limit: self.config.max_files,
                attempted: next_files,
            });
        }
        let actual_bytes = self.bytes_loaded.saturating_add(actual_len);
        if actual_bytes > self.config.max_total_bytes {
            return Err(SnapshotLoadError::ByteBudgetExceeded {
                limit: self.config.max_total_bytes,
                attempted: actual_bytes,
            });
        }
        self.files_loaded = next_files;
        self.bytes_loaded = actual_bytes;
        Ok(())
    }

    fn read_utf8_file(&mut self, path: &Path) -> Result<String, SnapshotLoadError> {
        let next_files = self.files_loaded.saturating_add(1);
        if next_files > self.config.max_files {
            return Err(SnapshotLoadError::FileLimitExceeded {
                limit: self.config.max_files,
                attempted: next_files,
            });
        }

        let meta = fs::metadata(path).map_err(|err| SnapshotLoadError::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        let projected_bytes = self.bytes_loaded.saturating_add(meta.len());
        if projected_bytes > self.config.max_total_bytes {
            return Err(SnapshotLoadError::ByteBudgetExceeded {
                limit: self.config.max_total_bytes,
                attempted: projected_bytes,
            });
        }

        let bytes = fs::read(path).map_err(|err| SnapshotLoadError::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let actual_bytes = self.bytes_loaded.saturating_add(actual_len);
        if actual_bytes > self.config.max_total_bytes {
            return Err(SnapshotLoadError::ByteBudgetExceeded {
                limit: self.config.max_total_bytes,
                attempted: actual_bytes,
            });
        }

        let text = String::from_utf8(bytes).map_err(|err| SnapshotLoadError::Io {
            path: path.to_path_buf(),
            message: format!("file is not valid UTF-8: {err}"),
        })?;

        self.files_loaded = next_files;
        self.bytes_loaded = actual_bytes;
        Ok(text)
    }
}

#[derive(Debug, Deserialize)]
struct BatfishHostFile {
    hostname: String,
    #[serde(default, rename = "hostInterfaces")]
    host_interfaces: BTreeMap<String, BatfishHostInterface>,
    #[serde(default, rename = "iptablesFile")]
    iptables_file: Option<String>,
    #[serde(default)]
    vrf: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatfishHostInterface {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    vrf: Option<String>,
}

fn build_host_endpoint(
    path: &Path,
    raw: BatfishHostFile,
) -> Result<HostEndpoint, SnapshotLoadError> {
    let Some((iface_key, iface_def)) = raw.host_interfaces.into_iter().next() else {
        return Ok(HostEndpoint::new(raw.hostname, "eth0"));
    };
    let iface_name = iface_def.name.unwrap_or(iface_key);
    let mut host = HostEndpoint::new(raw.hostname, iface_name);

    if let Some(vrf) = iface_def.vrf.or(raw.vrf) {
        host = host.with_vrf(vrf);
    }

    if let Some(prefix_str) = iface_def.prefix {
        if let Ok(v4) = prefix_str.parse::<Ipv4Prefix>() {
            host = host.with_ipv4(v4);
        } else if let Ok(v6) = prefix_str.parse::<Ipv6Prefix>() {
            host = host.with_ipv6(v6);
        } else {
            return Err(SnapshotLoadError::InvalidHostConfig {
                path: path.to_path_buf(),
                message: format!("invalid host interface prefix '{prefix_str}'"),
            });
        }
    }

    if let Some(gw_str) = iface_def.gateway {
        let gw_ip: IpAddr = gw_str
            .parse()
            .map_err(|err| SnapshotLoadError::InvalidHostConfig {
                path: path.to_path_buf(),
                message: format!("invalid host gateway '{gw_str}': {err}"),
            })?;
        host = match gw_ip {
            IpAddr::V4(v4) => host.with_gateway_ipv4(v4),
            IpAddr::V6(v6) => host.with_gateway_ipv6(v6),
        };
    }

    Ok(host)
}

/// Parses the `*filter` table of an `iptables-save` file into per-chain
/// [`IpAccessList`]s keyed by chain name (`INPUT`, `OUTPUT`, `FORWARD`, etc.),
/// naming each ACL `filter::<CHAIN>` to match Batfish conventions.
#[must_use]
pub fn parse_iptables_filter_table(text: &str) -> BTreeMap<String, IpAccessList> {
    let mut in_filter = false;
    let mut policies: BTreeMap<String, AclAction> = BTreeMap::new();
    let mut rules: BTreeMap<String, Vec<AclLine>> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('*') {
            in_filter = line == "*filter";
            continue;
        }
        if line == "COMMIT" {
            in_filter = false;
            continue;
        }
        if !in_filter {
            continue;
        }
        if let Some(rest) = line.strip_prefix(':') {
            let mut parts = rest.split_whitespace();
            if let (Some(chain), Some(policy)) = (parts.next(), parts.next())
                && let Some(action) = parse_iptables_action(policy)
            {
                policies.insert(chain.to_string(), action);
                rules.entry(chain.to_string()).or_default();
            }
            continue;
        }
        if let Some((chain, acl_line)) = parse_iptables_rule(line) {
            rules.entry(chain).or_default().push(acl_line);
        }
    }

    let mut out = BTreeMap::new();
    for (chain, mut lines) in rules {
        if let Some(&default_action) = policies.get(&chain) {
            lines.push(AclLine {
                name: Some("default".to_string()),
                sequence: None,
                action: default_action,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            });
        }
        out.insert(
            chain.clone(),
            IpAccessList {
                name: format!("filter::{chain}"),
                lines,
            },
        );
    }
    out
}

fn parse_iptables_action(token: &str) -> Option<AclAction> {
    match token.to_ascii_uppercase().as_str() {
        "ACCEPT" => Some(AclAction::Permit),
        "DROP" | "REJECT" => Some(AclAction::Deny),
        _ => None,
    }
}

fn parse_iptables_ipv4_prefix(token: &str) -> Option<Ipv4Prefix> {
    if let Ok(prefix) = token.parse::<Ipv4Prefix>() {
        return Some(prefix.canonical());
    }
    let ip = token.parse::<Ipv4Addr>().ok()?;
    Ipv4Prefix::new(ip, 32).ok()
}

fn parse_iptables_port_range(token: &str) -> Option<PortRange> {
    if let Some((lo_s, hi_s)) = token.split_once(':') {
        let lo = lo_s.parse::<u16>().ok()?;
        let hi = hi_s.parse::<u16>().ok()?;
        return PortRange::new(lo, hi).ok();
    }
    let port = token.parse::<u16>().ok()?;
    Some(PortRange::single(port))
}

fn parse_iptables_rule(line: &str) -> Option<(String, AclLine)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 || (tokens[0] != "-A" && tokens[0] != "-I") {
        return None;
    }
    let chain = tokens[1].to_string();
    let mut protocol = IpProtocol::Any;
    let mut src_prefix = None;
    let mut dst_prefix = None;
    let mut src_ports = Vec::new();
    let mut dst_ports = Vec::new();
    let mut action = None;

    let mut idx = 2;
    while idx < tokens.len() {
        match tokens[idx] {
            "-p" | "--protocol" => {
                let tok = *tokens.get(idx + 1)?;
                protocol = match tok.to_ascii_lowercase().as_str() {
                    "all" | "ip" => IpProtocol::Any,
                    "tcp" => IpProtocol::Tcp,
                    "udp" => IpProtocol::Udp,
                    "icmp" => IpProtocol::Icmp,
                    other => other.parse::<u8>().ok().map(IpProtocol::Number)?,
                };
                idx += 2;
            }
            "-s" | "--source" => {
                let tok = *tokens.get(idx + 1)?;
                src_prefix = Some(parse_iptables_ipv4_prefix(tok)?);
                idx += 2;
            }
            "-d" | "--destination" => {
                let tok = *tokens.get(idx + 1)?;
                dst_prefix = Some(parse_iptables_ipv4_prefix(tok)?);
                idx += 2;
            }
            "--sport" | "--source-port" => {
                let tok = *tokens.get(idx + 1)?;
                src_ports.push(parse_iptables_port_range(tok)?);
                idx += 2;
            }
            "--dport" | "--destination-port" => {
                let tok = *tokens.get(idx + 1)?;
                dst_ports.push(parse_iptables_port_range(tok)?);
                idx += 2;
            }
            "-j" | "--jump" => {
                let tok = *tokens.get(idx + 1)?;
                action = parse_iptables_action(tok);
                idx += 2;
            }
            "-i" | "-o" | "-m" | "--state" | "--ctstate" | "--reject-with" => {
                idx += 2;
            }
            _ => {
                idx += 1;
            }
        }
    }

    let action = action?;
    Some((
        chain,
        AclLine {
            name: Some(line.to_string()),
            sequence: None,
            action,
            protocol,
            src_prefix,
            dst_prefix,
            src_ports,
            dst_ports,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log: false,
            src_object_group: None,
            dst_object_group: None,
            service_object_group: None,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        },
    ))
}

#[derive(Debug, Deserialize)]
struct BatfishLayer1File {
    #[serde(default)]
    edges: Vec<BatfishLayer1Edge>,
}

#[derive(Debug, Deserialize)]
struct BatfishLayer1Edge {
    node1: BatfishLayer1Node,
    node2: BatfishLayer1Node,
}

#[derive(Debug, Deserialize)]
struct BatfishLayer1Node {
    hostname: String,
    #[serde(rename = "interfaceName")]
    interface_name: String,
}

#[derive(Debug, Deserialize)]
struct BatfishBgpAnnouncementsFile {
    #[serde(default, alias = "Announcements", alias = "announcements")]
    announcements: Vec<BatfishBgpAnnouncement>,
}

#[derive(Debug, Deserialize)]
struct BatfishBgpAnnouncement {
    #[serde(default, rename = "type")]
    announcement_type: Option<String>,
    network: String,
    #[serde(rename = "nextHopIp")]
    next_hop_ip: String,
    #[serde(default, rename = "srcIp")]
    src_ip: Option<String>,
    #[serde(rename = "dstNode")]
    dst_node: String,
    #[serde(default, rename = "dstVrf")]
    dst_vrf: Option<String>,
    #[serde(default, rename = "originType")]
    origin_type: Option<String>,
    #[serde(default, rename = "localPreference")]
    local_preference: u32,
    #[serde(default)]
    med: u32,
    #[serde(default, rename = "originatorIp")]
    originator_ip: Option<String>,
    #[serde(default, rename = "asPath")]
    as_path: Vec<Value>,
    #[serde(default)]
    communities: Vec<Value>,
    #[serde(default)]
    tag: Option<u32>,
}

fn build_external_bgp_announcement(
    path: &Path,
    raw: BatfishBgpAnnouncement,
) -> Result<ExternalBgpAnnouncement, SnapshotLoadError> {
    let network: IpPrefix = raw.network.parse().map_err(|err| SnapshotLoadError::Json {
        path: path.to_path_buf(),
        message: format!("invalid announcement network '{}': {err}", raw.network),
    })?;
    let next_hop_ip: IpAddr = raw
        .next_hop_ip
        .parse()
        .map_err(|err| SnapshotLoadError::Json {
            path: path.to_path_buf(),
            message: format!(
                "invalid announcement nextHopIp '{}': {err}",
                raw.next_hop_ip
            ),
        })?;
    let src_ip = match raw.src_ip {
        Some(ref s) if !s.is_empty() => {
            Some(s.parse::<IpAddr>().map_err(|err| SnapshotLoadError::Json {
                path: path.to_path_buf(),
                message: format!("invalid announcement srcIp '{s}': {err}"),
            })?)
        }
        _ => None,
    };
    let originator_ip = match raw.originator_ip {
        Some(ref s) if !s.is_empty() => {
            s.parse::<Ipv4Addr>()
                .map_err(|err| SnapshotLoadError::Json {
                    path: path.to_path_buf(),
                    message: format!("invalid announcement originatorIp '{s}': {err}"),
                })?
        }
        _ => Ipv4Addr::UNSPECIFIED,
    };

    let is_ebgp = raw
        .announcement_type
        .as_deref()
        .is_none_or(|t| !t.to_ascii_lowercase().starts_with("ibgp"));

    let origin = match raw
        .origin_type
        .as_deref()
        .unwrap_or("igp")
        .to_ascii_lowercase()
        .as_str()
    {
        "egp" => BgpOrigin::Egp,
        "incomplete" => BgpOrigin::Incomplete,
        _ => BgpOrigin::Igp,
    };

    let mut as_path = Vec::new();
    for item in &raw.as_path {
        if let Some(n) = item.as_u64().and_then(|v| u32::try_from(v).ok()) {
            as_path.push(n);
        } else if let Some(arr) = item.as_array() {
            for inner in arr {
                if let Some(n) = inner.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    as_path.push(n);
                }
            }
        }
    }

    let mut communities = BTreeSet::new();
    for comm in &raw.communities {
        if let Some(s) = comm.as_str() {
            communities.insert(s.to_string());
        } else if let Some(n) = comm.as_u64().and_then(|v| u32::try_from(v).ok()) {
            let high = n >> 16;
            let low = n & 0xFFFF;
            communities.insert(format!("{high}:{low}"));
        }
    }

    Ok(ExternalBgpAnnouncement {
        dst_node: raw.dst_node,
        dst_vrf: raw.dst_vrf.unwrap_or_else(|| DEFAULT_VRF.to_string()),
        network,
        next_hop_ip,
        src_ip,
        is_ebgp,
        local_preference: raw.local_preference,
        med: raw.med,
        as_path,
        origin,
        communities,
        originator_ip,
        tag: raw.tag,
    })
}

#[derive(Debug, Deserialize)]
struct BatfishRuntimeDataFile {
    #[serde(default, rename = "runtimeData")]
    runtime_data: BTreeMap<String, BatfishNodeRuntimeData>,
}

#[derive(Debug, Deserialize)]
struct BatfishNodeRuntimeData {
    #[serde(default)]
    interfaces: BTreeMap<String, BatfishInterfaceRuntimeData>,
}

#[derive(Debug, Deserialize)]
struct BatfishInterfaceRuntimeData {
    #[serde(default, rename = "lineUp")]
    line_up: Option<bool>,
}

fn apply_runtime_data(snapshot: &mut NetworkSnapshot, data: &BatfishRuntimeDataFile) {
    for (node_name, node_data) in &data.runtime_data {
        let Some(dev) = snapshot.devices_mut().get_mut(node_name) else {
            continue;
        };
        for (iface_name, iface_data) in &node_data.interfaces {
            let Some(line_up) = iface_data.line_up else {
                continue;
            };
            if let Some(iface) = dev.neutral.interfaces.get_mut(iface_name) {
                iface.enabled = Some(line_up);
            } else if let Some((_, iface)) = dev
                .neutral
                .interfaces
                .iter_mut()
                .find(|(name, _)| name.eq_ignore_ascii_case(iface_name))
            {
                iface.enabled = Some(line_up);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hier_config_bf_loader_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn error_display_and_config_default() {
        let cfg = SnapshotLoadConfig::default();
        assert_eq!(cfg.max_files, DEFAULT_MAX_SNAPSHOT_FILES);
        assert_eq!(cfg.max_total_bytes, DEFAULT_MAX_SNAPSHOT_BYTES);

        let errors = [
            SnapshotLoadError::InvalidSnapshotRoot {
                path: PathBuf::from("/missing"),
                reason: "nope".to_string(),
            },
            SnapshotLoadError::PathTraversal {
                path: PathBuf::from("../x"),
                reason: "escape".to_string(),
            },
            SnapshotLoadError::FileLimitExceeded {
                limit: 1,
                attempted: 2,
            },
            SnapshotLoadError::ByteBudgetExceeded {
                limit: 10,
                attempted: 20,
            },
            SnapshotLoadError::Io {
                path: PathBuf::from("a"),
                message: "io".to_string(),
            },
            SnapshotLoadError::Json {
                path: PathBuf::from("b.json"),
                message: "json".to_string(),
            },
            SnapshotLoadError::ConfigParse {
                path: PathBuf::from("c.cfg"),
                platform: Platform::CiscoIos,
                message: "parse".to_string(),
            },
            SnapshotLoadError::ConfigLower {
                path: PathBuf::from("d.cfg"),
                platform: Platform::CiscoIos,
                message: "lower".to_string(),
            },
            SnapshotLoadError::InvalidHostConfig {
                path: PathBuf::from("h.json"),
                message: "bad host".to_string(),
            },
        ];
        for err in errors {
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn rancid_vendor_mapping_covers_all_platforms() {
        assert_eq!(map_rancid_vendor("huawei"), Some(Platform::HuaweiVrp));
        assert_eq!(map_rancid_vendor("procurve"), Some(Platform::HpProcurve));
        assert_eq!(map_rancid_vendor("comware"), Some(Platform::HpComware5));
        assert_eq!(map_rancid_vendor("aruba"), Some(Platform::ArubaAoscx));
        assert_eq!(map_rancid_vendor("srlinux"), Some(Platform::NokiaSrl));
        assert_eq!(
            map_rancid_vendor("fastiron"),
            Some(Platform::RuckusFastiron)
        );
        assert_eq!(map_rancid_vendor("unknown-vendor"), None);
    }

    #[test]
    fn host_endpoint_ipv6_vrf_empty_and_invalid_gateway() {
        let empty = build_host_endpoint(
            Path::new("h0.json"),
            BatfishHostFile {
                hostname: "h0".to_string(),
                host_interfaces: BTreeMap::new(),
                iptables_file: None,
                vrf: None,
            },
        )
        .expect("empty host interfaces");
        assert_eq!(empty.interface, "eth0");

        let mut v6_ifaces = BTreeMap::new();
        v6_ifaces.insert(
            "eth1".to_string(),
            BatfishHostInterface {
                name: Some("eth1".to_string()),
                prefix: Some("2001:db8:1::10/64".to_string()),
                gateway: Some("2001:db8:1::1".to_string()),
                vrf: Some("BLUE".to_string()),
            },
        );
        let v6_host = build_host_endpoint(
            Path::new("h6.json"),
            BatfishHostFile {
                hostname: "h6".to_string(),
                host_interfaces: v6_ifaces,
                iptables_file: None,
                vrf: None,
            },
        )
        .expect("ipv6 host");
        assert_eq!(v6_host.effective_vrf(), "BLUE");
        assert_eq!(v6_host.ipv6_addresses.len(), 1);
        assert!(v6_host.gateway_ipv6.is_some());

        let mut bad_gw_ifaces = BTreeMap::new();
        bad_gw_ifaces.insert(
            "eth0".to_string(),
            BatfishHostInterface {
                name: None,
                prefix: Some("192.0.2.10/24".to_string()),
                gateway: Some("not-an-ip".to_string()),
                vrf: None,
            },
        );
        let err = build_host_endpoint(
            Path::new("bad_gw.json"),
            BatfishHostFile {
                hostname: "bad".to_string(),
                host_interfaces: bad_gw_ifaces,
                iptables_file: None,
                vrf: None,
            },
        )
        .expect_err("invalid gateway must fail");
        assert!(matches!(err, SnapshotLoadError::InvalidHostConfig { .. }));
    }

    #[test]
    fn loader_skips_hidden_and_non_json_and_reports_malformed_files() {
        let dir = temp_dir("misc");
        let configs = dir.join("configs");
        let hosts = dir.join("hosts");
        let batfish = dir.join("batfish");
        fs::create_dir_all(&configs).expect("configs");
        fs::create_dir_all(&hosts).expect("hosts");
        fs::create_dir_all(&batfish).expect("batfish");

        fs::write(configs.join(".hidden"), "ignored\n").expect("hidden");
        fs::write(configs.join("r1.cfg"), "hostname r1\n").expect("r1");
        fs::write(hosts.join("readme.txt"), "not json").expect("txt");

        let loader = BatfishSnapshotLoader::new();
        let snap = loader.load(&dir).expect("load clean snapshot");
        assert_eq!(snap.snapshot.devices().len(), 1);
        assert!(snap.snapshot.hosts().is_empty());

        fs::write(batfish.join("layer1_topology.json"), "{ invalid json").expect("bad l1");
        let l1_err = loader.load(&dir).expect_err("bad l1 json must fail");
        assert!(matches!(l1_err, SnapshotLoadError::Json { .. }));
        fs::remove_file(batfish.join("layer1_topology.json")).ok();

        fs::write(hosts.join("bad.json"), "{ invalid").expect("bad host json");
        let host_err = loader.load(&dir).expect_err("bad host json must fail");
        assert!(matches!(host_err, SnapshotLoadError::Json { .. }));
        fs::remove_file(hosts.join("bad.json")).ok();

        fs::write(configs.join("json_cfg.cfg"), "{\"not\": \"cli\"}").expect("json cfg");
        let parse_err = loader.load(&dir).expect_err("json config must fail");
        assert!(matches!(parse_err, SnapshotLoadError::ConfigParse { .. }));
        fs::remove_file(configs.join("json_cfg.cfg")).ok();

        // Subdirectories inside configs/ and hosts/ are ignored, and invalid UTF-8 fails cleanly.
        fs::create_dir_all(configs.join("subdir")).expect("subdir");
        fs::create_dir_all(hosts.join("subdir")).expect("host subdir");
        fs::write(configs.join("bad_utf8.cfg"), [0xFF_u8, 0xFE_u8]).expect("bad utf8");
        let utf8_err = loader.load(&dir).expect_err("invalid utf8 must fail");
        assert!(matches!(utf8_err, SnapshotLoadError::Io { .. }));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_iptables_filter_table_handles_protocols_ports_prefixes_and_policies() {
        let ipt = "\
# comment
*mangle
:INPUT ACCEPT [0:0]
COMMIT

*filter
:INPUT DROP [10:100]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [5:50]
-A INPUT -i eth0 -p tcp -s 198.51.100.0/24 -d 192.0.2.10 --sport 1024:65535 --dport 22 -j ACCEPT
-A INPUT -p udp --dport 53 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -p 47 -j DROP
-I OUTPUT -o eth0 -p all -d 203.0.113.101 -m state --state NEW -j REJECT --reject-with icmp-port-unreachable
COMMIT

*nat
:POSTROUTING ACCEPT [0:0]
COMMIT
";
        let chains = parse_iptables_filter_table(ipt);
        assert_eq!(chains.len(), 3);
        let input = chains.get("INPUT").expect("INPUT chain");
        assert_eq!(input.name, "filter::INPUT");
        assert_eq!(input.lines.len(), 5);
        assert_eq!(input.lines[0].protocol, IpProtocol::Tcp);
        assert_eq!(
            input.lines[0].src_ports,
            vec![PortRange::new(1024, 65535).expect("range")]
        );
        assert_eq!(input.lines[0].dst_ports, vec![PortRange::single(22)]);
        assert_eq!(input.lines[1].protocol, IpProtocol::Udp);
        assert_eq!(input.lines[2].protocol, IpProtocol::Icmp);
        assert_eq!(input.lines[3].protocol, IpProtocol::Number(47));
        assert_eq!(input.lines[4].action, AclAction::Deny);

        let output = chains.get("OUTPUT").expect("OUTPUT chain");
        assert_eq!(output.lines.len(), 2);
        assert_eq!(output.lines[0].action, AclAction::Deny);
        assert_eq!(output.lines[1].action, AclAction::Permit);
    }

    #[test]
    fn loader_parses_external_bgp_announcements_and_runtime_data() {
        let dir = temp_dir("ext_bgp_runtime");
        let configs = dir.join("configs");
        let batfish = dir.join("batfish");
        fs::create_dir_all(&configs).expect("configs");
        fs::create_dir_all(&batfish).expect("batfish");

        fs::write(
            configs.join("r1.cfg"),
            "\
hostname r1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 198.51.100.1 255.255.255.252
 no shutdown
",
        )
        .expect("r1.cfg");

        fs::write(
            dir.join("external_bgp_announcements.json"),
            r#"{
  "Announcements": [
    {
      "type": "ebgp_sent",
      "network": "203.0.113.0/24",
      "nextHopIp": "192.0.2.2",
      "srcIp": "192.0.2.2",
      "dstNode": "r1",
      "dstVrf": "default",
      "originType": "egp",
      "localPreference": 0,
      "med": 25,
      "originatorIp": "0.0.0.0",
      "asPath": [[65010], [65020, 65030]],
      "communities": [262145, "65010:99"]
    }
  ]
}"#,
        )
        .expect("external_bgp_announcements.json");

        fs::write(
            batfish.join("runtime_data.json"),
            r#"{
  "runtimeData": {
    "r1": {
      "interfaces": {
        "GigabitEthernet0/1": {
          "lineUp": false
        }
      }
    }
  }
}"#,
        )
        .expect("runtime_data.json");

        let loader = BatfishSnapshotLoader::new();
        let snap = loader.load(&dir).expect("load snapshot");

        assert_eq!(snap.snapshot.external_bgp_announcements().len(), 1);
        let ann = &snap.snapshot.external_bgp_announcements()[0];
        assert_eq!(ann.dst_node, "r1");
        assert_eq!(ann.network.to_string(), "203.0.113.0/24");
        assert_eq!(ann.med, 25);
        assert_eq!(ann.origin, BgpOrigin::Egp);
        assert_eq!(ann.as_path, vec![65010, 65020, 65030]);
        assert!(ann.communities.contains("4:1"));
        assert!(ann.communities.contains("65010:99"));

        let r1 = snap.snapshot.device("r1").expect("r1");
        assert!(r1.neutral.interfaces["GigabitEthernet0/0"].is_enabled());
        assert!(
            !r1.neutral.interfaces["GigabitEthernet0/1"].is_enabled(),
            "runtime_data.json lineUp:false must disable interface"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn detect_platform_recognizes_ios_xr_heuristics() {
        assert_eq!(
            detect_platform(
                "!! IOS XR Configuration version = 6.2.2\nhostname r1\n",
                None
            ),
            Platform::CiscoXr
        );
        assert_eq!(
            detect_platform("route-policy ALLOW\n pass\nend-policy\n", None),
            Platform::CiscoXr
        );
        assert_eq!(
            detect_platform("prefix-set P1\n 192.0.2.0/24\nend-set\n", None),
            Platform::CiscoXr
        );
        assert_eq!(
            detect_platform(
                "interface Loopback0\n ipv4 address 192.0.2.1 255.255.255.255\n",
                None
            ),
            Platform::CiscoXr
        );
    }

    #[test]
    fn junos_set_hash_comments_and_duplicate_sections_load_cleanly() {
        let dir = temp_dir("dup_and_junos_comments");
        let configs = dir.join("configs");
        fs::create_dir_all(&configs).expect("configs dir");

        fs::write(
            configs.join("junos_comments.cfg"),
            "# RANCID-CONTENT-TYPE: juniper\n\
             set #\n\
             set # Sensitive line SCRUBBED by netconan\n\
             set # Sensitive line SCRUBBED by netconan\n\
             set system host-name junos-clean\n\
             set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\n",
        )
        .expect("write junos config");

        fs::write(
            configs.join("cisco_dups.cfg"),
            "!\n\
hostname cisco-dups\n\
!\n\
interface GigabitEthernet0/0\n\
\x20ip address 10.1.0.1 255.255.255.0\n\
!\n\
interface GigabitEthernet0/0\n\
\x20description merged-second-block\n\
!\n\
router bgp 65001\n\
\x20bgp router-id 10.1.0.1\n\
\x20neighbor 10.1.0.2 remote-as 65002\n\
!\n\
router bgp 65001\n\
\x20neighbor 10.1.0.3 remote-as 65003\n\
!\n\
ipv6 access-list V6_TEST\n\
\x20deny icmpv6 any any nd\n\
\x20deny icmpv6 any any nd\n\
\x20permit ipv6 any any\n\
!\n",
        )
        .expect("write cisco dup config");

        let loader = BatfishSnapshotLoader::new();
        let loaded = loader.load(&dir).expect("load snapshot with dups & set #");

        assert!(loaded.snapshot.device("junos-clean").is_some());
        let cisco = loaded.snapshot.device("cisco-dups").expect("cisco-dups");
        assert!(cisco.neutral.interfaces.contains_key("GigabitEthernet0/0"));
        assert_eq!(cisco.neutral.routing.bgp_processes.len(), 1);
        assert_eq!(cisco.neutral.routing.bgp_processes[0].neighbors.len(), 2);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unit_tests_corpus_loads_via_snapshot_loader() {
        let Ok(corpus_env) = std::env::var("BATFISH_CORPUS_DIR") else {
            return;
        };
        let unit_tests_dir =
            PathBuf::from(corpus_env).join("tests/parsing-tests/networks/unit-tests");
        if !unit_tests_dir.is_dir() {
            return;
        }
        let loader = BatfishSnapshotLoader::new();
        let loaded = loader
            .load(&unit_tests_dir)
            .expect("unit-tests corpus must load cleanly without duplicate-section failures");
        assert!(
            loaded.snapshot.devices().len() >= 220,
            "expected >= 220 devices from unit-tests corpus, got {}",
            loaded.snapshot.devices().len()
        );
    }

    #[test]
    fn example_live_parse_status_and_outliers_match_golden_refs() {
        let Ok(corpus_env) = std::env::var("BATFISH_CORPUS_DIR") else {
            return;
        };
        let live_dir = PathBuf::from(corpus_env).join("networks/example/live");
        if !live_dir.is_dir() {
            return;
        }
        let loaded = BatfishSnapshotLoader::new()
            .load(&live_dir)
            .expect("load networks/example/live");

        // 1. parse-status.ref: 13 routers + 2 hosts + 2 iptables = 17 rows
        let fps = hier_config_questions::FileParseStatusQuestion::new()
            .with_include_hosts(true)
            .execute(&loaded.snapshot);
        assert_eq!(
            fps.len(),
            17,
            "expected 17 parse status rows on example/live"
        );

        // 2. outliers.ref: sameDefinition flags ACL 103 on as1border2 and ACL 102 on as2dept1
        let same_def = hier_config_questions::OutliersQuestion::new()
            .with_hypothesis("sameDefinition")
            .execute(&loaded.snapshot);
        let pairs: BTreeSet<(String, String)> = same_def
            .rows()
            .iter()
            .filter_map(|r| {
                Some((
                    r.get("structure_name")
                        .and_then(hier_config_questions::AnswerValue::as_str)?
                        .to_string(),
                    r.get("node")
                        .and_then(hier_config_questions::AnswerValue::as_str)?
                        .to_string(),
                ))
            })
            .collect();
        assert!(
            pairs.contains(&("103".to_string(), "as1border2".to_string())),
            "missing golden ACL 103 outlier on as1border2; got {pairs:?}"
        );
        assert!(
            pairs.contains(&("102".to_string(), "as2dept1".to_string())),
            "missing golden ACL 102 outlier on as2dept1; got {pairs:?}"
        );

        // 3. outliers2.ref: sameName flags host1 & host2 missing router interfaces
        let same_name = hier_config_questions::OutliersQuestion::new()
            .with_hypothesis("sameName")
            .with_structure_types(vec!["interface".to_string()])
            .execute(&loaded.snapshot);
        let sn_ifaces: BTreeSet<String> = same_name
            .rows()
            .iter()
            .filter_map(|r| {
                r.get("structure_name")
                    .and_then(hier_config_questions::AnswerValue::as_str)
                    .map(str::to_string)
            })
            .collect();
        for expected in [
            "Ethernet0/0",
            "GigabitEthernet0/0",
            "GigabitEthernet1/0",
            "Loopback0",
        ] {
            assert!(
                sn_ifaces.contains(expected),
                "missing golden sameName interface outlier '{expected}'; got {sn_ifaces:?}"
            );
        }
    }
}
