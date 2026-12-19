//! Bonsai-style Fleet / Site Symmetry Clustering and Automated Snowflake
//! Detection ([`SiteSymmetryQuestion`]).
//!
//! Compresses structurally isomorphic sites into canonical [`SiteCohort`]
//! templates by normalizing away site-specific identifiers (IP addresses,
//! ASNs, router IDs, hostnames, MAC addresses, and VRF route distinguishers)
//! while preserving interface roles, VRF bindings, routing protocol topology,
//! ACLs, zone policies, NAT rule counts, and L2/overlay roles.
//!
//! Sites whose cohort size is at most `snowflake_max_size` (default `1`) when
//! a canonical template cohort exists are automatically flagged as
//! [`SnowflakeReport`] entries with weighted Jaccard similarity (`0.0..=1.0`)
//! and exact `missing_features` / `extra_features` structural deltas against
//! their nearest canonical cohort.

use std::collections::{BTreeMap, BTreeSet};

use hier_config_ir::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    StaticRouteNextHop, SwitchportMode, format_ospf_area_dotted,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

/// Standard FNV-1a 128-bit offset basis.
const FNV1A_128_OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;

/// Standard FNV-1a 128-bit prime.
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

/// Default STP bridge priority used to classify root-bridge candidates.
const DEFAULT_STP_PRIORITY: u16 = 32_768;

/// Default FHRP priority used to classify active/standby candidates.
const DEFAULT_FHRP_PRIORITY: u16 = 100;

/// Site-agnostic structural signature extracted from a single device's
/// [`NeutralConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStructuralSignature {
    /// Deterministic 128-bit FNV-1a structural fingerprint.
    pub fingerprint: u128,
    /// Canonical 32-character lowercase hexadecimal representation of `fingerprint`.
    pub fingerprint_hex: String,
    /// Deterministically sorted structural feature vector (`feature_key -> count`).
    pub features: BTreeMap<String, usize>,
}

/// Canonical cohort of structurally isomorphic sites sharing an identical
/// normalized structural fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteCohort {
    /// Deterministic cohort identifier (e.g. `"cohort-1"`).
    pub cohort_id: String,
    /// Deterministic 128-bit structural fingerprint shared by all member sites.
    pub fingerprint: u128,
    /// Canonical 32-character lowercase hexadecimal representation of `fingerprint`.
    pub fingerprint_hex: String,
    /// Canonical representative site name (lexicographically first member).
    pub canonical_site: String,
    /// Sorted list of member site names belonging to this cohort.
    pub members: Vec<String>,
    /// Number of devices present in each member site.
    pub device_count_per_site: usize,
    /// Normalized structural feature vector shared by all sites in this cohort.
    pub features: BTreeMap<String, usize>,
    /// `true` when this cohort was flagged as a snowflake cohort.
    pub is_snowflake: bool,
}

/// Automated drift report for a site flagged as a structural snowflake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnowflakeReport {
    /// Name of the drifted snowflake site.
    pub site: String,
    /// Cohort ID assigned to this snowflake site.
    pub cohort_id: String,
    /// Deterministic 128-bit structural fingerprint of this site.
    pub fingerprint: u128,
    /// Cohort ID of the closest canonical template cohort.
    pub nearest_cohort: String,
    /// Canonical representative site name of `nearest_cohort`.
    pub nearest_canonical_site: String,
    /// Weighted Jaccard similarity (`0.0..=1.0`) against `nearest_cohort`.
    pub similarity: f64,
    /// Features present in `nearest_cohort` that are absent or under-represented in `site`.
    pub missing_features: Vec<String>,
    /// Features present in `site` that are absent or over-represented relative to `nearest_cohort`.
    pub extra_features: Vec<String>,
}

/// Fleet-wide site symmetry clustering and snowflake detection report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteSymmetryReport {
    /// Total number of devices evaluated in scope.
    pub total_devices: usize,
    /// Total number of logical sites formed from those devices.
    pub total_sites: usize,
    /// Deterministically ordered site cohorts (largest canonical cohorts first).
    pub cohorts: Vec<SiteCohort>,
    /// Automatically detected snowflake sites with nearest-cohort deltas.
    pub snowflakes: Vec<SnowflakeReport>,
    /// Symmetry compression ratio (`total_sites / cohorts.len()`, or `0.0` if empty).
    pub compression_ratio: f64,
}

impl SiteSymmetryReport {
    /// Returns the number of canonical (non-snowflake) cohorts.
    #[must_use]
    pub fn canonical_cohort_count(&self) -> usize {
        self.cohorts.iter().filter(|c| !c.is_snowflake).count()
    }

    /// Looks up the [`SiteCohort`] containing `site`.
    #[must_use]
    pub fn site_cohort(&self, site: &str) -> Option<&SiteCohort> {
        self.cohorts
            .iter()
            .find(|c| c.members.iter().any(|m| m == site))
    }

    /// Renders this report as a deterministic tabular [`AnswerTable`] with one
    /// row per site.
    #[must_use]
    pub fn to_answer_table(&self) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("site", AnswerColumnType::String),
            AnswerColumn::new("cohort_id", AnswerColumnType::String),
            AnswerColumn::new("canonical_site", AnswerColumnType::String),
            AnswerColumn::new("cohort_size", AnswerColumnType::Integer),
            AnswerColumn::new("device_count", AnswerColumnType::Integer),
            AnswerColumn::new("fingerprint", AnswerColumnType::String),
            AnswerColumn::new("is_snowflake", AnswerColumnType::Boolean),
            AnswerColumn::new("nearest_cohort", AnswerColumnType::String),
            AnswerColumn::new("similarity", AnswerColumnType::String),
            AnswerColumn::new("missing_features", AnswerColumnType::List),
            AnswerColumn::new("extra_features", AnswerColumnType::List),
        ];

        let snowflake_by_site: BTreeMap<&str, &SnowflakeReport> = self
            .snowflakes
            .iter()
            .map(|sf| (sf.site.as_str(), sf))
            .collect();

        let mut rows = Vec::with_capacity(self.total_sites);
        for cohort in &self.cohorts {
            for site in &cohort.members {
                let sf = snowflake_by_site.get(site.as_str()).copied();
                let nearest = sf.map(|s| s.nearest_cohort.clone());
                let similarity =
                    sf.map_or_else(|| "1.0000".to_string(), |s| format!("{:.4}", s.similarity));
                let missing = sf.map_or_else(Vec::new, |s| {
                    s.missing_features
                        .iter()
                        .cloned()
                        .map(AnswerValue::String)
                        .collect()
                });
                let extra = sf.map_or_else(Vec::new, |s| {
                    s.extra_features
                        .iter()
                        .cloned()
                        .map(AnswerValue::String)
                        .collect()
                });
                rows.push(
                    AnswerRow::new()
                        .with_value("site", site.as_str())
                        .with_value("cohort_id", cohort.cohort_id.as_str())
                        .with_value("canonical_site", cohort.canonical_site.as_str())
                        .with_value("cohort_size", cohort.members.len())
                        .with_value("device_count", cohort.device_count_per_site)
                        .with_value("fingerprint", cohort.fingerprint_hex.as_str())
                        .with_value("is_snowflake", cohort.is_snowflake)
                        .with_value("nearest_cohort", nearest)
                        .with_value("similarity", similarity)
                        .with_value("missing_features", AnswerValue::List(missing))
                        .with_value("extra_features", AnswerValue::List(extra)),
                );
            }
        }

        AnswerTable::new("site_symmetry", columns).with_rows(rows)
    }
}

/// Bonsai-style Fleet / Site Symmetry Clustering & Automated Snowflake
/// Detection question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSymmetryQuestion {
    /// Optional device name filter (empty inspects all devices in the snapshot).
    pub nodes: Vec<String>,
    /// Optional explicit mapping of `device_name -> site_name`.
    pub site_map: BTreeMap<String, String>,
    /// Delimiter used for automatic hostname prefix extraction when a device is
    /// not present in `site_map` (default: `"-"` so `"site01-rtr1"` -> `"site01"`).
    /// When empty or absent from a device name, falls back to the full device name.
    pub site_delimiter: String,
    /// Maximum cohort size eligible to be flagged as a snowflake when at least
    /// one larger canonical cohort exists (default: `1`).
    pub snowflake_max_size: usize,
}

impl Default for SiteSymmetryQuestion {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            site_map: BTreeMap::new(),
            site_delimiter: "-".to_string(),
            snowflake_max_size: 1,
        }
    }
}

impl SiteSymmetryQuestion {
    /// Creates a new [`SiteSymmetryQuestion`] with default delimiter `"-"` and
    /// `snowflake_max_size = 1`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Replaces the explicit `device -> site` mapping.
    #[must_use]
    pub fn with_site_map(mut self, site_map: BTreeMap<String, String>) -> Self {
        self.site_map = site_map;
        self
    }

    /// Inserts a single explicit `device -> site` mapping entry.
    #[must_use]
    pub fn with_site_mapping(mut self, device: impl Into<String>, site: impl Into<String>) -> Self {
        self.site_map.insert(device.into(), site.into());
        self
    }

    /// Configures the hostname prefix delimiter for automatic site grouping.
    #[must_use]
    pub fn with_site_delimiter(mut self, delimiter: impl Into<String>) -> Self {
        self.site_delimiter = delimiter.into();
        self
    }

    /// Configures the maximum cohort size eligible for snowflake flagging.
    #[must_use]
    pub const fn with_snowflake_max_size(mut self, max_size: usize) -> Self {
        self.snowflake_max_size = max_size;
        self
    }

    /// Resolves the logical site name for `device_name`.
    #[must_use]
    pub fn resolve_site_name(&self, device_name: &str) -> String {
        if let Some(mapped) = self.site_map.get(device_name) {
            return mapped.clone();
        }
        if !self.site_delimiter.is_empty()
            && let Some((prefix, _)) = device_name.split_once(&self.site_delimiter)
            && !prefix.is_empty()
        {
            return prefix.to_string();
        }
        device_name.to_string()
    }

    /// Executes site symmetry clustering and snowflake detection over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> SiteSymmetryReport {
        let mut grouped: BTreeMap<String, Vec<(&str, &NeutralDeviceConfig)>> = BTreeMap::new();
        let mut total_devices = 0_usize;

        for (node, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            total_devices += 1;
            let site = self.resolve_site_name(node);
            grouped
                .entry(site)
                .or_default()
                .push((node.as_str(), device));
        }

        let total_sites = grouped.len();
        let mut by_fingerprint: BTreeMap<u128, Vec<SiteSignature>> = BTreeMap::new();
        for (site_name, devices) in grouped {
            let sig = build_site_signature(site_name, &devices);
            by_fingerprint.entry(sig.fingerprint).or_default().push(sig);
        }

        let mut raw_cohorts: Vec<SiteCohort> = by_fingerprint
            .into_iter()
            .map(|(fingerprint, mut sites)| {
                sites.sort_by(|a, b| a.site.cmp(&b.site));
                let canonical_site = sites[0].site.clone();
                let device_count_per_site = sites[0].device_count;
                let features = sites[0].features.clone();
                let members: Vec<String> = sites.into_iter().map(|s| s.site).collect();
                SiteCohort {
                    cohort_id: String::new(),
                    fingerprint,
                    fingerprint_hex: format!("{fingerprint:032x}"),
                    canonical_site,
                    members,
                    device_count_per_site,
                    features,
                    is_snowflake: false,
                }
            })
            .collect();

        // Deterministic ordering: largest cohorts first, then canonical site name, then fingerprint.
        raw_cohorts.sort_by(|a, b| {
            b.members
                .len()
                .cmp(&a.members.len())
                .then_with(|| a.canonical_site.cmp(&b.canonical_site))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        for (idx, cohort) in raw_cohorts.iter_mut().enumerate() {
            cohort.cohort_id = format!("cohort-{}", idx + 1);
        }

        let has_canonical_cohort = raw_cohorts
            .iter()
            .any(|c| c.members.len() > self.snowflake_max_size);

        let mut snowflakes = Vec::new();
        if has_canonical_cohort {
            let canonical_indices: Vec<usize> = raw_cohorts
                .iter()
                .enumerate()
                .filter(|(_, c)| c.members.len() > self.snowflake_max_size)
                .map(|(idx, _)| idx)
                .collect();

            for idx in 0..raw_cohorts.len() {
                if raw_cohorts[idx].members.len() <= self.snowflake_max_size {
                    raw_cohorts[idx].is_snowflake = true;
                    let best_idx =
                        find_nearest_cohort(&raw_cohorts[idx], &raw_cohorts, &canonical_indices);
                    let target = &raw_cohorts[best_idx];
                    let sf_cohort = &raw_cohorts[idx];
                    let similarity = jaccard_similarity(&sf_cohort.features, &target.features);
                    let (missing_features, extra_features) =
                        compute_feature_deltas(&target.features, &sf_cohort.features);

                    for member in &sf_cohort.members {
                        snowflakes.push(SnowflakeReport {
                            site: member.clone(),
                            cohort_id: sf_cohort.cohort_id.clone(),
                            fingerprint: sf_cohort.fingerprint,
                            nearest_cohort: target.cohort_id.clone(),
                            nearest_canonical_site: target.canonical_site.clone(),
                            similarity,
                            missing_features: missing_features.clone(),
                            extra_features: extra_features.clone(),
                        });
                    }
                }
            }
        }

        snowflakes.sort_by(|a, b| a.site.cmp(&b.site));

        let compression_ratio = if raw_cohorts.is_empty() {
            0.0
        } else {
            usize_to_f64(total_sites) / usize_to_f64(raw_cohorts.len())
        };

        SiteSymmetryReport {
            total_devices,
            total_sites,
            cohorts: raw_cohorts,
            snowflakes,
            compression_ratio,
        }
    }

    /// Executes site symmetry clustering over `snapshot` and formats the result
    /// as a deterministic tabular [`AnswerTable`].
    #[must_use]
    pub fn execute_table(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        self.execute(snapshot).to_answer_table()
    }
}

/// Internal per-site signature combining device fingerprints and aggregated
/// structural features.
struct SiteSignature {
    site: String,
    device_count: usize,
    fingerprint: u128,
    features: BTreeMap<String, usize>,
}

fn build_site_signature(site: String, devices: &[(&str, &NeutralDeviceConfig)]) -> SiteSignature {
    let mut device_fingerprints: Vec<u128> = Vec::with_capacity(devices.len());
    let mut features: BTreeMap<String, usize> = BTreeMap::new();

    for &(_, device) in devices {
        let sig = extract_device_signature(device);
        device_fingerprints.push(sig.fingerprint);
        for (key, count) in sig.features {
            *features.entry(key).or_insert(0) += count;
        }
    }

    device_fingerprints.sort_unstable();
    features.insert("site.device_count".to_string(), devices.len());

    let fingerprint = hash_site_signature(&device_fingerprints, &features);
    SiteSignature {
        site,
        device_count: devices.len(),
        fingerprint,
        features,
    }
}

/// Extracts a deterministic, site-agnostic [`DeviceStructuralSignature`] from
/// a [`NeutralDeviceConfig`].
#[must_use]
pub fn extract_device_signature(device: &NeutralDeviceConfig) -> DeviceStructuralSignature {
    extract_config_signature_with_ext(&device.neutral, device.vendor_ext.as_deref())
}

/// Extracts a deterministic, site-agnostic [`DeviceStructuralSignature`] from
/// a [`NeutralConfig`].
#[must_use]
pub fn extract_config_signature(model: &NeutralConfig) -> DeviceStructuralSignature {
    extract_config_signature_with_ext(model, None)
}

fn extract_config_signature_with_ext(
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> DeviceStructuralSignature {
    let mut features: BTreeMap<String, usize> = BTreeMap::new();

    if let Some(role) = model.system.device_role {
        inc(&mut features, format!("device.role:{role}"));
    }
    if let Some(fwd) = model.system.ip_forwarding {
        inc(&mut features, format!("device.ip_forwarding:{fwd}"));
    }

    extract_vrf_features(model, &mut features);
    extract_interface_features(model, &mut features);
    extract_routing_features(model, &mut features);
    extract_policy_features(model, &mut features);
    extract_firewall_features(model, &mut features);
    extract_nat_features(model, &mut features);
    extract_l2_overlay_features(model, &mut features);
    extract_management_and_vendor_ext_features(model, vendor_ext, &mut features);

    let fingerprint = hash_feature_map(&features);
    DeviceStructuralSignature {
        fingerprint,
        fingerprint_hex: format!("{fingerprint:032x}"),
        features,
    }
}

#[allow(clippy::cognitive_complexity)]
fn extract_management_and_vendor_ext_features(
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
    features: &mut BTreeMap<String, usize>,
) {
    if let Some(mgmt) = model.management.as_deref() {
        if !mgmt.time_and_naming.ntp_servers.is_empty() {
            inc(features, "mgmt.ntp.configured".to_string());
        }
        if !mgmt.time_and_naming.dns_servers.is_empty() {
            inc(features, "mgmt.dns.configured".to_string());
        }
        if !mgmt.aaa.server_groups.is_empty() {
            inc(features, "mgmt.aaa.server_group".to_string());
        }
        if let Some(ref ssh) = mgmt.access.ssh
            && let Some(ver) = ssh.version
        {
            inc(features, format!("mgmt.ssh.v{ver}"));
        }
        for api in &mgmt.access.apis {
            if api.enabled {
                inc(features, format!("mgmt.api:{}", api.kind.as_str()));
            }
        }
        if !mgmt.observability.syslog_hosts.is_empty() {
            inc(features, "mgmt.syslog.configured".to_string());
        }
        if !mgmt.observability.snmp.v3_groups.is_empty() {
            inc(features, "mgmt.snmp.v3".to_string());
        }
        for exp in &mgmt.observability.flow_exporters {
            inc(features, format!("mgmt.flow:{}", exp.protocol.as_str()));
        }
        if mgmt.copp.service_policy_in.is_some() || mgmt.copp.host_protect_acl_v4.is_some() {
            inc(features, "mgmt.copp.configured".to_string());
        }
    }
    if let Some(ext) = vendor_ext {
        if let Some(ref prof) = ext.data().tcam_profile {
            inc(features, format!("vendor_ext.tcam:{prof}"));
        }
        if let Some(mtu) = ext.data().system_jumbomtu {
            inc(features, format!("vendor_ext.jumbomtu:{mtu}"));
        }
        for agent in ext.telemetry_agent_postures() {
            inc(
                features,
                format!("vendor_ext.telemetry:{}", agent.agent_name),
            );
        }
    }
}

/// Computes the weighted (multiset / Ruzicka) Jaccard similarity in `0.0..=1.0`
/// between two normalized structural feature vectors.
///
/// Two empty feature maps are defined to have similarity `1.0`.
#[must_use]
pub fn jaccard_similarity(left: &BTreeMap<String, usize>, right: &BTreeMap<String, usize>) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }

    let mut intersection = 0_usize;
    let mut union = 0_usize;

    for (key, &l_val) in left {
        let r_val = right.get(key).copied().unwrap_or(0);
        intersection += l_val.min(r_val);
        union += l_val.max(r_val);
    }
    for (key, &r_val) in right {
        if !left.contains_key(key) {
            union += r_val;
        }
    }

    if union == 0 {
        1.0
    } else {
        usize_to_f64(intersection) / usize_to_f64(union)
    }
}

#[expect(clippy::cast_precision_loss)]
const fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

fn find_nearest_cohort(
    snowflake: &SiteCohort,
    all_cohorts: &[SiteCohort],
    canonical_indices: &[usize],
) -> usize {
    let mut best_idx = canonical_indices[0];
    let mut best_sim = jaccard_similarity(&snowflake.features, &all_cohorts[best_idx].features);

    for &candidate_idx in &canonical_indices[1..] {
        let sim = jaccard_similarity(&snowflake.features, &all_cohorts[candidate_idx].features);
        let better = if (sim - best_sim).abs() > f64::EPSILON {
            sim > best_sim
        } else {
            let cand = &all_cohorts[candidate_idx];
            let best = &all_cohorts[best_idx];
            cand.members.len() > best.members.len()
                || (cand.members.len() == best.members.len() && cand.cohort_id < best.cohort_id)
        };
        if better {
            best_idx = candidate_idx;
            best_sim = sim;
        }
    }

    best_idx
}

fn compute_feature_deltas(
    template: &BTreeMap<String, usize>,
    site: &BTreeMap<String, usize>,
) -> (Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let mut extra = Vec::new();

    for (key, &t_count) in template {
        let s_count = site.get(key).copied().unwrap_or(0);
        if t_count > s_count {
            if s_count == 0 && t_count == 1 {
                missing.push(key.clone());
            } else {
                missing.push(format!("{key} (expected {t_count}, found {s_count})"));
            }
        }
    }

    for (key, &s_count) in site {
        let t_count = template.get(key).copied().unwrap_or(0);
        if s_count > t_count {
            if t_count == 0 && s_count == 1 {
                extra.push(key.clone());
            } else {
                extra.push(format!("{key} (found {s_count}, expected {t_count})"));
            }
        }
    }

    (missing, extra)
}

// ---------------------------------------------------------------------------
// Deterministic 128-bit FNV-1a fingerprinting
// ---------------------------------------------------------------------------

const fn fnv1a_128_update(mut hash: u128, bytes: &[u8]) -> u128 {
    let mut idx = 0;
    while idx < bytes.len() {
        hash ^= bytes[idx] as u128;
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
        idx += 1;
    }
    hash
}

fn hash_feature_map(features: &BTreeMap<String, usize>) -> u128 {
    let mut hash = FNV1A_128_OFFSET_BASIS;
    hash = fnv1a_128_update(hash, b"device-sig-v1");
    for (key, &count) in features {
        let len_bytes = (key.len() as u64).to_le_bytes();
        hash = fnv1a_128_update(hash, &len_bytes);
        hash = fnv1a_128_update(hash, key.as_bytes());
        let count_bytes = (count as u64).to_le_bytes();
        hash = fnv1a_128_update(hash, &count_bytes);
    }
    hash
}

fn hash_site_signature(device_fingerprints: &[u128], features: &BTreeMap<String, usize>) -> u128 {
    let mut hash = FNV1A_128_OFFSET_BASIS;
    hash = fnv1a_128_update(hash, b"site-sig-v1");
    let dev_len = (device_fingerprints.len() as u64).to_le_bytes();
    hash = fnv1a_128_update(hash, &dev_len);
    for &fp in device_fingerprints {
        hash = fnv1a_128_update(hash, &fp.to_le_bytes());
    }
    for (key, &count) in features {
        let len_bytes = (key.len() as u64).to_le_bytes();
        hash = fnv1a_128_update(hash, &len_bytes);
        hash = fnv1a_128_update(hash, key.as_bytes());
        let count_bytes = (count as u64).to_le_bytes();
        hash = fnv1a_128_update(hash, &count_bytes);
    }
    hash
}

// ---------------------------------------------------------------------------
// Normalized feature extraction helpers
// ---------------------------------------------------------------------------

fn inc(features: &mut BTreeMap<String, usize>, key: String) {
    *features.entry(key).or_insert(0) += 1;
}

fn inc_by(features: &mut BTreeMap<String, usize>, key: String, delta: usize) {
    if delta > 0 {
        *features.entry(key).or_insert(0) += delta;
    }
}

fn extract_vrf_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for vrf_name in model.vrfs.keys() {
        inc(features, format!("vrf:{vrf_name}"));
    }
}

fn classify_interface_role(iface: &NeutralInterface) -> &'static str {
    let lower = iface.name.to_ascii_lowercase();
    if lower.starts_with("loopback")
        || lower == "lo"
        || lower
            .strip_prefix("lo")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit() || c == '.'))
    {
        return "loopback";
    }
    if lower.starts_with("vlan") || lower.starts_with("irb") || lower.starts_with("bdi") {
        return "svi";
    }
    let port_channel_prefixes = ["port-channel", "bundle-ether", "eth-trunk", "bond", "lag"];
    let is_short_lag = ["po", "ae"].iter().any(|pfx| {
        lower
            .strip_prefix(pfx)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    });
    if port_channel_prefixes
        .iter()
        .any(|pfx| lower.starts_with(pfx))
        || is_short_lag
    {
        return "port_channel";
    }
    if iface.tunnel.is_some()
        || lower.starts_with("tunnel")
        || lower.starts_with("gre")
        || lower.starts_with("tun")
    {
        return "tunnel";
    }
    match iface.switchport_mode() {
        Some(SwitchportMode::Access) => "access",
        Some(SwitchportMode::Trunk) => "trunk",
        Some(SwitchportMode::Routed) | None => "routed",
    }
}

fn extract_interface_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for iface in model.interfaces.values() {
        let role = classify_interface_role(iface);
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        inc(features, format!("iface.role:{role}"));
        inc(features, format!("iface.vrf:{vrf}"));
        inc(features, format!("iface.role_vrf:{role}:{vrf}"));

        if !iface.is_enabled() {
            inc(features, "iface.shutdown".to_string());
        }
        if let Some(acl) = iface.ingress_ipv4_acl() {
            inc(features, format!("iface.ingress_ipv4_acl:{acl}"));
        }
        if let Some(acl) = iface.egress_ipv4_acl() {
            inc(features, format!("iface.egress_ipv4_acl:{acl}"));
        }
        if let Some(acl) = iface.ingress_ipv6_acl() {
            inc(features, format!("iface.ingress_ipv6_acl:{acl}"));
        }
        if let Some(acl) = iface.egress_ipv6_acl() {
            inc(features, format!("iface.egress_ipv6_acl:{acl}"));
        }
        if let Some(pbr) = iface.pbr_policy() {
            inc(features, format!("iface.pbr_policy:{pbr}"));
        }
        if let Some(tunnel) = &iface.tunnel {
            let kind = if tunnel.is_ipsec() { "ipsec" } else { "gre" };
            inc(features, format!("iface.tunnel:{kind}"));
        }
        extract_interface_fhrp_and_stp(iface, features);
    }
}

fn extract_interface_fhrp_and_stp(
    iface: &NeutralInterface,
    features: &mut BTreeMap<String, usize>,
) {
    for fhrp in iface.fhrp_groups() {
        inc(
            features,
            format!("fhrp.protocol:{}", fhrp.protocol.as_str()),
        );
        let role = match fhrp.priority.cmp(&DEFAULT_FHRP_PRIORITY) {
            std::cmp::Ordering::Greater => "active_candidate",
            std::cmp::Ordering::Equal => "default_priority",
            std::cmp::Ordering::Less => "standby_candidate",
        };
        inc(features, format!("fhrp.role:{role}"));
        if fhrp.preempt {
            inc(features, "fhrp.preempt".to_string());
        }
    }
    if let Some(stp) = iface.stp() {
        if stp.portfast {
            inc(features, "stp.portfast_ports".to_string());
        }
        if stp.bpdu_guard {
            inc(features, "stp.bpdu_guard_ports".to_string());
        }
        if stp.root_guard {
            inc(features, "stp.root_guard_ports".to_string());
        }
        if stp.loop_guard {
            inc(features, "stp.loop_guard_ports".to_string());
        }
    }
}

fn extract_routing_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    extract_ospf_features(model, features);
    extract_bgp_features(model, features);
    extract_static_and_igp_features(model, features);
}

fn extract_ospf_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for ospf in &model.routing.ospf_processes {
        let vrf = &ospf.vrf;
        inc(features, format!("ospf.process:{vrf}"));

        let mut area_ids: BTreeSet<u32> = ospf.areas.keys().copied().collect();
        area_ids.extend(ospf.networks.iter().map(|n| n.area));
        area_ids.extend(ospf.interface_areas.values().copied());

        for area_id in area_ids {
            let dotted = format_ospf_area_dotted(area_id);
            inc(features, format!("ospf.area:{vrf}:{dotted}"));
            if let Some(area) = ospf.areas.get(&area_id) {
                if area.stub {
                    inc(features, format!("ospf.area_stub:{vrf}:{dotted}"));
                }
                if area.nssa {
                    inc(features, format!("ospf.area_nssa:{vrf}:{dotted}"));
                }
            }
        }
        if ospf.passive_interface_default {
            inc(features, format!("ospf.passive_default:{vrf}"));
        }
        if ospf.redistribute_connected {
            inc(features, format!("ospf.redistribute_connected:{vrf}"));
        }
        if ospf.redistribute_static {
            inc(features, format!("ospf.redistribute_static:{vrf}"));
        }
    }

    for ospfv3 in &model.routing.ospfv3_processes {
        inc(features, format!("ospfv3.process:{}", ospfv3.vrf));
    }
}

const fn bgp_peer_role(local_as: u32, remote_as: Option<u32>) -> &'static str {
    match remote_as {
        Some(r) if r == local_as => "ibgp",
        Some(_) => "ebgp",
        None => "unspecified",
    }
}

fn extract_bgp_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for bgp in &model.routing.bgp_processes {
        let vrf = &bgp.vrf;
        inc(features, format!("bgp.process:{vrf}"));
        if bgp.multipath_relax {
            inc(features, format!("bgp.multipath_relax:{vrf}"));
        }
        if bgp.maximum_paths.is_some() {
            inc(features, format!("bgp.ecmp:{vrf}"));
        }
        inc_by(
            features,
            format!("bgp.network_count:{vrf}"),
            bgp.networks.len(),
        );
        inc_by(
            features,
            format!("bgp.aggregate_count:{vrf}"),
            bgp.aggregates.len(),
        );

        for (pg_name, pg) in &bgp.peer_groups {
            let role = bgp_peer_role(bgp.local_as, pg.remote_as);
            inc(features, format!("bgp.peer_group:{vrf}:{pg_name}"));
            inc(
                features,
                format!("bgp.peer_group_role:{vrf}:{pg_name}:{role}"),
            );
            if let Some(pol) = &pg.import_policy {
                inc(
                    features,
                    format!("bgp.peer_group_import:{vrf}:{pg_name}:{pol}"),
                );
            }
            if let Some(pol) = &pg.export_policy {
                inc(
                    features,
                    format!("bgp.peer_group_export:{vrf}:{pg_name}:{pol}"),
                );
            }
            for pol in &pg.import_policy_chain {
                inc(
                    features,
                    format!("bgp.peer_group_import:{vrf}:{pg_name}:{pol}"),
                );
            }
            for pol in &pg.export_policy_chain {
                inc(
                    features,
                    format!("bgp.peer_group_export:{vrf}:{pg_name}:{pol}"),
                );
            }
            if pg.route_reflector_client {
                inc(
                    features,
                    format!("bgp.peer_group_rr_client:{vrf}:{pg_name}"),
                );
            }
            if pg.next_hop_self {
                inc(features, format!("bgp.peer_group_nhs:{vrf}:{pg_name}"));
            }
            if pg.default_originate {
                inc(
                    features,
                    format!("bgp.peer_group_default_originate:{vrf}:{pg_name}"),
                );
            }
        }

        extract_bgp_neighbor_features(bgp, features);
    }
}

fn extract_bgp_neighbor_features(
    bgp: &hier_config_ir::BgpProcess,
    features: &mut BTreeMap<String, usize>,
) {
    let vrf = &bgp.vrf;
    for nbr in bgp.neighbors.values() {
        let role = bgp_peer_role(bgp.local_as, nbr.remote_as);
        inc(features, format!("bgp.neighbor_role:{vrf}:{role}"));
        if nbr.route_reflector_client {
            inc(features, format!("bgp.neighbor_rr_client:{vrf}"));
        }
        if nbr.next_hop_self {
            inc(features, format!("bgp.neighbor_nhs:{vrf}"));
        }
        if nbr.default_originate {
            inc(features, format!("bgp.neighbor_default_originate:{vrf}"));
        }
        if let Some(pol) = &nbr.import_policy {
            inc(features, format!("bgp.neighbor_import:{vrf}:{pol}"));
        }
        if let Some(pol) = &nbr.export_policy {
            inc(features, format!("bgp.neighbor_export:{vrf}:{pol}"));
        }
        for pol in &nbr.import_policy_chain {
            inc(features, format!("bgp.neighbor_import:{vrf}:{pol}"));
        }
        for pol in &nbr.export_policy_chain {
            inc(features, format!("bgp.neighbor_export:{vrf}:{pol}"));
        }
    }
}

fn extract_static_and_igp_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for sr in &model.routing.static_routes {
        inc(features, format!("static_route.vrf:{}", sr.vrf));
        let kind = match sr.next_hop {
            StaticRouteNextHop::Ip { .. } => "ip",
            StaticRouteNextHop::Interface { .. } => "interface",
            StaticRouteNextHop::InterfaceAndIp { .. } => "interface_and_ip",
            StaticRouteNextHop::Discard => "discard",
            StaticRouteNextHop::NextVrf { .. } => "next_vrf",
        };
        inc(features, format!("static_route.kind:{}:{kind}", sr.vrf));
    }

    for isis in &model.routing.isis_processes {
        inc(features, format!("isis.process:{}", isis.vrf));
    }
    for eigrp in &model.routing.eigrp_processes {
        inc(features, format!("eigrp.process:{}", eigrp.vrf));
    }
    for rip in &model.routing.rip_processes {
        inc(features, format!("rip.process:{}", rip.vrf));
    }
}

fn extract_policy_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for (name, acl) in model.ipv4_acls_or_empty() {
        inc(features, format!("acl.ipv4:{name}"));
        inc(
            features,
            format!("acl.ipv4:{name}:lines={}", acl.lines.len()),
        );
    }
    for (name, acl) in model.ipv6_acls_or_empty() {
        inc(features, format!("acl.ipv6:{name}"));
        inc(
            features,
            format!("acl.ipv6:{name}:lines={}", acl.lines.len()),
        );
    }
    for (name, rp) in &model.policy.route_policies {
        inc(features, format!("route_policy:{name}"));
        inc(
            features,
            format!("route_policy:{name}:statements={}", rp.statements.len()),
        );
    }
    for (name, pl) in &model.policy.prefix_lists {
        inc(features, format!("prefix_list:{name}"));
        inc(
            features,
            format!("prefix_list:{name}:entries={}", pl.entries.len()),
        );
    }
}

fn extract_firewall_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    for zone_name in model.security_zones().into_iter().flat_map(BTreeMap::keys) {
        inc(features, format!("security_zone:{zone_name}"));
    }
    for rule in model.zone_policies() {
        inc(features, format!("zone_policy.rule:{}", rule.name));
        inc(features, "zone_policy.total_rules".to_string());
        let action = match rule.action {
            AclAction::Permit => "permit",
            AclAction::Deny => "deny",
        };
        inc(features, format!("zone_policy.action:{action}"));
    }
}

fn extract_nat_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    inc_by(
        features,
        "nat.rule_count".to_string(),
        model.nat_rules().len(),
    );
    for pool_name in model.nat_pools().into_iter().flat_map(BTreeMap::keys) {
        inc(features, format!("nat.pool:{pool_name}"));
    }
}

fn extract_l2_overlay_features(model: &NeutralConfig, features: &mut BTreeMap<String, usize>) {
    if let Some(stp) = model.stp() {
        inc(features, format!("stp.mode:{}", stp.mode.as_str()));
        let is_root_candidate = stp
            .bridge_priority
            .is_some_and(|p| p < DEFAULT_STP_PRIORITY)
            || stp
                .vlan_priorities
                .values()
                .any(|&p| p < DEFAULT_STP_PRIORITY);
        let role = if is_root_candidate {
            "root_candidate"
        } else {
            "standard"
        };
        inc(features, format!("stp.role:{role}"));
    }

    for vni in model.vxlan_vnis().into_iter().flat_map(BTreeMap::values) {
        if vni.is_l3 {
            inc(features, "vxlan.l3_vni".to_string());
            if let Some(vrf) = &vni.vrf {
                inc(features, format!("vxlan.l3_vrf:{vrf}"));
            }
        } else {
            inc(features, "vxlan.l2_vni".to_string());
        }
    }

    if let Some(mlag) = model.mlag() {
        inc(features, "mlag.enabled".to_string());
        inc_by(
            features,
            "mlag.member_lags".to_string(),
            mlag.member_lags.len(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use hier_config_ir::{
        AclLine, BgpNeighbor, BgpPeerGroup, BgpProcess, FhrpProtocol, FirstHopRedundancyGroup,
        IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, NeutralVrf, OspfArea, OspfNetwork,
        OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, SecurityZone,
        StaticRoute, StpConfig, StpMode, VxlanVniConfig, ZonePolicyRule,
    };

    fn add_branch_routing_and_policies(model: &mut NeutralConfig, site_idx: u8, asn: u32) {
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 255, site_idx, 1));
        ospf.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        ospf.networks.push(OspfNetwork {
            prefix: format!("10.{site_idx}.0.0/16")
                .parse::<Ipv4Prefix>()
                .expect("ospf net"),
            area: 0,
        });
        model.routing.ospf_processes.push(ospf);

        let mut bgp = BgpProcess::new(asn);
        bgp.router_id = Some(Ipv4Addr::new(10, 255, site_idx, 1));
        let mut pg = BgpPeerGroup::new("WAN-PEERS");
        pg.remote_as = Some(65000);
        pg.export_policy = Some("RM-WAN-OUT".to_string());
        bgp.peer_groups.insert("WAN-PEERS".to_string(), pg);
        let peer_ip = IpAddr::V4(Ipv4Addr::new(172, 16, site_idx, 2));
        let mut nbr = BgpNeighbor::new(peer_ip);
        nbr.remote_as = Some(65000);
        nbr.export_policy = Some("RM-WAN-OUT".to_string());
        bgp.neighbors.insert(peer_ip, nbr);
        model.routing.bgp_processes.push(bgp);

        model.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: "0.0.0.0/0".parse::<IpPrefix>().expect("default route"),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(172, 16, site_idx, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

        model.security_mut().ipv4_acls.insert(
            "WAN-IN".to_string(),
            IpAccessList {
                name: "WAN-IN".to_string(),
                lines: vec![AclLine {
                    name: None,
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: Some(
                        format!("10.{site_idx}.0.0/16")
                            .parse::<Ipv4Prefix>()
                            .expect("dst"),
                    ),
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
                }],
            },
        );

        model.policy_mut().route_policies.insert(
            "RM-WAN-OUT".to_string(),
            RoutePolicy {
                name: "RM-WAN-OUT".to_string(),
                statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
            },
        );
    }

    fn make_branch_router(site_idx: u8, asn: u32) -> NeutralDeviceConfig {
        let mut model = NeutralConfig::new();
        model.system.hostname = Some(format!("site{site_idx:02}-rtr1"));

        model.vrfs.insert(
            "CORP".to_string(),
            NeutralVrf {
                name: "CORP".to_string(),
                description: Some(format!("Site {site_idx} Corp")),
                route_distinguisher: Some(format!("{asn}:100")),
                ..NeutralVrf::default()
            },
        );

        let mut lo0 = NeutralInterface::new("Loopback0");
        lo0.l3_mut().ipv4_addresses.push(
            format!("10.255.{site_idx}.1/32")
                .parse::<Ipv4Prefix>()
                .expect("lo0 prefix"),
        );
        model.interfaces.insert("Loopback0".to_string(), lo0);

        let mut wan = NeutralInterface::new("GigabitEthernet0/0");
        wan.l2_mut().mode = Some(SwitchportMode::Routed);
        wan.l3_mut().ipv4_addresses.push(
            format!("172.16.{site_idx}.1/30")
                .parse::<Ipv4Prefix>()
                .expect("wan prefix"),
        );
        wan.security_mut().ingress_ipv4_acl = Some("WAN-IN".to_string());
        model
            .interfaces
            .insert("GigabitEthernet0/0".to_string(), wan);

        let mut svi = NeutralInterface::new("Vlan10");
        svi.l3_mut().vrf = Some("CORP".to_string());
        svi.l3_mut().ipv4_addresses.push(
            format!("10.{site_idx}.10.1/24")
                .parse::<Ipv4Prefix>()
                .expect("svi prefix"),
        );
        svi.protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Hsrp,
                group_id: 10,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, site_idx, 10, 254)),
                priority: 110,
                preempt: true,
                virtual_mac: None,
                auth: None,
            });
        model.interfaces.insert("Vlan10".to_string(), svi);

        add_branch_routing_and_policies(&mut model, site_idx, asn);

        model
            .security_mut()
            .security_zones
            .insert("trust".to_string(), SecurityZone::new("trust"));
        model
            .security_mut()
            .security_zones
            .insert("untrust".to_string(), SecurityZone::new("untrust"));
        model
            .security_mut()
            .zone_policies
            .push(Arc::new(ZonePolicyRule::new(
                "ALLOW-OUT",
                AclAction::Permit,
            )));

        model.switching_mut().stp =
            Some(StpConfig::new(StpMode::RapidPvst).with_bridge_priority(4096));
        model
            .overlays_mut()
            .vxlan_vnis
            .insert(10010, VxlanVniConfig::l3(10010, "CORP"));

        NeutralDeviceConfig::from_model(model)
    }

    #[test]
    fn isomorphic_devices_have_identical_structural_fingerprint() {
        let d1 = make_branch_router(1, 65101);
        let d2 = make_branch_router(2, 65102);

        let sig1 = extract_device_signature(&d1);
        let sig2 = extract_device_signature(&d2);

        assert_eq!(sig1.fingerprint, sig2.fingerprint);
        assert_eq!(sig1.fingerprint_hex, sig2.fingerprint_hex);
        assert_eq!(sig1.features, sig2.features);
        assert!((jaccard_similarity(&sig1.features, &sig2.features) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn jaccard_similarity_bounds_and_edge_cases() {
        let empty: BTreeMap<String, usize> = BTreeMap::new();
        assert!((jaccard_similarity(&empty, &empty) - 1.0).abs() < f64::EPSILON);

        let mut a = BTreeMap::new();
        a.insert("vrf:CORP".to_string(), 1);
        a.insert("acl.ipv4:WAN-IN".to_string(), 1);

        let mut b = BTreeMap::new();
        b.insert("vrf:CORP".to_string(), 1);
        b.insert("acl.ipv4:OTHER".to_string(), 1);

        // intersection = 1, union = 3 -> 1/3
        let sim = jaccard_similarity(&a, &b);
        assert!((sim - (1.0 / 3.0)).abs() < 1e-12);

        let mut disjoint = BTreeMap::new();
        disjoint.insert("vrf:DMZ".to_string(), 1);
        assert!(jaccard_similarity(&a, &disjoint).abs() < f64::EPSILON);
    }

    #[test]
    fn site_name_resolution_prefers_explicit_map_then_delimiter_then_fallback() {
        let q = SiteSymmetryQuestion::new()
            .with_site_mapping("legacy-box", "nyc-hq")
            .with_site_delimiter("-");

        assert_eq!(q.resolve_site_name("legacy-box"), "nyc-hq");
        assert_eq!(q.resolve_site_name("site01-rtr1"), "site01");
        assert_eq!(q.resolve_site_name("standalone"), "standalone");
    }

    #[test]
    fn empty_snapshot_returns_clean_empty_report() {
        let snap = NetworkSnapshot::new();
        let report = SiteSymmetryQuestion::new().execute(&snap);
        assert_eq!(report.total_devices, 0);
        assert_eq!(report.total_sites, 0);
        assert_eq!(report.cohorts.len(), 0);
        assert_eq!(report.snowflakes.len(), 0);
        assert!(report.compression_ratio.abs() < f64::EPSILON);
        assert_eq!(report.to_answer_table().len(), 0);
    }

    #[test]
    fn all_unique_sites_have_no_false_snowflakes() {
        let mut snap = NetworkSnapshot::new();
        for idx in 1..=3_u8 {
            let mut dev = make_branch_router(idx, 65100 + u32::from(idx));
            dev.neutral.vrfs.insert(
                format!("UNIQUE-{idx}"),
                NeutralVrf {
                    name: format!("UNIQUE-{idx}"),
                    ..NeutralVrf::default()
                },
            );
            snap = snap.with_device(format!("site{idx:02}-rtr1"), dev);
        }

        let report = SiteSymmetryQuestion::new().execute(&snap);
        assert_eq!(report.total_sites, 3);
        assert_eq!(report.cohorts.len(), 3);
        assert_eq!(report.snowflakes.len(), 0);
    }
}
