//! Canonical, vendor-neutral operational state fact bundle (`LLDP/CDP`,
//! interface operational status, ARP/ND, and MAC address tables) and snapshot
//! ingestion.
//!
//! External collectors or vendor-specific parsers translate their captures into
//! [`OperationalFactBundle`] JSON (`OperationalFactBundle::from_json`), which
//! [`NetworkSnapshot::apply_fact_bundle`] then resolves against snapshot devices
//! using canonical interface-name normalization.

use crate::layer1::canonicalize_interface_name;
use crate::layer2::parse_svi_vlan;
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

const fn default_true() -> bool {
    true
}

/// Canonical LLDP/CDP neighbor observation reported by a network device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LldpNeighborEntry {
    /// Local interface name on the reporting device.
    pub interface: String,
    /// Remote neighbor system hostname (short name or FQDN).
    pub neighbor_hostname: String,
    /// Remote neighbor interface/port identifier.
    pub neighbor_interface: String,
    /// Optional remote neighbor chassis identifier (e.g., MAC address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_chassis_id: Option<String>,
    /// Discovery protocol name (e.g., `"lldp"`, `"cdp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

/// Canonical operational and administrative status of a device interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InterfaceOperStatus {
    /// Interface name on the reporting device.
    pub interface: String,
    /// Live operational link state (`true` = up, `false` = down).
    pub oper_up: bool,
    /// Live administrative state (`true` = up, `false` = shutdown).
    #[serde(default = "default_true")]
    pub admin_up: bool,
    /// Optional negotiated link speed in Mbps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
}

/// Canonical ARP / IPv6 Neighbor Discovery table entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ArpEntry {
    /// Resolved IPv4 or IPv6 address.
    pub ip: IpAddr,
    /// MAC address string in any standard vendor format.
    pub mac: String,
    /// Outgoing routed or SVI interface where the neighbor was learned.
    pub interface: String,
    /// Optional VRF name (`None` denotes the default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

/// Canonical Layer 2 MAC address table (FDB) entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MacTableEntry {
    /// Learned MAC address string in any standard vendor format.
    pub mac: String,
    /// 802.1Q VLAN ID in which the MAC was learned.
    pub vlan: u16,
    /// Switchport or LAG interface on which the MAC was learned.
    pub interface: String,
}

/// Per-device collection of canonical operational facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFactBundle {
    /// Observed LLDP/CDP neighbors on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lldp_neighbors: Vec<LldpNeighborEntry>,
    /// Observed live interface operational and administrative status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface_status: Vec<InterfaceOperStatus>,
    /// Observed ARP / ND entries on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arp_table: Vec<ArpEntry>,
    /// Observed Layer 2 MAC address table entries on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mac_table: Vec<MacTableEntry>,
}

/// Correlated end-host attachment point derived from ARP + MAC tables.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EndpointLocation {
    /// Host IP address learned from ARP/ND.
    pub ip: IpAddr,
    /// Normalized lowercase colon-separated MAC address (`aa:bb:cc:dd:ee:ff`).
    pub mac: String,
    /// 802.1Q VLAN ID where the MAC was observed (when known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// Snapshot device name where the endpoint is attached.
    pub device: String,
    /// Canonical switchport or routed interface name on `device`.
    pub interface: String,
}

/// Vendor-neutral operational fact bundle applied to a [`NetworkSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalFactBundle {
    /// Per-device operational facts keyed by device hostname.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub devices: BTreeMap<String, DeviceFactBundle>,
    /// When `true` (default), interfaces with `oper_up == false` or
    /// `admin_up == false` override `NeutralInterface.enabled = false`.
    #[serde(default = "default_true")]
    pub apply_oper_status: bool,
}

impl Default for OperationalFactBundle {
    fn default() -> Self {
        Self::new()
    }
}

impl OperationalFactBundle {
    /// Creates an empty [`OperationalFactBundle`] with `apply_oper_status = true`.
    pub const fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            apply_oper_status: true,
        }
    }

    /// Sets whether live `oper_up == false` / `admin_up == false` status
    /// overrides `NeutralInterface.enabled = false` in the snapshot.
    #[must_use]
    pub const fn with_apply_oper_status(mut self, apply: bool) -> Self {
        self.apply_oper_status = apply;
        self
    }

    /// Attaches a [`DeviceFactBundle`] for `device`.
    #[must_use]
    pub fn with_device(mut self, device: impl Into<String>, facts: DeviceFactBundle) -> Self {
        self.devices.insert(device.into(), facts);
        self
    }

    /// Returns mutable access to the [`DeviceFactBundle`] for `device`, creating
    /// an empty entry if not yet present.
    pub fn device_mut(&mut self, device: impl Into<String>) -> &mut DeviceFactBundle {
        self.devices.entry(device.into()).or_default()
    }

    /// Parses a canonical [`OperationalFactBundle`] from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if `json` is malformed or does not match
    /// the [`OperationalFactBundle`] schema.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serializes this [`OperationalFactBundle`] to compact canonical JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serializes this [`OperationalFactBundle`] to pretty-printed canonical JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Summary report returned by [`NetworkSnapshot::apply_fact_bundle`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactBundleReport {
    /// Number of unique undirected Layer 1 links synthesized from LLDP/CDP neighbors.
    pub lldp_links_added: usize,
    /// Number of LLDP/CDP entries skipped because a device or interface could not be resolved.
    pub lldp_entries_unresolved: usize,
    /// Number of interfaces disabled via `oper_up == false` or `admin_up == false` overrides.
    pub interfaces_marked_down: usize,
    /// Number of interface status entries skipped because the device or interface was not found.
    pub interface_status_unresolved: usize,
    /// Correlated `(ip, mac, vlan, device, interface)` endpoint locations from ARP + MAC tables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_locations: Vec<EndpointLocation>,
}

/// Normalizes a MAC address string (`aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`,
/// `aabb.ccdd.eeff`, etc.) into lowercase colon-separated `xx:xx:xx:xx:xx:xx`
/// form. Non-standard strings fall back to trimmed lowercase.
#[must_use]
pub fn canonicalize_mac_address(mac: &str) -> String {
    let trimmed = mac.trim();
    let hex: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' ' | '\t'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!(
            "{}:{}:{}:{}:{}:{}",
            &hex[0..2],
            &hex[2..4],
            &hex[4..6],
            &hex[6..8],
            &hex[8..10],
            &hex[10..12]
        )
    } else {
        trimmed.to_ascii_lowercase()
    }
}

#[derive(Debug, Clone)]
struct ResolvedMacEntry {
    device: String,
    interface: String,
    vlan: u16,
    is_uplink: bool,
}

/// Applies `bundle` to `snapshot`:
/// 1. Optionally marks interfaces with `oper_up == false` / `admin_up == false`
///    as `enabled = false` when `bundle.apply_oper_status` is `true`.
/// 2. Resolves LLDP/CDP neighbor entries into bidirectional [`Layer1Topology`]
///    edges using case-insensitive short-hostname and canonical interface matching.
/// 3. Correlates ARP + MAC tables into [`EndpointLocation`] records.
pub(crate) fn apply_fact_bundle_to_snapshot(
    snapshot: &mut NetworkSnapshot,
    bundle: &OperationalFactBundle,
) -> FactBundleReport {
    let mut report = FactBundleReport::default();

    if bundle.apply_oper_status {
        apply_oper_status_overrides(snapshot, bundle, &mut report);
    }
    apply_lldp_neighbors(snapshot, bundle, &mut report);
    correlate_arp_and_mac(snapshot, bundle, &mut report);

    report
}

fn apply_oper_status_overrides(
    snapshot: &mut NetworkSnapshot,
    bundle: &OperationalFactBundle,
    report: &mut FactBundleReport,
) {
    let mut down_targets: Vec<(String, String)> = Vec::new();
    for (raw_dev, facts) in &bundle.devices {
        let Some(dev_name) = snapshot.resolve_device_name(raw_dev).map(str::to_string) else {
            report.interface_status_unresolved += facts.interface_status.len();
            continue;
        };
        for status in &facts.interface_status {
            let Some(iface_name) = snapshot
                .resolve_interface_name(&dev_name, &status.interface)
                .map(str::to_string)
            else {
                report.interface_status_unresolved += 1;
                continue;
            };
            if !status.oper_up || !status.admin_up {
                down_targets.push((dev_name.clone(), iface_name));
            }
        }
    }

    if down_targets.is_empty() {
        return;
    }

    let devices = snapshot.devices_mut();
    for (dev_name, iface_name) in down_targets {
        if let Some(iface) = devices
            .get_mut(&dev_name)
            .and_then(|dev| dev.neutral.interfaces.get_mut(&iface_name))
            && iface.is_enabled()
        {
            iface.enabled = Some(false);
            report.interfaces_marked_down += 1;
        }
    }
}

fn apply_lldp_neighbors(
    snapshot: &mut NetworkSnapshot,
    bundle: &OperationalFactBundle,
    report: &mut FactBundleReport,
) {
    let mut resolved_pairs: BTreeSet<(NodeInterface, NodeInterface)> = BTreeSet::new();

    for (raw_dev, facts) in &bundle.devices {
        let Some(local_dev) = snapshot.resolve_device_name(raw_dev).map(str::to_string) else {
            report.lldp_entries_unresolved += facts.lldp_neighbors.len();
            continue;
        };
        for nbr in &facts.lldp_neighbors {
            let Some(local_iface) = snapshot
                .resolve_interface_name(&local_dev, &nbr.interface)
                .map(str::to_string)
            else {
                report.lldp_entries_unresolved += 1;
                continue;
            };
            let Some(remote_dev) = snapshot
                .resolve_device_name(&nbr.neighbor_hostname)
                .map(str::to_string)
            else {
                report.lldp_entries_unresolved += 1;
                continue;
            };
            let Some(remote_iface) = snapshot
                .resolve_interface_name(&remote_dev, &nbr.neighbor_interface)
                .map(str::to_string)
            else {
                report.lldp_entries_unresolved += 1;
                continue;
            };

            let ep1 = NodeInterface::new(local_dev.clone(), local_iface);
            let ep2 = NodeInterface::new(remote_dev, remote_iface);
            if ep1 == ep2 {
                report.lldp_entries_unresolved += 1;
                continue;
            }
            let pair = if ep1 <= ep2 { (ep1, ep2) } else { (ep2, ep1) };
            resolved_pairs.insert(pair);
        }
    }

    if resolved_pairs.is_empty() {
        return;
    }

    let mut l1 = snapshot.raw_layer1().cloned().unwrap_or_default();
    for (ep1, ep2) in &resolved_pairs {
        l1.add_bidirectional_edge(ep1.clone(), ep2.clone());
    }
    snapshot.set_layer1(l1);
    report.lldp_links_added = resolved_pairs.len();
}

fn build_uplink_set(snapshot: &NetworkSnapshot) -> BTreeSet<(String, String)> {
    let mut uplinks = BTreeSet::new();
    let Some(l1) = snapshot.raw_layer1() else {
        return uplinks;
    };
    for edge in l1.edges() {
        let ep1_is_dev = snapshot.device(&edge.node1.node).is_some();
        let ep2_is_dev = snapshot.device(&edge.node2.node).is_some();
        if ep1_is_dev && ep2_is_dev {
            uplinks.insert((
                edge.node1.node.clone(),
                canonicalize_interface_name(&edge.node1.interface),
            ));
            uplinks.insert((
                edge.node2.node.clone(),
                canonicalize_interface_name(&edge.node2.interface),
            ));
        }
    }
    uplinks
}

fn index_mac_table(
    snapshot: &NetworkSnapshot,
    bundle: &OperationalFactBundle,
) -> BTreeMap<String, Vec<ResolvedMacEntry>> {
    let uplinks = build_uplink_set(snapshot);
    let mut by_mac: BTreeMap<String, Vec<ResolvedMacEntry>> = BTreeMap::new();

    for (raw_dev, facts) in &bundle.devices {
        let dev_name = snapshot
            .resolve_device_name(raw_dev)
            .map_or_else(|| raw_dev.clone(), str::to_string);
        for entry in &facts.mac_table {
            let iface_name = snapshot
                .resolve_interface_name(&dev_name, &entry.interface)
                .map_or_else(|| entry.interface.clone(), str::to_string);
            let is_uplink =
                uplinks.contains(&(dev_name.clone(), canonicalize_interface_name(&iface_name)));
            let mac = canonicalize_mac_address(&entry.mac);
            by_mac.entry(mac).or_default().push(ResolvedMacEntry {
                device: dev_name.clone(),
                interface: iface_name,
                vlan: entry.vlan,
                is_uplink,
            });
        }
    }

    by_mac
}

fn select_mac_candidates(
    entries: &[ResolvedMacEntry],
    arp_vlan: Option<u16>,
) -> Vec<&ResolvedMacEntry> {
    let vlan_filtered: Vec<&ResolvedMacEntry> = match arp_vlan {
        Some(v) => {
            let matching: Vec<&ResolvedMacEntry> = entries.iter().filter(|e| e.vlan == v).collect();
            if matching.is_empty() {
                entries.iter().collect()
            } else {
                matching
            }
        }
        None => entries.iter().collect(),
    };

    let edge_ports: Vec<&ResolvedMacEntry> = vlan_filtered
        .iter()
        .copied()
        .filter(|e| !e.is_uplink)
        .collect();
    if edge_ports.is_empty() {
        vlan_filtered
    } else {
        edge_ports
    }
}

fn correlate_arp_and_mac(
    snapshot: &mut NetworkSnapshot,
    bundle: &OperationalFactBundle,
    report: &mut FactBundleReport,
) {
    let mac_index = index_mac_table(snapshot, bundle);
    let mut locations: BTreeSet<EndpointLocation> = BTreeSet::new();

    for (raw_dev, facts) in &bundle.devices {
        let arp_dev = snapshot
            .resolve_device_name(raw_dev)
            .map_or_else(|| raw_dev.clone(), str::to_string);
        for arp in &facts.arp_table {
            let mac = canonicalize_mac_address(&arp.mac);
            let arp_vlan = parse_svi_vlan(&arp.interface);

            if let Some(entries) = mac_index.get(&mac) {
                for candidate in select_mac_candidates(entries, arp_vlan) {
                    locations.insert(EndpointLocation {
                        ip: arp.ip,
                        mac: mac.clone(),
                        vlan: Some(candidate.vlan),
                        device: candidate.device.clone(),
                        interface: candidate.interface.clone(),
                    });
                }
            } else {
                let arp_iface = snapshot
                    .resolve_interface_name(&arp_dev, &arp.interface)
                    .map_or_else(|| arp.interface.clone(), str::to_string);
                locations.insert(EndpointLocation {
                    ip: arp.ip,
                    mac,
                    vlan: arp_vlan,
                    device: arp_dev.clone(),
                    interface: arp_iface,
                });
            }
        }
    }

    if locations.is_empty() {
        return;
    }

    let resolved: Vec<EndpointLocation> = locations.into_iter().collect();
    snapshot.merge_endpoint_locations(&resolved);
    report.endpoint_locations = resolved;
}
