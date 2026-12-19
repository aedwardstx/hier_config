//! Immutable multi-device network snapshot and host endpoint definitions.

use crate::acl_intern::{AclMemoryStats, FleetPolicyStats, FleetPolicyStore, SnapshotAclCache};
use crate::advanced::{
    IpOwners, MlagPeerPair, TunnelEdge, VxlanEdge, failed_ipsec_tunnel_interfaces,
    synthesize_mlag_pairs, synthesize_tunnel_edges, synthesize_vxlan_edges,
};
use crate::fact_bundle::{
    EndpointLocation, FactBundleReport, OperationalFactBundle, apply_fact_bundle_to_snapshot,
};
use crate::layer1::{Layer1Topology, canonical_interfaces_match, canonicalize_interface_name};
use crate::layer2::{
    EffectiveSwitchportSettings, Layer2Topology, effective_switchport_settings,
    is_svi_operationally_up, parse_svi_vlan,
};
use crate::layer3::Layer3Topology;
use crate::nfv_sdwan::{SdWanOverlayEdge, synthesize_sdwan_overlay_edges};
use crate::stp::StpTopology;
use hier_config_core::Platform;
use hier_config_ir::schema::VtpMode;
use hier_config_ir::{
    AclStore, BgpOrigin, CanonicalIpv4Acl, CanonicalIpv6Acl, DEFAULT_VRF, IpAccessList, IpPrefix,
    IpProtocol, Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, PortRange,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const fn default_true() -> bool {
    true
}

fn default_host_interface() -> String {
    "eth0".to_string()
}

/// Canonical `(node, interface)` pair identifying a single endpoint in a
/// network snapshot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeInterface {
    /// Device or host name in [`NetworkSnapshot`].
    pub node: String,
    /// Canonical interface name on `node`.
    pub interface: String,
}

impl NodeInterface {
    /// Creates a new [`NodeInterface`] endpoint identifier.
    pub fn new(node: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            interface: interface.into(),
        }
    }
}

impl fmt::Display for NodeInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]", self.node, self.interface)
    }
}

/// End-host endpoint attached to the network snapshot (analogous to Batfish
/// `hosts/*.json` definitions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEndpoint {
    /// Unique host name in [`NetworkSnapshot`].
    pub name: String,
    /// Host network interface name (defaults to `eth0`).
    #[serde(default = "default_host_interface")]
    pub interface: String,
    /// Configured IPv4 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<Ipv4Prefix>,
    /// Configured IPv6 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<Ipv6Prefix>,
    /// Optional default IPv4 gateway address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ipv4: Option<Ipv4Addr>,
    /// Optional default IPv6 gateway address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ipv6: Option<Ipv6Addr>,
    /// Optional VRF membership (`None` denotes [`DEFAULT_VRF`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Administrative status (`true` = up, `false` = down).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional host-local inbound IPv4 firewall/iptables ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv4_acl: Option<IpAccessList>,
    /// Optional host-local outbound IPv4 firewall/iptables ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv4_acl: Option<IpAccessList>,
    /// Optional host-local inbound IPv6 firewall/iptables ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv6_acl: Option<Ipv6AccessList>,
    /// Optional host-local outbound IPv6 firewall/iptables ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv6_acl: Option<Ipv6AccessList>,
}

impl HostEndpoint {
    /// Creates an enabled [`HostEndpoint`] with the given name and interface.
    pub fn new(name: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            interface: interface.into(),
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            gateway_ipv4: None,
            gateway_ipv6: None,
            vrf: None,
            enabled: true,
            ingress_ipv4_acl: None,
            egress_ipv4_acl: None,
            ingress_ipv6_acl: None,
            egress_ipv6_acl: None,
        }
    }

    /// Appends an IPv4 address/prefix to this host interface.
    #[must_use]
    pub fn with_ipv4(mut self, prefix: Ipv4Prefix) -> Self {
        self.ipv4_addresses.push(prefix);
        self
    }

    /// Appends an IPv6 address/prefix to this host interface.
    #[must_use]
    pub fn with_ipv6(mut self, prefix: Ipv6Prefix) -> Self {
        self.ipv6_addresses.push(prefix);
        self
    }

    /// Sets the default IPv4 gateway for this host.
    #[must_use]
    pub const fn with_gateway_ipv4(mut self, gateway: Ipv4Addr) -> Self {
        self.gateway_ipv4 = Some(gateway);
        self
    }

    /// Sets the default IPv6 gateway for this host.
    #[must_use]
    pub const fn with_gateway_ipv6(mut self, gateway: Ipv6Addr) -> Self {
        self.gateway_ipv6 = Some(gateway);
        self
    }

    /// Sets the VRF for this host endpoint.
    #[must_use]
    pub fn with_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.vrf = Some(vrf.into());
        self
    }

    /// Sets the administrative enabled status of this host endpoint.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns the effective VRF name (falling back to [`DEFAULT_VRF`]).
    pub fn effective_vrf(&self) -> &str {
        self.vrf.as_deref().unwrap_or(DEFAULT_VRF)
    }

    /// Returns the [`NodeInterface`] identifying this host's interface.
    pub fn node_interface(&self) -> NodeInterface {
        NodeInterface::new(self.name.clone(), self.interface.clone())
    }
}

/// Complete synthesized L1, L2, and L3 topologies for a [`NetworkSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedTopology {
    /// Active Layer 1 topology when explicit L1 wiring was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer1: Option<Layer1Topology>,
    /// Derived Layer 2 switching, LAG, VLAN, and SVI broadcast-domain topology.
    pub layer2: Layer2Topology,
    /// Derived Layer 3 IPv4/IPv6 adjacency topology.
    pub layer3: Layer3Topology,
    /// Synthesized VXLAN L2/L3 VNI overlay edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vxlan_edges: Vec<VxlanEdge>,
    /// Synthesized GRE / `IPsec` tunnel overlay edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnel_edges: Vec<TunnelEdge>,
    /// Synthesized MLAG / vPC peer-link domain pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mlag_pairs: Vec<MlagPeerPair>,
    /// Synthesized IP ownership table including elected VRRP/HSRP virtual IP owners.
    #[serde(default)]
    pub ip_owners: IpOwners,
    /// Synthesized SD-WAN overlay tunnel edges across matching transport colors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sdwan_overlay_edges: Vec<SdWanOverlayEdge>,
    /// Converged per-VLAN Spanning Tree Protocol topology (shared with [`Layer2Topology`]).
    #[serde(default, skip_serializing_if = "is_stp_arc_empty")]
    pub stp: Arc<StpTopology>,
    /// `IPsec`-backed tunnel interfaces marked operationally down because their
    /// `IPsec` session failed to establish.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub down_ipsec_tunnels: BTreeSet<NodeInterface>,
}

/// Kind of operational dependency between two interfaces on the same device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceDependencyType {
    /// Child interface (e.g. `Port-Channel1.1`) is bound to its parent (`Port-Channel1`).
    Bind,
    /// Aggregate interface (e.g. `Port-Channel1`) aggregates member interface(s).
    Aggregate,
}

/// Directed parent-child or aggregate-member dependency between two interfaces
/// on the same device, recorded even when the parent interface is omitted from
/// the configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InterfaceDependency {
    /// Dependent interface name (e.g. `Port-Channel1.1` for `Bind`, `Port-Channel1` for `Aggregate`).
    pub dependent: String,
    /// Target interface name that `dependent` relies on (e.g. `Port-Channel1` for `Bind`, `Ethernet1` for `Aggregate`).
    pub target: String,
    /// Relationship type (`Bind` or `Aggregate`).
    pub kind: InterfaceDependencyType,
    /// `true` when the parent interface was inferred because it is omitted from `model.interfaces`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inferred_parent: bool,
}

fn is_stp_arc_empty(stp: &Arc<StpTopology>) -> bool {
    stp.is_empty()
}

/// External BGP route announcement injected into a snapshot (Batfish
/// `external_bgp_announcements.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBgpAnnouncement {
    /// Target device receiving this external BGP advertisement.
    pub dst_node: String,
    /// Target VRF on `dst_node` (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_string")]
    pub dst_vrf: String,
    /// Advertised destination prefix.
    pub network: IpPrefix,
    /// Advertised BGP next-hop IP address.
    pub next_hop_ip: IpAddr,
    /// Optional source peer IP address matching a configured BGP neighbor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<IpAddr>,
    /// Whether this announcement represents an eBGP (`true`) or iBGP (`false`) update.
    #[serde(default = "default_true")]
    pub is_ebgp: bool,
    /// BGP local preference (`0` means use standard default `100`).
    #[serde(default)]
    pub local_preference: u32,
    /// BGP Multi-Exit Discriminator (MED).
    #[serde(default)]
    pub med: u32,
    /// BGP AS path (flattened sequence of ASNs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path: Vec<u32>,
    /// BGP ORIGIN attribute.
    #[serde(default = "default_bgp_origin")]
    pub origin: BgpOrigin,
    /// Attached BGP standard community strings (e.g. `"4:1"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub communities: BTreeSet<String>,
    /// Originator router ID (defaults to `0.0.0.0`).
    #[serde(default = "default_originator_ip")]
    pub originator_ip: Ipv4Addr,
    /// Optional administrative route tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u32>,
}

const fn default_bgp_origin() -> BgpOrigin {
    BgpOrigin::Igp
}

fn default_vrf_string() -> String {
    DEFAULT_VRF.to_string()
}

const fn default_originator_ip() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

/// File-system origin metadata for a device loaded via `load_files_parallel`,
/// enabling cold hydration of dormant structures when `retain_residual=false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSource {
    /// Platform used to parse and lower the backing configuration file.
    pub platform: Platform,
    /// Backing configuration file path registered by the caller.
    pub file_path: String,
}

impl DeviceSource {
    /// Creates a new [`DeviceSource`] record.
    pub fn new(platform: Platform, file_path: impl Into<String>) -> Self {
        Self {
            platform,
            file_path: file_path.into(),
        }
    }
}

/// Parse-status record for an auxiliary or public-cloud snapshot file (e.g.
/// AWS, Azure, or GCP JSON) loaded into a [`NetworkSnapshot`], complementing
/// per-device configuration parse status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileParseStatus {
    /// Logical or filesystem path of the parsed snapshot file.
    pub file_name: String,
    /// Parse outcome (`"PASSED"` or `"FAILED"`).
    pub status: String,
    /// Detected file format (e.g. `"AWS"`, `"AZURE"`, `"GCP"`).
    pub file_format: String,
    /// Sorted node names (devices and hosts) created or populated from this file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    /// Optional parse error message when `status` is `"FAILED"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl SnapshotFileParseStatus {
    /// Creates a `"PASSED"` [`SnapshotFileParseStatus`] record for `file_name`.
    pub fn passed(
        file_name: impl Into<String>,
        file_format: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        Self {
            file_name: file_name.into(),
            status: "PASSED".to_string(),
            file_format: file_format.into(),
            nodes,
            error_message: None,
        }
    }

    /// Creates a `"FAILED"` [`SnapshotFileParseStatus`] record for `file_name`.
    pub fn failed(
        file_name: impl Into<String>,
        file_format: impl Into<String>,
        error_message: impl Into<String>,
    ) -> Self {
        Self {
            file_name: file_name.into(),
            status: "FAILED".to_string(),
            file_format: file_format.into(),
            nodes: Vec::new(),
            error_message: Some(error_message.into()),
        }
    }
}

/// Per-device IR modeling coverage metrics derived from a [`NeutralDeviceConfig`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceModelingCoverage {
    /// Canonical device hostname in [`NetworkSnapshot`].
    pub device: String,
    /// Platform name (e.g. `"CISCO_IOS"`, `"ARISTA_EOS"`, or `"GENERIC"`).
    pub platform: String,
    /// Total non-empty, non-comment configuration lines (raw source or estimated).
    pub total_lines: usize,
    /// Count of non-empty, non-comment unmodeled residual lines.
    pub residual_lines: usize,
    /// Count of modeled configuration lines (`<= total_lines`).
    pub modeled_lines: usize,
    /// Modeling coverage percentage in `0.0..=100.0` (`100.0` when `residual_lines == 0`).
    pub coverage_pct: f64,
    /// Top normalized 2-token unmodeled command prefixes ranked by descending frequency.
    pub top_residual_prefixes: Vec<(String, usize)>,
}

/// Fleet-wide IR modeling coverage summary returned by [`NetworkSnapshot::modeling_coverage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelingCoverageSummary {
    /// Total number of devices evaluated in the snapshot.
    pub device_count: usize,
    /// Aggregate total lines across all devices.
    pub total_lines: usize,
    /// Aggregate residual lines across all devices.
    pub residual_lines: usize,
    /// Aggregate modeled lines across all devices.
    pub modeled_lines: usize,
    /// Fleet-wide modeling coverage percentage in `0.0..=100.0` (`100.0` when `residual_lines == 0`).
    pub fleet_coverage_pct: f64,
    /// Per-device modeling coverage breakdown in deterministic hostname order.
    pub devices: Vec<DeviceModelingCoverage>,
    /// Top normalized 2-token unmodeled command prefixes across the fleet ranked by frequency.
    pub top_residual_prefixes: Vec<(String, usize)>,
}

/// Resolved Internet Service Database (ISDB) / `SaaS` service endpoint tuple
/// supplied offline to a [`NetworkSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IsdbServiceEndpoint {
    /// Resolved destination IPv4 or IPv6 CIDR prefix.
    pub prefix: IpPrefix,
    /// Matched IP protocol (defaults to [`IpProtocol::Any`]).
    #[serde(default)]
    pub protocol: IpProtocol,
    /// Optional matched destination L4 port range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<PortRange>,
}

impl IsdbServiceEndpoint {
    /// Creates a new [`IsdbServiceEndpoint`].
    pub const fn new(prefix: IpPrefix, protocol: IpProtocol, dst_port: Option<PortRange>) -> Self {
        Self {
            prefix,
            protocol,
            dst_port,
        }
    }
}

/// Deterministic, offline point-in-time runtime resolution table attached to a
/// [`NetworkSnapshot`] for FQDN / wildcard-FQDN address objects and Internet
/// Service Database (ISDB) firewall selectors.
///
/// Keys are canonicalized to lowercase ASCII on insertion and lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeResolutions {
    /// Lowercase FQDN / wildcard-FQDN hostname -> resolved IPv4/IPv6 prefixes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fqdn_resolutions: BTreeMap<String, Vec<IpPrefix>>,
    /// Lowercase ISDB service name -> resolved `(prefix, protocol, dst_port)` endpoints.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub isdb_resolutions: BTreeMap<String, Vec<IsdbServiceEndpoint>>,
}

impl RuntimeResolutions {
    /// Creates an empty [`RuntimeResolutions`] table.
    pub const fn new() -> Self {
        Self {
            fqdn_resolutions: BTreeMap::new(),
            isdb_resolutions: BTreeMap::new(),
        }
    }

    /// Returns `true` if no FQDN or ISDB resolutions are registered.
    pub fn is_empty(&self) -> bool {
        self.fqdn_resolutions.is_empty() && self.isdb_resolutions.is_empty()
    }

    /// Registers resolved IP prefixes for `fqdn` (case-insensitive).
    pub fn insert_fqdn(&mut self, fqdn: impl Into<String>, prefixes: Vec<IpPrefix>) {
        let key = fqdn.into().trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.fqdn_resolutions.insert(key, prefixes);
        }
    }

    /// Registers resolved ISDB endpoints for `service` (case-insensitive).
    pub fn insert_isdb(&mut self, service: impl Into<String>, endpoints: Vec<IsdbServiceEndpoint>) {
        let key = service.into().trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.isdb_resolutions.insert(key, endpoints);
        }
    }

    /// Looks up resolved IP prefixes for `fqdn` (case-insensitive).
    pub fn resolve_fqdn(&self, fqdn: &str) -> Option<&[IpPrefix]> {
        let key = fqdn.trim().to_ascii_lowercase();
        self.fqdn_resolutions.get(&key).map(Vec::as_slice)
    }

    /// Looks up resolved ISDB endpoints for `service` (case-insensitive).
    pub fn resolve_isdb(&self, service: &str) -> Option<&[IsdbServiceEndpoint]> {
        let key = service.trim().to_ascii_lowercase();
        self.isdb_resolutions.get(&key).map(Vec::as_slice)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NetworkSnapshotData {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    devices: BTreeMap<String, NeutralDeviceConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    hosts: BTreeMap<String, HostEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layer1: Option<Layer1Topology>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    external_bgp_announcements: Vec<ExternalBgpAnnouncement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    endpoint_locations: Vec<EndpointLocation>,
    #[serde(default, skip_serializing_if = "RuntimeResolutions::is_empty")]
    resolutions: RuntimeResolutions,
    #[serde(skip)]
    acl_cache: SnapshotAclCache,
    #[serde(skip)]
    policy_cache: FleetPolicyStore,
    #[serde(skip)]
    device_sources: BTreeMap<String, DeviceSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    file_parse_statuses: Vec<SnapshotFileParseStatus>,
}

impl PartialEq for NetworkSnapshotData {
    fn eq(&self, other: &Self) -> bool {
        self.devices == other.devices
            && self.hosts == other.hosts
            && self.layer1 == other.layer1
            && self.external_bgp_announcements == other.external_bgp_announcements
            && self.endpoint_locations == other.endpoint_locations
            && self.resolutions == other.resolutions
    }
}

impl Eq for NetworkSnapshotData {}

impl NetworkSnapshotData {
    fn is_empty(&self) -> bool {
        self.devices.is_empty()
            && self.hosts.is_empty()
            && self.layer1.is_none()
            && self.external_bgp_announcements.is_empty()
            && self.endpoint_locations.is_empty()
            && self.resolutions.is_empty()
            && self.file_parse_statuses.is_empty()
    }
}

static EMPTY_DEVICES: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
static EMPTY_HOSTS: BTreeMap<String, HostEndpoint> = BTreeMap::new();
static EMPTY_ACL_STORE: AclStore = AclStore::new();
static EMPTY_DEVICE_SOURCES: BTreeMap<String, DeviceSource> = BTreeMap::new();
static EMPTY_RESOLUTIONS: RuntimeResolutions = RuntimeResolutions::new();

/// Immutable collection of named device configurations, end-hosts, and
/// optional explicit Layer 1 physical wiring.
///
/// Internally reference-counted via [`Arc`] with copy-on-write mutation so
/// cloning a [`NetworkSnapshot`] into [`SynthesizedTopology`] or `Dataplane`
/// is an `O(1)` zero-copy operation.
#[derive(Debug, Default)]
pub struct NetworkSnapshot {
    inner: Option<Arc<NetworkSnapshotData>>,
}

impl Clone for NetworkSnapshot {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.as_ref().map(Arc::clone),
        }
    }
}

impl PartialEq for NetworkSnapshot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.inner, &other.inner) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
            (Some(data), None) | (None, Some(data)) => data.is_empty(),
        }
    }
}

impl Eq for NetworkSnapshot {}

impl Serialize for NetworkSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.inner {
            Some(data) => data.serialize(serializer),
            None => NetworkSnapshotData::default().serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for NetworkSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let data = NetworkSnapshotData::deserialize(deserializer)?;
        if data.is_empty() {
            Ok(Self::new())
        } else {
            Ok(Self {
                inner: Some(Arc::new(data)),
            })
        }
    }
}

impl NetworkSnapshot {
    /// Creates an empty [`NetworkSnapshot`].
    pub const fn new() -> Self {
        Self { inner: None }
    }

    fn data_mut(&mut self) -> &mut NetworkSnapshotData {
        let arc = self
            .inner
            .get_or_insert_with(|| Arc::new(NetworkSnapshotData::default()));
        Arc::make_mut(arc)
    }

    /// Inserts a named [`NeutralDeviceConfig`] into this snapshot.
    #[must_use]
    pub fn with_device(mut self, name: impl Into<String>, mut config: NeutralDeviceConfig) -> Self {
        let name = name.into();
        let data = self.data_mut();
        data.policy_cache.intern_device_in_place(&name, &mut config);
        data.devices.insert(name, config);
        self
    }

    /// Returns the point-in-time FQDN and ISDB [`RuntimeResolutions`] attached to this snapshot.
    pub fn resolutions(&self) -> &RuntimeResolutions {
        self.inner
            .as_deref()
            .map_or(&EMPTY_RESOLUTIONS, |data| &data.resolutions)
    }

    /// Registers resolved IP prefixes for a single FQDN / wildcard-FQDN hostname.
    #[must_use]
    pub fn with_fqdn_resolution(
        mut self,
        fqdn: impl Into<String>,
        prefixes: Vec<IpPrefix>,
    ) -> Self {
        self.data_mut().resolutions.insert_fqdn(fqdn, prefixes);
        self
    }

    /// Registers a batch of FQDN / wildcard-FQDN -> IP prefix resolutions.
    #[must_use]
    pub fn with_fqdn_resolutions(
        mut self,
        entries: impl IntoIterator<Item = (String, Vec<IpPrefix>)>,
    ) -> Self {
        let res = &mut self.data_mut().resolutions;
        for (fqdn, prefixes) in entries {
            res.insert_fqdn(fqdn, prefixes);
        }
        self
    }

    /// Registers resolved endpoints for a single ISDB service name.
    #[must_use]
    pub fn with_isdb_resolution(
        mut self,
        service: impl Into<String>,
        endpoints: Vec<IsdbServiceEndpoint>,
    ) -> Self {
        self.data_mut().resolutions.insert_isdb(service, endpoints);
        self
    }

    /// Registers a batch of ISDB service -> endpoint resolutions.
    #[must_use]
    pub fn with_isdb_resolutions(
        mut self,
        entries: impl IntoIterator<Item = (String, Vec<IsdbServiceEndpoint>)>,
    ) -> Self {
        let res = &mut self.data_mut().resolutions;
        for (service, endpoints) in entries {
            res.insert_isdb(service, endpoints);
        }
        self
    }

    /// Inserts a batch of named [`NeutralDeviceConfig`] devices into this snapshot
    /// in a single copy-on-write mutation, deduplicating identical policy objects in-place.
    pub fn insert_devices(
        &mut self,
        devices: impl IntoIterator<Item = (String, NeutralDeviceConfig)>,
    ) {
        let mut iter = devices.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let data = self.data_mut();
        for (name, mut config) in iter {
            data.policy_cache.intern_device_in_place(&name, &mut config);
            data.devices.insert(name, config);
        }
    }

    /// Registers a backing [`DeviceSource`] file path for `device_name` so dormant
    /// structures can be cold-hydrated when `retain_residual = false`.
    pub fn set_device_source(&mut self, device_name: impl Into<String>, source: DeviceSource) {
        self.data_mut()
            .device_sources
            .insert(device_name.into(), source);
    }

    /// Looks up the registered [`DeviceSource`] for `device_name`, if any.
    pub fn device_source(&self, device_name: &str) -> Option<&DeviceSource> {
        self.inner
            .as_deref()
            .and_then(|d| d.device_sources.get(device_name))
    }

    /// Returns all registered [`DeviceSource`] entries keyed by device name.
    pub fn device_sources(&self) -> &BTreeMap<String, DeviceSource> {
        self.inner
            .as_deref()
            .map_or(&EMPTY_DEVICE_SOURCES, |d| &d.device_sources)
    }

    /// Records a [`SnapshotFileParseStatus`] entry for an auxiliary or cloud
    /// snapshot file (such as an AWS, Azure, or GCP JSON file).
    pub fn record_file_parse_status(&mut self, entry: SnapshotFileParseStatus) {
        self.data_mut().file_parse_statuses.push(entry);
    }

    /// Returns all recorded [`SnapshotFileParseStatus`] entries in load order.
    pub fn file_parse_statuses(&self) -> &[SnapshotFileParseStatus] {
        self.inner
            .as_deref()
            .map_or(&[], |d| d.file_parse_statuses.as_slice())
    }

    /// Inserts a [`HostEndpoint`] keyed by its [`HostEndpoint::name`].
    #[must_use]
    pub fn with_host(mut self, host: HostEndpoint) -> Self {
        self.data_mut().hosts.insert(host.name.clone(), host);
        self
    }

    /// Attaches an explicit raw [`Layer1Topology`] to this snapshot.
    #[must_use]
    pub fn with_layer1(mut self, layer1: Layer1Topology) -> Self {
        self.data_mut().layer1 = Some(layer1);
        self
    }

    /// Appends an [`ExternalBgpAnnouncement`] to this snapshot.
    #[must_use]
    pub fn with_external_bgp_announcement(mut self, announcement: ExternalBgpAnnouncement) -> Self {
        self.data_mut()
            .external_bgp_announcements
            .push(announcement);
        self
    }

    /// Returns all external BGP route announcements attached to this snapshot.
    pub fn external_bgp_announcements(&self) -> &[ExternalBgpAnnouncement] {
        self.inner
            .as_deref()
            .map_or(&[], |d| d.external_bgp_announcements.as_slice())
    }

    /// Returns a shared reference to the snapshot-level content-addressed [`AclStore`].
    pub fn acl_store(&self) -> &AclStore {
        self.inner
            .as_deref()
            .map_or(&EMPTY_ACL_STORE, |d| d.acl_cache.store())
    }

    /// Interns all IPv4 and IPv6 ACLs across every device currently in this snapshot
    /// into the snapshot-level [`AclStore`] and returns the resulting [`AclMemoryStats`].
    pub fn intern_device_acls(&mut self) -> AclMemoryStats {
        let data = self.data_mut();
        data.acl_cache.intern_devices(&data.devices);
        data.acl_cache.memory_stats()
    }

    /// Interns a single IPv4 ACL for `device` into the snapshot-level [`AclStore`],
    /// recording its `(device, acl.name)` binding without duplicating ACL lines.
    pub fn intern_ipv4_acl(
        &mut self,
        device: impl Into<String>,
        acl: &IpAccessList,
    ) -> Arc<CanonicalIpv4Acl> {
        self.data_mut().acl_cache.intern_ipv4(device, acl)
    }

    /// Interns an already-canonicalized IPv4 ACL for `device` into the snapshot-level
    /// [`AclStore`], fast-pathing pointer/hash deduplication.
    pub fn intern_canonical_ipv4_acl(
        &mut self,
        device: impl Into<String>,
        acl: &Arc<CanonicalIpv4Acl>,
    ) -> Arc<CanonicalIpv4Acl> {
        self.data_mut().acl_cache.intern_canonical_ipv4(device, acl)
    }

    /// Interns a single IPv6 ACL for `device` into the snapshot-level [`AclStore`],
    /// recording its `(device, acl.name)` binding without duplicating ACL lines.
    pub fn intern_ipv6_acl(
        &mut self,
        device: impl Into<String>,
        acl: &Ipv6AccessList,
    ) -> Arc<CanonicalIpv6Acl> {
        self.data_mut().acl_cache.intern_ipv6(device, acl)
    }

    /// Interns an already-canonicalized IPv6 ACL for `device` into the snapshot-level
    /// [`AclStore`], fast-pathing pointer/hash deduplication.
    pub fn intern_canonical_ipv6_acl(
        &mut self,
        device: impl Into<String>,
        acl: &Arc<CanonicalIpv6Acl>,
    ) -> Arc<CanonicalIpv6Acl> {
        self.data_mut().acl_cache.intern_canonical_ipv6(device, acl)
    }

    /// Looks up the interned canonical IPv4 ACL bound to `(device, acl_name)`.
    pub fn interned_ipv4_acl(
        &self,
        device: &str,
        acl_name: &str,
    ) -> Option<&Arc<CanonicalIpv4Acl>> {
        self.inner
            .as_deref()
            .and_then(|d| d.acl_cache.get_ipv4(device, acl_name))
    }

    /// Looks up the interned canonical IPv6 ACL bound to `(device, acl_name)`.
    pub fn interned_ipv6_acl(
        &self,
        device: &str,
        acl_name: &str,
    ) -> Option<&Arc<CanonicalIpv6Acl>> {
        self.inner
            .as_deref()
            .and_then(|d| d.acl_cache.get_ipv6(device, acl_name))
    }

    /// Returns memory and deduplication statistics for interned ACLs in this snapshot.
    pub fn acl_memory_stats(&self) -> AclMemoryStats {
        self.inner
            .as_deref()
            .map_or_else(AclMemoryStats::default, |d| d.acl_cache.memory_stats())
    }

    /// Interns all network object groups, service object groups, and zone policies
    /// across every device currently in this snapshot into the snapshot-level
    /// [`FleetPolicyStore`] and returns the resulting [`FleetPolicyStats`].
    pub fn intern_device_policies(&mut self) -> FleetPolicyStats {
        let data = self.data_mut();
        data.policy_cache.clear();
        data.policy_cache.intern_devices_in_place(&mut data.devices);
        data.policy_cache.memory_stats()
    }

    /// Returns memory and deduplication statistics for interned firewall/policy
    /// objects and dormant structures across this snapshot.
    pub fn policy_memory_stats(&self) -> FleetPolicyStats {
        let Some(data) = self.inner.as_deref() else {
            return FleetPolicyStats::default();
        };
        if data.devices.is_empty() {
            return FleetPolicyStats::default();
        }
        if !data.policy_cache.is_empty() {
            let mut stats = data.policy_cache.memory_stats();
            stats.dormant_structures_count = data
                .devices
                .values()
                .map(|d| {
                    d.neutral
                        .dormant_structures
                        .as_deref()
                        .map_or(0, BTreeSet::len)
                })
                .sum();
            return stats;
        }
        let mut stats = FleetPolicyStats::default();
        for dev in data.devices.values() {
            if let Some(sec) = dev.neutral.security.as_deref() {
                stats.total_object_group_bindings += sec.network_object_groups.len();
                stats.total_service_group_bindings += sec.service_object_groups.len();
            }
            stats.dormant_structures_count += dev
                .neutral
                .dormant_structures
                .as_deref()
                .map_or(0, BTreeSet::len);
        }
        stats
    }

    /// Hydrates dormant structures for `device_name` by promoting them into the
    /// device's [`NeutralConfig`] model.
    ///
    /// When `device_name` has no dormant structures, returns `Ok(0)` without
    /// invoking either callback. Otherwise:
    /// - If the device carries a non-empty `residual.tree`, invokes
    ///   `hydrate_from_residual(device)` to lower the residual tree in full mode
    ///   and merges the promoted structures into `device.neutral`.
    /// - Otherwise, looks up the device's registered [`DeviceSource`] and invokes
    ///   `hydrate_from_source(source)` to reload the full device configuration.
    ///
    /// Returns the number of dormant structures promoted.
    ///
    /// # Errors
    ///
    /// Returns an error if `device_name` is not found in the snapshot, if no
    /// residual tree or [`DeviceSource`] is available to hydrate dormant
    /// structures, or if the supplied lowering callback fails.
    pub fn hydrate_device_from_residual_or_source<FR, FS, E>(
        &mut self,
        device_name: &str,
        hydrate_from_residual: FR,
        hydrate_from_source: FS,
    ) -> Result<usize, E>
    where
        FR: FnOnce(&NeutralDeviceConfig) -> Result<NeutralDeviceConfig, E>,
        FS: FnOnce(&DeviceSource) -> Result<NeutralDeviceConfig, E>,
        E: From<String>,
    {
        let (dormant_count, has_residual) = {
            let Some(device) = self.device(device_name) else {
                return Err(E::from(format!(
                    "device '{device_name}' not found in snapshot"
                )));
            };
            (
                device
                    .neutral
                    .dormant_structures
                    .as_deref()
                    .map_or(0, BTreeSet::len),
                !device.residual.is_empty(),
            )
        };
        if dormant_count == 0 {
            return Ok(0);
        }

        if has_residual {
            let promoted = {
                let device = self.device(device_name).ok_or_else(|| {
                    E::from(format!("device '{device_name}' not found in snapshot"))
                })?;
                hydrate_from_residual(device)?
            };
            let data = self.data_mut();
            if let Some(device) = data.devices.get_mut(device_name) {
                merge_hydrated_model(&mut device.neutral, promoted.neutral);
                device.neutral.dormant_structures_mut().clear();
                device.residual = promoted.residual;
                data.policy_cache
                    .intern_device_in_place(device_name, device);
            }
            return Ok(dormant_count);
        }

        let source = self.device_source(device_name).cloned().ok_or_else(|| {
            E::from(format!(
                "device '{device_name}' has {dormant_count} dormant structure(s) but no residual tree or registered DeviceSource"
            ))
        })?;
        let mut hydrated = hydrate_from_source(&source)?;
        hydrated.neutral.dormant_structures_mut().clear();
        let data = self.data_mut();
        data.policy_cache
            .intern_device_in_place(device_name, &mut hydrated);
        data.devices.insert(device_name.to_owned(), hydrated);
        Ok(dormant_count)
    }

    /// Returns mutable access to all device configurations keyed by canonical device name.
    pub fn devices_mut(&mut self) -> &mut BTreeMap<String, NeutralDeviceConfig> {
        let data = self.data_mut();
        data.policy_cache.clear();
        &mut data.devices
    }

    /// Returns all device configurations keyed by canonical device name.
    pub fn devices(&self) -> &BTreeMap<String, NeutralDeviceConfig> {
        self.inner.as_deref().map_or(&EMPTY_DEVICES, |d| &d.devices)
    }

    /// Looks up a device configuration by name.
    pub fn device(&self, name: &str) -> Option<&NeutralDeviceConfig> {
        self.devices().get(name)
    }

    /// Returns all host endpoints keyed by host name.
    pub fn hosts(&self) -> &BTreeMap<String, HostEndpoint> {
        self.inner.as_deref().map_or(&EMPTY_HOSTS, |d| &d.hosts)
    }

    /// Looks up a host endpoint by name.
    pub fn host(&self, name: &str) -> Option<&HostEndpoint> {
        self.hosts().get(name)
    }

    /// Returns the raw (unfiltered) explicit Layer 1 topology, if supplied.
    pub fn raw_layer1(&self) -> Option<&Layer1Topology> {
        self.inner.as_deref().and_then(|d| d.layer1.as_ref())
    }

    /// Replaces the raw Layer 1 topology on this snapshot in place.
    pub(crate) fn set_layer1(&mut self, layer1: Layer1Topology) {
        self.data_mut().layer1 = Some(layer1);
    }

    /// Returns all correlated end-host [`EndpointLocation`] records attached to
    /// this snapshot (populated by [`Self::apply_fact_bundle`]).
    pub fn endpoint_locations(&self) -> &[EndpointLocation] {
        self.inner
            .as_deref()
            .map_or(&[], |d| d.endpoint_locations.as_slice())
    }

    /// Merges new [`EndpointLocation`] records into this snapshot in sorted,
    /// deduplicated order.
    pub(crate) fn merge_endpoint_locations(&mut self, locations: &[EndpointLocation]) {
        let data = self.data_mut();
        let mut merged: BTreeSet<EndpointLocation> =
            data.endpoint_locations.iter().cloned().collect();
        merged.extend(locations.iter().cloned());
        data.endpoint_locations = merged.into_iter().collect();
    }

    /// Applies an [`OperationalFactBundle`] to this snapshot:
    /// - Optionally disables interfaces whose live `oper_up == false` or `admin_up == false`
    /// - Resolves LLDP/CDP neighbors into bidirectional Layer 1 edges
    /// - Correlates ARP + MAC table entries into [`EndpointLocation`] records
    pub fn apply_fact_bundle(&mut self, bundle: &OperationalFactBundle) -> FactBundleReport {
        apply_fact_bundle_to_snapshot(self, bundle)
    }

    /// Resolves a device hostname against this snapshot using exact match,
    /// case-insensitive match, or case-insensitive short-hostname (domain-stripped)
    /// fallback.
    pub fn resolve_device_name(&self, name: &str) -> Option<&str> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let devices = self.devices();
        if let Some((key, _)) = devices.get_key_value(trimmed) {
            return Some(key.as_str());
        }
        if let Some((key, _)) = devices
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(trimmed))
        {
            return Some(key.as_str());
        }
        let short_target = short_hostname(trimmed);
        devices
            .keys()
            .find(|k| short_hostname(k).eq_ignore_ascii_case(short_target))
            .map(String::as_str)
    }

    /// Resolves `interface_name` on `device_name` to its exact key in
    /// `device.neutral.interfaces`, using canonical interface-name normalization
    /// (e.g., `Gi1/0/1` -> `GigabitEthernet1/0/1`) when an exact key is absent.
    pub fn resolve_interface_name(&self, device_name: &str, interface_name: &str) -> Option<&str> {
        let device = self.devices().get(device_name)?;
        if let Some((key, _)) = device.neutral.interfaces.get_key_value(interface_name) {
            return Some(key.as_str());
        }
        let target = canonicalize_interface_name(interface_name);
        device
            .neutral
            .interfaces
            .keys()
            .find(|key| canonical_interfaces_match(&target, &canonicalize_interface_name(key)))
            .map(String::as_str)
    }

    /// Resolves `endpoint` to its canonical `(interface_name, &NeutralInterface)`
    /// pair on the target device.
    pub(crate) fn resolve_interface(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<(&str, &NeutralInterface)> {
        let device = self.devices().get(&endpoint.node)?;
        if let Some((key, iface)) = device.neutral.interfaces.get_key_value(&endpoint.interface) {
            return Some((key.as_str(), iface));
        }
        let target = canonicalize_interface_name(&endpoint.interface);
        device
            .neutral
            .interfaces
            .iter()
            .find(|(key, _)| canonical_interfaces_match(&target, &canonicalize_interface_name(key)))
            .map(|(key, iface)| (key.as_str(), iface))
    }

    /// Resolves `endpoint` to a canonical enabled [`NodeInterface`] (matching
    /// device interfaces via canonical name normalization, parent interfaces of
    /// enabled 802.1Q subinterfaces, or enabled host endpoints).
    pub(crate) fn resolve_enabled_endpoint(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<NodeInterface> {
        if let Some((iface_name, iface)) = self.resolve_interface(endpoint) {
            return iface
                .enabled
                .then(|| NodeInterface::new(endpoint.node.clone(), iface_name.to_string()));
        }
        if let Some(device) = self.devices().get(&endpoint.node) {
            let target = canonicalize_interface_name(&endpoint.interface);
            for iface in device.neutral.interfaces.values() {
                if !iface.enabled {
                    continue;
                }
                if let Some((parent, _unit)) = iface.name.rsplit_once('.')
                    && canonical_interfaces_match(&target, &canonicalize_interface_name(parent))
                {
                    return Some(NodeInterface::new(
                        endpoint.node.clone(),
                        parent.to_string(),
                    ));
                }
            }
        }
        if let Some(host) = self.hosts().get(&endpoint.node)
            && host.enabled
            && host.interface.eq_ignore_ascii_case(&endpoint.interface)
        {
            return Some(host.node_interface());
        }
        None
    }

    /// Looks up a device's [`NeutralInterface`] by [`NodeInterface`], falling
    /// back to canonical interface-name matching when an exact key is absent.
    pub fn interface(&self, endpoint: &NodeInterface) -> Option<&NeutralInterface> {
        self.resolve_interface(endpoint).map(|(_, iface)| iface)
    }

    /// Returns `true` if `endpoint` exists on either a device or a host in this
    /// snapshot and is administratively enabled.
    pub fn is_interface_enabled(&self, endpoint: &NodeInterface) -> bool {
        self.resolve_enabled_endpoint(endpoint).is_some()
    }

    pub(crate) fn device_requires_explicit_vlan_definition(
        &self,
        device_name: &str,
        device: &NeutralDeviceConfig,
    ) -> bool {
        if device
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().vtp_mode)
            == Some(VtpMode::Transparent)
        {
            return true;
        }
        let platform = device
            .residual
            .source_platform
            .or_else(|| self.device_source(device_name).map(|src| src.platform));
        platform == Some(Platform::JuniperJunos)
    }

    /// Returns `true` when L2 VLAN forwarding on `device_name` is restricted to
    /// explicitly defined VLANs (Junos switches and Cisco `vtp mode transparent`).
    #[must_use]
    pub fn requires_explicit_vlan_definition(&self, device_name: &str) -> bool {
        let Some(device) = self.devices().get(device_name) else {
            return false;
        };
        self.device_requires_explicit_vlan_definition(device_name, device)
    }

    /// Returns `true` if `vlan_id` is administratively active on `device_name`.
    ///
    /// On Junos and Cisco `vtp mode transparent` switches, only explicitly
    /// declared VLANs with `active = true` are active for L2 forwarding. On
    /// other platforms, undeclared VLANs are treated as active unless
    /// explicitly configured with `active = false`.
    pub fn is_vlan_active(&self, device_name: &str, vlan_id: u16) -> bool {
        let Some(device) = self.devices().get(device_name) else {
            return true;
        };
        if self.device_requires_explicit_vlan_definition(device_name, device) {
            return device
                .neutral
                .vlans()
                .and_then(|vs| vs.get(&vlan_id))
                .is_some_and(|vlan| vlan.active);
        }
        device
            .neutral
            .vlans()
            .and_then(|vs| vs.get(&vlan_id))
            .is_none_or(|vlan| vlan.active)
    }

    /// Returns `true` if `vlan_id` is explicitly declared with `active = false`.
    pub(crate) fn is_vlan_explicitly_inactive(&self, device_name: &str, vlan_id: u16) -> bool {
        self.devices()
            .get(device_name)
            .and_then(|device| device.neutral.vlans().and_then(|vs| vs.get(&vlan_id)))
            .is_some_and(|vlan| !vlan.active)
    }

    /// Returns the effective switchport mode and VLAN settings for `endpoint`,
    /// inheriting from its parent Port-Channel / LAG bundle when `endpoint` is
    /// a bundle member.
    #[must_use]
    pub fn effective_switchport_settings(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<EffectiveSwitchportSettings> {
        effective_switchport_settings(self, endpoint)
    }

    /// Computes SVI operational up/down status consistently for both standard
    /// (`1..=1005`) and extended (`1006..=4094`) VLANs.
    #[must_use]
    pub fn is_svi_operationally_up(
        &self,
        layer2: Option<&Layer2Topology>,
        endpoint: &NodeInterface,
    ) -> bool {
        is_svi_operationally_up(self, layer2, endpoint)
    }

    /// Records interface parent-child (`Bind`) and aggregate-member (`Aggregate`)
    /// dependencies on `device_name`, even when the parent interface (such as
    /// `Port-Channel1` for `Port-Channel1.1`) is omitted from `model.interfaces`.
    #[must_use]
    pub fn interface_dependencies(&self, device_name: &str) -> Vec<InterfaceDependency> {
        let Some(device) = self.devices().get(device_name) else {
            return Vec::new();
        };
        let mut deps = BTreeSet::new();
        for iface in device.neutral.interfaces.values() {
            if parse_svi_vlan(&iface.name).is_none()
                && let Some((parent, unit)) = iface.name.rsplit_once('.')
                && !parent.is_empty()
                && !unit.is_empty()
                && unit.bytes().all(|b| b.is_ascii_digit())
            {
                let resolved = self.resolve_interface_name(device_name, parent);
                deps.insert(InterfaceDependency {
                    dependent: iface.name.clone(),
                    target: resolved.unwrap_or(parent).to_string(),
                    kind: InterfaceDependencyType::Bind,
                    inferred_parent: resolved.is_none(),
                });
            }
            if let Some(bundle_name) = iface.bundle_id() {
                let resolved = self.resolve_interface_name(device_name, bundle_name);
                deps.insert(InterfaceDependency {
                    dependent: resolved.unwrap_or(bundle_name).to_string(),
                    target: iface.name.clone(),
                    kind: InterfaceDependencyType::Aggregate,
                    inferred_parent: resolved.is_none(),
                });
            }
        }
        deps.into_iter().collect()
    }

    /// Synthesizes the active [`Layer1Topology`] by filtering raw Layer 1 edges
    /// against administrative interface status on both endpoints.
    pub fn synthesize_layer1(&self) -> Option<Layer1Topology> {
        self.raw_layer1().map(|raw| raw.filter_active(self))
    }

    /// Synthesizes the [`Layer2Topology`] from this snapshot's active Layer 1
    /// edges, LAG bundles, switchport VLAN memberships, and SVIs.
    pub fn synthesize_layer2(&self) -> Layer2Topology {
        let active_l1 = self.synthesize_layer1();
        Layer2Topology::synthesize(self, active_l1.as_ref())
    }

    /// Synthesizes the [`Layer3Topology`] from this snapshot's Layer 2
    /// reachability (when explicit L1 is supplied) or global subnet matching
    /// (when L1 is absent).
    pub fn synthesize_layer3(&self) -> Layer3Topology {
        let active_l1 = self.synthesize_layer1();
        let layer2 = Layer2Topology::synthesize(self, active_l1.as_ref());
        Layer3Topology::synthesize(self, &layer2)
    }

    /// Synthesizes all topology layers (L1, L2, L3, VXLAN, tunnels, MLAG, IP owners) in one pass.
    pub fn synthesize(&self) -> SynthesizedTopology {
        let layer1 = self.synthesize_layer1();
        let layer2 = Layer2Topology::synthesize(self, layer1.as_ref());
        let mut has_tunnels = false;
        let mut has_vxlan = false;
        let mut has_mlag = false;
        let mut has_sdwan = false;
        for d in self.devices().values() {
            if !has_tunnels
                && d.neutral
                    .interfaces
                    .values()
                    .any(|i| i.enabled && i.tunnel.is_some())
            {
                has_tunnels = true;
            }
            if !has_vxlan && d.neutral.vxlan_vnis().is_some_and(|v| !v.is_empty()) {
                has_vxlan = true;
            }
            if !has_mlag && d.neutral.mlag().is_some() {
                has_mlag = true;
            }
            if !has_sdwan
                && d.neutral
                    .overlays
                    .as_deref()
                    .is_some_and(|o| o.sdwan_overlay.is_some())
            {
                has_sdwan = true;
            }
        }
        let tunnel_edges = if has_tunnels {
            synthesize_tunnel_edges(self)
        } else {
            Vec::new()
        };
        let layer3 =
            Layer3Topology::synthesize_with_context(self, &layer2, layer1.as_ref(), &tunnel_edges);
        let vxlan_edges = if has_vxlan {
            synthesize_vxlan_edges(self)
        } else {
            Vec::new()
        };
        let mlag_pairs = if has_mlag {
            synthesize_mlag_pairs(self, layer1.as_ref())
        } else {
            Vec::new()
        };
        let down_ipsec_tunnels = if has_tunnels {
            failed_ipsec_tunnel_interfaces(self, &tunnel_edges)
        } else {
            BTreeSet::new()
        };
        let ip_owners = IpOwners::synthesize_with_tunnels(self, &layer2, &tunnel_edges);
        let sdwan_overlay_edges = if has_sdwan {
            synthesize_sdwan_overlay_edges(self)
        } else {
            Vec::new()
        };
        let stp = layer2.stp_arc();
        SynthesizedTopology {
            layer1,
            layer2,
            layer3,
            vxlan_edges,
            tunnel_edges,
            mlag_pairs,
            ip_owners,
            sdwan_overlay_edges,
            stp,
            down_ipsec_tunnels,
        }
    }

    /// Computes per-device and fleet-wide IR modeling coverage metrics for this snapshot.
    ///
    /// Residual lines are counted from each device's non-dormant residual leaf
    /// commands (skipping blank and comment lines), and normalized 2-token
    /// command prefixes (e.g., `"router bgp"`, `"ip nat"`) are ranked by
    /// descending frequency. When a readable [`DeviceSource`] backing file is
    /// registered for a device and contains at least as many non-empty,
    /// non-comment lines as `residual_lines`, its line count is used for
    /// `total_lines`; otherwise `total_lines` falls back cleanly to
    /// `estimated_modeled_lines + residual_lines`.
    #[must_use]
    pub fn modeling_coverage(&self) -> ModelingCoverageSummary {
        const TOP_PREFIX_LIMIT: usize = 10;

        let mut devices_out = Vec::with_capacity(self.devices().len());
        let mut fleet_total_lines = 0usize;
        let mut fleet_residual_lines = 0usize;
        let mut fleet_modeled_lines = 0usize;
        let mut fleet_prefix_counts: BTreeMap<String, usize> = BTreeMap::new();

        for (device_name, device) in self.devices() {
            let platform = device
                .residual
                .source_platform
                .or_else(|| self.device_source(device_name).map(|src| src.platform))
                .map_or_else(|| "GENERIC".to_string(), |p| p.as_str().to_string());

            let mut residual_lines = 0usize;
            let mut device_prefix_counts: BTreeMap<String, usize> = BTreeMap::new();

            for node_id in device.residual.tree.descendants(device.residual.tree.root) {
                let Some(node) = device.residual.tree.get(node_id) else {
                    continue;
                };
                if !node.is_leaf() || device.residual.is_dormant_lineage(node_id) {
                    continue;
                }
                let trimmed = node.text.trim();
                if is_empty_or_comment_line(trimmed) {
                    continue;
                }
                residual_lines += 1;
                let path = device.residual.tree.path(node_id);
                if let Some(prefix) = extract_residual_prefix(&path) {
                    *device_prefix_counts.entry(prefix.clone()).or_insert(0) += 1;
                    *fleet_prefix_counts.entry(prefix).or_insert(0) += 1;
                }
            }

            let raw_total = self
                .device_source(device_name)
                .and_then(|src| std::fs::read_to_string(&src.file_path).ok())
                .map(|text| count_meaningful_lines(&text))
                .filter(|&count| count >= residual_lines);

            let (total_lines, modeled_lines) = if let Some(raw_lines) = raw_total {
                (raw_lines, raw_lines - residual_lines)
            } else {
                let modeled_estimate = estimate_modeled_lines(&device.neutral);
                (modeled_estimate + residual_lines, modeled_estimate)
            };

            let coverage_pct = compute_coverage_pct(modeled_lines, total_lines, residual_lines);
            let top_residual_prefixes = rank_top_prefixes(device_prefix_counts, TOP_PREFIX_LIMIT);

            fleet_total_lines += total_lines;
            fleet_residual_lines += residual_lines;
            fleet_modeled_lines += modeled_lines;

            devices_out.push(DeviceModelingCoverage {
                device: device_name.clone(),
                platform,
                total_lines,
                residual_lines,
                modeled_lines,
                coverage_pct,
                top_residual_prefixes,
            });
        }

        let fleet_coverage_pct =
            compute_coverage_pct(fleet_modeled_lines, fleet_total_lines, fleet_residual_lines);
        let top_residual_prefixes = rank_top_prefixes(fleet_prefix_counts, TOP_PREFIX_LIMIT);

        ModelingCoverageSummary {
            device_count: devices_out.len(),
            total_lines: fleet_total_lines,
            residual_lines: fleet_residual_lines,
            modeled_lines: fleet_modeled_lines,
            fleet_coverage_pct,
            devices: devices_out,
            top_residual_prefixes,
        }
    }
}

fn is_empty_or_comment_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with('!')
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("--")
}

fn count_meaningful_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| !is_empty_or_comment_line(line.trim()))
        .count()
}

fn normalized_two_token_prefix(line: &str) -> Option<String> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?.to_ascii_lowercase();
    if let Some(second) = tokens.next() {
        Some(format!("{first} {}", second.to_ascii_lowercase()))
    } else {
        Some(first)
    }
}

fn extract_residual_prefix(path: &[String]) -> Option<String> {
    let first = path.first()?.trim();
    let leaf = path.last()?.trim();
    let first_lower = first.to_ascii_lowercase();
    let target = if path.len() > 1
        && !(first_lower.starts_with("interface ")
            || first_lower.starts_with("interfaces ")
            || first_lower.starts_with("set interfaces "))
    {
        first
    } else {
        leaf
    };
    normalized_two_token_prefix(target)
}

fn rank_top_prefixes(counts: BTreeMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(limit);
    ranked
}

#[allow(clippy::cast_precision_loss)]
fn compute_coverage_pct(modeled_lines: usize, total_lines: usize, residual_lines: usize) -> f64 {
    if residual_lines == 0 || total_lines == 0 {
        100.0
    } else {
        ((modeled_lines as f64) / (total_lines as f64) * 100.0).clamp(0.0, 100.0)
    }
}

fn estimate_interface_lines(iface: &NeutralInterface) -> usize {
    1 + usize::from(iface.description.is_some())
        + usize::from(!iface.enabled)
        + usize::from(iface.vrf().is_some())
        + usize::from(iface.mtu.is_some())
        + iface.ipv4_addresses().len()
        + iface.ipv6_addresses().len()
        + usize::from(iface.switchport_mode().is_some())
        + usize::from(iface.access_vlan().is_some())
        + usize::from(iface.native_vlan().is_some())
        + usize::from(iface.allowed_vlans().is_some())
        + usize::from(iface.bundle_id.is_some())
        + usize::from(iface.ingress_ipv4_acl().is_some())
        + usize::from(iface.egress_ipv4_acl().is_some())
        + usize::from(iface.ingress_ipv6_acl().is_some())
        + usize::from(iface.egress_ipv6_acl().is_some())
        + usize::from(iface.isis().is_some())
        + usize::from(iface.eigrp().is_some())
        + iface.fhrp_groups().len()
        + usize::from(iface.tunnel.is_some())
        + usize::from(iface.pbr_policy().is_some())
        + usize::from(iface.stp().is_some())
        + usize::from(iface.ospfv3().is_some())
        + usize::from(iface.nac_policy().is_some())
}

fn estimate_modeled_lines(model: &NeutralConfig) -> usize {
    let mut count = usize::from(model.system.hostname.is_some())
        + usize::from(model.system.ip_forwarding.is_some())
        + usize::from(model.stp().is_some())
        + model.vrfs.len()
        + model.vlans().map_or(0, BTreeMap::len);

    count += model
        .interfaces
        .values()
        .map(estimate_interface_lines)
        .sum::<usize>();

    if let Some(sec) = model.security.as_deref() {
        count += sec
            .ipv4_acls
            .values()
            .map(|a| 1 + a.lines.len())
            .sum::<usize>();
        count += sec
            .ipv6_acls
            .values()
            .map(|a| 1 + a.lines.len())
            .sum::<usize>();
        count += sec.network_object_groups.len();
        count += sec.service_object_groups.len();
        count += sec.nat_pools.len();
        count += sec.nat_rules.len();
        count += sec.security_zones.len();
        count += sec.zone_policies.len();
    }
    if let Some(ovl) = model.overlays.as_deref() {
        count += ovl
            .pbr_policies
            .values()
            .map(|p| 1 + p.entries.len())
            .sum::<usize>();
        count += ovl.vxlan_vnis.len();
    }
    count += model
        .policy
        .prefix_lists
        .values()
        .map(|p| 1 + p.entries.len())
        .sum::<usize>();
    count += model
        .policy
        .community_lists
        .values()
        .map(|c| 1 + c.entries.len())
        .sum::<usize>();
    count += model
        .policy
        .as_path_lists
        .values()
        .map(|a| 1 + a.entries.len())
        .sum::<usize>();
    count += model
        .policy
        .route_policies
        .values()
        .map(|r| 1 + r.statements.len())
        .sum::<usize>();
    count += model
        .routing
        .ospf_processes
        .iter()
        .map(|p| 1 + p.networks.len() + p.areas.len())
        .sum::<usize>();
    count += model.routing.ospfv3_processes.len();
    count += model.routing.isis_processes.len();
    count += model
        .routing
        .eigrp_processes
        .iter()
        .map(|p| 1 + p.networks.len())
        .sum::<usize>();
    count += model
        .routing
        .rip_processes
        .iter()
        .map(|p| 1 + p.networks.len())
        .sum::<usize>();
    count += model
        .routing
        .bgp_processes
        .iter()
        .map(|p| 1 + p.neighbors.len() + p.networks.len() + p.aggregates.len())
        .sum::<usize>();
    count += model.routing.static_routes.len();
    count += model.routing.track_objects.len();
    count += usize::from(model.mlag().is_some());
    if let Some(svc) = model.services.as_deref() {
        count += svc.lb_pools.len();
        count += svc.virtual_servers.len();
    }
    if let Some(mgmt) = model.management.as_deref() {
        count += mgmt.aaa.login_lists.len();
        count += mgmt.observability.snmp.communities.len();
    }
    count
}

fn short_hostname(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

fn merge_map<V>(target: &mut BTreeMap<String, V>, source: BTreeMap<String, V>) {
    for (k, v) in source {
        target.entry(k).or_insert(v);
    }
}

fn merge_catalog_map<V>(
    target: &mut hier_config_ir::CatalogMap<V>,
    source: hier_config_ir::CatalogMap<V>,
) {
    for (k, v) in source {
        if !target.contains_key(k.as_ref()) {
            target.insert(k, v);
        }
    }
}

fn merge_hydrated_model(target: &mut NeutralConfig, promoted: NeutralConfig) {
    if let Some(p_sec) = promoted.security {
        let t_sec = target.security_mut();
        merge_map(&mut t_sec.ipv4_acls, p_sec.ipv4_acls);
        merge_map(&mut t_sec.ipv6_acls, p_sec.ipv6_acls);
        merge_catalog_map(
            &mut t_sec.network_object_groups,
            p_sec.network_object_groups,
        );
        merge_catalog_map(
            &mut t_sec.service_object_groups,
            p_sec.service_object_groups,
        );
        merge_map(&mut t_sec.nat_pools, p_sec.nat_pools);
        merge_map(&mut t_sec.security_zones, p_sec.security_zones);
        if !p_sec.zone_policies.is_empty() {
            let existing: BTreeSet<String> =
                t_sec.zone_policies.iter().map(|r| r.name.clone()).collect();
            for rule in p_sec.zone_policies {
                if !existing.contains(&rule.name) {
                    t_sec.zone_policies.push(rule);
                }
            }
        }
    }
    if !promoted.policy.is_empty() {
        let p_pol = Arc::unwrap_or_clone(promoted.policy);
        let t_pol = target.policy_mut();
        merge_map(&mut t_pol.prefix_lists, p_pol.prefix_lists);
        merge_map(&mut t_pol.community_lists, p_pol.community_lists);
        merge_map(&mut t_pol.as_path_lists, p_pol.as_path_lists);
        merge_map(&mut t_pol.route_policies, p_pol.route_policies);
        merge_map(&mut t_pol.route_conditions, p_pol.route_conditions);
    }
    if let Some(p_ovl) = promoted.overlays {
        merge_map(&mut target.overlays_mut().pbr_policies, p_ovl.pbr_policies);
    }
    if let Some(p_svc) = promoted.services {
        let t_svc = target.services_mut();
        merge_map(&mut t_svc.lb_pools, p_svc.lb_pools);
        merge_map(&mut t_svc.virtual_servers, p_svc.virtual_servers);
        merge_map(&mut t_svc.nac_user_roles, p_svc.nac_user_roles);
    }
    if let Some(p_defs) = promoted.defined_structures {
        target.defined_structures_mut().extend(*p_defs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NetworkObjectGroup, StructureId, StructureKind};

    #[test]
    fn device_source_and_cold_hydration_promote_dormant_structures() {
        let mut model = NeutralConfig::default();
        model.dormant_structures_mut().insert(StructureId::new(
            StructureKind::NetworkObjectGroup,
            "ORPHAN_NET",
        ));
        let mut snap =
            NetworkSnapshot::new().with_device("fw-1", NeutralDeviceConfig::from_model(model));
        snap.set_device_source(
            "fw-1",
            DeviceSource::new(Platform::FortinetFortios, "/tmp/fw-1.cfg"),
        );

        assert_eq!(
            snap.device_source("fw-1"),
            Some(&DeviceSource::new(
                Platform::FortinetFortios,
                "/tmp/fw-1.cfg"
            ))
        );
        assert_eq!(snap.policy_memory_stats().dormant_structures_count, 1);

        let promoted = snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "fw-1",
                |_dev| panic!("residual is empty; should hydrate from DeviceSource"),
                |src| {
                    assert_eq!(src.platform, Platform::FortinetFortios);
                    assert_eq!(src.file_path, "/tmp/fw-1.cfg");
                    let mut full = NeutralConfig::default();
                    let mut grp = NetworkObjectGroup::new("ORPHAN_NET");
                    grp.prefixes.push(
                        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("valid prefix"),
                    );
                    full.security_mut()
                        .network_object_groups
                        .insert("ORPHAN_NET".to_owned(), Arc::new(grp));
                    Ok(NeutralDeviceConfig::from_model(full))
                },
            )
            .expect("hydration succeeds");

        assert_eq!(promoted, 1);
        let fw = snap.device("fw-1").expect("fw-1 present");
        assert!(
            fw.neutral
                .dormant_structures
                .as_deref()
                .is_none_or(BTreeSet::is_empty)
        );
        assert!(
            fw.neutral
                .security
                .as_deref()
                .is_some_and(|s| s.network_object_groups.contains_key("ORPHAN_NET"))
        );
        assert_eq!(snap.policy_memory_stats().dormant_structures_count, 0);
        assert_eq!(snap.policy_memory_stats().unique_object_groups, 1);
    }

    #[test]
    fn snapshot_policy_memory_stats_deduplicates_across_inserted_devices() {
        let mut grp = NetworkObjectGroup::new("SHARED");
        grp.prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("valid prefix"));

        let mut batch = Vec::new();
        for idx in 0..5 {
            let mut model = NeutralConfig::default();
            model
                .security_mut()
                .network_object_groups
                .insert("SHARED".to_owned(), Arc::new(grp.clone()));
            batch.push((format!("fw-{idx}"), NeutralDeviceConfig::from_model(model)));
        }

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices(batch);

        let stats = snap.policy_memory_stats();
        assert_eq!(stats.unique_object_groups, 1);
        assert_eq!(stats.total_object_group_bindings, 5);
        assert_eq!(stats.dormant_structures_count, 0);
        assert!(stats.interned_policy_bytes > 0);
    }
}
