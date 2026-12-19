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
    is_svi_operationally_up, split_numeric_subinterface,
};
use crate::layer3::Layer3Topology;
use crate::nfv_sdwan::{SdWanOverlayEdge, synthesize_sdwan_overlay_edges};
use crate::stp::StpTopology;
use hier_config_core::Platform;
use hier_config_ir::{
    AclStore, BgpOrigin, CanonicalIpv4Acl, CanonicalIpv6Acl, DEFAULT_VRF, IpAccessList, IpPrefix,
    IpProtocol, Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, PortRange, VtpMode,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub(crate) const fn default_true() -> bool {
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

/// End-host endpoint attached to the network snapshot (Batfish `hosts/*.json`).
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
    /// Optional host-local inbound IPv4 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv4_acl: Option<IpAccessList>,
    /// Optional host-local outbound IPv4 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv4_acl: Option<IpAccessList>,
    /// Optional host-local inbound IPv6 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv6_acl: Option<Ipv6AccessList>,
    /// Optional host-local outbound IPv6 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv6_acl: Option<Ipv6AccessList>,
}

macro_rules! host_setters {
    (
        push { $($(#[doc = $pd:literal])+ $pfn:ident($pty:ty) => $pfield:ident;)* }
        opt_const { $($(#[doc = $od:literal])+ $ofn:ident($oty:ty) => $ofield:ident;)* }
    ) => {
        $(
            $(#[doc = $pd])+
            #[must_use]
            pub fn $pfn(mut self, val: $pty) -> Self { self.$pfield.push(val); self }
        )*
        $(
            $(#[doc = $od])+
            #[must_use]
            pub const fn $ofn(mut self, val: $oty) -> Self { self.$ofield = Some(val); self }
        )*
    };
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

    host_setters! {
        push {
            /// Appends an IPv4 address/prefix to this host interface.
            with_ipv4(Ipv4Prefix) => ipv4_addresses;
            /// Appends an IPv6 address/prefix to this host interface.
            with_ipv6(Ipv6Prefix) => ipv6_addresses;
        }
        opt_const {
            /// Sets the default IPv4 gateway for this host.
            with_gateway_ipv4(Ipv4Addr) => gateway_ipv4;
            /// Sets the default IPv6 gateway for this host.
            with_gateway_ipv6(Ipv6Addr) => gateway_ipv6;
        }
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

pub(crate) fn is_stp_arc_empty(stp: &Arc<StpTopology>) -> bool {
    stp.is_empty()
}

pub(crate) fn dormant_structure_count(device: &NeutralDeviceConfig) -> usize {
    device
        .neutral
        .dormant_structures
        .as_deref()
        .map_or(0, BTreeSet::len)
}

pub(crate) fn device_vlan_is_active(
    device: &NeutralDeviceConfig,
    explicit_vlans: bool,
    vlan_id: u16,
) -> bool {
    let vlan = device.neutral.vlans().and_then(|vs| vs.get(&vlan_id));
    if explicit_vlans {
        vlan.is_some_and(hier_config_ir::NeutralVlan::is_active)
    } else {
        vlan.is_none_or(hier_config_ir::NeutralVlan::is_active)
    }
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

/// File-system origin metadata for a device, enabling cold hydration of dormant structures.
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

/// Parse-status record for an auxiliary or public-cloud snapshot file (AWS, Azure, GCP JSON).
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

/// Offline point-in-time FQDN and ISDB resolution table (keys normalized to lowercase ASCII).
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

    fn insert_normalized<V>(map: &mut BTreeMap<String, V>, key: impl Into<String>, value: V) {
        let key = key.into().trim().to_ascii_lowercase();
        if !key.is_empty() {
            map.insert(key, value);
        }
    }

    fn resolve_normalized<'a, V>(map: &'a BTreeMap<String, Vec<V>>, key: &str) -> Option<&'a [V]> {
        map.get(&key.trim().to_ascii_lowercase()).map(Vec::as_slice)
    }

    /// Registers resolved IP prefixes for `fqdn` (case-insensitive).
    pub fn insert_fqdn(&mut self, fqdn: impl Into<String>, prefixes: Vec<IpPrefix>) {
        Self::insert_normalized(&mut self.fqdn_resolutions, fqdn, prefixes);
    }

    /// Registers resolved ISDB endpoints for `service` (case-insensitive).
    pub fn insert_isdb(&mut self, service: impl Into<String>, endpoints: Vec<IsdbServiceEndpoint>) {
        Self::insert_normalized(&mut self.isdb_resolutions, service, endpoints);
    }

    /// Looks up resolved IP prefixes for `fqdn` (case-insensitive).
    pub fn resolve_fqdn(&self, fqdn: &str) -> Option<&[IpPrefix]> {
        Self::resolve_normalized(&self.fqdn_resolutions, fqdn)
    }

    /// Looks up resolved ISDB endpoints for `service` (case-insensitive).
    pub fn resolve_isdb(&self, service: &str) -> Option<&[IsdbServiceEndpoint]> {
        Self::resolve_normalized(&self.isdb_resolutions, service)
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

/// Immutable `Arc`-backed collection of device configs, hosts, and optional L1 wiring.
#[derive(Debug, Clone, Default)]
pub struct NetworkSnapshot {
    inner: Option<Arc<NetworkSnapshotData>>,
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
        Ok(Self {
            inner: (!data.is_empty()).then(|| Arc::new(data)),
        })
    }
}

macro_rules! delegate_acl_methods {
    (
        intern { $($(#[doc = $doc:literal])+ $fn_name:ident => $cache_fn:ident($ty:ty) -> $ret:ty;)* }
        lookup { $($(#[doc = $ldoc:literal])+ $lfn:ident => $lcache:ident -> $lret:ty;)* }
    ) => {
        $(
            $(#[doc = $doc])+
            pub fn $fn_name(&mut self, device: impl Into<String>, acl: $ty) -> $ret {
                self.data_mut().acl_cache.$cache_fn(device, acl)
            }
        )*
        $(
            $(#[doc = $ldoc])+
            pub fn $lfn(&self, device: &str, acl_name: &str) -> Option<&$lret> {
                self.inner.as_deref().and_then(|d| d.acl_cache.$lcache(device, acl_name))
            }
        )*
    };
}

macro_rules! resolution_builders {
    ($($(#[doc = $d1:literal])+ $single:ident, $(#[doc = $d2:literal])+ $batch:ident => $insert:ident($ty:ty);)*) => {
        $(
            $(#[doc = $d1])+
            #[must_use]
            pub fn $single(mut self, key: impl Into<String>, vals: Vec<$ty>) -> Self {
                self.data_mut().resolutions.$insert(key, vals);
                self
            }
            $(#[doc = $d2])+
            #[must_use]
            pub fn $batch(mut self, entries: impl IntoIterator<Item = (String, Vec<$ty>)>) -> Self {
                let res = &mut self.data_mut().resolutions;
                entries.into_iter().for_each(|(k, v)| res.$insert(k, v));
                self
            }
        )*
    };
}

macro_rules! snapshot_accessors {
    (
        ref_field { $($(#[doc = $rd:literal])+ $rfn:ident -> $rty:ty = $empty:ident . $rfield:ident;)* }
        slice_field { $($(#[doc = $sd:literal])+ $sfn:ident -> $sty:ty = $sfield:ident;)* }
        map_get { $($(#[doc = $md:literal])+ $mfn:ident($map_fn:ident) -> $mty:ty;)* }
    ) => {
        $(
            $(#[doc = $rd])+
            pub fn $rfn(&self) -> &$rty {
                self.inner.as_deref().map_or(&$empty, |d| &d.$rfield)
            }
        )*
        $(
            $(#[doc = $sd])+
            pub fn $sfn(&self) -> &[$sty] {
                self.inner.as_deref().map_or(&[], |d| d.$sfield.as_slice())
            }
        )*
        $(
            $(#[doc = $md])+
            pub fn $mfn(&self, name: &str) -> Option<&$mty> {
                self.$map_fn().get(name)
            }
        )*
    };
}

impl NetworkSnapshot {
    /// Creates an empty [`NetworkSnapshot`].
    pub const fn new() -> Self {
        Self { inner: None }
    }

    /// Returns the `Arc`-backed [`NetworkSnapshot`] data or inserts a default on mutation.
    fn data_mut(&mut self) -> &mut NetworkSnapshotData {
        Arc::make_mut(
            self.inner
                .get_or_insert_with(|| Arc::new(NetworkSnapshotData::default())),
        )
    }

    /// Inserts a named [`NeutralDeviceConfig`] into this snapshot.
    #[must_use]
    pub fn with_device(mut self, name: impl Into<String>, config: NeutralDeviceConfig) -> Self {
        self.insert_devices([(name.into(), config)]);
        self
    }

    snapshot_accessors! {
        ref_field {
            /// Returns the point-in-time FQDN and ISDB [`RuntimeResolutions`] attached to this snapshot.
            resolutions -> RuntimeResolutions = EMPTY_RESOLUTIONS . resolutions;
            /// Returns all registered [`DeviceSource`] entries keyed by device name.
            device_sources -> BTreeMap<String, DeviceSource> = EMPTY_DEVICE_SOURCES . device_sources;
            /// Returns all device configurations keyed by canonical device name.
            devices -> BTreeMap<String, NeutralDeviceConfig> = EMPTY_DEVICES . devices;
            /// Returns all host endpoints keyed by host name.
            hosts -> BTreeMap<String, HostEndpoint> = EMPTY_HOSTS . hosts;
        }
        slice_field {
            /// Returns all recorded [`SnapshotFileParseStatus`] entries in load order.
            file_parse_statuses -> SnapshotFileParseStatus = file_parse_statuses;
            /// Returns all external BGP route announcements attached to this snapshot.
            external_bgp_announcements -> ExternalBgpAnnouncement = external_bgp_announcements;
            /// Returns all correlated end-host [`EndpointLocation`] records attached to
            /// this snapshot (populated by [`Self::apply_fact_bundle`]).
            endpoint_locations -> EndpointLocation = endpoint_locations;
        }
        map_get {
            /// Looks up the registered [`DeviceSource`] for `device_name`, if any.
            device_source(device_sources) -> DeviceSource;
            /// Looks up a device configuration by name.
            device(devices) -> NeutralDeviceConfig;
            /// Looks up a host endpoint by name.
            host(hosts) -> HostEndpoint;
        }
    }

    resolution_builders! {
        /// Registers resolved IP prefixes for a single FQDN / wildcard-FQDN hostname.
        with_fqdn_resolution,
        /// Registers a batch of FQDN / wildcard-FQDN -> IP prefix resolutions.
        with_fqdn_resolutions => insert_fqdn(IpPrefix);
        /// Registers resolved endpoints for a single ISDB service name.
        with_isdb_resolution,
        /// Registers a batch of ISDB service -> endpoint resolutions.
        with_isdb_resolutions => insert_isdb(IsdbServiceEndpoint);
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

    /// Records a [`SnapshotFileParseStatus`] entry for an auxiliary or cloud
    /// snapshot file (such as an AWS, Azure, or GCP JSON file).
    pub fn record_file_parse_status(&mut self, entry: SnapshotFileParseStatus) {
        self.data_mut().file_parse_statuses.push(entry);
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

    /// Returns a shared reference to the snapshot-level content-addressed [`AclStore`].
    pub fn acl_store(&self) -> &AclStore {
        self.inner
            .as_deref()
            .map_or(&EMPTY_ACL_STORE, |d| d.acl_cache.store())
    }

    /// Interns all IPv4 and IPv6 ACLs across every device in this snapshot.
    pub fn intern_device_acls(&mut self) -> AclMemoryStats {
        let data = self.data_mut();
        data.acl_cache.intern_devices(&data.devices);
        data.acl_cache.memory_stats()
    }

    delegate_acl_methods! {
        intern {
            /// Interns an IPv4 ACL for `device` into the snapshot [`AclStore`].
            intern_ipv4_acl => intern_ipv4(&IpAccessList) -> Arc<CanonicalIpv4Acl>;
            /// Interns a canonical IPv4 ACL for `device` into the snapshot [`AclStore`].
            intern_canonical_ipv4_acl => intern_canonical_ipv4(&Arc<CanonicalIpv4Acl>) -> Arc<CanonicalIpv4Acl>;
            /// Interns an IPv6 ACL for `device` into the snapshot [`AclStore`].
            intern_ipv6_acl => intern_ipv6(&Ipv6AccessList) -> Arc<CanonicalIpv6Acl>;
            /// Interns a canonical IPv6 ACL for `device` into the snapshot [`AclStore`].
            intern_canonical_ipv6_acl => intern_canonical_ipv6(&Arc<CanonicalIpv6Acl>) -> Arc<CanonicalIpv6Acl>;
        }
        lookup {
            /// Looks up the interned canonical IPv4 ACL bound to `(device, acl_name)`.
            interned_ipv4_acl => get_ipv4 -> Arc<CanonicalIpv4Acl>;
            /// Looks up the interned canonical IPv6 ACL bound to `(device, acl_name)`.
            interned_ipv6_acl => get_ipv6 -> Arc<CanonicalIpv6Acl>;
        }
    }

    /// Returns memory and deduplication statistics for interned ACLs in this snapshot.
    pub fn acl_memory_stats(&self) -> AclMemoryStats {
        self.inner
            .as_deref()
            .map_or_else(AclMemoryStats::default, |d| d.acl_cache.memory_stats())
    }

    /// Interns all object groups, service groups, and zone policies across every device.
    pub fn intern_device_policies(&mut self) -> FleetPolicyStats {
        let data = self.data_mut();
        data.policy_cache.clear();
        data.policy_cache.intern_devices_in_place(&mut data.devices);
        data.policy_cache.memory_stats()
    }

    /// Returns memory and deduplication statistics for interned firewall/policy
    /// objects and dormant structures across this snapshot.
    pub fn policy_memory_stats(&self) -> FleetPolicyStats {
        let Some(data) = self.inner.as_deref().filter(|d| !d.devices.is_empty()) else {
            return FleetPolicyStats::default();
        };
        if !data.policy_cache.is_empty() {
            let mut stats = data.policy_cache.memory_stats();
            stats.dormant_structures_count =
                data.devices.values().map(dormant_structure_count).sum();
            return stats;
        }
        data.devices
            .values()
            .fold(FleetPolicyStats::default(), |mut s, dev| {
                if let Some(sec) = dev.neutral.security.as_deref() {
                    s.total_object_group_bindings += sec.network_object_groups.len();
                    s.total_service_group_bindings += sec.service_object_groups.len();
                }
                s.dormant_structures_count += dormant_structure_count(dev);
                s
            })
    }

    /// Hydrates dormant structures for `device_name` from its residual tree or [`DeviceSource`].
    ///
    /// # Errors
    /// Returns an error if `device_name` is missing, has no hydration source, or lowering fails.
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
        let device = self
            .device(device_name)
            .ok_or_else(|| E::from(format!("device '{device_name}' not found in snapshot")))?;
        let dormant_count = dormant_structure_count(device);
        if dormant_count == 0 {
            return Ok(0);
        }

        let hydrated = if device.residual.is_empty() {
            let source = self.device_source(device_name).cloned().ok_or_else(|| {
                E::from(format!(
                    "device '{device_name}' has {dormant_count} dormant structure(s) but no residual tree or registered DeviceSource"
                ))
            })?;
            hydrate_from_source(&source)?
        } else {
            let promoted = hydrate_from_residual(device)?;
            let mut merged = device.clone();
            merge_hydrated_model(&mut merged.neutral, promoted.neutral);
            merged.residual = promoted.residual;
            merged
        };

        let mut hydrated = hydrated;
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

    /// Returns the raw (unfiltered) explicit Layer 1 topology, if supplied.
    pub fn raw_layer1(&self) -> Option<&Layer1Topology> {
        self.inner.as_deref().and_then(|d| d.layer1.as_ref())
    }

    /// Replaces the raw Layer 1 topology on this snapshot in place.
    pub(crate) fn set_layer1(&mut self, layer1: Layer1Topology) {
        self.data_mut().layer1 = Some(layer1);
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

    /// Applies an [`OperationalFactBundle`] (oper status, LLDP L1 links, ARP/MAC correlation).
    pub fn apply_fact_bundle(&mut self, bundle: &OperationalFactBundle) -> FactBundleReport {
        apply_fact_bundle_to_snapshot(self, bundle)
    }

    /// Resolves a device hostname (exact, case-insensitive, or short-hostname fallback).
    pub fn resolve_device_name(&self, name: &str) -> Option<&str> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let devices = self.devices();
        let short_target = short_hostname(trimmed);
        devices
            .get_key_value(trimmed)
            .map(|(k, _)| k.as_str())
            .or_else(|| {
                devices
                    .keys()
                    .find(|k| k.eq_ignore_ascii_case(trimmed))
                    .map(String::as_str)
            })
            .or_else(|| {
                devices
                    .keys()
                    .find(|k| short_hostname(k).eq_ignore_ascii_case(short_target))
                    .map(String::as_str)
            })
    }

    fn resolve_interface_parts(
        &self,
        device_name: &str,
        interface_name: &str,
    ) -> Option<(&str, &NeutralInterface)> {
        let device = self.devices().get(device_name)?;
        if let Some((key, iface)) = device.neutral.interfaces.get_key_value(interface_name) {
            return Some((key.as_str(), iface));
        }
        let target = canonicalize_interface_name(interface_name);
        device
            .neutral
            .interfaces
            .iter()
            .find(|(key, _)| canonical_interfaces_match(&target, &canonicalize_interface_name(key)))
            .map(|(key, iface)| (key.as_str(), iface))
    }

    /// Resolves `interface_name` on `device_name` to its exact key in
    /// `device.neutral.interfaces`, using canonical interface-name normalization
    /// (e.g., `Gi1/0/1` -> `GigabitEthernet1/0/1`) when an exact key is absent.
    pub fn resolve_interface_name(&self, device_name: &str, interface_name: &str) -> Option<&str> {
        self.resolve_interface_parts(device_name, interface_name)
            .map(|(key, _)| key)
    }

    /// Resolves `endpoint` to its canonical `(interface_name, &NeutralInterface)`
    /// pair on the target device.
    pub(crate) fn resolve_interface(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<(&str, &NeutralInterface)> {
        self.resolve_interface_parts(&endpoint.node, &endpoint.interface)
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
                .is_enabled()
                .then(|| NodeInterface::new(endpoint.node.clone(), iface_name.to_string()));
        }
        if let Some(device) = self.devices().get(&endpoint.node) {
            let target = canonicalize_interface_name(&endpoint.interface);
            if let Some(parent) = device
                .neutral
                .interfaces
                .values()
                .filter(|i| i.is_enabled())
                .filter_map(|i| i.name.rsplit_once('.').map(|(p, _)| p))
                .find(|p| canonical_interfaces_match(&target, &canonicalize_interface_name(p)))
            {
                return Some(NodeInterface::new(
                    endpoint.node.clone(),
                    parent.to_string(),
                ));
            }
        }
        self.hosts()
            .get(&endpoint.node)
            .filter(|h| h.enabled && h.interface.eq_ignore_ascii_case(&endpoint.interface))
            .map(HostEndpoint::node_interface)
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

    /// Iterates over all enabled interfaces across all devices in this snapshot.
    pub(crate) fn enabled_interfaces(
        &self,
    ) -> impl Iterator<Item = (&str, &NeutralDeviceConfig, &NeutralInterface)> {
        self.devices().iter().flat_map(|(name, dev)| {
            dev.neutral
                .interfaces
                .values()
                .filter(|i| i.is_enabled())
                .map(move |iface| (name.as_str(), dev, iface))
        })
    }

    /// Returns `true` if any device has an enabled tunnel interface.
    pub(crate) fn has_enabled_tunnels(&self) -> bool {
        self.enabled_interfaces()
            .any(|(_, _, i)| i.tunnel.is_some())
    }

    fn resolve_device_platform(
        &self,
        device_name: &str,
        device: &NeutralDeviceConfig,
    ) -> Option<Platform> {
        device
            .residual
            .source_platform
            .or_else(|| self.device_source(device_name).map(|src| src.platform))
    }

    pub(crate) fn device_requires_explicit_vlan_definition(
        &self,
        device_name: &str,
        device: &NeutralDeviceConfig,
    ) -> bool {
        device
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().vtp_mode)
            == Some(VtpMode::Transparent)
            || self.resolve_device_platform(device_name, device) == Some(Platform::JuniperJunos)
    }

    pub(crate) fn device_and_explicit_vlans(
        &self,
        device_name: &str,
    ) -> (Option<&NeutralDeviceConfig>, bool) {
        let device = self.device(device_name);
        let explicit =
            device.is_some_and(|d| self.device_requires_explicit_vlan_definition(device_name, d));
        (device, explicit)
    }

    /// Returns `true` when L2 VLAN forwarding on `device_name` is restricted to defined VLANs.
    #[must_use]
    pub fn requires_explicit_vlan_definition(&self, device_name: &str) -> bool {
        self.devices()
            .get(device_name)
            .is_some_and(|d| self.device_requires_explicit_vlan_definition(device_name, d))
    }

    /// Returns `true` if `vlan_id` is administratively active on `device_name`.
    pub fn is_vlan_active(&self, device_name: &str, vlan_id: u16) -> bool {
        self.devices().get(device_name).is_none_or(|d| {
            device_vlan_is_active(
                d,
                self.device_requires_explicit_vlan_definition(device_name, d),
                vlan_id,
            )
        })
    }

    /// Returns `true` if `vlan_id` is explicitly declared with `active = false`.
    pub(crate) fn is_vlan_explicitly_inactive(&self, device_name: &str, vlan_id: u16) -> bool {
        self.devices()
            .get(device_name)
            .and_then(|d| d.neutral.vlans()?.get(&vlan_id))
            .is_some_and(|v| !v.is_active())
    }

    /// Returns the effective switchport settings for `endpoint`, inheriting from its LAG parent.
    #[must_use]
    pub fn effective_switchport_settings(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<EffectiveSwitchportSettings> {
        effective_switchport_settings(self, endpoint)
    }

    /// Computes SVI operational status for standard (`1..=1005`) and extended (`1006..=4094`) VLANs.
    #[must_use]
    pub fn is_svi_operationally_up(
        &self,
        layer2: Option<&Layer2Topology>,
        endpoint: &NodeInterface,
    ) -> bool {
        is_svi_operationally_up(self, layer2, endpoint)
    }

    /// Records interface parent-child (`Bind`) and aggregate-member (`Aggregate`) dependencies.
    #[must_use]
    pub fn interface_dependencies(&self, device_name: &str) -> Vec<InterfaceDependency> {
        let Some(device) = self.devices().get(device_name) else {
            return Vec::new();
        };
        let mut deps = BTreeSet::new();
        let mut push_dep = |dependent: &str, target: &str, kind, inferred_parent| {
            deps.insert(InterfaceDependency {
                dependent: dependent.to_string(),
                target: target.to_string(),
                kind,
                inferred_parent,
            });
        };
        for iface in device.neutral.interfaces.values() {
            if let Some((parent, _)) = split_numeric_subinterface(&iface.name) {
                let resolved = self.resolve_interface_name(device_name, parent);
                push_dep(
                    &iface.name,
                    resolved.unwrap_or(parent),
                    InterfaceDependencyType::Bind,
                    resolved.is_none(),
                );
            }
            if let Some(bundle_name) = iface.bundle_id() {
                let resolved = self.resolve_interface_name(device_name, bundle_name);
                push_dep(
                    resolved.unwrap_or(bundle_name),
                    &iface.name,
                    InterfaceDependencyType::Aggregate,
                    resolved.is_none(),
                );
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

    /// Synthesizes the [`Layer3Topology`] from this snapshot's Layer 2 reachability or subnets.
    pub fn synthesize_layer3(&self) -> Layer3Topology {
        Layer3Topology::synthesize(self, &self.synthesize_layer2())
    }

    /// Synthesizes all topology layers (L1, L2, L3, VXLAN, tunnels, MLAG, IP owners) in one pass.
    pub fn synthesize(&self) -> SynthesizedTopology {
        let layer1 = self.synthesize_layer1();
        let layer2 = Layer2Topology::synthesize(self, layer1.as_ref());
        let has_tunnels = self.has_enabled_tunnels();
        let (mut has_vxlan, mut has_mlag, mut has_sdwan) = (false, false, false);
        for d in self.devices().values() {
            has_vxlan |= d.neutral.vxlan_vnis().is_some_and(|v| !v.is_empty());
            has_mlag |= d.neutral.mlag().is_some();
            has_sdwan |= d
                .neutral
                .overlays
                .as_deref()
                .is_some_and(|o| o.sdwan_overlay.is_some());
        }
        let tunnel_edges = if has_tunnels {
            synthesize_tunnel_edges(self)
        } else {
            Vec::new()
        };
        let layer3 =
            Layer3Topology::synthesize_with_context(self, &layer2, layer1.as_ref(), &tunnel_edges);
        let ip_owners = IpOwners::synthesize_with_tunnels(self, &layer2, &tunnel_edges);
        let stp = layer2.stp_arc();
        SynthesizedTopology {
            vxlan_edges: if has_vxlan {
                synthesize_vxlan_edges(self)
            } else {
                Vec::new()
            },
            mlag_pairs: if has_mlag {
                synthesize_mlag_pairs(self, layer1.as_ref())
            } else {
                Vec::new()
            },
            down_ipsec_tunnels: if has_tunnels {
                failed_ipsec_tunnel_interfaces(self, &tunnel_edges)
            } else {
                BTreeSet::new()
            },
            sdwan_overlay_edges: if has_sdwan {
                synthesize_sdwan_overlay_edges(self)
            } else {
                Vec::new()
            },
            layer1,
            layer2,
            layer3,
            tunnel_edges,
            ip_owners,
            stp,
        }
    }

    /// Computes per-device and fleet-wide IR modeling coverage metrics for this snapshot.
    #[must_use]
    pub fn modeling_coverage(&self) -> ModelingCoverageSummary {
        const TOP_PREFIX_LIMIT: usize = 10;
        let mut devices_out = Vec::with_capacity(self.devices().len());
        let (mut fleet_total, mut fleet_residual, mut fleet_modeled) = (0usize, 0usize, 0usize);
        let mut fleet_prefixes: BTreeMap<String, usize> = BTreeMap::new();

        for (device_name, device) in self.devices() {
            let platform = self
                .resolve_device_platform(device_name, device)
                .map_or("GENERIC", |p| p.as_str())
                .to_string();
            let mut residual_lines = 0usize;
            let mut dev_prefixes: BTreeMap<String, usize> = BTreeMap::new();

            for node_id in device.residual.tree.descendants(device.residual.tree.root) {
                let Some(node) = device.residual.tree.get(node_id) else {
                    continue;
                };
                if !node.is_leaf()
                    || device.residual.is_dormant_lineage(node_id)
                    || is_empty_or_comment_line(node.text.trim())
                {
                    continue;
                }
                residual_lines += 1;
                if let Some(prefix) = extract_residual_prefix(&device.residual.tree.path(node_id)) {
                    *dev_prefixes.entry(prefix.clone()).or_insert(0) += 1;
                    *fleet_prefixes.entry(prefix).or_insert(0) += 1;
                }
            }

            let raw_total = self
                .device_source(device_name)
                .and_then(|src| std::fs::read_to_string(&src.file_path).ok())
                .map(|t| {
                    t.lines()
                        .filter(|l| !is_empty_or_comment_line(l.trim()))
                        .count()
                })
                .filter(|&c| c >= residual_lines);
            let (total_lines, modeled_lines) = raw_total.map_or_else(
                || {
                    let est = estimate_modeled_lines(&device.neutral);
                    (est + residual_lines, est)
                },
                |raw| (raw, raw - residual_lines),
            );
            fleet_total += total_lines;
            fleet_residual += residual_lines;
            fleet_modeled += modeled_lines;
            devices_out.push(DeviceModelingCoverage {
                device: device_name.clone(),
                platform,
                total_lines,
                residual_lines,
                modeled_lines,
                coverage_pct: compute_coverage_pct(modeled_lines, total_lines, residual_lines),
                top_residual_prefixes: rank_top_prefixes(dev_prefixes, TOP_PREFIX_LIMIT),
            });
        }

        ModelingCoverageSummary {
            device_count: devices_out.len(),
            total_lines: fleet_total,
            residual_lines: fleet_residual,
            modeled_lines: fleet_modeled,
            fleet_coverage_pct: compute_coverage_pct(fleet_modeled, fleet_total, fleet_residual),
            devices: devices_out,
            top_residual_prefixes: rank_top_prefixes(fleet_prefixes, TOP_PREFIX_LIMIT),
        }
    }
}

fn is_empty_or_comment_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || ["!", "#", "//", "--"]
            .iter()
            .any(|p| trimmed.starts_with(p))
}

fn normalized_two_token_prefix(line: &str) -> Option<String> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?.to_ascii_lowercase();
    Some(match tokens.next() {
        Some(second) => format!("{first} {}", second.to_ascii_lowercase()),
        None => first,
    })
}

fn extract_residual_prefix(path: &[String]) -> Option<String> {
    let (first, leaf) = (path.first()?.trim(), path.last()?.trim());
    let first_lower = first.to_ascii_lowercase();
    let is_iface = ["interface ", "interfaces ", "set interfaces "]
        .iter()
        .any(|p| first_lower.starts_with(p));
    normalized_two_token_prefix(if path.len() > 1 && !is_iface {
        first
    } else {
        leaf
    })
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
    1 + [
        iface.description.is_some(),
        !iface.is_enabled(),
        iface.vrf().is_some(),
        iface.mtu.is_some(),
        iface.switchport_mode().is_some(),
        iface.access_vlan().is_some(),
        iface.native_vlan().is_some(),
        iface.allowed_vlans().is_some(),
        iface.bundle_id.is_some(),
        iface.ingress_ipv4_acl().is_some(),
        iface.egress_ipv4_acl().is_some(),
        iface.ingress_ipv6_acl().is_some(),
        iface.egress_ipv6_acl().is_some(),
        iface.isis().is_some(),
        iface.eigrp().is_some(),
        iface.tunnel.is_some(),
        iface.pbr_policy().is_some(),
        iface.stp().is_some(),
        iface.ospfv3().is_some(),
        iface.nac_policy().is_some(),
    ]
    .into_iter()
    .filter(|&b| b)
    .count()
        + iface.ipv4_addresses().len()
        + iface.ipv6_addresses().len()
        + iface.fhrp_groups().len()
}

fn sum_with_header<T>(iter: impl IntoIterator<Item = T>, f: impl Fn(T) -> usize) -> usize {
    iter.into_iter().map(|item| 1 + f(item)).sum()
}

fn estimate_modeled_lines(model: &NeutralConfig) -> usize {
    let (pol, rt) = (&model.policy, &model.routing);
    let mut count = usize::from(model.system.hostname.is_some())
        + usize::from(model.system.ip_forwarding.is_some())
        + usize::from(model.stp().is_some())
        + usize::from(model.mlag().is_some())
        + model.vrfs.len()
        + model.vlans().map_or(0, BTreeMap::len)
        + model
            .interfaces
            .values()
            .map(estimate_interface_lines)
            .sum::<usize>()
        + sum_with_header(pol.prefix_lists.values(), |p| p.entries.len())
        + sum_with_header(pol.community_lists.values(), |c| c.entries.len())
        + sum_with_header(pol.as_path_lists.values(), |a| a.entries.len())
        + sum_with_header(pol.route_policies.values(), |r| r.statements.len())
        + sum_with_header(&rt.ospf_processes, |p| p.networks.len() + p.areas.len())
        + rt.ospfv3_processes.len()
        + rt.isis_processes.len()
        + sum_with_header(&rt.eigrp_processes, |p| p.networks.len())
        + sum_with_header(&rt.rip_processes, |p| p.networks.len())
        + sum_with_header(&rt.bgp_processes, |p| {
            p.neighbors.len() + p.networks.len() + p.aggregates.len()
        })
        + rt.static_routes.len()
        + rt.track_objects.len();
    if let Some(sec) = model.security.as_deref() {
        count += sum_with_header(sec.ipv4_acls.values(), |a| a.lines.len())
            + sum_with_header(sec.ipv6_acls.values(), |a| a.lines.len())
            + sec.network_object_groups.len()
            + sec.service_object_groups.len()
            + sec.nat_pools.len()
            + sec.nat_rules.len()
            + sec.security_zones.len()
            + sec.zone_policies.len();
    }
    if let Some(ovl) = model.overlays.as_deref() {
        count +=
            sum_with_header(ovl.pbr_policies.values(), |p| p.entries.len()) + ovl.vxlan_vnis.len();
    }
    if let Some(svc) = model.services.as_deref() {
        count += svc.lb_pools.len() + svc.virtual_servers.len();
    }
    if let Some(mgmt) = model.management.as_deref() {
        count += mgmt.aaa.login_lists.len() + mgmt.observability.snmp.communities.len();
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
    macro_rules! merge_maps {
        ($t:expr, $p:expr => $($f:ident),+ $(,)?) => {
            $(merge_map(&mut $t.$f, $p.$f);)+
        };
    }
    if let Some(p_sec) = promoted.security {
        let t_sec = target.security_mut();
        merge_maps!(t_sec, p_sec => ipv4_acls, ipv6_acls, nat_pools, security_zones);
        merge_catalog_map(
            &mut t_sec.network_object_groups,
            p_sec.network_object_groups,
        );
        merge_catalog_map(
            &mut t_sec.service_object_groups,
            p_sec.service_object_groups,
        );
        if !p_sec.zone_policies.is_empty() {
            let existing: BTreeSet<String> =
                t_sec.zone_policies.iter().map(|r| r.name.clone()).collect();
            t_sec.zone_policies.extend(
                p_sec
                    .zone_policies
                    .into_iter()
                    .filter(|r| !existing.contains(&r.name)),
            );
        }
    }
    if !promoted.policy.is_empty() {
        let (p_pol, t_pol) = (Arc::unwrap_or_clone(promoted.policy), target.policy_mut());
        merge_maps!(t_pol, p_pol => prefix_lists, community_lists, as_path_lists, route_policies, route_conditions);
    }
    if let Some(p_ovl) = promoted.overlays {
        merge_map(&mut target.overlays_mut().pbr_policies, p_ovl.pbr_policies);
    }
    if let Some(p_svc) = promoted.services {
        let t_svc = target.services_mut();
        merge_maps!(t_svc, p_svc => lb_pools, virtual_servers, nac_user_roles);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NetworkObjectGroup, StructureId, StructureKind};

    fn make_net_group(name: &str, ip: [u8; 4], len: u8) -> Arc<NetworkObjectGroup> {
        let mut grp = NetworkObjectGroup::new(name);
        grp.prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::from(ip), len).expect("valid prefix"));
        Arc::new(grp)
    }

    fn device_with_net_group(name: &str, grp: Arc<NetworkObjectGroup>) -> NeutralDeviceConfig {
        let mut model = NeutralConfig::default();
        model
            .security_mut()
            .network_object_groups
            .insert(name.to_owned(), grp);
        NeutralDeviceConfig::from_model(model)
    }

    #[test]
    fn device_source_and_cold_hydration_promote_dormant_structures() {
        let mut model = NeutralConfig::default();
        model.dormant_structures_mut().insert(StructureId::new(
            StructureKind::NetworkObjectGroup,
            "ORPHAN_NET",
        ));
        let mut snap =
            NetworkSnapshot::new().with_device("fw-1", NeutralDeviceConfig::from_model(model));
        let src_expected = DeviceSource::new(Platform::FortinetFortios, "/tmp/fw-1.cfg");
        snap.set_device_source("fw-1", src_expected.clone());

        assert_eq!(snap.device_source("fw-1"), Some(&src_expected));
        assert_eq!(snap.policy_memory_stats().dormant_structures_count, 1);

        let promoted = snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "fw-1",
                |_dev| panic!("residual is empty; should hydrate from DeviceSource"),
                |src| {
                    assert_eq!(src.platform, Platform::FortinetFortios);
                    assert_eq!(src.file_path, "/tmp/fw-1.cfg");
                    Ok(device_with_net_group(
                        "ORPHAN_NET",
                        make_net_group("ORPHAN_NET", [192, 0, 2, 0], 24),
                    ))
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
        let grp = make_net_group("SHARED", [198, 51, 100, 0], 24);
        let batch = (0..5).map(|idx| {
            (
                format!("fw-{idx}"),
                device_with_net_group("SHARED", Arc::new((*grp).clone())),
            )
        });

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices(batch);

        let stats = snap.policy_memory_stats();
        assert_eq!(stats.unique_object_groups, 1);
        assert_eq!(stats.total_object_group_bindings, 5);
        assert_eq!(stats.dormant_structures_count, 0);
        assert!(stats.interned_policy_bytes > 0);
    }
}
