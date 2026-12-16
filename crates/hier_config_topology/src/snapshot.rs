//! Immutable multi-device network snapshot and host endpoint definitions.

use crate::acl_intern::{AclMemoryStats, FleetPolicyStats, FleetPolicyStore, SnapshotAclCache};
use crate::advanced::{
    IpOwners, MlagPeerPair, TunnelEdge, VxlanEdge, synthesize_mlag_pairs, synthesize_tunnel_edges,
    synthesize_vxlan_edges,
};
use crate::fact_bundle::{
    EndpointLocation, FactBundleReport, OperationalFactBundle, apply_fact_bundle_to_snapshot,
};
use crate::layer1::{Layer1Topology, canonical_interfaces_match, canonicalize_interface_name};
use crate::layer2::Layer2Topology;
use crate::layer3::Layer3Topology;
use crate::nfv_sdwan::{SdWanOverlayEdge, synthesize_sdwan_overlay_edges};
use crate::stp::StpTopology;
use hier_config_core::Platform;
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
                .map(|d| d.model.dormant_structures.len())
                .sum();
            return stats;
        }
        let mut stats = FleetPolicyStats::default();
        for dev in data.devices.values() {
            stats.total_object_group_bindings += dev.model.network_object_groups.len();
            stats.total_service_group_bindings += dev.model.service_object_groups.len();
            stats.dormant_structures_count += dev.model.dormant_structures.len();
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
    ///   and merges the promoted structures into `device.model`.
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
                device.model.dormant_structures.len(),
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
                merge_hydrated_model(&mut device.model, promoted.model);
                device.model.dormant_structures.clear();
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
        hydrated.model.dormant_structures.clear();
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
    /// `device.model.interfaces`, using canonical interface-name normalization
    /// (e.g., `Gi1/0/1` -> `GigabitEthernet1/0/1`) when an exact key is absent.
    pub fn resolve_interface_name(&self, device_name: &str, interface_name: &str) -> Option<&str> {
        let device = self.devices().get(device_name)?;
        if let Some((key, _)) = device.model.interfaces.get_key_value(interface_name) {
            return Some(key.as_str());
        }
        let target = canonicalize_interface_name(interface_name);
        device
            .model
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
        if let Some((key, iface)) = device.model.interfaces.get_key_value(&endpoint.interface) {
            return Some((key.as_str(), iface));
        }
        let target = canonicalize_interface_name(&endpoint.interface);
        device
            .model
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
            for iface in device.model.interfaces.values() {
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

    /// Returns `true` if `vlan_id` is administratively active on `device_name`.
    ///
    /// A VLAN that is not explicitly declared in `NeutralConfig::vlans` is
    /// treated as active unless explicitly configured with `active = false`.
    pub fn is_vlan_active(&self, device_name: &str, vlan_id: u16) -> bool {
        self.devices()
            .get(device_name)
            .and_then(|device| device.model.vlans.get(&vlan_id))
            .is_none_or(|vlan| vlan.active)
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
        let has_tunnels = self.devices().values().any(|d| {
            d.model
                .interfaces
                .values()
                .any(|i| i.enabled && i.tunnel.is_some())
        });
        let tunnel_edges = if has_tunnels {
            synthesize_tunnel_edges(self)
        } else {
            Vec::new()
        };
        let layer3 =
            Layer3Topology::synthesize_with_context(self, &layer2, layer1.as_ref(), &tunnel_edges);
        let has_vxlan = self
            .devices()
            .values()
            .any(|d| !d.model.vxlan_vnis.is_empty());
        let vxlan_edges = if has_vxlan {
            synthesize_vxlan_edges(self)
        } else {
            Vec::new()
        };
        let has_mlag = self.devices().values().any(|d| d.model.mlag.is_some());
        let mlag_pairs = if has_mlag {
            synthesize_mlag_pairs(self, layer1.as_ref())
        } else {
            Vec::new()
        };
        let ip_owners = IpOwners::synthesize(self, &layer2);
        let has_sdwan = self
            .devices()
            .values()
            .any(|d| d.model.sdwan_overlay.is_some());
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
        }
    }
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
    merge_map(&mut target.ipv4_acls, promoted.ipv4_acls);
    merge_map(&mut target.ipv6_acls, promoted.ipv6_acls);
    merge_catalog_map(
        &mut target.network_object_groups,
        promoted.network_object_groups,
    );
    merge_catalog_map(
        &mut target.service_object_groups,
        promoted.service_object_groups,
    );
    merge_map(&mut target.prefix_lists, promoted.prefix_lists);
    merge_map(&mut target.community_lists, promoted.community_lists);
    merge_map(&mut target.as_path_lists, promoted.as_path_lists);
    merge_map(&mut target.route_policies, promoted.route_policies);
    merge_map(&mut target.nat_pools, promoted.nat_pools);
    merge_map(&mut target.pbr_policies, promoted.pbr_policies);
    merge_map(&mut target.security_zones, promoted.security_zones);
    merge_map(&mut target.lb_pools, promoted.lb_pools);
    merge_map(&mut target.virtual_servers, promoted.virtual_servers);
    merge_map(&mut target.nac_user_roles, promoted.nac_user_roles);
    if !promoted.zone_policies.is_empty() {
        let existing: BTreeSet<String> = target
            .zone_policies
            .iter()
            .map(|r| r.name.clone())
            .collect();
        for rule in promoted.zone_policies {
            if !existing.contains(&rule.name) {
                target.zone_policies.push(rule);
            }
        }
    }
    target
        .defined_structures
        .extend(promoted.defined_structures);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NetworkObjectGroup, StructureId, StructureKind};

    #[test]
    fn device_source_and_cold_hydration_promote_dormant_structures() {
        let mut model = NeutralConfig::default();
        model.dormant_structures.insert(StructureId::new(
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
                    full.network_object_groups
                        .insert("ORPHAN_NET".to_owned(), Arc::new(grp));
                    Ok(NeutralDeviceConfig::from_model(full))
                },
            )
            .expect("hydration succeeds");

        assert_eq!(promoted, 1);
        let fw = snap.device("fw-1").expect("fw-1 present");
        assert!(fw.model.dormant_structures.is_empty());
        assert!(fw.model.network_object_groups.contains_key("ORPHAN_NET"));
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
