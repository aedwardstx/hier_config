//! Vendor-neutral device configuration schema (`NeutralConfig` and `NeutralDeviceConfig`).

use crate::eigrp_rip::{EigrpInterfaceConfig, EigrpProcess, RipProcess};
use crate::evpn::{
    EvpnType2Route, FirstHopRedundancyGroup, MlagDomain, TunnelConfig, VlanRewrite, VxlanVniConfig,
};
use crate::firewall::{FirewallSessionConfig, SecurityZone, ZonePolicyRule};
use crate::ipv6_routing::{Ospfv3InterfaceConfig, Ospfv3Process};
use crate::isis::{IsisInterfaceConfig, IsisProcess};
use crate::linux_tc::{LinuxMangleRule, LinuxPolicyRule, LinuxTrafficControl};
use crate::load_balancer::{LoadBalancerPool, VirtualServer};
use crate::nac::{NacUserRole, SwitchportNacPolicy};
use crate::nfv_sdwan::{SdWanOverlayConfig, TransparentBridgeChain};
use crate::policy_fwd::{NatPool, NatRule, NetworkObjectGroup, PbrPolicy, ServiceObjectGroup};
use crate::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags};
use crate::residual::ResidualConfig;
use crate::routing::{
    AsPathAccessList, BgpOrigin, BgpProcess, CommunityList, OspfProcess, TrackObject,
};
use crate::secret::{SecretValue, serialize_with_secrets};
use crate::stp::{DeviceRole, StpConfig, StpInterfaceConfig};
use crate::vrf_leak::{OspfAdvancedConfig, RibGroup, VrfLeakConfig};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Default VRF name used when a route or interface is in the global routing table.
pub const DEFAULT_VRF: &str = "default";

const fn default_true() -> bool {
    true
}

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

/// Vendor-neutral Virtual Routing and Forwarding (VRF) definition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralVrf {
    /// Canonical VRF name.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional route distinguisher (e.g. `65001:100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_distinguisher: Option<String>,
    /// Import route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub import_route_targets: BTreeSet<String>,
    /// Export route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub export_route_targets: BTreeSet<String>,
}

/// Vendor-neutral Layer 2 VLAN definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralVlan {
    /// IEEE 802.1Q VLAN ID (`1..=4094`).
    pub id: u16,
    /// Optional VLAN name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether the VLAN is administratively active (not shut down/suspended).
    #[serde(default = "default_true")]
    pub active: bool,
}

impl NeutralVlan {
    /// Creates an active VLAN with the given numeric ID.
    pub const fn new(id: u16) -> Self {
        Self {
            id,
            name: None,
            active: true,
        }
    }
}

/// Switchport encapsulation mode for Layer 2 / Layer 3 interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchportMode {
    /// Access port carrying a single untagged VLAN.
    Access,
    /// 802.1Q trunk carrying one or more tagged VLANs (and optional native VLAN).
    Trunk,
    /// Routed Layer 3 interface (`no switchport`).
    Routed,
}

/// Vendor-neutral network interface definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralInterface {
    /// Canonical interface name (e.g. `GigabitEthernet0/1`, `Ethernet1`, `ge-0/0/0.0`).
    pub name: String,
    /// Optional interface description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administrative status (`true` = up, `false` = shutdown).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// VRF membership (`None` denotes the default/global VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Optional Layer 3/interface MTU in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Configured IPv4 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<Ipv4Prefix>,
    /// Configured IPv6 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<Ipv6Prefix>,
    /// Layer 2 / Layer 3 switchport mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switchport_mode: Option<SwitchportMode>,
    /// Access VLAN when `switchport_mode == Some(SwitchportMode::Access)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_vlan: Option<u16>,
    /// Native (untagged) VLAN on a trunk interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_vlan: Option<u16>,
    /// Allowed VLAN IDs on a trunk interface.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_vlans: BTreeSet<u16>,
    /// Parent LAG/bundle interface name (e.g. `Port-Channel1`, `ae0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Inbound IPv4 ACL name applied on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv4_acl: Option<String>,
    /// Outbound IPv4 ACL name applied on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv4_acl: Option<String>,
    /// Inbound IPv6 ACL name applied on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv6_acl: Option<String>,
    /// Outbound IPv6 ACL name applied on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv6_acl: Option<String>,
    /// Optional IS-IS per-interface configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<IsisInterfaceConfig>,
    /// Optional EIGRP / link-metric per-interface configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eigrp: Option<EigrpInterfaceConfig>,
    /// Optional 802.1Q VLAN tag rewrite action on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_rewrite: Option<VlanRewrite>,
    /// First-Hop Redundancy Protocol (VRRP/HSRP) groups configured on this interface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fhrp_groups: Vec<FirstHopRedundancyGroup>,
    /// Optional GRE/IPsec tunnel configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelConfig>,
    /// Optional Policy-Based Routing (PBR) policy name applied on ingress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pbr_policy: Option<String>,
    /// Optional per-interface Spanning Tree Protocol configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<StpInterfaceConfig>,
    /// Optional per-interface `OSPFv3` configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospfv3: Option<Ospfv3InterfaceConfig>,
    /// Optional per-switchport Network Access Control (802.1X / MAB) policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nac_policy: Option<SwitchportNacPolicy>,
}

impl NeutralInterface {
    /// Creates an administratively enabled interface with the given canonical name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: None,
            enabled: true,
            vrf: None,
            mtu: None,
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            switchport_mode: None,
            access_vlan: None,
            native_vlan: None,
            allowed_vlans: BTreeSet::new(),
            bundle_id: None,
            ingress_ipv4_acl: None,
            egress_ipv4_acl: None,
            ingress_ipv6_acl: None,
            egress_ipv6_acl: None,
            isis: None,
            eigrp: None,
            vlan_rewrite: None,
            fhrp_groups: Vec::new(),
            tunnel: None,
            pbr_policy: None,
            stp: None,
            ospfv3: None,
            nac_policy: None,
        }
    }
}

/// Action taken by an ACL or prefix-list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclAction {
    /// Permit matching traffic/prefixes.
    Permit,
    /// Deny/drop matching traffic/prefixes.
    Deny,
}

/// Single ordered rule in an IPv4 access control list.
///
/// Supports both numbered IOS/EOS entries (`sequence`) and named Junos terms (`name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclLine {
    /// Optional term/line name (used by Junos firewall filters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional explicit sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Permit or deny action.
    pub action: AclAction,
    /// IP protocol selector.
    #[serde(default)]
    pub protocol: IpProtocol,
    /// Source IPv4 prefix (`None` matches any source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_prefix: Option<Ipv4Prefix>,
    /// Destination IPv4 prefix (`None` matches any destination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_prefix: Option<Ipv4Prefix>,
    /// Source L4 port ranges (empty matches any source port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ports: Vec<PortRange>,
    /// Destination L4 port ranges (empty matches any destination port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRange>,
    /// Optional TCP flag bitmask match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<TcpFlags>,
    /// Optional ICMP type selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// Optional ICMP code selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
    /// Whether matches are logged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    /// Optional source network object-group name (`object-group <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_object_group: Option<String>,
    /// Optional destination network object-group name (`object-group <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_object_group: Option<String>,
    /// Optional service object-group name (`object-group <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_object_group: Option<String>,
}

/// Named IPv4 access control list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAccessList {
    /// ACL or filter name.
    pub name: String,
    /// Ordered match/action entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<AclLine>,
}

/// Single ordered rule in an IPv6 access control list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6AclLine {
    /// Optional term/line name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional explicit sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Permit or deny action.
    pub action: AclAction,
    /// IP protocol selector.
    #[serde(default)]
    pub protocol: IpProtocol,
    /// Source IPv6 prefix (`None` matches any source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_prefix: Option<Ipv6Prefix>,
    /// Destination IPv6 prefix (`None` matches any destination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_prefix: Option<Ipv6Prefix>,
    /// Source L4 port ranges (empty matches any source port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ports: Vec<PortRange>,
    /// Destination L4 port ranges (empty matches any destination port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRange>,
    /// Optional TCP flag bitmask match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<TcpFlags>,
    /// Optional `ICMPv6` type selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// Optional `ICMPv6` code selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
    /// Whether matches are logged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
}

/// Named IPv6 access control list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6AccessList {
    /// ACL or filter name.
    pub name: String,
    /// Ordered match/action entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Ipv6AclLine>,
}

/// Single entry inside a [`PrefixList`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixListEntry {
    /// Optional sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Permit or deny action.
    pub action: AclAction,
    /// Base prefix to match.
    pub prefix: IpPrefix,
    /// Optional `ge` minimum prefix length bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_prefix_len: Option<u8>,
    /// Optional `le` maximum prefix length bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_prefix_len: Option<u8>,
}

/// Named IP prefix list used by route policies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixList {
    /// Prefix-list name.
    pub name: String,
    /// Ordered prefix match entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<PrefixListEntry>,
}

/// Action taken by a [`RoutePolicyStatement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePolicyAction {
    /// Accept/permit the route.
    Permit,
    /// Reject/deny the route.
    Deny,
}

/// Single ordered statement/term in a [`RoutePolicy`] (route-map / policy-statement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicyStatement {
    /// Optional term name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Permit or deny decision.
    pub action: RoutePolicyAction,
    /// Prefix-list names matched by this statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_prefix_lists: Vec<String>,
    /// IP access-list names or numbers matched by this statement (`match ip address <acl>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_acls: Vec<String>,
    /// Community-list names (or literal community values) matched by this statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_communities: Vec<String>,
    /// AS-path access-list names matched by this statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_as_path_lists: Vec<String>,
    /// Optional inline AS-path regular expression matched by this statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_as_path_regex: Option<String>,
    /// Optional BGP local-preference override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_local_preference: Option<u32>,
    /// Optional metric/MED override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_metric: Option<u32>,
    /// Optional next-hop IP override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_next_hop: Option<IpAddr>,
    /// AS numbers to prepend to the BGP AS path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_as_path_prepend: Vec<u32>,
    /// Communities replacing the route's community set when non-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_communities: Vec<String>,
    /// Communities added to the route's community set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_communities: Vec<String>,
    /// Communities or community-list names deleted from the route's community set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delete_communities: Vec<String>,
    /// Optional BGP ORIGIN override (`set origin igp|egp|incomplete`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_origin: Option<BgpOrigin>,
    /// Optional administrative route tag override (`set tag <n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_tag: Option<u32>,
    /// Optional `continue [seq]` target sequence number (`Some(0)` = next clause).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continue_seq: Option<u32>,
    /// Optional sub-policy chained from this statement (`call <name>` / `apply <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_policy: Option<String>,
    /// Optional RPL minimum AS-path length predicate (`as-path length ge <n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_as_path_length_ge: Option<u32>,
    /// Optional RPL maximum AS-path length predicate (`as-path length le <n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_as_path_length_le: Option<u32>,
    /// Negated prefix-list predicates (`not destination in <set>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_not_prefix_lists: Vec<String>,
    /// Negated community predicates (`not community matches-any <set>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_not_communities: Vec<String>,
    /// Optional negated AS-path regex predicate (`not as-path passes-through ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_not_as_path_regex: Option<String>,
}

impl RoutePolicyStatement {
    /// Creates an empty [`RoutePolicyStatement`] with the given [`RoutePolicyAction`].
    #[must_use]
    pub const fn new(action: RoutePolicyAction) -> Self {
        Self {
            name: None,
            sequence: None,
            action,
            match_prefix_lists: Vec::new(),
            match_acls: Vec::new(),
            match_communities: Vec::new(),
            match_as_path_lists: Vec::new(),
            match_as_path_regex: None,
            set_local_preference: None,
            set_metric: None,
            set_next_hop: None,
            set_as_path_prepend: Vec::new(),
            set_communities: Vec::new(),
            add_communities: Vec::new(),
            delete_communities: Vec::new(),
            set_origin: None,
            set_tag: None,
            continue_seq: None,
            call_policy: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_not_prefix_lists: Vec::new(),
            match_not_communities: Vec::new(),
            match_not_as_path_regex: None,
        }
    }
}

/// Named routing policy (`route-map`, Junos `policy-statement`, etc.).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePolicy {
    /// Policy name.
    pub name: String,
    /// Ordered policy statements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<RoutePolicyStatement>,
}

/// Next-hop target for a [`StaticRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StaticRouteNextHop {
    /// Forward to a next-hop IP address.
    Ip {
        /// Next-hop IP address.
        address: IpAddr,
    },
    /// Forward out of an egress interface.
    Interface {
        /// Canonical egress interface name.
        interface: String,
    },
    /// Forward to a next-hop IP via a specific egress interface.
    InterfaceAndIp {
        /// Canonical egress interface name.
        interface: String,
        /// Next-hop IP address.
        address: IpAddr,
    },
    /// Drop matching packets (`Null0` / `discard` / `reject`).
    Discard,
    /// Leak/lookup in another VRF table.
    NextVrf {
        /// Target VRF name.
        vrf: String,
    },
}

/// Vendor-neutral static route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute {
    /// VRF owning this static route (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// Destination prefix.
    pub prefix: IpPrefix,
    /// Forwarding target.
    pub next_hop: StaticRouteNextHop,
    /// Optional administrative distance (preference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_distance: Option<u8>,
    /// Optional route tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u32>,
    /// Optional object tracker ID gating installation of this static route (`track <id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_id: Option<u32>,
}

/// Kind of named configuration structure tracked for reference analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructureKind {
    /// IPv4 access control list.
    Ipv4Acl,
    /// IPv6 access control list.
    Ipv6Acl,
    /// IP prefix list.
    PrefixList,
    /// Routing policy / route-map.
    RoutePolicy,
    /// VRF instance.
    Vrf,
    /// Layer 2 VLAN.
    Vlan,
    /// Interface.
    Interface,
}

/// Canonical identifier for a defined or referenced named structure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StructureId {
    /// Category of the structure.
    pub kind: StructureKind,
    /// Name of the structure.
    pub name: String,
}

impl StructureId {
    /// Creates a new [`StructureId`].
    pub fn new(kind: StructureKind, name: impl Into<String>) -> Self {
        Self {
            kind,
            name: name.into(),
        }
    }
}

/// Reference from a configuration context to a named [`StructureId`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StructureRef {
    /// Target structure being referenced.
    pub target: StructureId,
    /// Human-readable location where the reference occurs (e.g. `interface GigabitEthernet0/1 ingress_ipv4_acl`).
    pub context: String,
    /// Optional source configuration line text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_text: Option<String>,
}

/// Vendor-neutral model of a single network device's configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralConfig {
    /// Device hostname, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Optional functional device role in the network topology.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_role: Option<DeviceRole>,
    /// Optional explicit IP forwarding toggle (`false` for pure L2 switches / end-hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_forwarding: Option<bool>,
    /// Optional device-level Spanning Tree Protocol configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<StpConfig>,
    /// Defined VRF instances keyed by canonical VRF name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vrfs: BTreeMap<String, NeutralVrf>,
    /// Defined VLANs keyed by VLAN ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vlans: BTreeMap<u16, NeutralVlan>,
    /// Configured interfaces keyed by canonical interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interfaces: BTreeMap<String, NeutralInterface>,
    /// Configured IPv4 ACLs keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ipv4_acls: BTreeMap<String, IpAccessList>,
    /// Configured IPv6 ACLs keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ipv6_acls: BTreeMap<String, Ipv6AccessList>,
    /// Configured IPv4 network object-groups keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub network_object_groups: BTreeMap<String, NetworkObjectGroup>,
    /// Configured service object-groups keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_object_groups: BTreeMap<String, ServiceObjectGroup>,
    /// Configured NAT address pools keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nat_pools: BTreeMap<String, NatPool>,
    /// Configured ordered NAT translation rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nat_rules: Vec<NatRule>,
    /// Configured Policy-Based Routing (PBR) policies keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pbr_policies: BTreeMap<String, PbrPolicy>,
    /// Configured prefix lists keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prefix_lists: BTreeMap<String, PrefixList>,
    /// Configured BGP community lists keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub community_lists: BTreeMap<String, CommunityList>,
    /// Configured BGP AS-path access lists keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub as_path_lists: BTreeMap<String, AsPathAccessList>,
    /// Configured route policies keyed by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_policies: BTreeMap<String, RoutePolicy>,
    /// Configured OSPF routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ospf_processes: Vec<OspfProcess>,
    /// Configured `OSPFv3` (IPv6) routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ospfv3_processes: Vec<Ospfv3Process>,
    /// Advanced OSPF process settings keyed by `ospf_advanced_key(vrf, process_id)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ospf_advanced: BTreeMap<String, OspfAdvancedConfig>,
    /// Per-VRF route leaking policies keyed by canonical VRF name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vrf_leak_configs: BTreeMap<String, VrfLeakConfig>,
    /// Junos `routing-options rib-groups` definitions keyed by rib-group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rib_groups: BTreeMap<String, RibGroup>,
    /// Configured IS-IS routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isis_processes: Vec<IsisProcess>,
    /// Configured EIGRP routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eigrp_processes: Vec<EigrpProcess>,
    /// Configured RIP routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rip_processes: Vec<RipProcess>,
    /// Configured BGP routing processes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bgp_processes: Vec<BgpProcess>,
    /// Configured static routes across VRFs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_routes: Vec<StaticRoute>,
    /// Configured object trackers keyed by numeric track ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_objects: BTreeMap<u32, TrackObject>,
    /// Named structures defined in this configuration (for `unusedStructures`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub defined_structures: BTreeSet<StructureId>,
    /// Named structure references (for `undefinedReferences`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structure_references: Vec<StructureRef>,
    /// Modeled credentials/secrets keyed by logical identifier, redacted by default.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, SecretValue>,
    /// VXLAN L2/L3 VNI mappings keyed by VNI ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vxlan_vnis: BTreeMap<u32, VxlanVniConfig>,
    /// Optional MLAG / Cisco NX-OS vPC domain configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlag: Option<MlagDomain>,
    /// Locally originated EVPN Type-2 (MAC/IP) advertisements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_evpn_type2_routes: Vec<EvpnType2Route>,
    /// Transparent L2/SFC bump-in-the-wire NFV bridge chains configured on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transparent_bridges: Vec<TransparentBridgeChain>,
    /// Optional SD-WAN overlay and application-aware path selection configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdwan_overlay: Option<SdWanOverlayConfig>,
    /// Configured load-balancer backend pools keyed by pool name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lb_pools: BTreeMap<String, LoadBalancerPool>,
    /// Configured load-balancer virtual servers (VIPs) keyed by virtual-server name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub virtual_servers: BTreeMap<String, VirtualServer>,
    /// Named security zones keyed by canonical zone name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub security_zones: BTreeMap<String, SecurityZone>,
    /// Ordered zone-to-zone firewall policy rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zone_policies: Vec<ZonePolicyRule>,
    /// Device-level stateful firewall session tracking configuration.
    #[serde(default, skip_serializing_if = "FirewallSessionConfig::is_default")]
    pub firewall_sessions: FirewallSessionConfig,
    /// Linux policy-based routing rules (`ip rule`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linux_policy_rules: Vec<LinuxPolicyRule>,
    /// Linux netfilter mangle rules (`iptables *mangle` / `nftables` mark/DSCP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linux_mangle_rules: Vec<LinuxMangleRule>,
    /// Linux Traffic Control (`tc`) qdiscs, classes, and filters.
    #[serde(default, skip_serializing_if = "LinuxTrafficControl::is_empty")]
    pub linux_tc: LinuxTrafficControl,
    /// Whether global 802.1X / NAC authentication is enabled on the device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nac_global_enabled: bool,
    /// Named AAA authorization user roles keyed by role name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nac_user_roles: BTreeMap<String, NacUserRole>,
}

impl NeutralConfig {
    /// Creates an empty [`NeutralConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Recursively shrinks heap-allocated `Vec` capacities across the entire
    /// configuration model to fit their current lengths.
    ///
    /// Reduces steady-state memory footprint for large multi-device snapshots
    /// after lowering completes.
    pub fn shrink_to_fit(&mut self) {
        self.shrink_interfaces_and_acls();
        self.shrink_routing_and_policies();
        self.shrink_firewall_and_services();
    }

    fn shrink_interfaces_and_acls(&mut self) {
        for iface in self.interfaces.values_mut() {
            iface.ipv4_addresses.shrink_to_fit();
            iface.ipv6_addresses.shrink_to_fit();
            iface.fhrp_groups.shrink_to_fit();
            if let Some(nac) = &mut iface.nac_policy {
                nac.auth_priority.shrink_to_fit();
            }
        }
        for acl in self.ipv4_acls.values_mut() {
            acl.lines.shrink_to_fit();
            for line in &mut acl.lines {
                line.src_ports.shrink_to_fit();
                line.dst_ports.shrink_to_fit();
            }
        }
        for acl in self.ipv6_acls.values_mut() {
            acl.lines.shrink_to_fit();
            for line in &mut acl.lines {
                line.src_ports.shrink_to_fit();
                line.dst_ports.shrink_to_fit();
            }
        }
        for group in self.network_object_groups.values_mut() {
            group.prefixes.shrink_to_fit();
            group.nested_groups.shrink_to_fit();
        }
        for group in self.service_object_groups.values_mut() {
            group.entries.shrink_to_fit();
            for entry in &mut group.entries {
                entry.src_ports.shrink_to_fit();
                entry.dst_ports.shrink_to_fit();
            }
            group.nested_groups.shrink_to_fit();
        }
        self.nat_rules.shrink_to_fit();
        for policy in self.pbr_policies.values_mut() {
            policy.entries.shrink_to_fit();
        }
    }

    fn shrink_routing_and_policies(&mut self) {
        for pl in self.prefix_lists.values_mut() {
            pl.entries.shrink_to_fit();
        }
        for cl in self.community_lists.values_mut() {
            cl.entries.shrink_to_fit();
            for entry in &mut cl.entries {
                entry.communities.shrink_to_fit();
            }
        }
        for apl in self.as_path_lists.values_mut() {
            apl.entries.shrink_to_fit();
        }
        for rp in self.route_policies.values_mut() {
            rp.statements.shrink_to_fit();
            for stmt in &mut rp.statements {
                stmt.match_prefix_lists.shrink_to_fit();
                stmt.match_acls.shrink_to_fit();
                stmt.match_communities.shrink_to_fit();
                stmt.match_as_path_lists.shrink_to_fit();
                stmt.set_as_path_prepend.shrink_to_fit();
                stmt.set_communities.shrink_to_fit();
                stmt.add_communities.shrink_to_fit();
                stmt.delete_communities.shrink_to_fit();
                stmt.match_not_prefix_lists.shrink_to_fit();
                stmt.match_not_communities.shrink_to_fit();
            }
        }
        self.ospf_processes.shrink_to_fit();
        for proc in &mut self.ospf_processes {
            proc.networks.shrink_to_fit();
        }
        self.ospfv3_processes.shrink_to_fit();
        for rg in self.rib_groups.values_mut() {
            rg.import_ribs.shrink_to_fit();
        }
        self.isis_processes.shrink_to_fit();
        self.eigrp_processes.shrink_to_fit();
        for proc in &mut self.eigrp_processes {
            proc.networks.shrink_to_fit();
        }
        self.rip_processes.shrink_to_fit();
        for proc in &mut self.rip_processes {
            proc.networks.shrink_to_fit();
        }
        self.bgp_processes.shrink_to_fit();
        for proc in &mut self.bgp_processes {
            proc.confederation_peers.shrink_to_fit();
            proc.dynamic_peer_ranges.shrink_to_fit();
            proc.networks.shrink_to_fit();
            proc.aggregates.shrink_to_fit();
            for pg in proc.peer_groups.values_mut() {
                pg.import_policy_chain.shrink_to_fit();
                pg.export_policy_chain.shrink_to_fit();
            }
            for nbr in proc.neighbors.values_mut() {
                nbr.import_policy_chain.shrink_to_fit();
                nbr.export_policy_chain.shrink_to_fit();
            }
            if let Some(v6) = &mut proc.ipv6_unicast {
                v6.networks.shrink_to_fit();
                v6.activated_neighbors.shrink_to_fit();
            }
        }
        self.static_routes.shrink_to_fit();
    }

    fn shrink_firewall_and_services(&mut self) {
        self.structure_references.shrink_to_fit();
        self.local_evpn_type2_routes.shrink_to_fit();
        self.transparent_bridges.shrink_to_fit();
        if let Some(sdwan) = &mut self.sdwan_overlay {
            sdwan.path_policies.shrink_to_fit();
            for policy in &mut sdwan.path_policies {
                policy.preferred_colors.shrink_to_fit();
                policy.backup_colors.shrink_to_fit();
            }
        }
        for pool in self.lb_pools.values_mut() {
            pool.members.shrink_to_fit();
        }
        self.zone_policies.shrink_to_fit();
        for rule in &mut self.zone_policies {
            rule.src_prefixes.shrink_to_fit();
            rule.dst_prefixes.shrink_to_fit();
            rule.ip_protocols.shrink_to_fit();
            rule.dst_ports.shrink_to_fit();
        }
        self.linux_policy_rules.shrink_to_fit();
        self.linux_mangle_rules.shrink_to_fit();
        self.linux_tc.qdiscs.shrink_to_fit();
        self.linux_tc.classes.shrink_to_fit();
        self.linux_tc.filters.shrink_to_fit();
        for filter in &mut self.linux_tc.filters {
            filter.actions.shrink_to_fit();
        }
    }

    /// Serializes this model to JSON, redacting [`SecretValue`] fields unless
    /// `include_secrets` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self, include_secrets: bool) -> Result<String, serde_json::Error> {
        serialize_with_secrets(include_secrets, || serde_json::to_string_pretty(self))
    }
}

/// Complete device configuration envelope pairing a typed [`NeutralConfig`]
/// with its [`ResidualConfig`] tree of unmodeled vendor commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralDeviceConfig {
    /// Modeled vendor-neutral configuration.
    pub model: NeutralConfig,
    /// Unmodeled vendor-specific commands preserved as a first-class `Tree`.
    pub residual: ResidualConfig,
}

impl NeutralDeviceConfig {
    /// Creates an envelope from an explicit model and residual tree.
    pub const fn new(model: NeutralConfig, residual: ResidualConfig) -> Self {
        Self { model, residual }
    }

    /// Creates a residual-free device configuration from a programmatic model.
    pub fn from_model(model: NeutralConfig) -> Self {
        Self {
            model,
            residual: ResidualConfig::empty(),
        }
    }

    /// Serializes this device envelope to JSON, redacting [`SecretValue`] fields
    /// unless `include_secrets` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self, include_secrets: bool) -> Result<String, serde_json::Error> {
        serialize_with_secrets(include_secrets, || serde_json::to_string_pretty(self))
    }
}
