//! Vendor-neutral device configuration schema (`NeutralConfig`).

use crate::catalog::CatalogMap;
pub use crate::device::{DeviceConfig, NeutralDeviceConfig};
use crate::evpn::{MlagDomain, VxlanVniConfig};
use crate::firewall::{FilterInterfaceMatch, SecurityZone, ZonePolicyRule};
pub use crate::interface::{
    EvpnEsiConfig, InterfaceConfig, NeutralInterface, StaticArpEntry, SwitchportMode, UrpfMode,
};
use crate::load_balancer::{LoadBalancerPool, VirtualServer};
use crate::management::ManagementConfig;
use crate::mpls::MplsConfig;
use crate::overlays::OverlayTeConfig;
use crate::policy_fwd::{NatPool, NatRule, PbrPolicy};
use crate::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch,
};
use crate::qos::{QosClassMap, QosMatchCriterion};
use crate::routing::{
    AsPathAccessList, BgpOrigin, CommunityList, MetricOp, PolicyCatalog, RouteExistenceCondition,
    RouteMetricMatch, RouteSourceProtocol, RoutingConfig, TrackKind,
};
use crate::secret::{SecretValue, serialize_with_secrets};
use crate::security::SecurityConfig;
use crate::services::ServiceConfig;
use crate::srv6::Srv6Config;
use crate::stp::StpConfig;
use crate::switching::SwitchingConfig;
use crate::system::SystemIdentity;
use crate::vendor_ext::VendorExtension;
use crate::vrf_leak::VrfLeakConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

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
    /// Optional per-VRF maximum ECMP paths cap on IGP routes (e.g. `Some(1)` on SR-OS unless `ecmp <N>`, LV#200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ecmp_paths: Option<u32>,
    /// Optional per-VRF route-leaking policy absorbed directly onto this VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leak_policy: Option<Box<VrfLeakConfig>>,
}

/// Canonical alias for [`NeutralVrf`].
pub type VrfConfig = NeutralVrf;

impl NeutralVrf {
    /// Returns a mutable reference to this VRF's [`VrfLeakConfig`], allocating on demand.
    pub fn leak_policy_mut(&mut self) -> &mut VrfLeakConfig {
        let name = self.name.clone();
        self.leak_policy.get_or_insert_with(|| {
            Box::new(VrfLeakConfig {
                vrf: name,
                ..VrfLeakConfig::default()
            })
        })
    }
}

/// Optional vendor-neutral VLAN extensions stored behind `Option<Box<...>>` on [`NeutralVlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanExtensions {
    /// Whether this VLAN is designated as a voice VLAN (`vlan <id> / voice` on `ProCurve`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub voice: bool,
    /// Configured trunk groups bound to this VLAN (e.g., EOS `vlan <id> / trunk group <name>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trunk_groups: Vec<String>,
    /// Private-VLAN mode (`"primary"`, `"community"`, `"isolated"` on NX-OS/IOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_vlan_mode: Option<String>,
    /// Private-VLAN secondary association list (`private-vlan association <range>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_vlan_association: Option<String>,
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
    /// Optional boxed VLAN extensions (voice, trunk groups, private-VLAN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Box<VlanExtensions>>,
}

impl NeutralVlan {
    /// Creates an active VLAN with the given numeric ID.
    pub const fn new(id: u16) -> Self {
        Self {
            id,
            name: None,
            active: true,
            extensions: None,
        }
    }

    /// Returns a mutable reference to the boxed [`VlanExtensions`], allocating on first use.
    pub fn extensions_mut(&mut self) -> &mut VlanExtensions {
        self.extensions
            .get_or_insert_with(|| Box::new(VlanExtensions::default()))
    }
}

/// Junos SRX chassis cluster fabric redundancy mode (`set chassis fabric redundancy-mode ...`, #10400).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FabricRedundancyMode {
    /// Active/backup redundancy mode (`redundant`, Junos SRX default).
    Redundant,
    /// Active/active increased-bandwidth fabric mode (`increased-bandwidth`).
    IncreasedBandwidth,
}

/// DHCP relay / IP helper-address entry on an interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DhcpHelperAddress {
    /// Target DHCP server IP address.
    pub address: IpAddr,
    /// Optional source interface (`source-interface <iface>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_interface: Option<String>,
    /// Optional VRF context (`vrf <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

/// Boxed per-interface L2/L3 service attributes (`8 B` when absent on [`crate::InterfaceProtocols`]).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceServicesConfig {
    /// Configured DHCP relay / `ip helper-address` targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_helpers: Vec<DhcpHelperAddress>,
    /// Voice VLAN ID (`switchport voice vlan <id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_vlan: Option<u16>,
    /// Power-over-Ethernet administrative state (`Some(false)` = `no power-over-ethernet`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poe_enabled: Option<bool>,
    /// Explicit interface speed string (e.g. `"10000"`, `"forced 10000full"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<String>,
    /// IPv4 ICMP redirects setting (`Some(false)` = `no ip redirects`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_redirects: Option<bool>,
    /// IPv6 ICMP redirects setting (`Some(false)` = `no ipv6 redirects`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_redirects: Option<bool>,
    /// sFlow sampling enablement (`Some(true)` = `sflow enable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sflow_enabled: Option<bool>,
    /// Whether PIM sparse-mode is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pim_sparse_mode: bool,
    /// Optional PIM local-interface override (`pim ipv4 local-interface <iface>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim_local_interface: Option<String>,
    /// Whether IGMP is enabled on this interface (`ip igmp enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub igmp_enabled: bool,
    /// Optional Aruba AOS-CX VSX active-gateway IPv4 address (`active-gateway ip <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_gateway_ip: Option<Ipv4Addr>,
    /// Optional Aruba AOS-CX VSX active-gateway virtual MAC (`active-gateway ip mac <mac>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_gateway_mac: Option<String>,
    /// Whether loop-protect is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub loop_protect: bool,
    /// Optional loop-protect VLAN list (`loop-protect vlan <spec>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_protect_vlans: Option<String>,
    /// Optional `QoS` trust mode (`qos trust dscp|cos`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_trust: Option<String>,
    /// Whether IPv6 is explicitly enabled on this interface/SVI (`ipv6 enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6_enabled: bool,
    /// Optional IPv6 DHCP client mode (e.g., `"full"` for `ipv6 address dhcp full`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_dhcp_mode: Option<String>,
    /// Optional switchport description (`switchport description <text>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switchport_description: Option<String>,
    /// Per-HSRP-group plaintext authentication secrets (`hsrp <id> / authentication text <key>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hsrp_auth_text: BTreeMap<u16, SecretValue>,
    /// Optional UDLD port mode (`aggressive`, `normal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udld_mode: Option<String>,
    /// Explicit CDP enablement (`Some(true)` = `cdp`, `Some(false)` = `no cdp enable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_enabled: Option<bool>,
    /// Attached NetFlow/IPFIX flow monitor statements (e.g. `"flow ipv4 monitor M sampler S ingress"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_monitors: Vec<String>,
    /// Inbound `QoS` service-policy name (`service-policy input <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_policy_in: Option<String>,
    /// Outbound `QoS` service-policy name (`service-policy output <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_policy_out: Option<String>,
    /// LACP fallback mode (`individual`, `static`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lacp_fallback_mode: Option<String>,
    /// LACP fallback timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lacp_fallback_timeout: Option<u32>,
    /// Storm-control thresholds keyed by traffic class (`broadcast`, `multicast`, `unknown-unicast`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub storm_control: BTreeMap<String, String>,
    /// Additional non-secret per-interface flags/toggles (e.g. `"negotiation auto"`, `"nmsp attachment suppress"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub extra_flags: BTreeSet<String>,
    /// Additional non-secret per-interface key-value attributes (e.g. `"vsx-sync" -> "active-gateways policies"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_kv: BTreeMap<String, String>,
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

macro_rules! define_acl_line {
    (
        $(#[$struct_meta:meta])*
        $line_name:ident,
        $prefix_ty:ty,
        $(#[$list_meta:meta])*
        $list_name:ident
    ) => {
        $(#[$struct_meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $line_name {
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
            /// Source prefix (`None` matches any source).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub src_prefix: Option<$prefix_ty>,
            /// Destination prefix (`None` matches any destination).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub dst_prefix: Option<$prefix_ty>,
            /// Source L4 port ranges (empty matches any source port).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub src_ports: Vec<PortRange>,
            /// Destination L4 port ranges (empty matches any destination port).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub dst_ports: Vec<PortRange>,
            /// Optional TCP flag bitmask match.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tcp_flags: Option<TcpFlags>,
            /// Optional ICMP / `ICMPv6` type selector.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icmp_type: Option<u8>,
            /// Optional ICMP / `ICMPv6` code selector.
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
            /// Optional `DiffServ` Code Point (DSCP) match values (`0..=63`, #8232, #7950).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub dscps: Vec<u8>,
            /// Optional TTL / Hop-Limit match condition (`ttl|hop-limit eq|neq|gt|lt|range ...`, #8232).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ttl: Option<TtlMatch>,
            /// Whether this ACE requires an established connection-tracker session (`tracked`, #8232).
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub tracked: bool,
            /// Optional Junos `from interface` / `from interface-group` match condition (#6186).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub interface_match: Option<FilterInterfaceMatch>,
        }

        impl $line_name {
            /// Creates an unconstrained ACL line with the given [`AclAction`].
            #[must_use]
            pub const fn new(action: AclAction) -> Self {
                Self {
                    name: None,
                    sequence: None,
                    action,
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
                }
            }
        }

        $(#[$list_meta])*
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $list_name {
            /// ACL or filter name.
            pub name: String,
            /// Ordered match/action entries.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub lines: Vec<$line_name>,
        }
    };
}

define_acl_line!(
    /// Single ordered rule in an IPv4 access control list.
    ///
    /// Supports both numbered IOS/EOS entries (`sequence`) and named Junos terms (`name`).
    AclLine,
    Ipv4Prefix,
    /// Named IPv4 access control list.
    IpAccessList
);

define_acl_line!(
    /// Single ordered rule in an IPv6 access control list.
    Ipv6AclLine,
    Ipv6Prefix,
    /// Named IPv6 access control list.
    Ipv6AccessList
);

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
    /// Optional AS number replacing every ASN in the route's AS path (`set as-path replace all ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_as_path_replace_all: Option<u32>,
    /// Next-hop/egress interface names matched by this statement (`match interface <iface>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_interfaces: Vec<String>,
    /// Optional Junos `from color <n>` predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_color: Option<u32>,
    /// Optional Junos `from color2 <n>` predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_color2: Option<u32>,
    /// Optional Junos `then color <n>` mutation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_color: Option<u32>,
    /// Optional Junos `then color2 <n>` mutation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_color2: Option<u32>,
    /// Subroutine policies evaluated as boolean match predicates (`from policy <P>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_policies: Vec<String>,
    /// Optional Junos `then default-action accept|reject` setting protocol/chain fallback action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_default_action: Option<RoutePolicyAction>,
    /// Non-terminating fallthrough flag (advances to next term/policy without setting `matched_permit`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fallthrough: bool,
    /// Optional signed or absolute metric mutation (`set metric <val>|+<val>|-<val>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_metric_op: Option<MetricOp>,
    /// Named route-existence conditions matched by this statement (`from condition <name>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_conditions: Vec<String>,
    /// Routing-instance / VRF names matched by this statement (`from instance <name>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_instances: Vec<String>,
    /// Whether `then next-hop self` is enabled on this statement (applied on BGP export only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub set_next_hop_self: bool,
    /// Optional Junos `then metric expression metric multiplier <m>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_metric_multiplier: Option<u32>,
    /// Optional Junos `then metric expression ... offset <o>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_metric_offset: Option<i64>,
    /// Source routing protocols matched by this statement (`from protocol <proto>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_protocols: Vec<String>,
    /// Optional Cisco/EOS BGP weight mutation (`set weight <w>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_weight: Option<u32>,
    /// Whether communities are explicitly cleared (`set` followed by `delete` removing all members).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clear_communities: bool,
    /// Optional metric/deviation match predicate (`match metric [external] <val> [+- <dev>]`, #2070).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_metric: Option<RouteMetricMatch>,
    /// Source routing protocols matched by this statement (`match source-protocol ...`, #2070).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_source_protocols: Vec<RouteSourceProtocol>,
    /// Optional relative or absolute `local-preference` operation (`add` / `subtract` / `set`, #8172).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_local_preference_op: Option<MetricOp>,
    /// Explicit post-match control flow and original-vs-intermediate match semantics.
    #[serde(default, skip_serializing_if = "TermFlow::is_default")]
    pub on_match: TermFlow,
}

/// Explicit per-statement post-match control flow for a [`RoutePolicyStatement`].
///
/// Makes [`RoutePolicy`] 100% self-contained and vendor-neutral so policies from
/// Cisco IOS/NX-OS/Arista EOS (`continue`, `match_original: true`) and Juniper Junos /
/// Cisco IOS-XR (`next term` / `pass`, `match_original: false`) compose cleanly on the
/// same [`NeutralConfig`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TermFlow {
    /// Terminate policy evaluation with this statement's [`RoutePolicyAction`].
    #[default]
    Terminate,
    /// Continue evaluating subsequent terms in the same policy.
    NextTerm {
        /// Optional jump target sequence number (`None` = immediately following statement).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_seq: Option<u32>,
        /// When `true` (Cisco IOS/NX-OS/Arista EOS `continue`), subsequent statements match
        /// against the **original** incoming route attributes while mutations accumulate.
        /// When `false` (Junos `next term` / IOS-XR `pass`), subsequent statements match
        /// against the **intermediate** mutated route.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        match_original: bool,
    },
    /// Exit the current policy and fall through to the next policy in the chain
    /// (Junos `next policy`).
    NextPolicy {
        /// When `true`, subsequent policies match against the original incoming route.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        match_original: bool,
    },
}

impl TermFlow {
    /// Returns `true` when `self` is [`Self::Terminate`] (used by serde skip).
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Terminate)
    }
}

impl RoutePolicyStatement {
    /// Resolves the effective [`TermFlow`] for this statement, honoring explicit
    /// `on_match` first and falling back to legacy `continue_seq` / `fallthrough` flags.
    #[must_use]
    pub const fn effective_on_match(&self) -> TermFlow {
        if !matches!(self.on_match, TermFlow::Terminate) {
            return self.on_match;
        }
        if self.fallthrough {
            if matches!(self.continue_seq, Some(u32::MAX)) {
                return TermFlow::NextPolicy {
                    match_original: false,
                };
            }
            return TermFlow::NextTerm {
                target_seq: None,
                match_original: false,
            };
        }
        if let Some(seq) = self.continue_seq {
            if seq == u32::MAX {
                return TermFlow::NextPolicy {
                    match_original: false,
                };
            }
            return TermFlow::NextTerm {
                target_seq: if seq == 0 { None } else { Some(seq) },
                match_original: false,
            };
        }
        TermFlow::Terminate
    }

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
            set_as_path_replace_all: None,
            match_interfaces: Vec::new(),
            match_color: None,
            match_color2: None,
            set_color: None,
            set_color2: None,
            match_policies: Vec::new(),
            set_default_action: None,
            fallthrough: false,
            set_metric_op: None,
            match_conditions: Vec::new(),
            match_instances: Vec::new(),
            set_next_hop_self: false,
            set_metric_multiplier: None,
            set_metric_offset: None,
            match_protocols: Vec::new(),
            set_weight: None,
            clear_communities: false,
            match_metric: None,
            match_source_protocols: Vec::new(),
            set_local_preference_op: None,
            on_match: TermFlow::Terminate,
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

impl RoutePolicy {
    /// Returns `true` when every statement in this policy is independent of
    /// destination prefix, ACL, interface, and sub-policy calls, allowing
    /// callers to memoize evaluation outcomes solely by BGP path attributes
    /// (`PathAttrId`).
    #[must_use]
    pub fn is_prefix_independent(&self) -> bool {
        self.statements.iter().all(|stmt| {
            stmt.match_prefix_lists.is_empty()
                && stmt.match_not_prefix_lists.is_empty()
                && stmt.match_acls.is_empty()
                && stmt.match_interfaces.is_empty()
                && stmt.match_metric.is_none()
                && stmt.match_source_protocols.is_empty()
                && stmt.call_policy.is_none()
                && stmt.match_policies.is_empty()
                && stmt.match_conditions.is_empty()
                && stmt.match_protocols.is_empty()
        })
    }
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
    /// Optional explicit BGP AS path configured on this static route (e.g. Junos `as-path path`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path: Vec<u32>,
    /// Optional Junos `color` attribute on this static route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    /// Optional Junos `color2` attribute on this static route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color2: Option<u32>,
    /// Whether recursive next-hop resolution is disabled (direct-connected next-hop only, LV#45).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_resolve: bool,
}

impl StaticRoute {
    /// Creates a new [`StaticRoute`] in [`DEFAULT_VRF`] with default optional attributes.
    #[must_use]
    pub fn new(prefix: IpPrefix, next_hop: StaticRouteNextHop) -> Self {
        Self {
            vrf: DEFAULT_VRF.to_string(),
            prefix,
            next_hop,
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        }
    }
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
    /// IPv4 network object-group.
    NetworkObjectGroup,
    /// L4 service object-group.
    ServiceObjectGroup,
    /// BGP community list.
    CommunityList,
    /// BGP AS-path access list.
    AsPathAccessList,
    /// NAT address pool.
    NatPool,
    /// Policy-Based Routing (PBR) policy.
    PbrPolicy,
    /// Firewall security zone.
    SecurityZone,
    /// Firewall zone-to-zone policy rule.
    FirewallPolicy,
    /// Load-balancer backend pool.
    LbPool,
    /// Load-balancer virtual server (VIP).
    VirtualServer,
    /// AAA / NAC authorization user role.
    NacUserRole,
    /// Named route-existence condition (`policy-options condition <name> if-route-exists`).
    RouteCondition,
    /// `QoS` traffic classification map (`class-map`, #1835).
    QosClassMap,
    /// Named BFD timer/authentication profile (`bfd-template`).
    BfdProfile,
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

fn is_routing_empty(r: &RoutingConfig) -> bool {
    r.is_empty()
}

fn is_policy_empty(p: &PolicyCatalog) -> bool {
    p.is_empty()
}

/// Pure Ring 1 vendor-neutral declarative configuration intent (`<= 256 B` stack footprint).
///
/// Organizes device intent into 10 cohesive domains with cold-boxed optional sub-domains
/// and `Arc`-interned `PolicyCatalog` / `ManagementConfig` for fleet-wide deduplication.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeutralConfig {
    /// Core device identity (`hostname`, `device_role`, `ip_forwarding`).
    #[serde(default, skip_serializing_if = "SystemIdentity::is_empty")]
    pub system: SystemIdentity,
    /// Defined VRF instances keyed by canonical VRF name (with per-VRF `leak_policy`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vrfs: BTreeMap<String, NeutralVrf>,
    /// Configured interfaces keyed by canonical interface name (`<= 128 B`/interface).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interfaces: BTreeMap<String, InterfaceConfig>,
    /// Cohesive routing protocol domain (`static`, `bgp`, `ospf`, `ospfv3`, `isis`, `eigrp`, `rip`, `bfd`, `track`).
    #[serde(default, skip_serializing_if = "is_routing_empty")]
    pub routing: Box<RoutingConfig>,
    /// Content-addressable, `Arc`-shared routing policy catalog (`prefix_lists`, `community_lists`, `as_path_lists`, `route_policies`, `route_conditions`).
    #[serde(default, skip_serializing_if = "is_policy_empty")]
    pub policy: Arc<PolicyCatalog>,
    /// Optional Layer 2 switching domain (`vlans`, `stp`, `mlag`, `transparent_bridges`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switching: Option<Box<SwitchingConfig>>,
    /// Optional security, packet filtering, NAT, and zone-firewall domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Box<SecurityConfig>>,
    /// Optional overlay, MPLS/SRv6 TE, SD-WAN, and PBR domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlays: Option<Box<OverlayTeConfig>>,
    /// Optional network services domain (`lb_pools`, `virtual_servers`, `qos_class_maps`, `nac`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Box<ServiceConfig>>,
    /// Optional Ring 1b vendor-neutral Management-Plane config (`Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<Arc<ManagementConfig>>,
    /// Open extension namespace (`"avd"`, `"netbox"`, `"anta"`, etc.) — `8 B` when unused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<Box<BTreeMap<String, serde_json::Value>>>,
    /// Modeled credentials/secrets keyed by logical identifier, redacted by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Box<BTreeMap<String, SecretValue>>>,
    /// Named structures intentionally left dormant during [`crate::LoweringMode::ActiveOnly`] lowering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dormant_structures: Option<Box<BTreeSet<StructureId>>>,
    /// Temporary Milestone A field (removed in Milestone B Phase 3 when replaced by derived `StructureGraph`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defined_structures: Option<Box<BTreeSet<StructureId>>>,
    /// Temporary Milestone A field (removed in Milestone B Phase 3 when replaced by derived `StructureGraph`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure_references: Option<Box<Vec<StructureRef>>>,
}

/// Per-vendor read-modify-write semantics for multi-term BGP route policies
/// (`continue`, `next term`, `call_policy`, and policy chains, #8853).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum PolicyVendorSemantics {
    /// Mutate-in-place / read-intermediate semantics (Junos `next term`, Cisco
    /// IOS-XR RPL, FRR): subsequent `match` clauses and read-modify-write actions
    /// observe mutations performed by earlier terms.
    #[default]
    ReadIntermediate,
    /// Cisco IOS / Arista EOS / NX-OS `route-map ... continue` semantics:
    /// subsequent `match` clauses evaluate against the **original** input route,
    /// while write actions accumulate into the output route.
    ReadOriginalMatches,
    /// Full read-original semantics: both subsequent `match` clauses and
    /// read-modify-write actions (additive/delete communities, relative LP/MED
    /// updates, AS-path prepends) read from the original input route.
    ReadOriginalAll,
}

impl PolicyVendorSemantics {
    /// Junos `policy-statement` semantics (`ReadIntermediate`).
    #[must_use]
    pub const fn junos() -> Self {
        Self::ReadIntermediate
    }

    /// Cisco IOS-XR RPL semantics (`ReadIntermediate`).
    #[must_use]
    pub const fn cisco_xr() -> Self {
        Self::ReadIntermediate
    }

    /// Cisco IOS `route-map ... continue` semantics (`ReadOriginalMatches`).
    #[must_use]
    pub const fn cisco_ios() -> Self {
        Self::ReadOriginalMatches
    }

    /// Arista EOS `route-map ... continue` semantics (`ReadOriginalMatches`).
    #[must_use]
    pub const fn arista_eos() -> Self {
        Self::ReadOriginalMatches
    }

    /// Cisco NX-OS `route-map ... continue` semantics (`ReadOriginalMatches`).
    #[must_use]
    pub const fn cisco_nxos() -> Self {
        Self::ReadOriginalMatches
    }

    /// Returns `true` if `match` clauses read the original input route rather than
    /// intermediate mutations.
    #[must_use]
    pub const fn matches_read_original(self) -> bool {
        matches!(self, Self::ReadOriginalMatches | Self::ReadOriginalAll)
    }

    /// Returns `true` if read-modify-write actions read the original input route
    /// rather than intermediate mutations.
    #[must_use]
    pub const fn writes_read_original(self) -> bool {
        matches!(self, Self::ReadOriginalAll)
    }
}

/// VLAN Trunking Protocol (VTP) operating mode on Cisco/compatible switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VtpMode {
    /// VTP server mode.
    Server,
    /// VTP client mode.
    Client,
    /// VTP transparent mode (only locally defined VLANs are forwarded).
    Transparent,
    /// VTP disabled/off.
    Off,
}

/// AAA server protocol type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AaaServerProtocol {
    /// TACACS+ server.
    TacacsPlus,
    /// RADIUS server.
    Radius,
    /// LDAP directory server.
    Ldap,
    /// Other/vendor-specific AAA server protocol.
    Other,
}

/// Ordered AAA server entry preserving configured failover priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AaaServer {
    /// Server IP address or hostname.
    pub address: String,
    /// AAA protocol used to contact this server.
    pub protocol: AaaServerProtocol,
    /// Optional server-group name (e.g. `"TACACS-CORP"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Optional VRF used to reach this server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

impl AaaServer {
    /// Creates a new [`AaaServer`] entry with the given address and protocol.
    pub fn new(address: impl Into<String>, protocol: AaaServerProtocol) -> Self {
        Self {
            address: address.into(),
            protocol,
            group: None,
            vrf: None,
        }
    }
}

/// Vendor-neutral AAA login authentication method list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AaaLoginMethodList {
    /// Method list name (e.g. `"default"`, `"CONSOLE"`).
    pub list_name: String,
    /// Ordered authentication methods (e.g. `["group", "tacacs+", "local"]` or `["none"]`).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Optional raw source line text for reporting provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<String>,
}

/// Vendor-neutral SNMP community access entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnmpCommunity {
    /// Community string (stored in [`SecretValue`] for safe redaction).
    pub community: SecretValue,
    /// Canonical access mode (`"ro"` or `"rw"`).
    pub access_mode: String,
    /// Optional client ACL name or prefix restriction (`None` = unrestricted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_filter: Option<String>,
}

macro_rules! impl_config_box_mut {
    ($($(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty),* $(,)?) => {
        $(
            $(#[$meta])*
            pub fn $fn_name(&mut self) -> &mut $ty {
                self.$field.get_or_insert_with(|| Box::new(<$ty>::default()))
            }
        )*
    };
}

macro_rules! impl_config_getters {
    (opt_field: $box_field:ident => $($(#[$meta:meta])* $fn_name:ident : $sub:ident -> $ret:ty),* $(,)?) => {
        $(
            $(#[$meta])*
            #[must_use]
            pub fn $fn_name(&self) -> Option<&$ret> {
                self.$box_field.as_deref().map(|d| &d.$sub)
            }
        )*
    };
    (opt_ref: $box_field:ident => $($(#[$meta:meta])* $fn_name:ident : $sub:ident -> $ret:ty),* $(,)?) => {
        $(
            $(#[$meta])*
            #[must_use]
            pub fn $fn_name(&self) -> Option<&$ret> {
                self.$box_field.as_deref().and_then(|d| d.$sub.as_ref())
            }
        )*
    };
    (opt_deref: $box_field:ident => $($(#[$meta:meta])* $fn_name:ident : $sub:ident -> $ret:ty),* $(,)?) => {
        $(
            $(#[$meta])*
            #[must_use]
            pub fn $fn_name(&self) -> Option<&$ret> {
                self.$box_field.as_deref().and_then(|d| d.$sub.as_deref())
            }
        )*
    };
    (opt_slice: $box_field:ident => $($(#[$meta:meta])* $fn_name:ident : $sub:ident -> $elem:ty),* $(,)?) => {
        $(
            $(#[$meta])*
            #[must_use]
            pub fn $fn_name(&self) -> &[$elem] {
                self.$box_field.as_deref().map_or(&[], |d| d.$sub.as_slice())
            }
        )*
    };
    (policy: $($(#[$meta:meta])* $fn_name:ident : $sub:ident -> $ret:ty),* $(,)?) => {
        $(
            $(#[$meta])*
            #[must_use]
            pub fn $fn_name(&self) -> &$ret {
                &self.policy.$sub
            }
        )*
    };
}

macro_rules! shrink_opt_domains {
    ($self:ident, $($field:ident),* $(,)?) => {
        $(
            if let Some(d) = &mut $self.$field {
                if d.is_empty() {
                    $self.$field = None;
                } else {
                    d.shrink_to_fit();
                }
            }
        )*
    };
}

macro_rules! drop_if_empty {
    ($self:ident, $($field:ident),* $(,)?) => {
        $(
            if $self.$field.as_deref().is_some_and(|c| c.is_empty()) {
                $self.$field = None;
            }
        )*
    };
}

struct ClosureQueue {
    active: BTreeSet<StructureId>,
    worklist: Vec<StructureId>,
}

impl ClosureQueue {
    const fn new() -> Self {
        Self {
            active: BTreeSet::new(),
            worklist: Vec::new(),
        }
    }

    fn push(&mut self, kind: StructureKind, name: &str) {
        let id = StructureId::new(kind, name);
        if self.active.insert(id.clone()) {
            self.worklist.push(id);
        }
    }

    fn push_opt(&mut self, kind: StructureKind, name: Option<&str>) {
        if let Some(name) = name {
            self.push(kind, name);
        }
    }

    fn push_all<'a>(&mut self, kind: StructureKind, names: impl IntoIterator<Item = &'a str>) {
        for name in names {
            self.push(kind, name);
        }
    }

    fn push_vlan(&mut self, vlan: u16) {
        self.push(StructureKind::Vlan, &vlan.to_string());
    }

    fn push_opt_vlan(&mut self, vlan: Option<u16>) {
        if let Some(vlan) = vlan {
            self.push_vlan(vlan);
        }
    }

    fn push_acl_maybe_v6(&mut self, name: &str, sec: Option<&SecurityConfig>) {
        self.push(StructureKind::Ipv4Acl, name);
        if sec.is_some_and(|s| s.ipv6_acls.contains_key(name)) {
            self.push(StructureKind::Ipv6Acl, name);
        }
    }
}

impl NeutralConfig {
    /// Creates an empty [`NeutralConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the configured hostname, if set.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        self.system.hostname.as_deref()
    }

    /// Sets the device hostname.
    pub fn set_hostname(&mut self, hostname: impl Into<String>) {
        self.system.hostname = Some(hostname.into());
    }

    /// Returns a mutable reference to this device's [`PolicyCatalog`], copy-on-write cloning the `Arc` on demand.
    pub fn policy_mut(&mut self) -> &mut PolicyCatalog {
        Arc::make_mut(&mut self.policy)
    }

    impl_config_box_mut!(
        /// Returns a mutable reference to this device's [`SwitchingConfig`], allocating on demand.
        switching_mut => switching: SwitchingConfig,
        /// Returns a mutable reference to this device's [`SecurityConfig`], allocating on demand.
        security_mut => security: SecurityConfig,
        /// Returns a mutable reference to this device's [`OverlayTeConfig`], allocating on demand.
        overlays_mut => overlays: OverlayTeConfig,
        /// Returns a mutable reference to this device's [`ServiceConfig`], allocating on demand.
        services_mut => services: ServiceConfig,
        /// Returns a mutable reference to the open `custom` extension map, allocating on demand.
        custom_mut => custom: BTreeMap<String, serde_json::Value>,
        /// Returns a mutable reference to the `secrets` map, allocating on demand.
        secrets_mut => secrets: BTreeMap<String, SecretValue>,
        /// Returns a mutable reference to `dormant_structures`, allocating on demand.
        dormant_structures_mut => dormant_structures: BTreeSet<StructureId>,
        /// Returns a mutable reference to `defined_structures` (Milestone A temporary helper).
        defined_structures_mut => defined_structures: BTreeSet<StructureId>,
        /// Returns a mutable reference to `structure_references` (Milestone A temporary helper).
        structure_references_mut => structure_references: Vec<StructureRef>,
    );

    /// Returns a mutable reference to this device's [`MplsConfig`], allocating on demand.
    pub fn mpls_mut(&mut self) -> &mut MplsConfig {
        self.overlays_mut()
            .mpls
            .get_or_insert_with(|| Box::new(MplsConfig::default()))
    }

    /// Returns a mutable reference to this device's [`Srv6Config`], allocating on demand.
    pub fn srv6_mut(&mut self) -> &mut Srv6Config {
        self.overlays_mut()
            .srv6
            .get_or_insert_with(|| Box::new(Srv6Config::default()))
    }

    /// Returns device-level multicast config (`routing.multicast`), if configured.
    #[must_use]
    pub fn multicast(&self) -> Option<&crate::multicast::MulticastConfig> {
        self.routing.multicast.as_deref()
    }

    /// Returns a mutable reference to this device's [`crate::multicast::MulticastConfig`], allocating on demand.
    pub fn multicast_mut(&mut self) -> &mut crate::multicast::MulticastConfig {
        self.routing
            .multicast
            .get_or_insert_with(|| Box::new(crate::multicast::MulticastConfig::default()))
    }

    /// Returns a mutable reference to this device's Ring 1b [`ManagementConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn management_mut(&mut self) -> &mut ManagementConfig {
        let arc = self
            .management
            .get_or_insert_with(|| Arc::new(ManagementConfig::default()));
        Arc::make_mut(arc)
    }

    // ---- Concise borrowing domain getters ----

    impl_config_getters!(opt_field: switching =>
        /// Returns configured VLANs, if any.
        vlans: vlans -> BTreeMap<u16, NeutralVlan>,
    );
    impl_config_getters!(opt_ref: switching =>
        /// Returns device-level STP config, if set.
        stp: stp -> StpConfig,
        /// Returns device-level MLAG/vPC config, if set.
        mlag: mlag -> MlagDomain,
    );
    impl_config_getters!(opt_field: security =>
        /// Returns configured IPv4 ACLs, if any.
        ipv4_acls: ipv4_acls -> BTreeMap<String, IpAccessList>,
        /// Returns configured IPv6 ACLs, if any.
        ipv6_acls: ipv6_acls -> BTreeMap<String, Ipv6AccessList>,
        /// Returns security zones, if any.
        security_zones: security_zones -> BTreeMap<String, SecurityZone>,
        /// Returns NAT address pools, if any.
        nat_pools: nat_pools -> BTreeMap<String, NatPool>,
    );
    impl_config_getters!(opt_slice: security =>
        /// Returns ordered zone firewall policies.
        zone_policies: zone_policies -> Arc<ZonePolicyRule>,
        /// Returns ordered NAT translation rules.
        nat_rules: nat_rules -> NatRule,
    );

    /// Returns configured IPv4 ACLs, or a shared static empty map when absent.
    #[must_use]
    pub fn ipv4_acls_or_empty(&self) -> &BTreeMap<String, IpAccessList> {
        static EMPTY: BTreeMap<String, IpAccessList> = BTreeMap::new();
        self.ipv4_acls().unwrap_or(&EMPTY)
    }

    /// Returns configured IPv6 ACLs, or a shared static empty map when absent.
    #[must_use]
    pub fn ipv6_acls_or_empty(&self) -> &BTreeMap<String, Ipv6AccessList> {
        static EMPTY: BTreeMap<String, Ipv6AccessList> = BTreeMap::new();
        self.ipv6_acls().unwrap_or(&EMPTY)
    }

    /// Returns device-level firewall session config (or the default when `security` is `None`).
    #[must_use]
    pub fn firewall_sessions(&self) -> &crate::firewall::FirewallSessionConfig {
        static DEFAULT: crate::firewall::FirewallSessionConfig =
            crate::firewall::FirewallSessionConfig {
                enabled: true,
                match_return_flows: true,
                pre_nat_zone_policy: false,
            };
        self.security
            .as_deref()
            .map_or(&DEFAULT, |s| &s.firewall_sessions)
    }

    /// Looks up inline [`crate::vrf_leak::OspfAdvancedConfig`] for `(vrf, process_id)`.
    #[must_use]
    pub fn ospf_advanced_for(
        &self,
        vrf: &str,
        process_id: &str,
    ) -> Option<&crate::vrf_leak::OspfAdvancedConfig> {
        self.routing
            .ospf_processes
            .iter()
            .find(|p| p.vrf == vrf && p.process_id == process_id)
            .and_then(|p| p.advanced.as_deref())
    }

    impl_config_getters!(policy:
        /// Returns configured prefix lists.
        prefix_lists: prefix_lists -> BTreeMap<String, PrefixList>,
        /// Returns configured community lists.
        community_lists: community_lists -> BTreeMap<String, CommunityList>,
        /// Returns configured AS-path access lists.
        as_path_lists: as_path_lists -> BTreeMap<String, AsPathAccessList>,
        /// Returns configured route policies.
        route_policies: route_policies -> BTreeMap<String, RoutePolicy>,
        /// Returns configured route-existence conditions.
        route_conditions: route_conditions -> BTreeMap<String, RouteExistenceCondition>,
    );
    impl_config_getters!(opt_deref: overlays =>
        /// Returns device-level MPLS config, if set.
        mpls: mpls -> MplsConfig,
        /// Returns device-level `SRv6` config, if set.
        srv6: srv6 -> Srv6Config,
    );
    impl_config_getters!(opt_field: overlays =>
        /// Returns VXLAN VNI mappings, if any.
        vxlan_vnis: vxlan_vnis -> BTreeMap<u32, VxlanVniConfig>,
        /// Returns PBR policies, if any.
        pbr_policies: pbr_policies -> BTreeMap<String, PbrPolicy>,
    );
    impl_config_getters!(opt_field: services =>
        /// Returns load-balancer backend pools, if any.
        lb_pools: lb_pools -> BTreeMap<String, LoadBalancerPool>,
        /// Returns load-balancer virtual servers, if any.
        virtual_servers: virtual_servers -> BTreeMap<String, VirtualServer>,
        /// Returns `QoS` class maps, if any.
        qos_class_maps: qos_class_maps -> BTreeMap<String, QosClassMap>,
    );

    /// Returns a cloned [`ManagementConfig`] view from `self.management` (or empty default).
    #[must_use]
    pub fn effective_management(&self) -> ManagementConfig {
        self.management.as_deref().cloned().unwrap_or_default()
    }

    /// Recursively shrinks heap-allocated `Vec` capacities and drops empty optional
    /// domain boxes to minimize steady-state memory footprint.
    #[allow(clippy::cognitive_complexity)]
    pub fn shrink_to_fit(&mut self) {
        for iface in self.interfaces.values_mut() {
            iface.shrink_to_fit();
        }
        self.routing.shrink_to_fit();
        if let Some(pol) = Arc::get_mut(&mut self.policy) {
            pol.shrink_to_fit();
        }
        shrink_opt_domains!(
            self,
            switching,
            security,
            overlays,
            services,
            structure_references
        );
        drop_if_empty!(
            self,
            custom,
            secrets,
            dormant_structures,
            defined_structures
        );
    }

    /// Drops raw `line_text` strings from [`Self::structure_references`] to
    /// reduce steady-state memory footprint when `retain_residual = false`.
    pub fn strip_structure_ref_line_text(&mut self) {
        if let Some(refs) = &mut self.structure_references {
            for r in refs.iter_mut() {
                r.line_text = None;
            }
            refs.shrink_to_fit();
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

    /// Computes the cycle-safe transitive closure of [`StructureId`]s reachable
    /// from all active configuration roots.
    ///
    /// Active roots include all configured interfaces (including administratively
    /// `shutdown` interfaces), static routes, track objects, OSPF/`OSPFv3`/IS-IS/
    /// EIGRP/RIP/BGP processes and peer-groups, VRF leaks and rib-groups, NAT
    /// rules, load-balancer VIPs, NAC-enabled switchports, VXLAN/EVPN/bridge
    /// bindings, and enabled [`ZonePolicyRule`]s (`enabled == true`).
    #[must_use]
    pub fn compute_active_structure_closure(&self) -> BTreeSet<StructureId> {
        self.compute_active_structure_closure_with_ext(None)
    }

    /// Computes the cycle-safe transitive closure of [`StructureId`]s reachable
    /// from all active configuration roots, including optional Ring 2 [`VendorExtension`]
    /// references (such as Junos `rib-groups`).
    #[must_use]
    pub fn compute_active_structure_closure_with_ext(
        &self,
        vendor_ext: Option<&VendorExtension>,
    ) -> BTreeSet<StructureId> {
        let mut q = ClosureQueue::new();
        self.seed_interface_and_l2_roots(&mut q);
        self.seed_routing_roots(&mut q);
        self.seed_policy_and_service_roots(&mut q);
        if let Some(ext) = vendor_ext {
            for rg in ext.data().rib_groups.values() {
                q.push_opt(StructureKind::Vrf, rg.source_vrf());
                for tgt in rg.target_vrfs() {
                    q.push(StructureKind::Vrf, tgt);
                }
                q.push_opt(StructureKind::RoutePolicy, rg.import_policy.as_deref());
            }
        }
        while let Some(current) = q.worklist.pop() {
            self.expand_structure_references(&current, &mut q);
        }
        q.active
    }

    /// Prunes all policy/object structures not present in `active` from this
    /// model, moving their [`StructureId`]s into [`Self::dormant_structures`],
    /// and returns the set of pruned IDs.
    pub fn prune_unreachable_structures(
        &mut self,
        active: &BTreeSet<StructureId>,
    ) -> BTreeSet<StructureId> {
        let mut pruned = BTreeSet::new();
        macro_rules! prune_maps {
            ($($map:expr => $kind:ident),* $(,)?) => {
                $(prune_structure_map(&mut $map, StructureKind::$kind, active, &mut pruned);)*
            };
        }
        if let Some(sec) = &mut self.security {
            prune_maps!(sec.ipv4_acls => Ipv4Acl, sec.ipv6_acls => Ipv6Acl, sec.nat_pools => NatPool);
            prune_catalog_map(
                &mut sec.network_object_groups,
                StructureKind::NetworkObjectGroup,
                active,
                &mut pruned,
            );
            prune_catalog_map(
                &mut sec.service_object_groups,
                StructureKind::ServiceObjectGroup,
                active,
                &mut pruned,
            );
            prune_zone_policies_vec(&mut sec.zone_policies, active, &mut pruned);
        }
        if !self.policy.is_empty() {
            let pol = Arc::make_mut(&mut self.policy);
            prune_maps!(
                pol.prefix_lists => PrefixList,
                pol.community_lists => CommunityList,
                pol.as_path_lists => AsPathAccessList,
                pol.route_policies => RoutePolicy,
                pol.route_conditions => RouteCondition,
            );
        }
        if let Some(ovl) = &mut self.overlays {
            prune_maps!(ovl.pbr_policies => PbrPolicy);
        }
        if let Some(svc) = &mut self.services {
            prune_maps!(svc.lb_pools => LbPool, svc.nac_user_roles => NacUserRole);
        }
        prune_maps!(self.routing.bfd_profiles => BfdProfile);
        if !pruned.is_empty() {
            for id in &pruned {
                if let Some(defs) = &mut self.defined_structures {
                    defs.remove(id);
                }
                self.dormant_structures_mut().insert(id.clone());
            }
        }
        pruned
    }

    fn seed_interface_and_l2_roots(&self, q: &mut ClosureQueue) {
        let mut any_nac_switchport = false;
        for iface in self.interfaces.values() {
            self.seed_single_interface_roots(iface, q, &mut any_nac_switchport);
        }
        if let Some(svc) = self.services.as_deref()
            && (svc.nac_global_enabled || any_nac_switchport)
        {
            q.push_all(
                StructureKind::NacUserRole,
                svc.nac_user_roles.keys().map(String::as_str),
            );
        }
        if let Some(ovl) = self.overlays.as_deref() {
            for vni in ovl.vxlan_vnis.values() {
                q.push_opt_vlan(vni.vlan);
                q.push_opt(StructureKind::Vrf, vni.vrf.as_deref());
                q.push_opt(StructureKind::Interface, vni.source_interface.as_deref());
            }
        }
        if let Some(sw) = self.switching.as_deref() {
            for bridge in &sw.transparent_bridges {
                if let Some(acl) = &bridge.inline_acl {
                    q.push_acl_maybe_v6(acl, self.security.as_deref());
                }
                for &vlan in &bridge.vlan_filter {
                    q.push_vlan(vlan);
                }
            }
        }
    }

    fn seed_single_interface_roots(
        &self,
        iface: &InterfaceConfig,
        q: &mut ClosureQueue,
        any_nac_switchport: &mut bool,
    ) {
        q.push(StructureKind::Interface, &iface.name);
        q.push_opt(StructureKind::Vrf, iface.vrf());
        q.push_opt_vlan(iface.access_vlan());
        q.push_opt_vlan(iface.native_vlan());
        if let Some(vlans) = iface.allowed_vlans() {
            for vlan in vlans {
                q.push_vlan(vlan);
            }
        }
        q.push_opt(StructureKind::Interface, iface.bundle_id());
        q.push_opt(StructureKind::Ipv4Acl, iface.ingress_ipv4_acl());
        q.push_opt(StructureKind::Ipv4Acl, iface.egress_ipv4_acl());
        q.push_opt(StructureKind::Ipv6Acl, iface.ingress_ipv6_acl());
        q.push_opt(StructureKind::Ipv6Acl, iface.egress_ipv6_acl());
        q.push_opt(StructureKind::PbrPolicy, iface.pbr_policy());
        q.push_opt(
            StructureKind::BfdProfile,
            iface.bfd().and_then(|b| b.profile.as_deref()),
        );
        q.push_opt(
            StructureKind::BfdProfile,
            iface
                .isis()
                .and_then(|i| i.bfd.as_ref())
                .and_then(|b| b.profile.as_deref()),
        );
        if let Some(nac) = iface.nac_policy() {
            *any_nac_switchport = true;
            q.push_opt_vlan(nac.unauth_vlan);
            q.push_opt_vlan(nac.auth_vlan);
            if let Some(svc) = self.services.as_deref() {
                for action in [&nac.critical_auth_action, &nac.server_alive_action]
                    .into_iter()
                    .flatten()
                {
                    if svc.nac_user_roles.contains_key(action) {
                        q.push(StructureKind::NacUserRole, action);
                    }
                }
            }
        }
    }

    fn seed_routing_roots(&self, q: &mut ClosureQueue) {
        for route in &self.routing.static_routes {
            q.push(StructureKind::Vrf, &route.vrf);
            match &route.next_hop {
                StaticRouteNextHop::Interface { interface }
                | StaticRouteNextHop::InterfaceAndIp { interface, .. } => {
                    q.push(StructureKind::Interface, interface);
                }
                StaticRouteNextHop::NextVrf { vrf } => q.push(StructureKind::Vrf, vrf),
                StaticRouteNextHop::Ip { .. } | StaticRouteNextHop::Discard => {}
            }
        }
        for track in self.routing.track_objects.values() {
            match &track.kind {
                TrackKind::InterfaceLineProtocol { interface } => {
                    q.push(StructureKind::Interface, interface);
                }
                TrackKind::IpRouteReachability { vrf: Some(vrf), .. } => {
                    q.push(StructureKind::Vrf, vrf);
                }
                TrackKind::IpRouteReachability { vrf: None, .. }
                | TrackKind::IpSlaReachability { .. } => {}
            }
        }
        self.seed_igp_and_leak_roots(q);
        self.seed_bgp_roots(q);
    }

    #[allow(clippy::too_many_lines)]
    fn seed_igp_and_leak_roots(&self, q: &mut ClosureQueue) {
        for proc in &self.routing.ospf_processes {
            q.push(StructureKind::Vrf, &proc.vrf);
            q.push_all(
                StructureKind::Interface,
                proc.interface_areas
                    .keys()
                    .chain(&proc.passive_interfaces)
                    .chain(&proc.active_interfaces)
                    .chain(proc.interface_costs.keys())
                    .map(String::as_str),
            );
            if let Some(adv) = proc.advanced.as_deref() {
                q.push_opt(
                    StructureKind::RoutePolicy,
                    adv.default_information_originate
                        .as_ref()
                        .and_then(|d| d.route_map.as_deref()),
                );
                for policy in adv
                    .redistribute_policies
                    .values()
                    .chain(adv.redistribute_eigrp.values())
                {
                    q.push_opt(StructureKind::RoutePolicy, policy.route_map.as_deref());
                }
                q.push_all(
                    StructureKind::Interface,
                    adv.ospf_network_type
                        .keys()
                        .chain(&adv.ospf_mtu_ignore)
                        .chain(adv.ospf_cost_fallback.keys())
                        .chain(adv.bfd_interfaces.keys())
                        .map(String::as_str),
                );
                for bfd_cfg in adv.bfd_interfaces.values() {
                    q.push_opt(StructureKind::BfdProfile, bfd_cfg.profile.as_deref());
                }
            }
        }
        for proc in &self.routing.ospfv3_processes {
            q.push(StructureKind::Vrf, &proc.vrf);
            q.push_all(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(proc.interfaces.keys())
                    .map(String::as_str),
            );
        }
        for (vrf_key, vrf) in &self.vrfs {
            if let Some(leak) = vrf.leak_policy.as_deref() {
                q.push(StructureKind::Vrf, vrf_key);
                q.push(StructureKind::Vrf, &leak.vrf);
                q.push_opt(StructureKind::RoutePolicy, leak.import_route_map.as_deref());
                q.push_opt(StructureKind::RoutePolicy, leak.export_route_map.as_deref());
            }
        }
        for proc in &self.routing.isis_processes {
            q.push(StructureKind::Vrf, &proc.vrf);
            q.push_all(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(&proc.active_interfaces)
                    .map(String::as_str),
            );
        }
        for proc in &self.routing.eigrp_processes {
            q.push(StructureKind::Vrf, &proc.vrf);
            q.push_all(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(&proc.active_interfaces)
                    .map(String::as_str),
            );
            for policy in [
                &proc.redistribute_connected_policy,
                &proc.redistribute_static_policy,
                &proc.redistribute_bgp_policy,
                &proc.redistribute_ospf_policy,
            ]
            .into_iter()
            .flatten()
            {
                q.push(StructureKind::RoutePolicy, policy);
            }
            for entry in proc.redistribute_eigrp.values() {
                q.push_opt(StructureKind::RoutePolicy, entry.route_map.as_deref());
            }
        }
        for proc in &self.routing.rip_processes {
            q.push(StructureKind::Vrf, &proc.vrf);
            q.push_all(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(&proc.active_interfaces)
                    .map(String::as_str),
            );
        }
    }

    fn seed_bgp_roots(&self, q: &mut ClosureQueue) {
        let sec = self.security.as_deref();
        for proc in &self.routing.bgp_processes {
            q.push(StructureKind::Vrf, &proc.vrf);
            for policy in [
                &proc.redistribute_connected_policy,
                &proc.redistribute_static_policy,
                &proc.redistribute_ospf_policy,
                &proc.redistribute_rip_policy,
                &proc.redistribute_eigrp_policy,
                &proc.resolution_import_policy,
            ]
            .into_iter()
            .flatten()
            {
                q.push(StructureKind::RoutePolicy, policy);
            }
            q.push_all(
                StructureKind::RoutePolicy,
                proc.network_policies.values().map(String::as_str),
            );
            for agg in &proc.aggregates {
                q.push_opt(StructureKind::RoutePolicy, agg.attribute_policy.as_deref());
            }
            for pg in proc.peer_groups.values() {
                seed_bgp_peer_policies(
                    q,
                    pg.update_source.as_deref(),
                    [
                        pg.import_policy.as_deref(),
                        pg.export_policy.as_deref(),
                        pg.default_originate_route_map.as_deref(),
                    ],
                    &pg.import_policy_chain,
                    &pg.export_policy_chain,
                    [
                        pg.distribute_list_in.as_deref(),
                        pg.distribute_list_out.as_deref(),
                    ],
                    [pg.filter_list_in.as_deref(), pg.filter_list_out.as_deref()],
                    sec,
                );
            }
            for nbr in proc.neighbors.values() {
                seed_bgp_peer_policies(
                    q,
                    nbr.update_source.as_deref(),
                    [
                        nbr.import_policy.as_deref(),
                        nbr.export_policy.as_deref(),
                        nbr.default_originate_route_map.as_deref(),
                    ],
                    &nbr.import_policy_chain,
                    &nbr.export_policy_chain,
                    [
                        nbr.distribute_list_in.as_deref(),
                        nbr.distribute_list_out.as_deref(),
                    ],
                    [
                        nbr.filter_list_in.as_deref(),
                        nbr.filter_list_out.as_deref(),
                    ],
                    sec,
                );
            }
            if let Some(v6) = &proc.ipv6_unicast {
                for nbr in &v6.activated_neighbors {
                    q.push_opt(StructureKind::RoutePolicy, nbr.route_policy_in.as_deref());
                    q.push_opt(StructureKind::RoutePolicy, nbr.route_policy_out.as_deref());
                }
            }
        }
    }

    fn seed_policy_and_service_roots(&self, q: &mut ClosureQueue) {
        if let Some(sec) = self.security.as_deref() {
            for rule in &sec.nat_rules {
                q.push_opt(StructureKind::Ipv4Acl, rule.match_acl.as_deref());
                q.push_opt(StructureKind::RoutePolicy, rule.match_route_map.as_deref());
                q.push_opt(StructureKind::NatPool, rule.pool_name.as_deref());
                q.push_opt(StructureKind::Interface, rule.interface.as_deref());
                q.push_opt(StructureKind::Vrf, rule.vrf.as_deref());
            }
            for rule in sec.zone_policies.iter().filter(|r| r.enabled) {
                q.push(StructureKind::FirewallPolicy, &rule.name);
                q.push_all(
                    StructureKind::SecurityZone,
                    rule.src_zones.iter().chain(&rule.dst_zones),
                );
                q.push_all(
                    StructureKind::NetworkObjectGroup,
                    rule.src_object_groups.iter().chain(&rule.dst_object_groups),
                );
                q.push_all(StructureKind::ServiceObjectGroup, rule.applications.iter());
                q.push_all(
                    StructureKind::Ipv4Acl,
                    rule.match_ipv4_acls.iter().map(String::as_str),
                );
                q.push_all(
                    StructureKind::Ipv6Acl,
                    rule.match_ipv6_acls.iter().map(String::as_str),
                );
            }
        }
        if let Some(svc) = self.services.as_deref() {
            for vs in svc.virtual_servers.values() {
                q.push(StructureKind::VirtualServer, &vs.name);
                q.push(StructureKind::Vrf, &vs.vrf);
                q.push(StructureKind::LbPool, &vs.pool_name);
                q.push_opt(StructureKind::Ipv4Acl, vs.source_filter_acl.as_deref());
            }
            for cm in svc.qos_class_maps.values() {
                q.push(StructureKind::QosClassMap, &cm.name);
            }
        }
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn expand_structure_references(&self, current: &StructureId, q: &mut ClosureQueue) {
        let sec = self.security.as_deref();
        match current.kind {
            StructureKind::Ipv4Acl => {
                if let Some(acl) = sec.and_then(|s| s.ipv4_acls.get(&current.name)) {
                    for l in &acl.lines {
                        q.push_opt(
                            StructureKind::NetworkObjectGroup,
                            l.src_object_group.as_deref(),
                        );
                        q.push_opt(
                            StructureKind::NetworkObjectGroup,
                            l.dst_object_group.as_deref(),
                        );
                        q.push_opt(
                            StructureKind::ServiceObjectGroup,
                            l.service_object_group.as_deref(),
                        );
                    }
                }
            }
            StructureKind::Ipv6Acl => {
                if let Some(acl) = sec.and_then(|s| s.ipv6_acls.get(&current.name)) {
                    for l in &acl.lines {
                        q.push_opt(
                            StructureKind::NetworkObjectGroup,
                            l.src_object_group.as_deref(),
                        );
                        q.push_opt(
                            StructureKind::NetworkObjectGroup,
                            l.dst_object_group.as_deref(),
                        );
                        q.push_opt(
                            StructureKind::ServiceObjectGroup,
                            l.service_object_group.as_deref(),
                        );
                    }
                }
            }
            StructureKind::NetworkObjectGroup => {
                if let Some(g) = sec.and_then(|s| s.network_object_groups.get(&current.name)) {
                    q.push_all(
                        StructureKind::NetworkObjectGroup,
                        g.nested_groups.iter().map(String::as_str),
                    );
                }
            }
            StructureKind::ServiceObjectGroup => {
                if let Some(g) = sec.and_then(|s| s.service_object_groups.get(&current.name)) {
                    q.push_all(
                        StructureKind::ServiceObjectGroup,
                        g.nested_groups.iter().map(String::as_str),
                    );
                }
            }
            StructureKind::RoutePolicy => self.expand_route_policy(&current.name, q),
            StructureKind::PbrPolicy => {
                if let Some(pbr) = self
                    .overlays
                    .as_deref()
                    .and_then(|o| o.pbr_policies.get(&current.name))
                {
                    for entry in &pbr.entries {
                        q.push_opt(StructureKind::Ipv4Acl, entry.match_acl.as_deref());
                        q.push_opt(StructureKind::Vrf, entry.set_next_vrf.as_deref());
                    }
                }
            }
            StructureKind::SecurityZone => {
                if let Some(zone) = sec.and_then(|s| s.security_zones.get(&current.name)) {
                    q.push_all(
                        StructureKind::Interface,
                        zone.interfaces.iter().map(String::as_str),
                    );
                }
            }
            StructureKind::NacUserRole => {
                if let Some(role) = self
                    .services
                    .as_deref()
                    .and_then(|s| s.nac_user_roles.get(&current.name))
                {
                    q.push_opt_vlan(role.vlan_id);
                    if let Some(policy) = &role.policy {
                        q.push_acl_maybe_v6(policy, sec);
                    }
                }
            }
            StructureKind::RouteCondition => {
                if let Some(rc) = self.policy.route_conditions.get(&current.name) {
                    q.push(StructureKind::Vrf, &rc.vrf);
                }
            }
            StructureKind::QosClassMap => {
                if let Some(cm) = self
                    .services
                    .as_deref()
                    .and_then(|s| s.qos_class_maps.get(&current.name))
                {
                    for clause in &cm.clauses {
                        match &clause.criterion {
                            QosMatchCriterion::Ipv4AccessGroup(acl) => {
                                q.push(StructureKind::Ipv4Acl, acl);
                            }
                            QosMatchCriterion::Ipv6AccessGroup(acl) => {
                                q.push(StructureKind::Ipv6Acl, acl);
                            }
                            _ => {}
                        }
                    }
                }
            }
            StructureKind::PrefixList
            | StructureKind::CommunityList
            | StructureKind::AsPathAccessList
            | StructureKind::NatPool
            | StructureKind::FirewallPolicy
            | StructureKind::LbPool
            | StructureKind::VirtualServer
            | StructureKind::BfdProfile
            | StructureKind::Vrf
            | StructureKind::Vlan
            | StructureKind::Interface => {}
        }
    }

    fn expand_route_policy(&self, name: &str, q: &mut ClosureQueue) {
        let Some(rp) = self.policy.route_policies.get(name) else {
            return;
        };
        let sec = self.security.as_deref();
        for stmt in &rp.statements {
            q.push_all(
                StructureKind::PrefixList,
                stmt.match_prefix_lists
                    .iter()
                    .chain(&stmt.match_not_prefix_lists)
                    .map(String::as_str),
            );
            for acl in &stmt.match_acls {
                q.push_acl_maybe_v6(acl, sec);
            }
            q.push_all(
                StructureKind::CommunityList,
                stmt.match_communities
                    .iter()
                    .chain(&stmt.match_not_communities)
                    .chain(&stmt.delete_communities)
                    .map(String::as_str),
            );
            for cl in stmt.set_communities.iter().chain(&stmt.add_communities) {
                if self.policy.community_lists.contains_key(cl) {
                    q.push(StructureKind::CommunityList, cl);
                }
            }
            q.push_all(
                StructureKind::AsPathAccessList,
                stmt.match_as_path_lists.iter().map(String::as_str),
            );
            for pol in stmt.call_policy.iter().chain(&stmt.match_policies) {
                let clean = pol.strip_prefix('!').map_or(pol.as_str(), str::trim);
                q.push(StructureKind::RoutePolicy, clean);
            }
            for cond in &stmt.match_conditions {
                let clean = cond.strip_prefix('!').map_or(cond.as_str(), str::trim);
                q.push(StructureKind::RouteCondition, clean);
            }
            for inst in &stmt.match_instances {
                let vrf = if inst.eq_ignore_ascii_case("master") {
                    DEFAULT_VRF
                } else {
                    inst.as_str()
                };
                q.push(StructureKind::Vrf, vrf);
            }
        }
    }
}

fn prune_zone_policies_vec(
    zone_policies: &mut Vec<Arc<ZonePolicyRule>>,
    active: &BTreeSet<StructureId>,
    pruned: &mut BTreeSet<StructureId>,
) {
    let any_pruned_policy = zone_policies.iter().any(|rule| {
        let id = StructureId::new(StructureKind::FirewallPolicy, &rule.name);
        !(rule.enabled && active.contains(&id))
    });
    if any_pruned_policy {
        zone_policies.retain(|rule| {
            let id = StructureId::new(StructureKind::FirewallPolicy, &rule.name);
            if rule.enabled && active.contains(&id) {
                true
            } else {
                pruned.insert(id);
                false
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_bgp_peer_policies(
    q: &mut ClosureQueue,
    update_source: Option<&str>,
    single_policies: [Option<&str>; 3],
    import_policy_chain: &[String],
    export_policy_chain: &[String],
    distribute_lists: [Option<&str>; 2],
    filter_lists: [Option<&str>; 2],
    sec: Option<&SecurityConfig>,
) {
    q.push_opt(StructureKind::Interface, update_source);
    for pol in single_policies.into_iter().flatten() {
        q.push(StructureKind::RoutePolicy, pol);
    }
    q.push_all(
        StructureKind::RoutePolicy,
        import_policy_chain
            .iter()
            .chain(export_policy_chain)
            .map(String::as_str),
    );
    for dl in distribute_lists.into_iter().flatten() {
        q.push_acl_maybe_v6(dl, sec);
        q.push(StructureKind::PrefixList, dl);
    }
    for fl in filter_lists.into_iter().flatten() {
        q.push(StructureKind::AsPathAccessList, fl);
    }
}

fn prune_structure_map<V>(
    map: &mut BTreeMap<String, V>,
    kind: StructureKind,
    active: &BTreeSet<StructureId>,
    pruned: &mut BTreeSet<StructureId>,
) {
    map.retain(|name, _| {
        let id = StructureId::new(kind, name);
        if active.contains(&id) {
            true
        } else {
            pruned.insert(id);
            false
        }
    });
}

fn prune_catalog_map<V>(
    map: &mut CatalogMap<V>,
    kind: StructureKind,
    active: &BTreeSet<StructureId>,
    pruned: &mut BTreeSet<StructureId>,
) {
    map.retain(|name, _| {
        let id = StructureId::new(kind, name.as_ref());
        if active.contains(&id) {
            true
        } else {
            pruned.insert(id);
            false
        }
    });
}

fn junos_fpc_slot(iface_name: &str) -> Option<u32> {
    let base = iface_name.split('.').next().unwrap_or(iface_name);
    let (_, rest) = base.split_once('-')?;
    let fpc_str = rest.split('/').next()?;
    fpc_str.parse::<u32>().ok()
}

fn default_physical_bandwidth_kbps(iface_name: &str) -> Option<u64> {
    let base = iface_name.split('.').next().unwrap_or(iface_name);
    let lower = base.to_ascii_lowercase();
    if lower.starts_with("hundredgig") || lower.starts_with("et-") || lower.starts_with("ce") {
        Some(100_000_000)
    } else if lower.starts_with("fortygig") || lower.starts_with("xlge-") {
        Some(40_000_000)
    } else if lower.starts_with("twentyfivegig") {
        Some(25_000_000)
    } else if lower.starts_with("tengig")
        || lower.starts_with("xe-")
        || lower.starts_with("ethernet")
    {
        Some(10_000_000)
    } else if lower.starts_with("fastethernet") || lower.starts_with("fe-") {
        Some(100_000)
    } else if lower.starts_with("gigabitethernet")
        || lower.starts_with("ge-")
        || lower.starts_with("eth")
        || lower.starts_with("swp")
        || lower.starts_with("em")
        || lower.starts_with("fxp")
        || lower.starts_with("mgmt")
        || lower.starts_with("management")
        || lower.starts_with("vlan")
        || lower.starts_with("irb")
        || lower.starts_with("bdi")
    {
        Some(1_000_000)
    } else if lower.starts_with("lo") {
        Some(8_000_000)
    } else {
        None
    }
}

/// Computes the effective operational bandwidth of `iface_name` in kilobits per
/// second (`kbps`), accounting for explicit `bandwidth_kbps`, EIGRP bandwidth,
/// LAG member aggregation, logical subinterfaces, and standard physical interface speeds.
#[must_use]
pub fn effective_interface_bandwidth_kbps(config: &NeutralConfig, iface_name: &str) -> Option<u64> {
    effective_interface_bandwidth_kbps_with_ext(config, None, iface_name)
}

/// Computes the effective operational bandwidth of `iface_name` in `kbps`, also
/// consulting Ring 2 `vendor_ext` (such as Junos SRX `reth` `chassis fabric redundancy-mode`, #10400).
#[must_use]
pub fn effective_interface_bandwidth_kbps_with_ext(
    config: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
    iface_name: &str,
) -> Option<u64> {
    effective_interface_bandwidth_inner(config, vendor_ext, iface_name, 0)
}

fn effective_interface_bandwidth_inner(
    config: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
    iface_name: &str,
    depth: u8,
) -> Option<u64> {
    if depth > 4 {
        return None;
    }
    if let Some(iface) = config.interfaces.get(iface_name) {
        if let Some(bw) = iface.bandwidth_kbps {
            return Some(bw);
        }
        if let Some(eigrp_bw) = iface.eigrp().and_then(|e| e.bandwidth_kbps) {
            return Some(u64::from(eigrp_bw));
        }
    } else {
        let has_subif_or_member = config.interfaces.values().any(|m| {
            m.name
                .strip_prefix(iface_name)
                .is_some_and(|r| r.starts_with('.'))
                || m.bundle_id()
                    .is_some_and(|b| b.eq_ignore_ascii_case(iface_name))
        });
        if !has_subif_or_member {
            return None;
        }
    }

    let base_name = iface_name.split('.').next().unwrap_or(iface_name);
    if base_name != iface_name && config.interfaces.contains_key(base_name) {
        return effective_interface_bandwidth_inner(config, vendor_ext, base_name, depth + 1);
    }

    let members: Vec<&InterfaceConfig> = config
        .interfaces
        .values()
        .filter(|m| {
            m.enabled
                && m.name != base_name
                && m.bundle_id()
                    .is_some_and(|b| b.eq_ignore_ascii_case(base_name))
        })
        .collect();

    if !members.is_empty() {
        let base_lower = base_name.to_ascii_lowercase();
        let is_reth = base_lower.starts_with("reth")
            && base_lower[4..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit());
        let fabric_redundancy_mode = vendor_ext.and_then(|ve| ve.data().fabric_redundancy_mode);
        if is_reth && fabric_redundancy_mode != Some(FabricRedundancyMode::IncreasedBandwidth) {
            let mut node0_bw = 0u64;
            let mut node1_bw = 0u64;
            let mut per_fpc: BTreeMap<u32, u64> = BTreeMap::new();
            let mut has_low = false;
            let mut has_high = false;
            for m in &members {
                let mbw =
                    effective_interface_bandwidth_inner(config, vendor_ext, &m.name, depth + 1)
                        .unwrap_or(1_000_000);
                if let Some(fpc) = junos_fpc_slot(&m.name) {
                    *per_fpc.entry(fpc).or_default() += mbw;
                    if fpc >= 5 {
                        has_high = true;
                        node1_bw = node1_bw.saturating_add(mbw);
                    } else {
                        has_low = true;
                        node0_bw = node0_bw.saturating_add(mbw);
                    }
                } else {
                    node0_bw = node0_bw.saturating_add(mbw);
                }
            }
            if has_low && has_high {
                return Some(node0_bw.max(node1_bw));
            }
            if per_fpc.len() >= 2 {
                return per_fpc.values().copied().max();
            }
            return Some(node0_bw.max(node1_bw));
        }

        let mut total = 0u64;
        for m in &members {
            let mbw = effective_interface_bandwidth_inner(config, vendor_ext, &m.name, depth + 1)
                .unwrap_or(1_000_000);
            total = total.saturating_add(mbw);
        }
        return Some(total);
    }

    default_physical_bandwidth_kbps(base_name)
}
