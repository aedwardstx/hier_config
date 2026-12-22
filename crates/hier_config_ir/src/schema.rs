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
use crate::qos::{QosClassMap, QosMatchCriterion, QosPolicyMap};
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
use std::net::IpAddr;
use std::sync::Arc;

/// Default VRF name used when a route or interface is in the global routing table.
pub const DEFAULT_VRF: &str = "default";

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

/// Vendor-neutral Virtual Routing and Forwarding (VRF) definition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeutralVrf {
    /// Canonical VRF name.
    #[serde(default)]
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
    /// Explicit per-VRF IPv4 routing / address-family activation (`Some(true)` = `ip routing vrf` / `address-family ipv4`, `Some(false)` = `no ip routing vrf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_routing: Option<bool>,
    /// Explicit per-VRF IPv6 routing / address-family activation (`Some(true)` = `address-family ipv6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_routing: Option<bool>,
}

/// Canonical alias for [`NeutralVrf`].
pub type VrfConfig = NeutralVrf;

impl NeutralVrf {
    /// Creates a new [`NeutralVrf`] with the given canonical name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: None,
            route_distinguisher: None,
            import_route_targets: BTreeSet::new(),
            export_route_targets: BTreeSet::new(),
            max_ecmp_paths: None,
            ipv4_routing: None,
            ipv6_routing: None,
            leak_policy: None,
        }
    }

    impl_ir_builders!(some_str:
        /// Sets the VRF description (fluent builder).
        with_description => description,
        /// Sets the BGP route distinguisher (fluent builder).
        with_route_distinguisher => route_distinguisher,
    );
    impl_ir_builders!(insert_str:
        /// Inserts an import route target (fluent builder).
        with_import_route_target => import_route_targets,
        /// Inserts an export route target (fluent builder).
        with_export_route_target => export_route_targets,
    );
    impl_ir_builders!(some_const:
        /// Sets the maximum ECMP paths for this VRF (fluent builder).
        with_max_ecmp_paths => max_ecmp_paths: u32,
    );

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

/// Per-VLAN DHCP snooping / DHCP-security group (e.g., Junos `vlans <V> forwarding-options dhcp-security group <G>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlanDhcpSecurityGroup {
    /// Trust override (`"trusted"`, `"untrusted"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overrides: Option<String>,
    /// Member interfaces bound to this DHCP-security group.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<String>,
}

/// Optional vendor-neutral VLAN extensions stored behind `Option<Box<...>>` on [`NeutralVlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Whether IPv4 DHCP client-option mining / snooping is enabled (`mine-dhcp-client-options`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dhcp_snooping_mine_v4: bool,
    /// Whether IPv6 `DHCPv6` client-option mining / snooping is enabled (`mine-dhcpv6-client-options`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dhcp_snooping_mine_v6: bool,
    /// Named DHCP-security / snooping groups keyed by group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dhcp_snooping_groups: BTreeMap<String, VlanDhcpSecurityGroup>,
    /// Interfaces listed under VLAN-scoped `switch-options interface <iface>`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub switch_options_interfaces: BTreeSet<String>,
}

/// Vendor-neutral Layer 2 VLAN definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeutralVlan {
    /// IEEE 802.1Q VLAN ID (`1..=4094`).
    #[serde(default)]
    pub id: u16,
    /// Optional VLAN name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether the VLAN is administratively active (`None` = inherit / default active, `Some(false)` = shut down/suspended).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Optional boxed VLAN extensions (voice, trunk groups, private-VLAN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Box<VlanExtensions>>,
}

impl NeutralVlan {
    /// Creates a VLAN with the given numeric ID (`active: None`, defaulting to active).
    pub const fn new(id: u16) -> Self {
        Self {
            id,
            name: None,
            active: None,
            extensions: None,
        }
    }

    /// Returns whether this VLAN is administratively active (defaults to `true` when `None`).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !matches!(self.active, Some(false))
    }

    /// Returns a mutable reference to the boxed [`VlanExtensions`], allocating on first use.
    pub fn extensions_mut(&mut self) -> &mut VlanExtensions {
        self.extensions
            .get_or_insert_with(|| Box::new(VlanExtensions::default()))
    }
}

/// DHCP relay / IP helper-address entry on an interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Boxed per-interface physical/L2/`QoS`/DHCP service attributes (`8 B` when absent on [`crate::InterfaceConfig`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceServicesConfig {
    /// Configured DHCP relay / `ip helper-address` targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_helpers: Vec<DhcpHelperAddress>,
    /// Voice VLAN ID (`switchport voice vlan <id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_vlan: Option<u16>,
    /// Optional `VoIP` forwarding-class (`switch-options voip interface <if> forwarding-class <fc>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_forwarding_class: Option<String>,
    /// Whether this interface/unit is deactivated via Junos `deactivate interfaces ...`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deactivated: bool,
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
}

impl InterfaceServicesConfig {
    /// Returns `true` when no interface service fields are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dhcp_helpers.is_empty()
            && self.voice_vlan.is_none()
            && self.voice_forwarding_class.is_none()
            && !self.deactivated
            && self.poe_enabled.is_none()
            && self.speed.is_none()
            && self.ip_redirects.is_none()
            && self.ipv6_redirects.is_none()
            && self.sflow_enabled.is_none()
            && !self.loop_protect
            && self.loop_protect_vlans.is_none()
            && self.qos_trust.is_none()
            && !self.ipv6_enabled
            && self.ipv6_dhcp_mode.is_none()
            && self.switchport_description.is_none()
            && self.udld_mode.is_none()
            && self.cdp_enabled.is_none()
            && self.flow_monitors.is_empty()
            && self.service_policy_in.is_none()
            && self.service_policy_out.is_none()
            && self.lacp_fallback_mode.is_none()
            && self.lacp_fallback_timeout.is_none()
            && self.storm_control.is_empty()
    }

    /// Shrinks internal collection and string capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.dhcp_helpers.shrink_to_fit();
        for helper in &mut self.dhcp_helpers {
            if let Some(vrf) = &mut helper.vrf {
                vrf.shrink_to_fit();
            }
        }
        self.flow_monitors.shrink_to_fit();
        for monitor in &mut self.flow_monitors {
            monitor.shrink_to_fit();
        }
        for opt in [
            &mut self.voice_forwarding_class,
            &mut self.speed,
            &mut self.loop_protect_vlans,
            &mut self.qos_trust,
            &mut self.ipv6_dhcp_mode,
            &mut self.switchport_description,
            &mut self.udld_mode,
            &mut self.service_policy_in,
            &mut self.service_policy_out,
            &mut self.lacp_fallback_mode,
        ]
        .into_iter()
        .flatten()
        {
            opt.shrink_to_fit();
        }
        for val in self.storm_control.values_mut() {
            val.shrink_to_fit();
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

/// Single ordered rule in an IPv4 or IPv6 access control list, parameterized by prefix type `P`.
///
/// Keeps IPv4 ([`AclLine`]) and IPv6 ([`Ipv6AclLine`]) ACL entries in guaranteed field lockstep.
/// Supports both numbered IOS/EOS entries (`sequence`) and named Junos terms (`name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(deserialize = "P: Deserialize<'de>"))]
#[serde(deny_unknown_fields)]
pub struct AclEntry<P> {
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
    /// Source IP prefix (`None` matches any source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_prefix: Option<P>,
    /// Destination IP prefix (`None` matches any destination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_prefix: Option<P>,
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
    /// Optional IPv4 TTL or IPv6 Hop-Limit match condition (`ttl|hop-limit eq|neq|gt|lt|range ...`, #8232).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<TtlMatch>,
    /// Whether this ACE requires an established connection-tracker session (`tracked`, #8232).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tracked: bool,
    /// Optional Junos `from interface` / `from interface-group` match condition (#6186).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_match: Option<FilterInterfaceMatch>,
}

impl<P> AclEntry<P> {
    /// Creates an unconstrained [`AclEntry`] with the given [`AclAction`].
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

/// Single ordered rule in an IPv4 access control list.
pub type AclLine = AclEntry<Ipv4Prefix>;

/// Named IPv4 access control list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpAccessList {
    /// ACL or filter name.
    #[serde(default)]
    pub name: String,
    /// Ordered match/action entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<AclLine>,
}

/// Single ordered rule in an IPv6 access control list.
pub type Ipv6AclLine = AclEntry<Ipv6Prefix>;

/// Named IPv6 access control list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6AccessList {
    /// ACL or filter name.
    #[serde(default)]
    pub name: String,
    /// Ordered match/action entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Ipv6AclLine>,
}

/// Single entry inside a [`PrefixList`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct PrefixList {
    /// Prefix-list name.
    #[serde(default)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct RoutePolicy {
    /// Policy name.
    #[serde(default)]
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
#[serde(deny_unknown_fields)]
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
    /// `QoS` traffic policy map (`policy-map`).
    QosPolicyMap,
    /// Named BFD timer/authentication profile (`bfd-template`).
    BfdProfile,
}

/// Canonical identifier for a defined or referenced named structure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct NeutralConfig {
    /// Core device identity (`hostname`, `device_role`, `ip_forwarding`).
    #[serde(default, skip_serializing_if = "SystemIdentity::is_empty")]
    pub system: SystemIdentity,
    /// Defined VRF instances keyed by canonical VRF name (with per-VRF `leak_policy`).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub vrfs: BTreeMap<String, NeutralVrf>,
    /// Configured interfaces keyed by canonical interface name (`<= 128 B`/interface).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub interfaces: BTreeMap<String, InterfaceConfig>,
    /// Cohesive routing protocol domain (`static`, `bgp`, `ospf`, `ospfv3`, `isis`, `eigrp`, `rip`, `bfd`, `track`, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "is_routing_empty")]
    pub routing: Arc<RoutingConfig>,
    /// Content-addressable, `Arc`-shared routing policy catalog (`prefix_lists`, `community_lists`, `as_path_lists`, `route_policies`, `route_conditions`).
    #[serde(default, skip_serializing_if = "is_policy_empty")]
    pub policy: Arc<PolicyCatalog>,
    /// Optional Layer 2 switching domain (`vlans`, `stp`, `mlag`, `transparent_bridges`, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switching: Option<Arc<SwitchingConfig>>,
    /// Optional security, packet filtering, NAT, and zone-firewall domain (`Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Arc<SecurityConfig>>,
    /// Optional overlay, MPLS/SRv6 TE, SD-WAN, and PBR domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlays: Option<Box<OverlayTeConfig>>,
    /// Optional network services domain (`lb_pools`, `virtual_servers`, `qos_class_maps`, `nac`, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Arc<ServiceConfig>>,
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

    /// Sets the device hostname (fluent builder).
    #[must_use]
    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.set_hostname(hostname);
        self
    }

    /// Sets the optional device role (fluent builder).
    #[must_use]
    pub const fn with_device_role(mut self, role: crate::DeviceRole) -> Self {
        self.system.device_role = Some(role);
        self
    }

    /// Sets global IP forwarding state (fluent builder).
    #[must_use]
    pub const fn with_ip_forwarding(mut self, enabled: bool) -> Self {
        self.system.ip_forwarding = Some(enabled);
        self
    }

    /// Inserts or replaces a VRF definition keyed by `vrf.name` (fluent builder).
    #[must_use]
    pub fn with_vrf(mut self, vrf: NeutralVrf) -> Self {
        self.vrfs.insert(vrf.name.clone(), vrf);
        self
    }

    /// Inserts or replaces an interface definition keyed by `iface.name` (fluent builder).
    #[must_use]
    pub fn with_interface(mut self, iface: InterfaceConfig) -> Self {
        self.interfaces.insert(iface.name.to_string(), iface);
        self
    }

    /// Appends a BGP process to the routing domain (fluent builder).
    #[must_use]
    pub fn with_bgp_process(mut self, bgp: crate::routing::BgpProcess) -> Self {
        self.routing_mut().bgp_processes.push(bgp);
        self
    }

    /// Appends an OSPF process to the routing domain (fluent builder).
    #[must_use]
    pub fn with_ospf_process(mut self, ospf: crate::routing::OspfProcess) -> Self {
        self.routing_mut().ospf_processes.push(ospf);
        self
    }

    /// Appends a static route to the routing domain (fluent builder).
    #[must_use]
    pub fn with_static_route(mut self, route: StaticRoute) -> Self {
        self.routing_mut().static_routes.push(route);
        self
    }

    /// Inserts or replaces a VLAN in the switching domain (fluent builder).
    #[must_use]
    pub fn with_vlan(mut self, vlan: NeutralVlan) -> Self {
        self.switching_mut().vlans.insert(vlan.id, vlan);
        self
    }

    /// Returns a mutable reference to this device's [`RoutingConfig`], copy-on-write cloning the `Arc` on demand.
    pub fn routing_mut(&mut self) -> &mut RoutingConfig {
        Arc::make_mut(&mut self.routing)
    }

    /// Returns a mutable reference to this device's [`PolicyCatalog`], copy-on-write cloning the `Arc` on demand.
    pub fn policy_mut(&mut self) -> &mut PolicyCatalog {
        Arc::make_mut(&mut self.policy)
    }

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
        self.routing_mut()
            .multicast
            .get_or_insert_with(|| Box::new(crate::multicast::MulticastConfig::default()))
    }

    /// Returns a mutable reference to this device's [`SecurityConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn security_mut(&mut self) -> &mut SecurityConfig {
        let arc = self
            .security
            .get_or_insert_with(|| Arc::new(SecurityConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to this device's [`SwitchingConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn switching_mut(&mut self) -> &mut SwitchingConfig {
        let arc = self
            .switching
            .get_or_insert_with(|| Arc::new(SwitchingConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to this device's [`ServiceConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn services_mut(&mut self) -> &mut ServiceConfig {
        let arc = self
            .services
            .get_or_insert_with(|| Arc::new(ServiceConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to this device's Ring 1b [`ManagementConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn management_mut(&mut self) -> &mut ManagementConfig {
        let arc = self
            .management
            .get_or_insert_with(|| Arc::new(ManagementConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns configured IPv4 ACLs, or a shared static empty map when absent.
    #[must_use]
    pub fn ipv4_acls_or_empty(&self) -> &CatalogMap<IpAccessList> {
        static EMPTY: CatalogMap<IpAccessList> = CatalogMap::new();
        self.ipv4_acls().unwrap_or(&EMPTY)
    }

    /// Returns configured IPv6 ACLs, or a shared static empty map when absent.
    #[must_use]
    pub fn ipv6_acls_or_empty(&self) -> &CatalogMap<Ipv6AccessList> {
        static EMPTY: CatalogMap<Ipv6AccessList> = CatalogMap::new();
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

    /// Returns a cloned [`ManagementConfig`] view from `self.management` (or empty default).
    #[must_use]
    pub fn effective_management(&self) -> ManagementConfig {
        self.management.as_deref().cloned().unwrap_or_default()
    }

    /// Recursively shrinks heap-allocated `Vec` capacities and drops empty optional
    /// domain boxes to minimize steady-state memory footprint.
    pub fn shrink_to_fit(&mut self) {
        for iface in self.interfaces.values_mut() {
            iface.shrink_to_fit();
        }
        if let Some(routing) = Arc::get_mut(&mut self.routing) {
            routing.shrink_to_fit();
        }
        if let Some(pol) = Arc::get_mut(&mut self.policy) {
            pol.shrink_to_fit();
        }
        self.shrink_optional_domains();
        self.shrink_optional_metadata();
    }

    fn shrink_optional_domains(&mut self) {
        fn shrink_opt<T>(slot: &mut Option<Box<T>>, is_empty: fn(&T) -> bool, shrink: fn(&mut T)) {
            if let Some(val) = slot {
                if is_empty(val) {
                    *slot = None;
                } else {
                    shrink(val);
                }
            }
        }
        fn shrink_opt_arc<T>(
            slot: &mut Option<Arc<T>>,
            is_empty: fn(&T) -> bool,
            shrink: fn(&mut T),
        ) {
            if let Some(arc) = slot {
                if is_empty(arc) {
                    *slot = None;
                } else if let Some(val) = Arc::get_mut(arc) {
                    shrink(val);
                }
            }
        }
        shrink_opt_arc(
            &mut self.switching,
            SwitchingConfig::is_empty,
            SwitchingConfig::shrink_to_fit,
        );
        shrink_opt_arc(
            &mut self.security,
            SecurityConfig::is_empty,
            SecurityConfig::shrink_to_fit,
        );
        shrink_opt(
            &mut self.overlays,
            OverlayTeConfig::is_empty,
            OverlayTeConfig::shrink_to_fit,
        );
        shrink_opt_arc(
            &mut self.services,
            ServiceConfig::is_empty,
            ServiceConfig::shrink_to_fit,
        );
    }

    fn shrink_optional_metadata(&mut self) {
        if self.custom.as_deref().is_some_and(BTreeMap::is_empty) {
            self.custom = None;
        }
        if self.secrets.as_deref().is_some_and(BTreeMap::is_empty) {
            self.secrets = None;
        }
        if self
            .dormant_structures
            .as_deref()
            .is_some_and(BTreeSet::is_empty)
        {
            self.dormant_structures = None;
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

    /// Deserializes a [`NeutralConfig`] from JSON, auto-hydrating omitted inner
    /// `name`/`id` map keys and rejecting explicit key mismatches.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] on syntax errors, unknown fields, or map-key mismatches.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let mut cfg: Self = serde_json::from_str(json)?;
        cfg.hydrate_map_keys();
        Ok(cfg)
    }

    /// Populates any empty/zero inner `name`/`id`/`vni` fields on keyed map entries
    /// from their enclosing map keys across all 10 Ring 1 domains.
    pub fn hydrate_map_keys(&mut self) {
        use crate::primitives::{hydrate_keyed_btree_map, hydrate_keyed_catalog_map};
        hydrate_keyed_btree_map(&mut self.vrfs);
        hydrate_keyed_btree_map(&mut self.interfaces);
        if !self.routing.bfd_profiles.is_empty() || !self.routing.track_objects.is_empty() {
            let routing = Arc::make_mut(&mut self.routing);
            hydrate_keyed_btree_map(&mut routing.bfd_profiles);
            hydrate_keyed_btree_map(&mut routing.track_objects);
        }
        if !self.policy.is_empty() {
            let policy = Arc::make_mut(&mut self.policy);
            hydrate_keyed_catalog_map(&mut policy.prefix_lists);
            hydrate_keyed_catalog_map(&mut policy.community_lists);
            hydrate_keyed_catalog_map(&mut policy.as_path_lists);
            hydrate_keyed_catalog_map(&mut policy.route_policies);
            hydrate_keyed_catalog_map(&mut policy.route_conditions);
        }
        if let Some(sw) = self.switching.as_mut() {
            hydrate_keyed_btree_map(&mut Arc::make_mut(sw).vlans);
        }
        if let Some(sec) = self.security.as_mut() {
            let sec = Arc::make_mut(sec);
            hydrate_keyed_catalog_map(&mut sec.ipv4_acls);
            hydrate_keyed_catalog_map(&mut sec.ipv6_acls);
            hydrate_keyed_catalog_map(&mut sec.l2_acls);
            hydrate_keyed_catalog_map(&mut sec.network_object_groups);
            hydrate_keyed_catalog_map(&mut sec.service_object_groups);
            hydrate_keyed_btree_map(&mut sec.nat_pools);
            hydrate_keyed_btree_map(&mut sec.security_zones);
            hydrate_keyed_catalog_map(&mut sec.application_groups);
            hydrate_keyed_btree_map(&mut sec.webfilter_profiles);
        }
        if let Some(ov) = self.overlays.as_deref_mut() {
            hydrate_keyed_btree_map(&mut ov.vxlan_vnis);
            hydrate_keyed_btree_map(&mut ov.pbr_policies);
        }
        if let Some(svc) = self.services.as_mut() {
            let svc = Arc::make_mut(svc);
            hydrate_keyed_btree_map(&mut svc.lb_pools);
            hydrate_keyed_btree_map(&mut svc.virtual_servers);
            hydrate_keyed_btree_map(&mut svc.qos_class_maps);
            hydrate_keyed_btree_map(&mut svc.qos_policy_maps);
            hydrate_keyed_btree_map(&mut svc.nac_user_roles);
        }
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
        let mut wl = ClosureWorklist::default();
        self.seed_interface_and_l2_roots(&mut wl);
        self.seed_routing_roots(&mut wl);
        self.seed_policy_and_service_roots(&mut wl);
        if let Some(ext) = vendor_ext {
            for rg in ext.data().rib_groups.values() {
                wl.push_opt(StructureKind::Vrf, rg.source_vrf());
                wl.push_many(StructureKind::Vrf, rg.target_vrfs());
                wl.push_opt(StructureKind::RoutePolicy, rg.import_policy.as_deref());
            }
        }
        while let Some(current) = wl.worklist.pop() {
            self.expand_structure_references(&current, &mut wl);
        }
        wl.active
    }

    /// Prunes all policy/object structures not present in `active` from this
    /// model, moving their [`StructureId`]s into [`Self::dormant_structures`],
    /// and returns the set of pruned IDs.
    pub fn prune_unreachable_structures(
        &mut self,
        active: &BTreeSet<StructureId>,
    ) -> BTreeSet<StructureId> {
        let mut pruned = BTreeSet::new();
        let mut p = Pruner {
            active,
            pruned: &mut pruned,
        };
        if let Some(sec) = &mut self.security {
            let sec = Arc::make_mut(sec);
            p.catalog(&mut sec.ipv4_acls, StructureKind::Ipv4Acl);
            p.catalog(&mut sec.ipv6_acls, StructureKind::Ipv6Acl);
            p.catalog(
                &mut sec.network_object_groups,
                StructureKind::NetworkObjectGroup,
            );
            p.catalog(
                &mut sec.service_object_groups,
                StructureKind::ServiceObjectGroup,
            );
            p.map(&mut sec.nat_pools, StructureKind::NatPool);
            p.zone_policies(&mut sec.zone_policies);
        }
        if !self.policy.is_empty() {
            let pol = Arc::make_mut(&mut self.policy);
            p.catalog(&mut pol.prefix_lists, StructureKind::PrefixList);
            p.catalog(&mut pol.community_lists, StructureKind::CommunityList);
            p.catalog(&mut pol.as_path_lists, StructureKind::AsPathAccessList);
            p.catalog(&mut pol.route_policies, StructureKind::RoutePolicy);
            p.catalog(&mut pol.route_conditions, StructureKind::RouteCondition);
        }
        if let Some(ovl) = &mut self.overlays {
            p.map(&mut ovl.pbr_policies, StructureKind::PbrPolicy);
        }
        if let Some(svc) = &mut self.services {
            let svc = Arc::make_mut(svc);
            p.map(&mut svc.lb_pools, StructureKind::LbPool);
            p.map(&mut svc.nac_user_roles, StructureKind::NacUserRole);
            p.map(&mut svc.qos_policy_maps, StructureKind::QosPolicyMap);
        }
        if !self.routing.bfd_profiles.is_empty() {
            p.map(
                &mut self.routing_mut().bfd_profiles,
                StructureKind::BfdProfile,
            );
        }
        if !pruned.is_empty() {
            self.dormant_structures_mut().extend(pruned.iter().cloned());
        }
        pruned
    }

    fn has_ipv6_acl(&self, name: &str) -> bool {
        self.security
            .as_deref()
            .is_some_and(|s| s.ipv6_acls.contains_key(name))
    }

    fn seed_interface_and_l2_roots(&self, wl: &mut ClosureWorklist) {
        let mut any_nac_switchport = false;
        for iface in self.interfaces.values() {
            self.seed_single_interface_roots(iface, wl, &mut any_nac_switchport);
        }
        if let Some(svc) = self.services.as_deref()
            && (svc.nac_global_enabled || any_nac_switchport)
        {
            wl.push_many(
                StructureKind::NacUserRole,
                svc.nac_user_roles.keys().map(String::as_str),
            );
        }
        self.seed_vxlan_and_bridge_roots(wl);
    }

    fn seed_single_interface_roots(
        &self,
        iface: &InterfaceConfig,
        wl: &mut ClosureWorklist,
        any_nac_switchport: &mut bool,
    ) {
        wl.push(StructureKind::Interface, &iface.name);
        if let Some(svc) = iface.services.as_deref() {
            wl.push_opt(
                StructureKind::QosPolicyMap,
                svc.service_policy_in.as_deref(),
            );
            wl.push_opt(
                StructureKind::QosPolicyMap,
                svc.service_policy_out.as_deref(),
            );
        }
        wl.push_opt(StructureKind::Vrf, iface.vrf());
        wl.push_opt_vlan(iface.access_vlan());
        wl.push_opt_vlan(iface.native_vlan());
        if let Some(vlans) = iface.allowed_vlans() {
            for vlan in vlans {
                wl.push_vlan(vlan);
            }
        }
        wl.push_opt(StructureKind::Interface, iface.bundle_id());
        wl.push_opt(StructureKind::Ipv4Acl, iface.ingress_ipv4_acl());
        wl.push_opt(StructureKind::Ipv4Acl, iface.egress_ipv4_acl());
        wl.push_opt(StructureKind::Ipv6Acl, iface.ingress_ipv6_acl());
        wl.push_opt(StructureKind::Ipv6Acl, iface.egress_ipv6_acl());
        wl.push_opt(StructureKind::PbrPolicy, iface.pbr_policy());
        wl.push_opt(StructureKind::PbrPolicy, iface.ipv6_pbr_policy());
        wl.push_opt(
            StructureKind::BfdProfile,
            iface.bfd().and_then(|b| b.profile.as_deref()),
        );
        wl.push_opt(
            StructureKind::BfdProfile,
            iface
                .isis()
                .and_then(|i| i.bfd.as_ref())
                .and_then(|b| b.profile.as_deref()),
        );
        if let Some(nac) = iface.nac_policy() {
            *any_nac_switchport = true;
            wl.push_opt_vlan(nac.unauth_vlan);
            wl.push_opt_vlan(nac.auth_vlan);
            if let Some(svc) = self.services.as_deref() {
                for action in [&nac.critical_auth_action, &nac.server_alive_action]
                    .into_iter()
                    .flatten()
                {
                    if svc.nac_user_roles.contains_key(action) {
                        wl.push(StructureKind::NacUserRole, action);
                    }
                }
            }
        }
    }

    fn seed_vxlan_and_bridge_roots(&self, wl: &mut ClosureWorklist) {
        if let Some(ovl) = self.overlays.as_deref() {
            for vni in ovl.vxlan_vnis.values() {
                wl.push_opt_vlan(vni.vlan);
                wl.push_opt(StructureKind::Vrf, vni.vrf.as_deref());
                wl.push_opt(StructureKind::Interface, vni.source_interface.as_deref());
            }
        }
        if let Some(sw) = self.switching.as_deref() {
            for bridge in &sw.transparent_bridges {
                if let Some(acl) = &bridge.inline_acl {
                    wl.push_acl(acl, self.has_ipv6_acl(acl));
                }
                for &vlan in &bridge.vlan_filter {
                    wl.push_vlan(vlan);
                }
            }
        }
    }

    fn seed_routing_roots(&self, wl: &mut ClosureWorklist) {
        for route in &self.routing.static_routes {
            wl.push(StructureKind::Vrf, &route.vrf);
            match &route.next_hop {
                StaticRouteNextHop::Interface { interface }
                | StaticRouteNextHop::InterfaceAndIp { interface, .. } => {
                    wl.push(StructureKind::Interface, interface);
                }
                StaticRouteNextHop::NextVrf { vrf } => wl.push(StructureKind::Vrf, vrf),
                StaticRouteNextHop::Ip { .. } | StaticRouteNextHop::Discard => {}
            }
        }
        for track in self.routing.track_objects.values() {
            match &track.kind {
                TrackKind::InterfaceLineProtocol { interface } => {
                    wl.push(StructureKind::Interface, interface);
                }
                TrackKind::IpRouteReachability { vrf: Some(vrf), .. } => {
                    wl.push(StructureKind::Vrf, vrf);
                }
                TrackKind::IpRouteReachability { vrf: None, .. }
                | TrackKind::IpSlaReachability { .. } => {}
            }
        }
        self.seed_ospf_roots(wl);
        self.seed_vrf_leak_roots(wl);
        self.seed_other_igp_roots(wl);
        self.seed_bgp_roots(wl);
    }

    fn seed_ospf_roots(&self, wl: &mut ClosureWorklist) {
        for proc in &self.routing.ospf_processes {
            wl.push(StructureKind::Vrf, &proc.vrf);
            wl.push_many(
                StructureKind::Interface,
                proc.interface_areas
                    .keys()
                    .chain(&proc.passive_interfaces)
                    .chain(&proc.active_interfaces)
                    .chain(proc.interface_costs.keys())
                    .map(String::as_str),
            );
            if let Some(adv) = proc.advanced.as_deref() {
                wl.push_opt(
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
                    wl.push_opt(StructureKind::RoutePolicy, policy.route_map.as_deref());
                }
                wl.push_many(
                    StructureKind::Interface,
                    adv.ospf_network_type
                        .keys()
                        .chain(&adv.ospf_mtu_ignore)
                        .chain(adv.ospf_cost_fallback.keys())
                        .chain(adv.bfd_interfaces.keys())
                        .map(String::as_str),
                );
                for bfd_cfg in adv.bfd_interfaces.values() {
                    wl.push_opt(StructureKind::BfdProfile, bfd_cfg.profile.as_deref());
                }
            }
        }
        for proc in &self.routing.ospfv3_processes {
            wl.push(StructureKind::Vrf, &proc.vrf);
            wl.push_many(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(proc.interfaces.keys())
                    .map(String::as_str),
            );
        }
    }

    fn seed_vrf_leak_roots(&self, wl: &mut ClosureWorklist) {
        for (vrf_key, vrf) in &self.vrfs {
            if let Some(leak) = vrf.leak_policy.as_deref() {
                wl.push(StructureKind::Vrf, vrf_key);
                wl.push(StructureKind::Vrf, &leak.vrf);
                wl.push_opt(StructureKind::RoutePolicy, leak.import_route_map.as_deref());
                wl.push_opt(StructureKind::RoutePolicy, leak.export_route_map.as_deref());
            }
        }
    }

    fn seed_other_igp_roots(&self, wl: &mut ClosureWorklist) {
        for proc in &self.routing.isis_processes {
            wl.push(StructureKind::Vrf, &proc.vrf);
            wl.push_many(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(&proc.active_interfaces)
                    .map(String::as_str),
            );
        }
        for proc in &self.routing.eigrp_processes {
            wl.push(StructureKind::Vrf, &proc.vrf);
            wl.push_many(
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
                wl.push(StructureKind::RoutePolicy, policy);
            }
            for entry in proc.redistribute_eigrp.values() {
                wl.push_opt(StructureKind::RoutePolicy, entry.route_map.as_deref());
            }
        }
        for proc in &self.routing.rip_processes {
            wl.push(StructureKind::Vrf, &proc.vrf);
            wl.push_many(
                StructureKind::Interface,
                proc.passive_interfaces
                    .iter()
                    .chain(&proc.active_interfaces)
                    .map(String::as_str),
            );
        }
    }

    fn seed_bgp_roots(&self, wl: &mut ClosureWorklist) {
        let empty_v6: CatalogMap<Ipv6AccessList> = CatalogMap::new();
        let ipv6_acls = self.security.as_deref().map_or(&empty_v6, |s| &s.ipv6_acls);
        for proc in &self.routing.bgp_processes {
            wl.push(StructureKind::Vrf, &proc.vrf);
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
                wl.push(StructureKind::RoutePolicy, policy);
            }
            wl.push_many(
                StructureKind::RoutePolicy,
                proc.network_policies.values().map(String::as_str),
            );
            for agg in &proc.aggregates {
                wl.push_opt(StructureKind::RoutePolicy, agg.attribute_policy.as_deref());
            }
            for pg in proc.peer_groups.values() {
                wl.push_bgp_peer(
                    pg.update_source.as_deref(),
                    pg.import_policy.as_deref(),
                    pg.export_policy.as_deref(),
                    &pg.import_policy_chain,
                    &pg.export_policy_chain,
                    pg.default_originate_route_map.as_deref(),
                    pg.distribute_list_in.as_deref(),
                    pg.distribute_list_out.as_deref(),
                    pg.filter_list_in.as_deref(),
                    pg.filter_list_out.as_deref(),
                    ipv6_acls,
                );
            }
            for nbr in proc.neighbors.values() {
                wl.push_bgp_peer(
                    nbr.update_source.as_deref(),
                    nbr.import_policy.as_deref(),
                    nbr.export_policy.as_deref(),
                    &nbr.import_policy_chain,
                    &nbr.export_policy_chain,
                    nbr.default_originate_route_map.as_deref(),
                    nbr.distribute_list_in.as_deref(),
                    nbr.distribute_list_out.as_deref(),
                    nbr.filter_list_in.as_deref(),
                    nbr.filter_list_out.as_deref(),
                    ipv6_acls,
                );
            }
            if let Some(v6) = &proc.ipv6_unicast {
                for nbr in &v6.activated_neighbors {
                    wl.push_opt(StructureKind::RoutePolicy, nbr.import_policy.as_deref());
                    wl.push_opt(StructureKind::RoutePolicy, nbr.export_policy.as_deref());
                }
            }
        }
    }

    fn seed_policy_and_service_roots(&self, wl: &mut ClosureWorklist) {
        if let Some(sec) = self.security.as_deref() {
            for rule in &sec.nat_rules {
                if let Some(acl) = rule.match_acl.as_deref() {
                    wl.push_acl(acl, self.has_ipv6_acl(acl));
                }
                wl.push_opt(StructureKind::RoutePolicy, rule.match_route_map.as_deref());
                wl.push_opt(StructureKind::NatPool, rule.pool_name.as_deref());
                wl.push_opt(StructureKind::Interface, rule.interface.as_deref());
                wl.push_opt(StructureKind::Vrf, rule.vrf.as_deref());
            }
        }
        if let Some(svc) = self.services.as_deref() {
            for vs in svc.virtual_servers.values() {
                wl.push(StructureKind::VirtualServer, &vs.name);
                wl.push(StructureKind::Vrf, &vs.vrf);
                wl.push(StructureKind::LbPool, &vs.pool_name);
                if let Some(acl) = vs.source_filter_acl.as_deref() {
                    wl.push_acl(acl, self.has_ipv6_acl(acl));
                }
            }
        }
        if let Some(mgmt) = self.management.as_deref() {
            wl.push_opt(
                StructureKind::QosPolicyMap,
                mgmt.copp.service_policy_in.as_deref(),
            );
            wl.push_opt(
                StructureKind::QosPolicyMap,
                mgmt.copp.service_policy_out.as_deref(),
            );
        }
        self.seed_zone_and_qos_roots(wl);
    }

    fn seed_zone_and_qos_roots(&self, wl: &mut ClosureWorklist) {
        if let Some(sec) = self.security.as_deref() {
            for rule in sec.zone_policies.iter().filter(|r| r.enabled) {
                wl.push(StructureKind::FirewallPolicy, &rule.name);
                wl.push_many(
                    StructureKind::SecurityZone,
                    rule.src_zones.iter().chain(&rule.dst_zones),
                );
                wl.push_many(
                    StructureKind::NetworkObjectGroup,
                    rule.src_object_groups.iter().chain(&rule.dst_object_groups),
                );
                wl.push_many(StructureKind::ServiceObjectGroup, rule.applications.iter());
                wl.push_many(
                    StructureKind::Ipv4Acl,
                    rule.match_ipv4_acls().iter().map(String::as_str),
                );
                wl.push_many(
                    StructureKind::Ipv6Acl,
                    rule.match_ipv6_acls().iter().map(String::as_str),
                );
            }
        }
        if let Some(svc) = self.services.as_deref() {
            wl.push_many(
                StructureKind::QosClassMap,
                svc.qos_class_maps.values().map(|cm| cm.name.as_str()),
            );
        }
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn expand_structure_references(&self, current: &StructureId, wl: &mut ClosureWorklist) {
        match current.kind {
            StructureKind::Ipv4Acl => {
                if let Some(acl) = self
                    .security
                    .as_deref()
                    .and_then(|s| s.ipv4_acls.get(&current.name))
                {
                    wl.push_acl_lines(&acl.lines);
                }
            }
            StructureKind::Ipv6Acl => {
                if let Some(acl) = self
                    .security
                    .as_deref()
                    .and_then(|s| s.ipv6_acls.get(&current.name))
                {
                    wl.push_acl_lines(&acl.lines);
                }
            }
            StructureKind::NetworkObjectGroup => {
                if let Some(group) = self
                    .security
                    .as_deref()
                    .and_then(|s| s.network_object_groups.get(&current.name))
                {
                    wl.push_many(
                        StructureKind::NetworkObjectGroup,
                        group.nested_groups().iter().map(crate::SharedStr::as_str),
                    );
                }
            }
            StructureKind::ServiceObjectGroup => {
                if let Some(group) = self
                    .security
                    .as_deref()
                    .and_then(|s| s.service_object_groups.get(&current.name))
                {
                    wl.push_many(
                        StructureKind::ServiceObjectGroup,
                        group.nested_groups.iter().map(String::as_str),
                    );
                }
            }
            StructureKind::RoutePolicy => self.expand_route_policy(&current.name, wl),
            StructureKind::PbrPolicy => self.expand_pbr_policy(&current.name, wl),
            StructureKind::SecurityZone => {
                if let Some(zone) = self
                    .security
                    .as_deref()
                    .and_then(|s| s.security_zones.get(&current.name))
                {
                    wl.push_many(
                        StructureKind::Interface,
                        zone.interfaces.iter().map(String::as_str),
                    );
                }
            }
            StructureKind::NacUserRole => self.expand_nac_user_role(&current.name, wl),
            StructureKind::RouteCondition => {
                if let Some(rc) = self.policy.route_conditions.get(&current.name) {
                    wl.push(StructureKind::Vrf, &rc.vrf);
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
                                wl.push(StructureKind::Ipv4Acl, acl);
                            }
                            QosMatchCriterion::Ipv6AccessGroup(acl) => {
                                wl.push(StructureKind::Ipv6Acl, acl);
                            }
                            QosMatchCriterion::Dscp(_)
                            | QosMatchCriterion::Cos(_)
                            | QosMatchCriterion::Precedence(_)
                            | QosMatchCriterion::Protocol(_)
                            | QosMatchCriterion::QosGroup(_) => {}
                        }
                    }
                }
            }
            StructureKind::QosPolicyMap => {
                if let Some(pm) = self
                    .services
                    .as_deref()
                    .and_then(|s| s.qos_policy_maps.get(&current.name))
                {
                    for cls in &pm.classes {
                        if !cls.class_name.eq_ignore_ascii_case("class-default") {
                            wl.push(StructureKind::QosClassMap, &cls.class_name);
                        }
                        wl.push_opt(StructureKind::QosPolicyMap, cls.service_policy.as_deref());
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

    fn expand_route_policy(&self, name: &str, wl: &mut ClosureWorklist) {
        fn strip_neg(s: &str) -> &str {
            s.strip_prefix('!').map_or(s, str::trim)
        }
        let Some(rp) = self.policy.route_policies.get(name) else {
            return;
        };
        for stmt in &rp.statements {
            wl.push_many(
                StructureKind::PrefixList,
                stmt.match_prefix_lists
                    .iter()
                    .chain(&stmt.match_not_prefix_lists)
                    .map(String::as_str),
            );
            for acl in &stmt.match_acls {
                wl.push_acl(acl, self.has_ipv6_acl(acl));
            }
            wl.push_many(
                StructureKind::CommunityList,
                stmt.match_communities
                    .iter()
                    .chain(&stmt.match_not_communities)
                    .chain(&stmt.delete_communities)
                    .map(String::as_str),
            );
            wl.push_many(
                StructureKind::CommunityList,
                stmt.set_communities
                    .iter()
                    .chain(&stmt.add_communities)
                    .filter(|cl| self.policy.community_lists.contains_key(cl))
                    .map(String::as_str),
            );
            wl.push_many(
                StructureKind::AsPathAccessList,
                stmt.match_as_path_lists.iter().map(String::as_str),
            );
            if let Some(callee) = &stmt.call_policy {
                wl.push(StructureKind::RoutePolicy, strip_neg(callee));
            }
            wl.push_many(
                StructureKind::RoutePolicy,
                stmt.match_policies.iter().map(|s| strip_neg(s)),
            );
            wl.push_many(
                StructureKind::RouteCondition,
                stmt.match_conditions.iter().map(|s| strip_neg(s)),
            );
            for inst in &stmt.match_instances {
                let vrf = if inst.eq_ignore_ascii_case("master") {
                    DEFAULT_VRF
                } else {
                    inst.as_str()
                };
                wl.push(StructureKind::Vrf, vrf);
            }
        }
    }

    fn expand_pbr_policy(&self, name: &str, wl: &mut ClosureWorklist) {
        let Some(pbr) = self
            .overlays
            .as_deref()
            .and_then(|o| o.pbr_policies.get(name))
        else {
            return;
        };
        for entry in &pbr.entries {
            for acl in entry.effective_acls() {
                wl.push_acl(acl, self.has_ipv6_acl(acl));
            }
            wl.push_many(
                StructureKind::PrefixList,
                entry.match_prefix_lists.iter().map(String::as_str),
            );
            wl.push_opt(StructureKind::Vrf, entry.set_next_vrf.as_deref());
            wl.push_opt(StructureKind::Interface, entry.set_interface.as_deref());
            for nh in &entry.next_hops {
                wl.push_opt(StructureKind::Vrf, nh.vrf.as_deref());
                if let Some(tid) = nh.track_id
                    && let Some(track) = self.routing.track_objects.get(&tid)
                {
                    match &track.kind {
                        TrackKind::InterfaceLineProtocol { interface } => {
                            wl.push(StructureKind::Interface, interface);
                        }
                        TrackKind::IpRouteReachability { vrf: Some(vrf), .. } => {
                            wl.push(StructureKind::Vrf, vrf);
                        }
                        TrackKind::IpRouteReachability { vrf: None, .. }
                        | TrackKind::IpSlaReachability { .. } => {}
                    }
                }
            }
        }
    }

    fn expand_nac_user_role(&self, name: &str, wl: &mut ClosureWorklist) {
        let Some(role) = self
            .services
            .as_deref()
            .and_then(|s| s.nac_user_roles.get(name))
        else {
            return;
        };
        wl.push_opt_vlan(role.vlan_id);
        if let Some(policy) = &role.policy {
            wl.push_acl(policy, self.has_ipv6_acl(policy));
        }
    }
}

#[derive(Default)]
struct ClosureWorklist {
    active: BTreeSet<StructureId>,
    worklist: Vec<StructureId>,
}

impl ClosureWorklist {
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

    fn push_vlan(&mut self, vlan: u16) {
        self.push(StructureKind::Vlan, &vlan.to_string());
    }

    fn push_opt_vlan(&mut self, vlan: Option<u16>) {
        if let Some(vlan) = vlan {
            self.push_vlan(vlan);
        }
    }

    fn push_many<'a>(&mut self, kind: StructureKind, names: impl IntoIterator<Item = &'a str>) {
        for name in names {
            self.push(kind, name);
        }
    }

    fn push_acl(&mut self, name: &str, has_v6: bool) {
        self.push(StructureKind::Ipv4Acl, name);
        if has_v6 {
            self.push(StructureKind::Ipv6Acl, name);
        }
    }

    fn push_acl_lines<P>(&mut self, lines: &[AclEntry<P>]) {
        for line in lines {
            self.push_opt(
                StructureKind::NetworkObjectGroup,
                line.src_object_group.as_deref(),
            );
            self.push_opt(
                StructureKind::NetworkObjectGroup,
                line.dst_object_group.as_deref(),
            );
            self.push_opt(
                StructureKind::ServiceObjectGroup,
                line.service_object_group.as_deref(),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_bgp_peer(
        &mut self,
        update_source: Option<&str>,
        import_policy: Option<&str>,
        export_policy: Option<&str>,
        import_policy_chain: &[String],
        export_policy_chain: &[String],
        default_originate_route_map: Option<&str>,
        distribute_list_in: Option<&str>,
        distribute_list_out: Option<&str>,
        filter_list_in: Option<&str>,
        filter_list_out: Option<&str>,
        ipv6_acls: &CatalogMap<Ipv6AccessList>,
    ) {
        self.push_opt(StructureKind::Interface, update_source);
        self.push_many(
            StructureKind::RoutePolicy,
            [import_policy, export_policy, default_originate_route_map]
                .into_iter()
                .flatten()
                .chain(
                    import_policy_chain
                        .iter()
                        .chain(export_policy_chain)
                        .map(String::as_str),
                ),
        );
        for dl in [distribute_list_in, distribute_list_out]
            .into_iter()
            .flatten()
        {
            self.push_acl(dl, ipv6_acls.contains_key(dl));
            self.push(StructureKind::PrefixList, dl);
        }
        self.push_many(
            StructureKind::AsPathAccessList,
            [filter_list_in, filter_list_out].into_iter().flatten(),
        );
    }
}

struct Pruner<'a> {
    active: &'a BTreeSet<StructureId>,
    pruned: &'a mut BTreeSet<StructureId>,
}

impl Pruner<'_> {
    fn keep(&mut self, kind: StructureKind, name: &str) -> bool {
        let id = StructureId::new(kind, name);
        if self.active.contains(&id) {
            true
        } else {
            self.pruned.insert(id);
            false
        }
    }

    fn map<V>(&mut self, map: &mut BTreeMap<String, V>, kind: StructureKind) {
        map.retain(|name, _| self.keep(kind, name));
    }

    fn catalog<V>(&mut self, map: &mut CatalogMap<V>, kind: StructureKind) {
        map.retain(|name, _| self.keep(kind, name.as_ref()));
    }

    fn zone_policies(&mut self, zone_policies: &mut Vec<Arc<ZonePolicyRule>>) {
        let any_pruned = zone_policies.iter().any(|rule| {
            !(rule.enabled
                && self
                    .active
                    .contains(&StructureId::new(StructureKind::FirewallPolicy, &rule.name)))
        });
        if any_pruned {
            zone_policies.retain(|rule| {
                let id = StructureId::new(StructureKind::FirewallPolicy, &rule.name);
                if rule.enabled && self.active.contains(&id) {
                    true
                } else {
                    self.pruned.insert(id);
                    false
                }
            });
        }
    }
}

macro_rules! impl_neutral_accessors {
    (
        box_mut: { $($(#[$bm_doc:meta])* $bm_fn:ident ($bm_field:ident : $bm_ty:ty);)* }
        policy: { $($(#[$p_doc:meta])* $p_fn:ident : $p_ret:ty;)* }
        opt_map: { $($(#[$om_doc:meta])* $om_fn:ident : $om_sub:ident . $om_field:ident -> $om_ret:ty;)* }
        opt_ref: { $($(#[$or_doc:meta])* $or_fn:ident : $or_sub:ident . $or_field:ident -> $or_ret:ty;)* }
        opt_deref: { $($(#[$od_doc:meta])* $od_fn:ident : $od_sub:ident . $od_field:ident -> $od_ret:ty;)* }
        opt_slice: { $($(#[$os_doc:meta])* $os_fn:ident : $os_sub:ident . $os_field:ident -> $os_ret:ty;)* }
    ) => {
        impl NeutralConfig {
            $(
                $(#[$bm_doc])*
                pub fn $bm_fn(&mut self) -> &mut $bm_ty {
                    self.$bm_field.get_or_insert_with(|| Box::new(<$bm_ty>::default()))
                }
            )*
            $(
                $(#[$p_doc])* #[must_use]
                pub fn $p_fn(&self) -> $p_ret { &self.policy.$p_fn }
            )*
            $(
                $(#[$om_doc])* #[must_use]
                pub fn $om_fn(&self) -> $om_ret { self.$om_sub.as_deref().map(|d| &d.$om_field) }
            )*
            $(
                $(#[$or_doc])* #[must_use]
                pub fn $or_fn(&self) -> $or_ret { self.$or_sub.as_deref().and_then(|d| d.$or_field.as_ref()) }
            )*
            $(
                $(#[$od_doc])* #[must_use]
                pub fn $od_fn(&self) -> $od_ret { self.$od_sub.as_deref().and_then(|d| d.$od_field.as_deref()) }
            )*
            $(
                $(#[$os_doc])* #[must_use]
                pub fn $os_fn(&self) -> $os_ret { self.$os_sub.as_deref().map_or(&[], |d| d.$os_field.as_slice()) }
            )*
        }
    };
}

impl_neutral_accessors! {
    box_mut: {
        /// Returns a mutable reference to this device's [`OverlayTeConfig`], allocating on demand.
        overlays_mut(overlays: OverlayTeConfig);
        /// Returns a mutable reference to the open `custom` extension map, allocating on demand.
        custom_mut(custom: BTreeMap<String, serde_json::Value>);
        /// Returns a mutable reference to the `secrets` map, allocating on demand.
        secrets_mut(secrets: BTreeMap<String, SecretValue>);
        /// Returns a mutable reference to `dormant_structures`, allocating on demand.
        dormant_structures_mut(dormant_structures: BTreeSet<StructureId>);
    }
    policy: {
        /// Returns configured prefix lists.
        prefix_lists: &CatalogMap<PrefixList>;
        /// Returns configured community lists.
        community_lists: &CatalogMap<CommunityList>;
        /// Returns configured AS-path access lists.
        as_path_lists: &CatalogMap<AsPathAccessList>;
        /// Returns configured route policies.
        route_policies: &CatalogMap<RoutePolicy>;
        /// Returns configured route-existence conditions.
        route_conditions: &CatalogMap<RouteExistenceCondition>;
    }
    opt_map: {
        /// Returns configured VLANs, if any.
        vlans: switching.vlans -> Option<&BTreeMap<u16, NeutralVlan>>;
        /// Returns configured IPv4 ACLs, if any.
        ipv4_acls: security.ipv4_acls -> Option<&CatalogMap<IpAccessList>>;
        /// Returns configured IPv6 ACLs, if any.
        ipv6_acls: security.ipv6_acls -> Option<&CatalogMap<Ipv6AccessList>>;
        /// Returns VXLAN VNI mappings, if any.
        vxlan_vnis: overlays.vxlan_vnis -> Option<&BTreeMap<u32, VxlanVniConfig>>;
        /// Returns PBR policies, if any.
        pbr_policies: overlays.pbr_policies -> Option<&BTreeMap<String, PbrPolicy>>;
        /// Returns security zones, if any.
        security_zones: security.security_zones -> Option<&BTreeMap<String, SecurityZone>>;
        /// Returns NAT address pools, if any.
        nat_pools: security.nat_pools -> Option<&BTreeMap<String, NatPool>>;
        /// Returns load-balancer backend pools, if any.
        lb_pools: services.lb_pools -> Option<&BTreeMap<String, LoadBalancerPool>>;
        /// Returns load-balancer virtual servers, if any.
        virtual_servers: services.virtual_servers -> Option<&BTreeMap<String, VirtualServer>>;
        /// Returns `QoS` class maps, if any.
        qos_class_maps: services.qos_class_maps -> Option<&BTreeMap<String, QosClassMap>>;
        /// Returns `QoS` policy maps, if any.
        qos_policy_maps: services.qos_policy_maps -> Option<&BTreeMap<String, QosPolicyMap>>;
    }
    opt_ref: {
        /// Returns device-level STP config, if set.
        stp: switching.stp -> Option<&StpConfig>;
        /// Returns device-level MLAG/vPC config, if set.
        mlag: switching.mlag -> Option<&MlagDomain>;
    }
    opt_deref: {
        /// Returns device-level MPLS config, if set.
        mpls: overlays.mpls -> Option<&MplsConfig>;
        /// Returns device-level `SRv6` config, if set.
        srv6: overlays.srv6 -> Option<&Srv6Config>;
    }
    opt_slice: {
        /// Returns ordered zone firewall policies.
        zone_policies: security.zone_policies -> &[Arc<ZonePolicyRule>];
        /// Returns ordered NAT translation rules.
        nat_rules: security.nat_rules -> &[NatRule];
    }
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
            m.is_enabled()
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
        if is_reth
            && fabric_redundancy_mode
                != Some(crate::vendor_ext::FabricRedundancyMode::IncreasedBandwidth)
        {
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

crate::impl_keyed_entity_name!(
    InterfaceConfig,
    NeutralVrf,
    IpAccessList,
    Ipv6AccessList,
    PrefixList,
    CommunityList,
    AsPathAccessList,
    RoutePolicy,
    RouteExistenceCondition,
    PbrPolicy,
    NatPool,
    crate::policy_fwd::NetworkObjectGroup,
    crate::policy_fwd::ServiceObjectGroup,
    SecurityZone,
    crate::firewall::ApplicationGroup,
    crate::firewall::WebfilterProfile,
    LoadBalancerPool,
    VirtualServer,
    QosClassMap,
    QosPolicyMap,
    crate::nac::NacUserRole,
    crate::bfd::BfdProfile,
);

crate::impl_keyed_entity_num!(NeutralVlan, id, u16);
crate::impl_keyed_entity_num!(crate::routing::TrackObject, id, u32);
crate::impl_keyed_entity_num!(VxlanVniConfig, vni, u32);
