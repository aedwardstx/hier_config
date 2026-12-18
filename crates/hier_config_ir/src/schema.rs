//! Vendor-neutral device configuration schema (`NeutralConfig` and `NeutralDeviceConfig`).

use crate::bfd::{BfdProfile, InterfaceBfdConfig};
use crate::catalog::CatalogMap;
use crate::eigrp_rip::{EigrpInterfaceConfig, EigrpProcess, RipProcess};
use crate::evpn::{
    EvpnType2Route, FirstHopRedundancyGroup, MlagDomain, TunnelConfig, VlanRewrite, VxlanVniConfig,
};
use crate::firewall::{
    ApplicationGroup, CbacInspectGroup, FilterInterfaceMatch, FirewallSessionConfig, SecurityZone,
    WebfilterProfile, ZonePolicyRule,
};
use crate::ipv6_routing::{Ospfv3InterfaceConfig, Ospfv3Process};
use crate::isis::{IsisInterfaceConfig, IsisProcess};
use crate::linux_tc::{LinuxMangleRule, LinuxPolicyRule, LinuxTrafficControl};
use crate::load_balancer::{LoadBalancerPool, VirtualServer};
use crate::mpls::{MplsConfig, MplsInterfaceConfig};
use crate::nac::{NacUserRole, SwitchportNacPolicy};
use crate::nfv_sdwan::{SdWanOverlayConfig, TransparentBridgeChain};
use crate::policy_fwd::{NatPool, NatRule, NetworkObjectGroup, PbrPolicy, ServiceObjectGroup};
use crate::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch,
};
use crate::qos::{QosClassMap, QosMatchCriterion};
use crate::residual::ResidualConfig;
use crate::routing::{
    AsPathAccessList, BgpOrigin, BgpProcess, CommunityList, MetricOp, OspfProcess,
    RouteExistenceCondition, RouteMetricMatch, RouteSourceProtocol, TrackKind, TrackObject,
};
use crate::secret::{SecretValue, serialize_with_secrets};
use crate::stp::{DeviceRole, StpConfig, StpInterfaceConfig};
use crate::vlan_set::VlanSet;
use crate::vrf_leak::{OspfAdvancedConfig, RibGroup, VrfLeakConfig};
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

/// Unicast Reverse Path Forwarding (uRPF) anti-spoofing mode (#8078).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UrpfMode {
    /// uRPF disabled (default).
    #[default]
    Disabled,
    /// Strict uRPF: `src_ip` must have an active FIB route egressing via the ingress interface.
    Strict,
    /// Loose uRPF: `src_ip` must have an active non-drop FIB route in the ingress VRF.
    Loose,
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
#[allow(clippy::struct_excessive_bools)]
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
    #[serde(default, skip_serializing_if = "VlanSet::is_empty")]
    pub allowed_vlans: VlanSet,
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
    /// Whether intra-subnet local proxy ARP (`ip local-proxy-arp`) is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_proxy_arp: bool,
    /// Optional EVPN Ethernet Segment Identifier (ESI) configuration on LAG/AE interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evpn_esi: Option<EvpnEsiConfig>,
    /// Static ARP entries configured on this interface (e.g. Junos IRB `arp <ip> l2-interface <if> mac <mac>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_arp_entries: Vec<StaticArpEntry>,
    /// Optional intra-device logical peer interface (e.g. Junos `lt-*` `peer-unit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_interface: Option<String>,
    /// Whether explicit IPv4 forwarding (`ip forward`) is enabled on an unnumbered/IPv6-only interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv4_forwarding_enabled: bool,
    /// Optional per-interface Unicast Reverse Path Forwarding (uRPF) mode (#8078).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urpf_mode: Option<UrpfMode>,
    /// Whether uRPF accepts a `0.0.0.0/0` or `::/0` default route (`allow-default`, #8078).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub urpf_allow_default: bool,
    /// Optional Junos `family inet|inet6 filter group <grp>` membership (#6186).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_group: Option<String>,
    /// Optional Cisco IOS inbound CBAC inspection group (`ip inspect <name> in`, #1296).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cbac_in: Option<String>,
    /// Optional Cisco IOS outbound CBAC inspection group (`ip inspect <name> out`, #1296).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cbac_out: Option<String>,
    /// Optional explicit interface bandwidth in kilobits per second (`kbps`, #10400, LV#43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_kbps: Option<u64>,
    /// Optional per-interface SNMP link-status trap setting (`Some(false)` = `no snmp trap link-status` / `no-traps`, #5686).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_trap_link_status: Option<bool>,
    /// Optional per-interface BFD liveness detection settings (#9736).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfd: Option<InterfaceBfdConfig>,
    /// Optional donor interface name for IPv4 unnumbered interfaces (`ip unnumbered` / `ip address unnumbered`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnumbered_donor: Option<String>,
    /// Optional per-interface MPLS, `LDP`, `RSVP-TE`, `TE`, `PM`, `SRLG`, and `Adj-SID` config (`8 B` when absent, `#10136`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<Box<MplsInterfaceConfig>>,
    /// Optional per-interface L2/L3 services (DHCP helpers, voice VLAN, `PoE`, speed, PIM/IGMP, sFlow, redirects, `QoS`, flow monitors; `8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Box<InterfaceServicesConfig>>,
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

/// Boxed per-interface L2/L3 service attributes (`8 B` when absent on [`NeutralInterface`]).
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

/// EVPN Ethernet Segment Identifier (ESI) configuration on an aggregated interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvpnEsiConfig {
    /// 10-byte Ethernet Segment Identifier (e.g. `"00:11:22:33:44:55:66:77:88:99"` or `"auto-derive"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esi: Option<String>,
    /// Explicit multi-homing redundancy mode (`Some(true)` = `all-active`, `Some(false)` = `single-active`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_active: Option<bool>,
}

/// Static ARP binding configured on an interface (optionally pinned to an L2 interface).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticArpEntry {
    /// Resolved IP address.
    pub ip: IpAddr,
    /// Optional hardware MAC address (e.g. `"00:11:22:33:44:55"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Optional L2 egress interface binding (e.g. Junos IRB `l2-interface xe-0/0/1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2_interface: Option<String>,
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
            allowed_vlans: VlanSet::new(),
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
            local_proxy_arp: false,
            evpn_esi: None,
            static_arp_entries: Vec::new(),
            peer_interface: None,
            ipv4_forwarding_enabled: false,
            urpf_mode: None,
            urpf_allow_default: false,
            filter_group: None,
            cbac_in: None,
            cbac_out: None,
            bandwidth_kbps: None,
            snmp_trap_link_status: None,
            bfd: None,
            unnumbered_donor: None,
            mpls: None,
            services: None,
        }
    }

    /// Returns a mutable reference to this interface's [`MplsInterfaceConfig`], allocating it on demand.
    pub fn mpls_mut(&mut self) -> &mut MplsInterfaceConfig {
        self.mpls
            .get_or_insert_with(|| Box::new(MplsInterfaceConfig::default()))
    }

    /// Returns a mutable reference to this interface's [`InterfaceServicesConfig`], allocating it on demand.
    pub fn services_mut(&mut self) -> &mut InterfaceServicesConfig {
        self.services
            .get_or_insert_with(|| Box::new(InterfaceServicesConfig::default()))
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
    /// Optional `DiffServ` Code Point (DSCP) match values (`0..=63`, #8232, #7950).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dscps: Vec<u8>,
    /// Optional IPv4 TTL match condition (`ttl eq|neq|gt|lt|range ...`, #8232).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<TtlMatch>,
    /// Whether this ACE requires an established connection-tracker session (`tracked`, #8232).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tracked: bool,
    /// Optional Junos `from interface` / `from interface-group` match condition (#6186).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_match: Option<FilterInterfaceMatch>,
}

impl AclLine {
    /// Creates an unconstrained [`AclLine`] with the given [`AclAction`].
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
    /// Optional IPv6 Hop-Limit match condition (`hop-limit eq|neq|gt|lt|range ...`, #8232).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<TtlMatch>,
    /// Whether this ACE requires an established connection-tracker session (`tracked`, #8232).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tracked: bool,
    /// Optional Junos `from interface` / `from interface-group` match condition (#6186).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_match: Option<FilterInterfaceMatch>,
}

impl Ipv6AclLine {
    /// Creates an unconstrained [`Ipv6AclLine`] with the given [`AclAction`].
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
    /// Configured IPv4 network object-groups keyed by name (content-addressable via [`Arc`]).
    #[serde(default, skip_serializing_if = "CatalogMap::is_empty")]
    pub network_object_groups: CatalogMap<NetworkObjectGroup>,
    /// Configured service object-groups keyed by name (content-addressable via [`Arc`]).
    #[serde(default, skip_serializing_if = "CatalogMap::is_empty")]
    pub service_object_groups: CatalogMap<ServiceObjectGroup>,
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
    /// Named route-existence conditions keyed by condition name (`policy-options condition`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_conditions: BTreeMap<String, RouteExistenceCondition>,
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
    /// Named structures intentionally left dormant (unapplied or disabled)
    /// during [`crate::LoweringMode::ActiveOnly`] lowering.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dormant_structures: BTreeSet<StructureId>,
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
    /// Named firewall application/service groups keyed by group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub application_groups: BTreeMap<String, ApplicationGroup>,
    /// Ordered zone-to-zone firewall policy rules (per-rule content-addressable via [`Arc`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zone_policies: Vec<Arc<ZonePolicyRule>>,
    /// Named L7 webfilter / URL-filter profiles keyed by profile name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub webfilter_profiles: BTreeMap<String, WebfilterProfile>,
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
    /// Modeled AAA login authentication method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aaa_login_lists: Vec<AaaLoginMethodList>,
    /// Modeled SNMP v1/v2c community entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snmp_communities: Vec<SnmpCommunity>,
    /// Optional VTP (VLAN Trunking Protocol) mode (e.g. Cisco `vtp mode transparent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtp_mode: Option<VtpMode>,
    /// Ordered DNS name-server addresses/hostnames in configured priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    /// Ordered NTP server addresses/hostnames in configured priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp_servers: Vec<String>,
    /// Ordered AAA (TACACS+/RADIUS/LDAP) server entries in configured priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aaa_servers: Vec<AaaServer>,
    /// Cisco IOS/IOS-XE CBAC inspection groups (`ip inspect name <NAME> <proto>`, #1296).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cbac_groups: BTreeMap<String, CbacInspectGroup>,
    /// `QoS` traffic classification maps (`class-map`, #1835).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub qos_class_maps: BTreeMap<String, QosClassMap>,
    /// Optional Junos SRX chassis cluster fabric redundancy mode (#10400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_redundancy_mode: Option<FabricRedundancyMode>,
    /// Named vendor-independent BFD profiles (`bfd-template` / `bfd profile`) keyed by profile name (#9736).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bfd_profiles: BTreeMap<String, BfdProfile>,
    /// Arista EOS Virtual ARP (VARP) global virtual-router MAC address (`ip virtual-router mac-address`, #7863).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub varp_virtual_router_mac: Option<String>,
    /// Per-vendor read-modify-write route-policy semantics populated by platform codecs (#8853).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_vendor_semantics: Option<PolicyVendorSemantics>,
    /// Optional device-level MPLS, `SR-MPLS`, `LDP`, `RSVP-TE`, and `SR-TE` config (`8 B` when absent, `#10136`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<Box<MplsConfig>>,
    /// Optional device-level `SRv6` (RFC 8986 / RFC 9800 `uSID`) config (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv6: Option<Box<crate::srv6::Srv6Config>>,
    /// Ring 1b vendor-neutral Management-Plane config (`Arc`-deduplicated, `8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<Arc<crate::management::ManagementConfig>>,
    /// Ring 2 typed vendor hardware/OS extension config (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_ext: Option<Box<crate::vendor_ext::VendorExtension>>,
    /// Optional device-level IP, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and MPLS (`mLDP` / `P2MP-TE` / `Tree-SID` / `BIER`) multicast config (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast: Option<Box<crate::multicast::MulticastConfig>>,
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

impl NeutralConfig {
    /// Creates an empty [`NeutralConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a mutable reference to this device's [`MplsConfig`], allocating it on demand.
    pub fn mpls_mut(&mut self) -> &mut MplsConfig {
        self.mpls
            .get_or_insert_with(|| Box::new(MplsConfig::default()))
    }

    /// Returns a mutable reference to this device's [`crate::srv6::Srv6Config`], allocating it on demand.
    pub fn srv6_mut(&mut self) -> &mut crate::srv6::Srv6Config {
        self.srv6
            .get_or_insert_with(|| Box::new(crate::srv6::Srv6Config::default()))
    }

    /// Returns a mutable reference to this device's [`crate::multicast::MulticastConfig`], allocating it on demand.
    pub fn multicast_mut(&mut self) -> &mut crate::multicast::MulticastConfig {
        self.multicast
            .get_or_insert_with(|| Box::new(crate::multicast::MulticastConfig::default()))
    }

    /// Returns a mutable reference to this device's Ring 1b [`crate::management::ManagementConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn management_mut(&mut self) -> &mut crate::management::ManagementConfig {
        let arc = self
            .management
            .get_or_insert_with(|| Arc::new(crate::management::ManagementConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to this device's Ring 2 [`crate::vendor_ext::VendorExtension`],
    /// initializing it for `platform` on demand.
    pub fn vendor_ext_mut(
        &mut self,
        platform: hier_config_core::Platform,
    ) -> &mut crate::vendor_ext::VendorExtension {
        self.vendor_ext.get_or_insert_with(|| {
            Box::new(crate::vendor_ext::VendorExtension::for_platform(platform))
        })
    }

    /// Returns a merged [`crate::management::ManagementConfig`] view combining `self.management`
    /// with any legacy top-level `ntp_servers`, `dns_servers`, `aaa_servers`, `aaa_login_lists`,
    /// and `snmp_communities` entries.
    #[must_use]
    pub fn effective_management(&self) -> crate::management::ManagementConfig {
        let mut out = self.management.as_deref().cloned().unwrap_or_default();
        for s in &self.ntp_servers {
            if !out
                .time_and_naming
                .ntp_servers
                .iter()
                .any(|e| &e.address == s)
            {
                out.time_and_naming
                    .ntp_servers
                    .push(crate::management::NtpServerEntry {
                        address: s.clone(),
                        vrf: None,
                        source_iface: None,
                        prefer: false,
                        key_id: None,
                    });
            }
        }
        for s in &self.dns_servers {
            if !out
                .time_and_naming
                .dns_servers
                .iter()
                .any(|e| &e.address == s)
            {
                out.time_and_naming
                    .dns_servers
                    .push(crate::management::DnsServerEntry {
                        address: s.clone(),
                        vrf: None,
                        source_iface: None,
                    });
            }
        }
        for list in &self.aaa_login_lists {
            if !out.aaa.login_lists.contains(list) {
                out.aaa.login_lists.push(list.clone());
            }
        }
        for comm in &self.snmp_communities {
            if !out.observability.snmp.communities.contains(comm) {
                out.observability.snmp.communities.push(comm.clone());
            }
        }
        out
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
        self.structure_references.shrink_to_fit();
    }

    /// Drops raw `line_text` strings from [`Self::structure_references`] to
    /// reduce steady-state memory footprint when `retain_residual = false`,
    /// preserving `target` and `context` so hygiene queries stay accurate.
    pub fn strip_structure_ref_line_text(&mut self) {
        for r in &mut self.structure_references {
            r.line_text = None;
        }
        self.structure_references.shrink_to_fit();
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
                line.dscps.shrink_to_fit();
            }
        }
        for acl in self.ipv6_acls.values_mut() {
            acl.lines.shrink_to_fit();
            for line in &mut acl.lines {
                line.src_ports.shrink_to_fit();
                line.dst_ports.shrink_to_fit();
                line.dscps.shrink_to_fit();
            }
        }
        for group in self.network_object_groups.values_mut() {
            if let Some(g) = Arc::get_mut(group) {
                g.prefixes.shrink_to_fit();
                g.nested_groups.shrink_to_fit();
            }
        }
        for group in self.service_object_groups.values_mut() {
            if let Some(g) = Arc::get_mut(group) {
                g.entries.shrink_to_fit();
                for entry in &mut g.entries {
                    entry.src_ports.shrink_to_fit();
                    entry.dst_ports.shrink_to_fit();
                }
                g.nested_groups.shrink_to_fit();
            }
        }
        self.nat_rules.shrink_to_fit();
        for policy in self.pbr_policies.values_mut() {
            policy.entries.shrink_to_fit();
        }
    }

    fn shrink_routing_and_policies(&mut self) {
        self.shrink_policy_lists_and_maps();
        self.shrink_igp_and_bgp_processes();
    }

    fn shrink_policy_lists_and_maps(&mut self) {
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
                stmt.match_interfaces.shrink_to_fit();
                stmt.match_policies.shrink_to_fit();
                stmt.match_conditions.shrink_to_fit();
                stmt.match_instances.shrink_to_fit();
                stmt.match_protocols.shrink_to_fit();
                stmt.match_source_protocols.shrink_to_fit();
            }
        }
    }

    fn shrink_igp_and_bgp_processes(&mut self) {
        self.ospf_processes.shrink_to_fit();
        for proc in &mut self.ospf_processes {
            proc.networks.shrink_to_fit();
        }
        self.ospfv3_processes.shrink_to_fit();
        for proc in &mut self.ospfv3_processes {
            proc.summary_addresses.shrink_to_fit();
        }
        for rg in self.rib_groups.values_mut() {
            rg.target_vrfs.shrink_to_fit();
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
        for sr in &mut self.static_routes {
            sr.as_path.shrink_to_fit();
        }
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
        for vs in self.virtual_servers.values_mut() {
            vs.snat_pool_ips.shrink_to_fit();
        }
        for group in self.application_groups.values_mut() {
            group.members.shrink_to_fit();
        }
        self.zone_policies.shrink_to_fit();
        for rule_arc in &mut self.zone_policies {
            if let Some(rule) = Arc::get_mut(rule_arc) {
                rule.src_prefixes.shrink_to_fit();
                rule.dst_prefixes.shrink_to_fit();
                rule.ip_protocols.shrink_to_fit();
                rule.dst_ports.shrink_to_fit();
                rule.match_ipv4_acls.shrink_to_fit();
                rule.match_ipv6_acls.shrink_to_fit();
            }
        }
        for cm in self.qos_class_maps.values_mut() {
            cm.clauses.shrink_to_fit();
        }
        self.linux_policy_rules.shrink_to_fit();
        self.linux_mangle_rules.shrink_to_fit();
        self.linux_tc.qdiscs.shrink_to_fit();
        self.linux_tc.classes.shrink_to_fit();
        self.linux_tc.filters.shrink_to_fit();
        for filter in &mut self.linux_tc.filters {
            filter.actions.shrink_to_fit();
        }
        self.aaa_login_lists.shrink_to_fit();
        for entry in &mut self.aaa_login_lists {
            entry.methods.shrink_to_fit();
        }
        self.snmp_communities.shrink_to_fit();
        self.dns_servers.shrink_to_fit();
        self.ntp_servers.shrink_to_fit();
        self.aaa_servers.shrink_to_fit();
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
        let mut active = BTreeSet::new();
        let mut worklist = Vec::new();

        self.seed_interface_and_l2_roots(&mut active, &mut worklist);
        self.seed_routing_roots(&mut active, &mut worklist);
        self.seed_policy_and_service_roots(&mut active, &mut worklist);

        while let Some(current) = worklist.pop() {
            self.expand_structure_references(&current, &mut active, &mut worklist);
        }

        active
    }

    /// Prunes all policy/object structures not present in `active` from this
    /// model, moving their [`StructureId`]s from [`Self::defined_structures`]
    /// into [`Self::dormant_structures`], and returns the set of pruned IDs.
    pub fn prune_unreachable_structures(
        &mut self,
        active: &BTreeSet<StructureId>,
    ) -> BTreeSet<StructureId> {
        let mut pruned = BTreeSet::new();

        prune_structure_map(
            &mut self.ipv4_acls,
            StructureKind::Ipv4Acl,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.ipv6_acls,
            StructureKind::Ipv6Acl,
            active,
            &mut pruned,
        );
        prune_catalog_map(
            &mut self.network_object_groups,
            StructureKind::NetworkObjectGroup,
            active,
            &mut pruned,
        );
        prune_catalog_map(
            &mut self.service_object_groups,
            StructureKind::ServiceObjectGroup,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.prefix_lists,
            StructureKind::PrefixList,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.community_lists,
            StructureKind::CommunityList,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.as_path_lists,
            StructureKind::AsPathAccessList,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.route_policies,
            StructureKind::RoutePolicy,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.route_conditions,
            StructureKind::RouteCondition,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.nat_pools,
            StructureKind::NatPool,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.pbr_policies,
            StructureKind::PbrPolicy,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.lb_pools,
            StructureKind::LbPool,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.nac_user_roles,
            StructureKind::NacUserRole,
            active,
            &mut pruned,
        );
        prune_structure_map(
            &mut self.bfd_profiles,
            StructureKind::BfdProfile,
            active,
            &mut pruned,
        );

        self.prune_zone_policies(active, &mut pruned);

        for id in &pruned {
            self.defined_structures.remove(id);
            self.dormant_structures.insert(id.clone());
        }

        pruned
    }

    fn prune_zone_policies(
        &mut self,
        active: &BTreeSet<StructureId>,
        pruned: &mut BTreeSet<StructureId>,
    ) {
        let any_pruned_policy = self.zone_policies.iter().any(|rule| {
            let id = StructureId::new(StructureKind::FirewallPolicy, &rule.name);
            !(rule.enabled && active.contains(&id))
        });
        if any_pruned_policy {
            self.zone_policies.retain(|rule| {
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

    fn seed_interface_and_l2_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        let mut any_nac_switchport = false;
        for iface in self.interfaces.values() {
            self.seed_single_interface_roots(iface, active, worklist, &mut any_nac_switchport);
        }

        if self.nac_global_enabled || any_nac_switchport {
            for role_name in self.nac_user_roles.keys() {
                enqueue_structure(active, worklist, StructureKind::NacUserRole, role_name);
            }
        }

        self.seed_vxlan_and_bridge_roots(active, worklist);
    }

    fn seed_single_interface_roots(
        &self,
        iface: &NeutralInterface,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
        any_nac_switchport: &mut bool,
    ) {
        enqueue_structure(active, worklist, StructureKind::Interface, &iface.name);
        enqueue_opt(active, worklist, StructureKind::Vrf, iface.vrf.as_deref());
        enqueue_opt_vlan(active, worklist, iface.access_vlan);
        enqueue_opt_vlan(active, worklist, iface.native_vlan);
        for vlan in &iface.allowed_vlans {
            enqueue_vlan(active, worklist, vlan);
        }
        enqueue_opt(
            active,
            worklist,
            StructureKind::Interface,
            iface.bundle_id.as_deref(),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::Ipv4Acl,
            iface.ingress_ipv4_acl.as_deref(),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::Ipv4Acl,
            iface.egress_ipv4_acl.as_deref(),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::Ipv6Acl,
            iface.ingress_ipv6_acl.as_deref(),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::Ipv6Acl,
            iface.egress_ipv6_acl.as_deref(),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::PbrPolicy,
            iface.pbr_policy.as_deref(),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::BfdProfile,
            iface.bfd.as_ref().and_then(|b| b.profile.as_deref()),
        );
        enqueue_opt(
            active,
            worklist,
            StructureKind::BfdProfile,
            iface
                .isis
                .as_ref()
                .and_then(|i| i.bfd.as_ref())
                .and_then(|b| b.profile.as_deref()),
        );
        if let Some(nac) = &iface.nac_policy {
            *any_nac_switchport = true;
            enqueue_opt_vlan(active, worklist, nac.unauth_vlan);
            enqueue_opt_vlan(active, worklist, nac.auth_vlan);
            for action in [&nac.critical_auth_action, &nac.server_alive_action]
                .into_iter()
                .flatten()
            {
                if self.nac_user_roles.contains_key(action) {
                    enqueue_structure(active, worklist, StructureKind::NacUserRole, action);
                }
            }
        }
    }

    fn seed_vxlan_and_bridge_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        for vni in self.vxlan_vnis.values() {
            enqueue_opt_vlan(active, worklist, vni.vlan);
            enqueue_opt(active, worklist, StructureKind::Vrf, vni.vrf.as_deref());
            enqueue_opt(
                active,
                worklist,
                StructureKind::Interface,
                vni.source_interface.as_deref(),
            );
        }
        for bridge in &self.transparent_bridges {
            if let Some(acl) = &bridge.inline_acl {
                enqueue_structure(active, worklist, StructureKind::Ipv4Acl, acl);
                if self.ipv6_acls.contains_key(acl) {
                    enqueue_structure(active, worklist, StructureKind::Ipv6Acl, acl);
                }
            }
            for &vlan in &bridge.vlan_filter {
                enqueue_vlan(active, worklist, vlan);
            }
        }
    }

    fn seed_routing_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        for route in &self.static_routes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &route.vrf);
            match &route.next_hop {
                StaticRouteNextHop::Interface { interface }
                | StaticRouteNextHop::InterfaceAndIp { interface, .. } => {
                    enqueue_structure(active, worklist, StructureKind::Interface, interface);
                }
                StaticRouteNextHop::NextVrf { vrf } => {
                    enqueue_structure(active, worklist, StructureKind::Vrf, vrf);
                }
                StaticRouteNextHop::Ip { .. } | StaticRouteNextHop::Discard => {}
            }
        }

        for track in self.track_objects.values() {
            match &track.kind {
                TrackKind::InterfaceLineProtocol { interface } => {
                    enqueue_structure(active, worklist, StructureKind::Interface, interface);
                }
                TrackKind::IpRouteReachability { vrf: Some(vrf), .. } => {
                    enqueue_structure(active, worklist, StructureKind::Vrf, vrf);
                }
                TrackKind::IpRouteReachability { vrf: None, .. }
                | TrackKind::IpSlaReachability { .. } => {}
            }
        }

        self.seed_igp_and_leak_roots(active, worklist);
        self.seed_bgp_roots(active, worklist);
    }

    fn seed_igp_and_leak_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        self.seed_ospf_roots(active, worklist);
        self.seed_vrf_leak_and_rib_group_roots(active, worklist);
        self.seed_other_igp_roots(active, worklist);
    }

    fn seed_ospf_roots(&self, active: &mut BTreeSet<StructureId>, worklist: &mut Vec<StructureId>) {
        for proc in &self.ospf_processes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &proc.vrf);
            for iface in proc
                .interface_areas
                .keys()
                .chain(&proc.passive_interfaces)
                .chain(&proc.active_interfaces)
                .chain(proc.interface_costs.keys())
            {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
        }
        for proc in &self.ospfv3_processes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &proc.vrf);
            for iface in proc.passive_interfaces.iter().chain(proc.interfaces.keys()) {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
        }
        for adv in self.ospf_advanced.values() {
            enqueue_opt(
                active,
                worklist,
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
                enqueue_opt(
                    active,
                    worklist,
                    StructureKind::RoutePolicy,
                    policy.route_map.as_deref(),
                );
            }
            for iface in adv
                .ospf_network_type
                .keys()
                .chain(&adv.ospf_mtu_ignore)
                .chain(adv.ospf_cost_fallback.keys())
                .chain(adv.bfd_interfaces.keys())
            {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
            for bfd_cfg in adv.bfd_interfaces.values() {
                enqueue_opt(
                    active,
                    worklist,
                    StructureKind::BfdProfile,
                    bfd_cfg.profile.as_deref(),
                );
            }
        }
    }

    fn seed_vrf_leak_and_rib_group_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        for (vrf_key, leak) in &self.vrf_leak_configs {
            enqueue_structure(active, worklist, StructureKind::Vrf, vrf_key);
            enqueue_structure(active, worklist, StructureKind::Vrf, &leak.vrf);
            enqueue_opt(
                active,
                worklist,
                StructureKind::RoutePolicy,
                leak.import_route_map.as_deref(),
            );
            enqueue_opt(
                active,
                worklist,
                StructureKind::RoutePolicy,
                leak.export_route_map.as_deref(),
            );
        }
        for rg in self.rib_groups.values() {
            enqueue_opt(active, worklist, StructureKind::Vrf, rg.source_vrf());
            for tgt in rg.target_vrfs() {
                enqueue_structure(active, worklist, StructureKind::Vrf, tgt);
            }
            enqueue_opt(
                active,
                worklist,
                StructureKind::RoutePolicy,
                rg.import_policy.as_deref(),
            );
        }
    }

    fn seed_other_igp_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        for proc in &self.isis_processes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &proc.vrf);
            for iface in proc
                .passive_interfaces
                .iter()
                .chain(&proc.active_interfaces)
            {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
        }
        for proc in &self.eigrp_processes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &proc.vrf);
            for iface in proc
                .passive_interfaces
                .iter()
                .chain(&proc.active_interfaces)
            {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
            for policy in [
                &proc.redistribute_connected_policy,
                &proc.redistribute_static_policy,
                &proc.redistribute_bgp_policy,
                &proc.redistribute_ospf_policy,
            ]
            .into_iter()
            .flatten()
            {
                enqueue_structure(active, worklist, StructureKind::RoutePolicy, policy);
            }
            for entry in proc.redistribute_eigrp.values() {
                enqueue_opt(
                    active,
                    worklist,
                    StructureKind::RoutePolicy,
                    entry.route_map.as_deref(),
                );
            }
        }
        for proc in &self.rip_processes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &proc.vrf);
            for iface in proc
                .passive_interfaces
                .iter()
                .chain(&proc.active_interfaces)
            {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
        }
    }

    fn seed_bgp_roots(&self, active: &mut BTreeSet<StructureId>, worklist: &mut Vec<StructureId>) {
        for proc in &self.bgp_processes {
            enqueue_structure(active, worklist, StructureKind::Vrf, &proc.vrf);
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
                enqueue_structure(active, worklist, StructureKind::RoutePolicy, policy);
            }
            for policy in proc.network_policies.values() {
                enqueue_structure(active, worklist, StructureKind::RoutePolicy, policy);
            }
            for agg in &proc.aggregates {
                enqueue_opt(
                    active,
                    worklist,
                    StructureKind::RoutePolicy,
                    agg.attribute_policy.as_deref(),
                );
            }
            for pg in proc.peer_groups.values() {
                seed_bgp_peer_policies(
                    active,
                    worklist,
                    pg.update_source.as_deref(),
                    pg.import_policy.as_deref(),
                    pg.export_policy.as_deref(),
                    &pg.import_policy_chain,
                    &pg.export_policy_chain,
                    pg.default_originate_route_map.as_deref(),
                    pg.distribute_list_in.as_deref(),
                    pg.distribute_list_out.as_deref(),
                    &self.ipv6_acls,
                );
                for fl in [&pg.filter_list_in, &pg.filter_list_out]
                    .into_iter()
                    .flatten()
                {
                    enqueue_structure(active, worklist, StructureKind::AsPathAccessList, fl);
                }
            }
            for nbr in proc.neighbors.values() {
                seed_bgp_peer_policies(
                    active,
                    worklist,
                    nbr.update_source.as_deref(),
                    nbr.import_policy.as_deref(),
                    nbr.export_policy.as_deref(),
                    &nbr.import_policy_chain,
                    &nbr.export_policy_chain,
                    nbr.default_originate_route_map.as_deref(),
                    nbr.distribute_list_in.as_deref(),
                    nbr.distribute_list_out.as_deref(),
                    &self.ipv6_acls,
                );
                for fl in [&nbr.filter_list_in, &nbr.filter_list_out]
                    .into_iter()
                    .flatten()
                {
                    enqueue_structure(active, worklist, StructureKind::AsPathAccessList, fl);
                }
            }
            if let Some(v6) = &proc.ipv6_unicast {
                for nbr in &v6.activated_neighbors {
                    if let Some(pol) = &nbr.route_policy_in {
                        enqueue_structure(active, worklist, StructureKind::RoutePolicy, pol);
                    }
                    if let Some(pol) = &nbr.route_policy_out {
                        enqueue_structure(active, worklist, StructureKind::RoutePolicy, pol);
                    }
                }
            }
        }
    }

    fn seed_policy_and_service_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        for rule in &self.nat_rules {
            if let Some(acl) = &rule.match_acl {
                enqueue_structure(active, worklist, StructureKind::Ipv4Acl, acl);
            }
            if let Some(rm) = &rule.match_route_map {
                enqueue_structure(active, worklist, StructureKind::RoutePolicy, rm);
            }
            if let Some(pool) = &rule.pool_name {
                enqueue_structure(active, worklist, StructureKind::NatPool, pool);
            }
            if let Some(iface) = &rule.interface {
                enqueue_structure(active, worklist, StructureKind::Interface, iface);
            }
            if let Some(vrf) = &rule.vrf {
                enqueue_structure(active, worklist, StructureKind::Vrf, vrf);
            }
        }

        for vs in self.virtual_servers.values() {
            enqueue_structure(active, worklist, StructureKind::VirtualServer, &vs.name);
            enqueue_structure(active, worklist, StructureKind::Vrf, &vs.vrf);
            enqueue_structure(active, worklist, StructureKind::LbPool, &vs.pool_name);
            if let Some(acl) = &vs.source_filter_acl {
                enqueue_structure(active, worklist, StructureKind::Ipv4Acl, acl);
            }
        }

        self.seed_zone_and_qos_roots(active, worklist);
    }

    fn seed_zone_and_qos_roots(
        &self,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        for rule in self.zone_policies.iter().filter(|r| r.enabled) {
            enqueue_structure(active, worklist, StructureKind::FirewallPolicy, &rule.name);
            for zone in rule.src_zones.iter().chain(&rule.dst_zones) {
                enqueue_structure(active, worklist, StructureKind::SecurityZone, zone);
            }
            for og in rule.src_object_groups.iter().chain(&rule.dst_object_groups) {
                enqueue_structure(active, worklist, StructureKind::NetworkObjectGroup, og);
            }
            for app in &rule.applications {
                enqueue_structure(active, worklist, StructureKind::ServiceObjectGroup, app);
            }
            for acl in &rule.match_ipv4_acls {
                enqueue_structure(active, worklist, StructureKind::Ipv4Acl, acl);
            }
            for acl in &rule.match_ipv6_acls {
                enqueue_structure(active, worklist, StructureKind::Ipv6Acl, acl);
            }
        }

        for cm in self.qos_class_maps.values() {
            enqueue_structure(active, worklist, StructureKind::QosClassMap, &cm.name);
        }
    }

    fn expand_structure_references(
        &self,
        current: &StructureId,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        match current.kind {
            StructureKind::Ipv4Acl => self.expand_ipv4_acl(&current.name, active, worklist),
            StructureKind::Ipv6Acl => self.expand_ipv6_acl(&current.name, active, worklist),
            StructureKind::NetworkObjectGroup => {
                if let Some(group) = self.network_object_groups.get(&current.name) {
                    for nested in &group.nested_groups {
                        enqueue_structure(
                            active,
                            worklist,
                            StructureKind::NetworkObjectGroup,
                            nested,
                        );
                    }
                }
            }
            StructureKind::ServiceObjectGroup => {
                if let Some(group) = self.service_object_groups.get(&current.name) {
                    for nested in &group.nested_groups {
                        enqueue_structure(
                            active,
                            worklist,
                            StructureKind::ServiceObjectGroup,
                            nested,
                        );
                    }
                }
            }
            StructureKind::RoutePolicy => self.expand_route_policy(&current.name, active, worklist),
            StructureKind::PbrPolicy => self.expand_pbr_policy(&current.name, active, worklist),
            StructureKind::SecurityZone => {
                if let Some(zone) = self.security_zones.get(&current.name) {
                    for iface in &zone.interfaces {
                        enqueue_structure(active, worklist, StructureKind::Interface, iface);
                    }
                }
            }
            StructureKind::NacUserRole => {
                self.expand_nac_user_role(&current.name, active, worklist);
            }
            StructureKind::RouteCondition => {
                if let Some(rc) = self.route_conditions.get(&current.name) {
                    enqueue_structure(active, worklist, StructureKind::Vrf, &rc.vrf);
                }
            }
            StructureKind::QosClassMap => {
                if let Some(cm) = self.qos_class_maps.get(&current.name) {
                    for clause in &cm.clauses {
                        match &clause.criterion {
                            QosMatchCriterion::Ipv4AccessGroup(acl) => {
                                enqueue_structure(active, worklist, StructureKind::Ipv4Acl, acl);
                            }
                            QosMatchCriterion::Ipv6AccessGroup(acl) => {
                                enqueue_structure(active, worklist, StructureKind::Ipv6Acl, acl);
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

    fn expand_ipv6_acl(
        &self,
        name: &str,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        let Some(acl) = self.ipv6_acls.get(name) else {
            return;
        };
        for line in &acl.lines {
            enqueue_opt(
                active,
                worklist,
                StructureKind::NetworkObjectGroup,
                line.src_object_group.as_deref(),
            );
            enqueue_opt(
                active,
                worklist,
                StructureKind::NetworkObjectGroup,
                line.dst_object_group.as_deref(),
            );
            enqueue_opt(
                active,
                worklist,
                StructureKind::ServiceObjectGroup,
                line.service_object_group.as_deref(),
            );
        }
    }

    fn expand_ipv4_acl(
        &self,
        name: &str,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        let Some(acl) = self.ipv4_acls.get(name) else {
            return;
        };
        for line in &acl.lines {
            enqueue_opt(
                active,
                worklist,
                StructureKind::NetworkObjectGroup,
                line.src_object_group.as_deref(),
            );
            enqueue_opt(
                active,
                worklist,
                StructureKind::NetworkObjectGroup,
                line.dst_object_group.as_deref(),
            );
            enqueue_opt(
                active,
                worklist,
                StructureKind::ServiceObjectGroup,
                line.service_object_group.as_deref(),
            );
        }
    }

    fn expand_route_policy(
        &self,
        name: &str,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        let Some(rp) = self.route_policies.get(name) else {
            return;
        };
        for stmt in &rp.statements {
            for pl in stmt
                .match_prefix_lists
                .iter()
                .chain(&stmt.match_not_prefix_lists)
            {
                enqueue_structure(active, worklist, StructureKind::PrefixList, pl);
            }
            for acl in &stmt.match_acls {
                enqueue_structure(active, worklist, StructureKind::Ipv4Acl, acl);
                if self.ipv6_acls.contains_key(acl) {
                    enqueue_structure(active, worklist, StructureKind::Ipv6Acl, acl);
                }
            }
            for cl in stmt
                .match_communities
                .iter()
                .chain(&stmt.match_not_communities)
                .chain(&stmt.delete_communities)
            {
                enqueue_structure(active, worklist, StructureKind::CommunityList, cl);
            }
            for cl in stmt.set_communities.iter().chain(&stmt.add_communities) {
                if self.community_lists.contains_key(cl) {
                    enqueue_structure(active, worklist, StructureKind::CommunityList, cl);
                }
            }
            for apl in &stmt.match_as_path_lists {
                enqueue_structure(active, worklist, StructureKind::AsPathAccessList, apl);
            }
            if let Some(callee) = &stmt.call_policy {
                let clean = callee.strip_prefix('!').map_or(callee.as_str(), str::trim);
                enqueue_structure(active, worklist, StructureKind::RoutePolicy, clean);
            }
            for mp in &stmt.match_policies {
                let clean = mp.strip_prefix('!').map_or(mp.as_str(), str::trim);
                enqueue_structure(active, worklist, StructureKind::RoutePolicy, clean);
            }
            for cond in &stmt.match_conditions {
                let clean = cond.strip_prefix('!').map_or(cond.as_str(), str::trim);
                enqueue_structure(active, worklist, StructureKind::RouteCondition, clean);
            }
            for inst in &stmt.match_instances {
                let vrf = if inst.eq_ignore_ascii_case("master") {
                    DEFAULT_VRF
                } else {
                    inst.as_str()
                };
                enqueue_structure(active, worklist, StructureKind::Vrf, vrf);
            }
        }
    }

    fn expand_pbr_policy(
        &self,
        name: &str,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        let Some(pbr) = self.pbr_policies.get(name) else {
            return;
        };
        for entry in &pbr.entries {
            enqueue_opt(
                active,
                worklist,
                StructureKind::Ipv4Acl,
                entry.match_acl.as_deref(),
            );
            enqueue_opt(
                active,
                worklist,
                StructureKind::Vrf,
                entry.set_next_vrf.as_deref(),
            );
        }
    }

    fn expand_nac_user_role(
        &self,
        name: &str,
        active: &mut BTreeSet<StructureId>,
        worklist: &mut Vec<StructureId>,
    ) {
        let Some(role) = self.nac_user_roles.get(name) else {
            return;
        };
        enqueue_opt_vlan(active, worklist, role.vlan_id);
        if let Some(policy) = &role.policy {
            enqueue_structure(active, worklist, StructureKind::Ipv4Acl, policy);
            if self.ipv6_acls.contains_key(policy) {
                enqueue_structure(active, worklist, StructureKind::Ipv6Acl, policy);
            }
        }
    }
}

fn enqueue_structure(
    active: &mut BTreeSet<StructureId>,
    worklist: &mut Vec<StructureId>,
    kind: StructureKind,
    name: &str,
) {
    let id = StructureId::new(kind, name);
    if active.insert(id.clone()) {
        worklist.push(id);
    }
}

fn enqueue_opt(
    active: &mut BTreeSet<StructureId>,
    worklist: &mut Vec<StructureId>,
    kind: StructureKind,
    name: Option<&str>,
) {
    if let Some(name) = name {
        enqueue_structure(active, worklist, kind, name);
    }
}

fn enqueue_vlan(active: &mut BTreeSet<StructureId>, worklist: &mut Vec<StructureId>, vlan: u16) {
    enqueue_structure(active, worklist, StructureKind::Vlan, &vlan.to_string());
}

fn enqueue_opt_vlan(
    active: &mut BTreeSet<StructureId>,
    worklist: &mut Vec<StructureId>,
    vlan: Option<u16>,
) {
    if let Some(vlan) = vlan {
        enqueue_vlan(active, worklist, vlan);
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_bgp_peer_policies(
    active: &mut BTreeSet<StructureId>,
    worklist: &mut Vec<StructureId>,
    update_source: Option<&str>,
    import_policy: Option<&str>,
    export_policy: Option<&str>,
    import_policy_chain: &[String],
    export_policy_chain: &[String],
    default_originate_route_map: Option<&str>,
    distribute_list_in: Option<&str>,
    distribute_list_out: Option<&str>,
    ipv6_acls: &BTreeMap<String, Ipv6AccessList>,
) {
    if let Some(src) = update_source {
        enqueue_structure(active, worklist, StructureKind::Interface, src);
    }
    for pol in [import_policy, export_policy, default_originate_route_map]
        .into_iter()
        .flatten()
    {
        enqueue_structure(active, worklist, StructureKind::RoutePolicy, pol);
    }
    for pol in import_policy_chain.iter().chain(export_policy_chain) {
        enqueue_structure(active, worklist, StructureKind::RoutePolicy, pol);
    }
    for dl in [distribute_list_in, distribute_list_out]
        .into_iter()
        .flatten()
    {
        enqueue_structure(active, worklist, StructureKind::Ipv4Acl, dl);
        enqueue_structure(active, worklist, StructureKind::PrefixList, dl);
        if ipv6_acls.contains_key(dl) {
            enqueue_structure(active, worklist, StructureKind::Ipv6Acl, dl);
        }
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
/// LAG member aggregation, Junos SRX `reth` `chassis fabric redundancy-mode`
/// (`redundant` active-node capacity vs `increased-bandwidth` cluster capacity,
/// #10400), logical subinterfaces, and standard physical interface speeds (LV#43).
#[must_use]
pub fn effective_interface_bandwidth_kbps(config: &NeutralConfig, iface_name: &str) -> Option<u64> {
    effective_interface_bandwidth_inner(config, iface_name, 0)
}

fn effective_interface_bandwidth_inner(
    config: &NeutralConfig,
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
        if let Some(eigrp_bw) = iface.eigrp.as_ref().and_then(|e| e.bandwidth_kbps) {
            return Some(u64::from(eigrp_bw));
        }
    } else {
        let has_subif_or_member = config.interfaces.values().any(|m| {
            m.name
                .strip_prefix(iface_name)
                .is_some_and(|r| r.starts_with('.'))
                || m.bundle_id
                    .as_deref()
                    .is_some_and(|b| b.eq_ignore_ascii_case(iface_name))
        });
        if !has_subif_or_member {
            return None;
        }
    }

    let base_name = iface_name.split('.').next().unwrap_or(iface_name);
    if base_name != iface_name && config.interfaces.contains_key(base_name) {
        return effective_interface_bandwidth_inner(config, base_name, depth + 1);
    }

    let members: Vec<&NeutralInterface> = config
        .interfaces
        .values()
        .filter(|m| {
            m.enabled
                && m.name != base_name
                && m.bundle_id
                    .as_deref()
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
        if is_reth
            && config.fabric_redundancy_mode != Some(FabricRedundancyMode::IncreasedBandwidth)
        {
            let mut node0_bw = 0u64;
            let mut node1_bw = 0u64;
            let mut per_fpc: BTreeMap<u32, u64> = BTreeMap::new();
            let mut has_low = false;
            let mut has_high = false;
            for m in &members {
                let mbw = effective_interface_bandwidth_inner(config, &m.name, depth + 1)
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
            let mbw = effective_interface_bandwidth_inner(config, &m.name, depth + 1)
                .unwrap_or(1_000_000);
            total = total.saturating_add(mbw);
        }
        return Some(total);
    }

    default_physical_bandwidth_kbps(base_name)
}
