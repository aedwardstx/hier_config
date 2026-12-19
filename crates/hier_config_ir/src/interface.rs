//! Compact, cold-boxed network interface configuration (`InterfaceConfig`).
//!
//! Splits interface capabilities into an inline core (`<= 128 B` stack footprint)
//! plus cold-boxed sub-capabilities (`l2`, `l3`, `security`, `protocols`, `tunnel`)
//! so pure L2 campus ports and simple L3 point-to-point links pay only `8 B` (`None`)
//! for unused layers.

use crate::bfd::InterfaceBfdConfig;
use crate::eigrp_rip::EigrpInterfaceConfig;
use crate::evpn::{FirstHopRedundancyGroup, TunnelConfig, VlanRewrite};
use crate::ipv6_routing::Ospfv3InterfaceConfig;
use crate::isis::IsisInterfaceConfig;
use crate::mpls::MplsInterfaceConfig;
use crate::nac::SwitchportNacPolicy;
use crate::primitives::{Ipv4Prefix, Ipv6Prefix};
use crate::stp::StpInterfaceConfig;
use crate::vlan_set::VlanSet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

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
    /// IEEE 802.1ad / `QinQ` customer-edge tunnel port (`switchport mode dot1q-tunnel`).
    Dot1qTunnel,
}

/// EVPN Ethernet Segment Identifier (ESI) configuration on an aggregated interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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

/// Layer 2 switchport capability sub-struct (`l2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchportConfig {
    /// Layer 2 / Layer 3 switchport mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SwitchportMode>,
    /// Access VLAN when `mode == Some(SwitchportMode::Access)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_vlan: Option<u16>,
    /// Native (untagged) VLAN on a trunk interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_vlan: Option<u16>,
    /// Allowed VLAN IDs on a trunk interface.
    #[serde(default, skip_serializing_if = "VlanSet::is_empty")]
    pub allowed_vlans: VlanSet,
    /// Optional 802.1Q VLAN tag rewrite action on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_rewrite: Option<VlanRewrite>,
}

impl SwitchportConfig {
    /// Returns `true` when no L2 switchport fields are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.access_vlan.is_none()
            && self.native_vlan.is_none()
            && self.allowed_vlans.is_empty()
            && self.vlan_rewrite.is_none()
    }
}

/// Layer 3 addressing, VRF, uRPF, and ARP capability sub-struct (`l3`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer3InterfaceConfig {
    /// VRF membership (`None` denotes the default/global VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Configured IPv4 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<Ipv4Prefix>,
    /// Configured IPv6 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<Ipv6Prefix>,
    /// Optional donor interface name for IPv4 unnumbered interfaces (`ip unnumbered`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnumbered_donor: Option<String>,
    /// Whether explicit IPv4 forwarding (`ip forward`) is enabled on an unnumbered/IPv6-only interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv4_forwarding_enabled: bool,
    /// Optional per-interface Unicast Reverse Path Forwarding (uRPF) mode (#8078).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urpf_mode: Option<UrpfMode>,
    /// Whether uRPF accepts a `0.0.0.0/0` or `::/0` default route (`allow-default`, #8078).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub urpf_allow_default: bool,
    /// Whether intra-subnet local proxy ARP (`ip local-proxy-arp`) is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_proxy_arp: bool,
    /// Static ARP entries configured on this interface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_arp_entries: Vec<StaticArpEntry>,
}

impl Layer3InterfaceConfig {
    /// Returns `true` when no L3 fields are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.vrf.is_none()
            && self.ipv4_addresses.is_empty()
            && self.ipv6_addresses.is_empty()
            && self.unnumbered_donor.is_none()
            && !self.ipv4_forwarding_enabled
            && self.urpf_mode.is_none()
            && !self.urpf_allow_default
            && !self.local_proxy_arp
            && self.static_arp_entries.is_empty()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.ipv4_addresses.shrink_to_fit();
        self.ipv6_addresses.shrink_to_fit();
        self.static_arp_entries.shrink_to_fit();
    }
}

/// Per-interface ACL and Policy-Based Routing capability sub-struct (`security`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceSecurityConfig {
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
    /// Optional Policy-Based Routing (PBR) policy name applied on ingress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pbr_policy: Option<String>,
}

impl InterfaceSecurityConfig {
    /// Returns `true` when no security/PBR fields are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ingress_ipv4_acl.is_none()
            && self.egress_ipv4_acl.is_none()
            && self.ingress_ipv6_acl.is_none()
            && self.egress_ipv6_acl.is_none()
            && self.pbr_policy.is_none()
    }
}

/// Per-interface control-plane protocol bindings (`protocols`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceProtocols {
    /// Optional IS-IS per-interface configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<IsisInterfaceConfig>,
    /// Optional EIGRP / link-metric per-interface configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eigrp: Option<EigrpInterfaceConfig>,
    /// Optional per-interface `OSPFv3` configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospfv3: Option<Ospfv3InterfaceConfig>,
    /// Optional per-interface MPLS, `LDP`, `RSVP-TE`, `TE`, `PM`, `SRLG`, and `Adj-SID` config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<Box<MplsInterfaceConfig>>,
    /// Optional per-interface BFD liveness detection settings (#9736).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfd: Option<InterfaceBfdConfig>,
    /// First-Hop Redundancy Protocol (VRRP/HSRP) groups configured on this interface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fhrp_groups: Vec<FirstHopRedundancyGroup>,
    /// Optional per-interface Spanning Tree Protocol configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<StpInterfaceConfig>,
    /// Optional per-switchport Network Access Control (802.1X / MAB) policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nac_policy: Option<SwitchportNacPolicy>,
    /// Optional EVPN Ethernet Segment Identifier (ESI) configuration on LAG/AE interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evpn_esi: Option<EvpnEsiConfig>,
    /// Optional per-interface SNMP link-status trap setting (`Some(false)` = `no snmp trap link-status`, #5686).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_trap_link_status: Option<bool>,
}

impl InterfaceProtocols {
    /// Returns `true` when no protocol bindings are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.isis.is_none()
            && self.eigrp.is_none()
            && self.ospfv3.is_none()
            && self.mpls.is_none()
            && self.bfd.is_none()
            && self.fhrp_groups.is_empty()
            && self.stp.is_none()
            && self.nac_policy.is_none()
            && self.evpn_esi.is_none()
            && self.snmp_trap_link_status.is_none()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.fhrp_groups.shrink_to_fit();
        if let Some(nac) = &mut self.nac_policy {
            nac.auth_priority.shrink_to_fit();
        }
    }
}

/// Compact vendor-neutral network interface definition (`<= 128 B` stack footprint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    /// Canonical interface name (e.g. `GigabitEthernet0/1`, `Ethernet1`, `ge-0/0/0.0`).
    #[serde(default)]
    pub name: String,
    /// Optional interface description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<Box<str>>,
    /// Administrative status (`None` = inherit / default up, `Some(true)` = up, `Some(false)` = shutdown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Optional Layer 3/interface MTU in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Optional explicit interface bandwidth in kilobits per second (`kbps`, #10400, LV#43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_kbps: Option<u64>,
    /// Parent LAG/bundle interface name (e.g. `Port-Channel1`, `ae0`), thin-boxed (`8 B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<Box<String>>,
    /// Layer 2 switchport capability (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2: Option<Box<SwitchportConfig>>,
    /// Layer 3 addressing, VRF, uRPF, and ARP capability (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l3: Option<Box<Layer3InterfaceConfig>>,
    /// Per-interface ACL and PBR bindings (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Box<InterfaceSecurityConfig>>,
    /// Per-interface routing, FHRP, STP, NAC, EVPN-ESI, and BFD bindings (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Box<InterfaceProtocols>>,
    /// Optional GRE/IPsec tunnel configuration (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<Box<TunnelConfig>>,
    /// Optional per-interface physical/L2/QoS/DHCP services (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Box<crate::schema::InterfaceServicesConfig>>,
}

/// Compatibility alias for [`InterfaceConfig`].
pub type NeutralInterface = InterfaceConfig;

impl InterfaceConfig {
    /// Creates an interface with the given canonical name (`enabled: None`, defaulting to up).
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: None,
            enabled: None,
            mtu: None,
            bandwidth_kbps: None,
            bundle_id: None,
            l2: None,
            l3: None,
            security: None,
            protocols: None,
            tunnel: None,
            services: None,
        }
    }

    /// Returns whether this interface is administratively enabled (defaults to `true` when `None`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !matches!(self.enabled, Some(false))
    }

    /// Returns the interface description as `&str`, if set.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Sets the interface description.
    pub fn set_description(&mut self, desc: impl Into<String>) {
        self.description = Some(desc.into().into_boxed_str());
    }

    /// Returns the parent LAG/bundle interface name as `&str`, if set.
    #[must_use]
    pub fn bundle_id(&self) -> Option<&str> {
        self.bundle_id.as_deref().map(String::as_str)
    }

    /// Sets the parent LAG/bundle interface name.
    pub fn set_bundle_id(&mut self, bundle: impl Into<String>) {
        self.bundle_id = Some(Box::new(bundle.into()));
    }

    /// Sets the interface description (fluent builder).
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.set_description(desc);
        self
    }

    /// Sets the administrative enabled state (fluent builder).
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }

    /// Sets the interface MTU in bytes (fluent builder).
    #[must_use]
    pub const fn with_mtu(mut self, mtu: u32) -> Self {
        self.mtu = Some(mtu);
        self
    }

    /// Sets the interface bandwidth in kbps (fluent builder).
    #[must_use]
    pub const fn with_bandwidth_kbps(mut self, kbps: u64) -> Self {
        self.bandwidth_kbps = Some(kbps);
        self
    }

    /// Sets the parent LAG/bundle interface name (fluent builder).
    #[must_use]
    pub fn with_bundle_id(mut self, bundle: impl Into<String>) -> Self {
        self.set_bundle_id(bundle);
        self
    }

    /// Binds this interface to `vrf` (fluent builder).
    #[must_use]
    pub fn with_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.l3_mut().vrf = Some(vrf.into());
        self
    }

    /// Appends an IPv4 interface address if not already present (fluent builder).
    #[must_use]
    pub fn with_ipv4_address(mut self, addr: Ipv4Prefix) -> Self {
        let addrs = &mut self.l3_mut().ipv4_addresses;
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
        self
    }

    /// Appends an IPv6 interface address if not already present (fluent builder).
    #[must_use]
    pub fn with_ipv6_address(mut self, addr: Ipv6Prefix) -> Self {
        let addrs = &mut self.l3_mut().ipv6_addresses;
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
        self
    }

    /// Sets the L2/L3 switchport mode (fluent builder).
    #[must_use]
    pub fn with_switchport_mode(mut self, mode: SwitchportMode) -> Self {
        self.l2_mut().mode = Some(mode);
        self
    }

    /// Sets the access VLAN ID (fluent builder).
    #[must_use]
    pub fn with_access_vlan(mut self, vlan: u16) -> Self {
        self.l2_mut().access_vlan = Some(vlan);
        self
    }

    /// Sets the trunk native VLAN ID (fluent builder).
    #[must_use]
    pub fn with_native_vlan(mut self, vlan: u16) -> Self {
        self.l2_mut().native_vlan = Some(vlan);
        self
    }

    /// Sets the ingress IPv4 ACL name (fluent builder).
    #[must_use]
    pub fn with_ingress_ipv4_acl(mut self, acl: impl Into<String>) -> Self {
        self.security_mut().ingress_ipv4_acl = Some(acl.into());
        self
    }

    /// Sets the egress IPv4 ACL name (fluent builder).
    #[must_use]
    pub fn with_egress_ipv4_acl(mut self, acl: impl Into<String>) -> Self {
        self.security_mut().egress_ipv4_acl = Some(acl.into());
        self
    }

    /// Returns a mutable reference to [`SwitchportConfig`], allocating on demand.
    pub fn l2_mut(&mut self) -> &mut SwitchportConfig {
        self.l2
            .get_or_insert_with(|| Box::new(SwitchportConfig::default()))
    }

    /// Returns a mutable reference to [`Layer3InterfaceConfig`], allocating on demand.
    pub fn l3_mut(&mut self) -> &mut Layer3InterfaceConfig {
        self.l3
            .get_or_insert_with(|| Box::new(Layer3InterfaceConfig::default()))
    }

    /// Returns a mutable reference to [`InterfaceSecurityConfig`], allocating on demand.
    pub fn security_mut(&mut self) -> &mut InterfaceSecurityConfig {
        self.security
            .get_or_insert_with(|| Box::new(InterfaceSecurityConfig::default()))
    }

    /// Returns a mutable reference to [`InterfaceProtocols`], allocating on demand.
    pub fn protocols_mut(&mut self) -> &mut InterfaceProtocols {
        self.protocols
            .get_or_insert_with(|| Box::new(InterfaceProtocols::default()))
    }

    /// Returns a mutable reference to this interface's [`MplsInterfaceConfig`], allocating on demand.
    pub fn mpls_mut(&mut self) -> &mut MplsInterfaceConfig {
        self.protocols_mut()
            .mpls
            .get_or_insert_with(|| Box::new(MplsInterfaceConfig::default()))
    }

    /// Returns this interface's [`crate::schema::InterfaceServicesConfig`], if configured.
    #[must_use]
    pub fn services(&self) -> Option<&crate::schema::InterfaceServicesConfig> {
        self.services.as_deref()
    }

    /// Returns a mutable reference to this interface's [`crate::schema::InterfaceServicesConfig`], allocating on demand.
    pub fn services_mut(&mut self) -> &mut crate::schema::InterfaceServicesConfig {
        self.services
            .get_or_insert_with(|| Box::new(crate::schema::InterfaceServicesConfig::default()))
    }

    // ---- Borrowing getters across cold-boxed sub-structs ----

    /// Returns the configured VRF name (`None` = default/global VRF).
    #[must_use]
    pub fn vrf(&self) -> Option<&str> {
        self.l3.as_deref().and_then(|l3| l3.vrf.as_deref())
    }

    /// Returns the configured IPv4 prefixes on this interface.
    #[must_use]
    pub fn ipv4_addresses(&self) -> &[Ipv4Prefix] {
        self.l3
            .as_deref()
            .map_or(&[], |l3| l3.ipv4_addresses.as_slice())
    }

    /// Returns the configured IPv6 prefixes on this interface.
    #[must_use]
    pub fn ipv6_addresses(&self) -> &[Ipv6Prefix] {
        self.l3
            .as_deref()
            .map_or(&[], |l3| l3.ipv6_addresses.as_slice())
    }

    /// Returns the IPv4 unnumbered donor interface name, if set.
    #[must_use]
    pub fn unnumbered_donor(&self) -> Option<&str> {
        self.l3
            .as_deref()
            .and_then(|l3| l3.unnumbered_donor.as_deref())
    }

    /// Returns whether explicit IPv4 forwarding is enabled on this interface.
    #[must_use]
    pub fn ipv4_forwarding_enabled(&self) -> bool {
        self.l3
            .as_deref()
            .is_some_and(|l3| l3.ipv4_forwarding_enabled)
    }

    /// Returns the configured uRPF mode, if any.
    #[must_use]
    pub fn urpf_mode(&self) -> Option<UrpfMode> {
        self.l3.as_deref().and_then(|l3| l3.urpf_mode)
    }

    /// Returns whether uRPF `allow-default` is enabled.
    #[must_use]
    pub fn urpf_allow_default(&self) -> bool {
        self.l3.as_deref().is_some_and(|l3| l3.urpf_allow_default)
    }

    /// Returns whether local proxy ARP is enabled.
    #[must_use]
    pub fn local_proxy_arp(&self) -> bool {
        self.l3.as_deref().is_some_and(|l3| l3.local_proxy_arp)
    }

    /// Returns the configured static ARP entries on this interface.
    #[must_use]
    pub fn static_arp_entries(&self) -> &[StaticArpEntry] {
        self.l3
            .as_deref()
            .map_or(&[], |l3| l3.static_arp_entries.as_slice())
    }

    /// Returns the L2 switchport mode, if set.
    #[must_use]
    pub fn switchport_mode(&self) -> Option<SwitchportMode> {
        self.l2.as_deref().and_then(|l2| l2.mode)
    }

    /// Returns the L2 access VLAN ID, if set.
    #[must_use]
    pub fn access_vlan(&self) -> Option<u16> {
        self.l2.as_deref().and_then(|l2| l2.access_vlan)
    }

    /// Returns the L2 trunk native VLAN ID, if set.
    #[must_use]
    pub fn native_vlan(&self) -> Option<u16> {
        self.l2.as_deref().and_then(|l2| l2.native_vlan)
    }

    /// Returns the L2 trunk allowed VLANs, if any.
    #[must_use]
    pub fn allowed_vlans(&self) -> Option<&VlanSet> {
        self.l2
            .as_deref()
            .map(|l2| &l2.allowed_vlans)
            .filter(|v| !v.is_empty())
    }

    /// Returns the L2 VLAN tag rewrite action, if set.
    #[must_use]
    pub fn vlan_rewrite(&self) -> Option<&VlanRewrite> {
        self.l2.as_deref().and_then(|l2| l2.vlan_rewrite.as_ref())
    }

    /// Returns the inbound IPv4 ACL name, if set.
    #[must_use]
    pub fn ingress_ipv4_acl(&self) -> Option<&str> {
        self.security
            .as_deref()
            .and_then(|s| s.ingress_ipv4_acl.as_deref())
    }

    /// Returns the outbound IPv4 ACL name, if set.
    #[must_use]
    pub fn egress_ipv4_acl(&self) -> Option<&str> {
        self.security
            .as_deref()
            .and_then(|s| s.egress_ipv4_acl.as_deref())
    }

    /// Returns the inbound IPv6 ACL name, if set.
    #[must_use]
    pub fn ingress_ipv6_acl(&self) -> Option<&str> {
        self.security
            .as_deref()
            .and_then(|s| s.ingress_ipv6_acl.as_deref())
    }

    /// Returns the outbound IPv6 ACL name, if set.
    #[must_use]
    pub fn egress_ipv6_acl(&self) -> Option<&str> {
        self.security
            .as_deref()
            .and_then(|s| s.egress_ipv6_acl.as_deref())
    }

    /// Returns the ingress PBR policy name, if set.
    #[must_use]
    pub fn pbr_policy(&self) -> Option<&str> {
        self.security
            .as_deref()
            .and_then(|s| s.pbr_policy.as_deref())
    }

    /// Returns the IS-IS per-interface configuration, if set.
    #[must_use]
    pub fn isis(&self) -> Option<&IsisInterfaceConfig> {
        self.protocols.as_deref().and_then(|p| p.isis.as_ref())
    }

    /// Returns the EIGRP per-interface configuration, if set.
    #[must_use]
    pub fn eigrp(&self) -> Option<&EigrpInterfaceConfig> {
        self.protocols.as_deref().and_then(|p| p.eigrp.as_ref())
    }

    /// Returns the `OSPFv3` per-interface configuration, if set.
    #[must_use]
    pub fn ospfv3(&self) -> Option<&Ospfv3InterfaceConfig> {
        self.protocols.as_deref().and_then(|p| p.ospfv3.as_ref())
    }

    /// Returns the MPLS per-interface configuration, if set.
    #[must_use]
    pub fn mpls(&self) -> Option<&MplsInterfaceConfig> {
        self.protocols.as_deref().and_then(|p| p.mpls.as_deref())
    }

    /// Returns the BFD per-interface configuration, if set.
    #[must_use]
    pub fn bfd(&self) -> Option<&InterfaceBfdConfig> {
        self.protocols.as_deref().and_then(|p| p.bfd.as_ref())
    }

    /// Returns the FHRP (VRRP/HSRP) groups configured on this interface.
    #[must_use]
    pub fn fhrp_groups(&self) -> &[FirstHopRedundancyGroup] {
        self.protocols
            .as_deref()
            .map_or(&[], |p| p.fhrp_groups.as_slice())
    }

    /// Returns the STP per-interface configuration, if set.
    #[must_use]
    pub fn stp(&self) -> Option<&StpInterfaceConfig> {
        self.protocols.as_deref().and_then(|p| p.stp.as_ref())
    }

    /// Returns the NAC policy on this interface, if set.
    #[must_use]
    pub fn nac_policy(&self) -> Option<&SwitchportNacPolicy> {
        self.protocols
            .as_deref()
            .and_then(|p| p.nac_policy.as_ref())
    }

    /// Returns the EVPN ESI configuration on this interface, if set.
    #[must_use]
    pub fn evpn_esi(&self) -> Option<&EvpnEsiConfig> {
        self.protocols.as_deref().and_then(|p| p.evpn_esi.as_ref())
    }

    /// Returns the SNMP link-status trap setting on this interface, if set.
    #[must_use]
    pub fn snmp_trap_link_status(&self) -> Option<bool> {
        self.protocols
            .as_deref()
            .and_then(|p| p.snmp_trap_link_status)
    }

    /// Drops empty cold-boxed sub-structs and shrinks internal vector capacities.
    pub fn shrink_to_fit(&mut self) {
        if self.l2.as_deref().is_some_and(SwitchportConfig::is_empty) {
            self.l2 = None;
        }
        if let Some(l3) = &mut self.l3 {
            if l3.is_empty() {
                self.l3 = None;
            } else {
                l3.shrink_to_fit();
            }
        }
        if self
            .security
            .as_deref()
            .is_some_and(InterfaceSecurityConfig::is_empty)
        {
            self.security = None;
        }
        if let Some(protocols) = &mut self.protocols {
            if protocols.is_empty() {
                self.protocols = None;
            } else {
                protocols.shrink_to_fit();
            }
        }
    }
}
