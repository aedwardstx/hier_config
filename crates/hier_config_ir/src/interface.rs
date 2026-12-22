//! Compact, cold-boxed network interface configuration (`InterfaceConfig`).
//!
//! Splits interface capabilities into an inline core (`<= 128 B` stack footprint)
//! plus cold-boxed sub-capabilities (`l2`, `l3`, `security`, `protocols`, `tunnel`)
//! so pure L2 campus ports and simple L3 point-to-point links pay only `8 B` (`None`)
//! for unused layers.

use crate::bfd::InterfaceBfdConfig;
use crate::catalog::SharedStr;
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
use std::sync::Arc;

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
    /// Port-security MAC address limit (`interface-mac-limit <N>` / `switchport port-security maximum <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_limit: Option<u32>,
    /// Port-security violation action (`drop-and-log`, `drop`, `shutdown`, `restrict`, `protect`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_limit_action: Option<String>,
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
            && self.mac_limit.is_none()
            && self.mac_limit_action.is_none()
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

    /// Shrinks internal collection and string capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        if let Some(vrf) = &mut self.vrf {
            vrf.shrink_to_fit();
        }
        self.ipv4_addresses.shrink_to_fit();
        self.ipv6_addresses.shrink_to_fit();
        if let Some(donor) = &mut self.unnumbered_donor {
            donor.shrink_to_fit();
        }
        self.static_arp_entries.shrink_to_fit();
        for entry in &mut self.static_arp_entries {
            if let Some(mac) = &mut entry.mac {
                mac.shrink_to_fit();
            }
            if let Some(l2_if) = &mut entry.l2_interface {
                l2_if.shrink_to_fit();
            }
        }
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
    /// Optional IPv6 Policy-Based Routing (PBR) policy name applied on ingress (`ipv6 policy route-map`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_pbr_policy: Option<String>,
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
            && self.ipv6_pbr_policy.is_none()
    }

    /// Shrinks internal string capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        for opt in [
            &mut self.ingress_ipv4_acl,
            &mut self.egress_ipv4_acl,
            &mut self.ingress_ipv6_acl,
            &mut self.egress_ipv6_acl,
            &mut self.pbr_policy,
            &mut self.ipv6_pbr_policy,
        ]
        .into_iter()
        .flatten()
        {
            opt.shrink_to_fit();
        }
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
    /// Canonical interface name (e.g. `GigabitEthernet0/1`, `Ethernet1`, `ge-0/0/0.0`), intern-friendly.
    #[serde(default)]
    pub name: SharedStr,
    /// Optional interface description (intern-friendly `SharedStr`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<SharedStr>,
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
    /// Layer 2 switchport capability (`8 B` when absent, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2: Option<Arc<SwitchportConfig>>,
    /// Layer 3 addressing, VRF, uRPF, and ARP capability (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l3: Option<Box<Layer3InterfaceConfig>>,
    /// Per-interface ACL and PBR bindings (`8 B` when absent, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Arc<InterfaceSecurityConfig>>,
    /// Per-interface routing, FHRP, STP, NAC, EVPN-ESI, and BFD bindings (`8 B` when absent, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Arc<InterfaceProtocols>>,
    /// Optional GRE/IPsec tunnel configuration (`8 B` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<Box<TunnelConfig>>,
    /// Optional per-interface physical/L2/QoS/DHCP services (`8 B` when absent, `Arc`-deduplicated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Arc<crate::schema::InterfaceServicesConfig>>,
}

/// Compatibility alias for [`InterfaceConfig`].
pub type NeutralInterface = InterfaceConfig;

impl InterfaceConfig {
    /// Creates an interface with the given canonical name (`enabled: None`, defaulting to up).
    pub fn new(name: impl Into<SharedStr>) -> Self {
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

    /// Returns whether this interface is administratively enabled (defaults to `true` when `None`,
    /// and returns `false` when deactivated via Junos `deactivate interfaces`).
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !matches!(self.enabled, Some(false))
            && !self.services.as_deref().is_some_and(|s| s.deactivated)
    }

    /// Returns the interface description as `&str`, if set.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Sets the interface description.
    pub fn set_description(&mut self, desc: impl Into<SharedStr>) {
        self.description = Some(desc.into());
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
    pub fn with_description(mut self, desc: impl Into<SharedStr>) -> Self {
        self.set_description(desc);
        self
    }

    /// Sets the administrative enabled state (fluent builder).
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }

    impl_ir_builders!(some_const:
        /// Sets the interface MTU in bytes (fluent builder).
        with_mtu => mtu: u32,
        /// Sets the interface bandwidth in kbps (fluent builder).
        with_bandwidth_kbps => bandwidth_kbps: u64,
    );
    impl_ir_builders!(sub_some_str:
        /// Binds this interface to `vrf` (fluent builder).
        with_vrf => l3_mut.vrf,
        /// Sets the ingress IPv4 ACL name (fluent builder).
        with_ingress_ipv4_acl => security_mut.ingress_ipv4_acl,
        /// Sets the egress IPv4 ACL name (fluent builder).
        with_egress_ipv4_acl => security_mut.egress_ipv4_acl,
    );
    impl_ir_builders!(sub_some_val:
        /// Sets the L2/L3 switchport mode (fluent builder).
        with_switchport_mode => l2_mut.mode: SwitchportMode,
        /// Sets the access VLAN ID (fluent builder).
        with_access_vlan => l2_mut.access_vlan: u16,
        /// Sets the trunk native VLAN ID (fluent builder).
        with_native_vlan => l2_mut.native_vlan: u16,
    );

    /// Sets the parent LAG/bundle interface name (fluent builder).
    #[must_use]
    pub fn with_bundle_id(mut self, bundle: impl Into<String>) -> Self {
        self.set_bundle_id(bundle);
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

    /// Returns the L2 trunk allowed VLANs, if any.
    #[must_use]
    pub fn allowed_vlans(&self) -> Option<&VlanSet> {
        self.l2
            .as_deref()
            .map(|l2| &l2.allowed_vlans)
            .filter(|v| !v.is_empty())
    }

    /// Returns the MPLS per-interface configuration, if set.
    #[must_use]
    pub fn mpls(&self) -> Option<&MplsInterfaceConfig> {
        self.protocols.as_deref().and_then(|p| p.mpls.as_deref())
    }

    /// Returns a mutable reference to [`SwitchportConfig`], allocating or copy-on-write cloning the `Arc` on demand.
    pub fn l2_mut(&mut self) -> &mut SwitchportConfig {
        let arc = self
            .l2
            .get_or_insert_with(|| Arc::new(SwitchportConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to [`InterfaceProtocols`], allocating or copy-on-write cloning the `Arc` on demand.
    pub fn protocols_mut(&mut self) -> &mut InterfaceProtocols {
        let arc = self
            .protocols
            .get_or_insert_with(|| Arc::new(InterfaceProtocols::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to [`InterfaceSecurityConfig`], allocating or copy-on-write cloning the `Arc` on demand.
    pub fn security_mut(&mut self) -> &mut InterfaceSecurityConfig {
        let arc = self
            .security
            .get_or_insert_with(|| Arc::new(InterfaceSecurityConfig::default()));
        Arc::make_mut(arc)
    }

    /// Returns a mutable reference to this interface's [`crate::schema::InterfaceServicesConfig`],
    /// allocating or copy-on-write cloning the `Arc` on demand.
    pub fn services_mut(&mut self) -> &mut crate::schema::InterfaceServicesConfig {
        let arc = self
            .services
            .get_or_insert_with(|| Arc::new(crate::schema::InterfaceServicesConfig::default()));
        Arc::make_mut(arc)
    }

    /// Drops empty cold-boxed sub-structs and shrinks internal vector capacities.
    pub fn shrink_to_fit(&mut self) {
        if let Some(bundle) = &mut self.bundle_id {
            bundle.shrink_to_fit();
        }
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
        if let Some(sec) = &mut self.security {
            if sec.is_empty() {
                self.security = None;
            } else if let Some(s) = Arc::get_mut(sec) {
                s.shrink_to_fit();
            }
        }
        if let Some(protocols) = &mut self.protocols {
            if protocols.is_empty() {
                self.protocols = None;
            } else if let Some(p) = Arc::get_mut(protocols) {
                p.shrink_to_fit();
            }
        }
        if let Some(services) = &mut self.services {
            if services.is_empty() {
                self.services = None;
            } else if let Some(svc) = Arc::get_mut(services) {
                svc.shrink_to_fit();
            }
        }
    }
}

macro_rules! impl_iface_box_mut {
    ($($(#[$doc:meta])* $fn_name:ident ($field:ident : $ty:ty);)*) => {
        impl InterfaceConfig {
            $(
                $(#[$doc])*
                pub fn $fn_name(&mut self) -> &mut $ty {
                    self.$field.get_or_insert_with(|| Box::new(<$ty>::default()))
                }
            )*
        }
    };
}

macro_rules! impl_iface_getters {
    ($(
        $(#[$doc:meta])*
        $kind:ident $fn_name:ident : $sub:ident . $field:ident -> $ret:ty;
    )*) => {
        impl InterfaceConfig {
            $(impl_iface_getters!(@one $(#[$doc])* $kind $fn_name : $sub . $field -> $ret);)*
        }
    };
    (@one $(#[$doc:meta])* str $fn_name:ident : $sub:ident . $field:ident -> $ret:ty) => {
        $(#[$doc])* #[must_use]
        pub fn $fn_name(&self) -> $ret { self.$sub.as_deref().and_then(|s| s.$field.as_deref()) }
    };
    (@one $(#[$doc:meta])* copy $fn_name:ident : $sub:ident . $field:ident -> $ret:ty) => {
        $(#[$doc])* #[must_use]
        pub fn $fn_name(&self) -> $ret { self.$sub.as_deref().and_then(|s| s.$field) }
    };
    (@one $(#[$doc:meta])* ref $fn_name:ident : $sub:ident . $field:ident -> $ret:ty) => {
        $(#[$doc])* #[must_use]
        pub fn $fn_name(&self) -> $ret { self.$sub.as_deref().and_then(|s| s.$field.as_ref()) }
    };
    (@one $(#[$doc:meta])* bool $fn_name:ident : $sub:ident . $field:ident -> $ret:ty) => {
        $(#[$doc])* #[must_use]
        pub fn $fn_name(&self) -> $ret { self.$sub.as_deref().is_some_and(|s| s.$field) }
    };
    (@one $(#[$doc:meta])* slice $fn_name:ident : $sub:ident . $field:ident -> $ret:ty) => {
        $(#[$doc])* #[must_use]
        pub fn $fn_name(&self) -> $ret { self.$sub.as_deref().map_or(&[], |s| s.$field.as_slice()) }
    };
}

impl_iface_box_mut! {
    /// Returns a mutable reference to [`Layer3InterfaceConfig`], allocating on demand.
    l3_mut(l3: Layer3InterfaceConfig);
}

impl_iface_getters! {
    /// Returns the configured VRF name (`None` = default/global VRF).
    str vrf: l3.vrf -> Option<&str>;
    /// Returns the configured IPv4 prefixes on this interface.
    slice ipv4_addresses: l3.ipv4_addresses -> &[Ipv4Prefix];
    /// Returns the configured IPv6 prefixes on this interface.
    slice ipv6_addresses: l3.ipv6_addresses -> &[Ipv6Prefix];
    /// Returns the IPv4 unnumbered donor interface name, if set.
    str unnumbered_donor: l3.unnumbered_donor -> Option<&str>;
    /// Returns whether explicit IPv4 forwarding is enabled on this interface.
    bool ipv4_forwarding_enabled: l3.ipv4_forwarding_enabled -> bool;
    /// Returns the configured uRPF mode, if any.
    copy urpf_mode: l3.urpf_mode -> Option<UrpfMode>;
    /// Returns whether uRPF `allow-default` is enabled.
    bool urpf_allow_default: l3.urpf_allow_default -> bool;
    /// Returns whether local proxy ARP is enabled.
    bool local_proxy_arp: l3.local_proxy_arp -> bool;
    /// Returns the configured static ARP entries on this interface.
    slice static_arp_entries: l3.static_arp_entries -> &[StaticArpEntry];
    /// Returns the L2 switchport mode, if set.
    copy switchport_mode: l2.mode -> Option<SwitchportMode>;
    /// Returns the L2 access VLAN ID, if set.
    copy access_vlan: l2.access_vlan -> Option<u16>;
    /// Returns the L2 trunk native VLAN ID, if set.
    copy native_vlan: l2.native_vlan -> Option<u16>;
    /// Returns the L2 VLAN tag rewrite action, if set.
    ref vlan_rewrite: l2.vlan_rewrite -> Option<&VlanRewrite>;
    /// Returns the inbound IPv4 ACL name, if set.
    str ingress_ipv4_acl: security.ingress_ipv4_acl -> Option<&str>;
    /// Returns the outbound IPv4 ACL name, if set.
    str egress_ipv4_acl: security.egress_ipv4_acl -> Option<&str>;
    /// Returns the inbound IPv6 ACL name, if set.
    str ingress_ipv6_acl: security.ingress_ipv6_acl -> Option<&str>;
    /// Returns the outbound IPv6 ACL name, if set.
    str egress_ipv6_acl: security.egress_ipv6_acl -> Option<&str>;
    /// Returns the ingress PBR policy name, if set.
    str pbr_policy: security.pbr_policy -> Option<&str>;
    /// Returns the ingress IPv6 PBR policy name, if set.
    str ipv6_pbr_policy: security.ipv6_pbr_policy -> Option<&str>;
    /// Returns the IS-IS per-interface configuration, if set.
    ref isis: protocols.isis -> Option<&IsisInterfaceConfig>;
    /// Returns the EIGRP per-interface configuration, if set.
    ref eigrp: protocols.eigrp -> Option<&EigrpInterfaceConfig>;
    /// Returns the `OSPFv3` per-interface configuration, if set.
    ref ospfv3: protocols.ospfv3 -> Option<&Ospfv3InterfaceConfig>;
    /// Returns the BFD per-interface configuration, if set.
    ref bfd: protocols.bfd -> Option<&InterfaceBfdConfig>;
    /// Returns the FHRP (VRRP/HSRP) groups configured on this interface.
    slice fhrp_groups: protocols.fhrp_groups -> &[FirstHopRedundancyGroup];
    /// Returns the STP per-interface configuration, if set.
    ref stp: protocols.stp -> Option<&StpInterfaceConfig>;
    /// Returns the NAC policy on this interface, if set.
    ref nac_policy: protocols.nac_policy -> Option<&SwitchportNacPolicy>;
    /// Returns the EVPN ESI configuration on this interface, if set.
    ref evpn_esi: protocols.evpn_esi -> Option<&EvpnEsiConfig>;
    /// Returns the SNMP link-status trap setting on this interface, if set.
    copy snmp_trap_link_status: protocols.snmp_trap_link_status -> Option<bool>;
}
