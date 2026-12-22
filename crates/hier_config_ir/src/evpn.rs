//! Vendor-neutral EVPN / VXLAN, VLAN tag rewrite, MLAG/vPC, FHRP (VRRP/HSRP),
//! and GRE/`IPsec` tunnel configuration models.

use crate::primitives::IpPrefix;
use crate::routing::BgpOrigin;
use crate::secret::SecretValue;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Standard IANA VXLAN UDP destination port (RFC 7348).
pub const DEFAULT_VXLAN_UDP_PORT: u16 = 4789;

/// Default FHRP (VRRP/HSRP) priority value.
pub const DEFAULT_FHRP_PRIORITY: u16 = 100;

const fn default_vxlan_udp_port() -> u16 {
    DEFAULT_VXLAN_UDP_PORT
}

const fn default_fhrp_priority() -> u16 {
    DEFAULT_FHRP_PRIORITY
}

const fn default_evpn_origin() -> BgpOrigin {
    BgpOrigin::Incomplete
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_evpn_origin(origin: &BgpOrigin) -> bool {
    matches!(origin, BgpOrigin::Incomplete)
}

/// Vendor-neutral VXLAN VNI mapping configuration (L2 VLAN-to-VNI or L3 VRF-to-VNI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VxlanVniConfig {
    /// 24-bit VXLAN Network Identifier (`1..=16_777_215`).
    #[serde(default)]
    pub vni: u32,
    /// `true` for a Layer 3 VNI (associated with a VRF for symmetric IRB),
    /// `false` for a Layer 2 VNI (associated with a VLAN/bridge domain).
    #[serde(default)]
    pub is_l3: bool,
    /// Associated local VLAN ID for L2 VNIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// Associated VRF name for L3 VNIs (or tenant VRF for L2 VNIs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// VTEP source interface name (e.g. `Loopback1`, `loopback0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_interface: Option<String>,
    /// Explicit local VTEP IP address (if not derived from `source_interface`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtep_ip: Option<IpAddr>,
    /// VXLAN UDP destination port (defaults to [`DEFAULT_VXLAN_UDP_PORT`] = 4789).
    #[serde(default = "default_vxlan_udp_port")]
    pub udp_port: u16,
    /// Static head-end replication / flood-list remote VTEP IPs.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub flood_vteps: BTreeSet<IpAddr>,
    /// Optional underlay multicast group IP for BUM/EVPN multicast encapsulation
    /// (e.g. Arista EOS `vxlan vrf <vrf> multicast group <ip>` / `vxlan vlan <vid> multicast group <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_group: Option<IpAddr>,
    /// Optional EVPN route distinguisher (e.g. `65001:10010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_distinguisher: Option<String>,
    /// EVPN import route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub import_rts: BTreeSet<String>,
    /// EVPN export route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub export_rts: BTreeSet<String>,
}

impl VxlanVniConfig {
    /// Creates an L2 VNI configuration bound to `vlan`.
    #[must_use]
    pub const fn l2(vni: u32, vlan: u16) -> Self {
        Self {
            vni,
            is_l3: false,
            vlan: Some(vlan),
            vrf: None,
            source_interface: None,
            vtep_ip: None,
            udp_port: DEFAULT_VXLAN_UDP_PORT,
            flood_vteps: BTreeSet::new(),
            multicast_group: None,
            route_distinguisher: None,
            import_rts: BTreeSet::new(),
            export_rts: BTreeSet::new(),
        }
    }

    /// Creates an L3 VNI configuration bound to `vrf`.
    #[must_use]
    pub fn l3(vni: u32, vrf: impl Into<String>) -> Self {
        Self {
            vni,
            is_l3: true,
            vlan: None,
            vrf: Some(vrf.into()),
            source_interface: None,
            vtep_ip: None,
            udp_port: DEFAULT_VXLAN_UDP_PORT,
            flood_vteps: BTreeSet::new(),
            multicast_group: None,
            route_distinguisher: None,
            import_rts: BTreeSet::new(),
            export_rts: BTreeSet::new(),
        }
    }
}

/// EVPN Type-2 (MAC/IP Advertisement) route entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvpnType2Route {
    /// L2 VNI carrying this MAC/IP binding.
    pub vni: u32,
    /// Canonical MAC address string (e.g. `00:50:56:00:00:01`).
    pub mac: String,
    /// Optional host IP address associated with the MAC (ARP/ND suppression).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// Next-hop VTEP IP address.
    pub vtep_ip: IpAddr,
    /// EVPN route distinguisher.
    pub route_distinguisher: String,
    /// Attached EVPN route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub route_targets: BTreeSet<String>,
    /// Originating device name.
    pub origin_node: String,
}

/// EVPN Type-3 (Inclusive Multicast Ethernet Tag / IMET) route entry for BUM flood lists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvpnType3Route {
    /// L2 VNI for which this VTEP participates in BUM flooding.
    pub vni: u32,
    /// Originating VTEP IP address.
    pub vtep_ip: IpAddr,
    /// EVPN route distinguisher.
    pub route_distinguisher: String,
    /// Attached EVPN route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub route_targets: BTreeSet<String>,
    /// Originating device name.
    pub origin_node: String,
}

/// EVPN Type-5 (IP Prefix) route entry for symmetric IRB / L3 VNI routing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvpnType5Route {
    /// L3 VNI carrying routed traffic for `vrf`.
    pub vni: u32,
    /// Tenant VRF name.
    pub vrf: String,
    /// Advertised IP prefix.
    pub prefix: IpPrefix,
    /// Next-hop VTEP IP address.
    pub vtep_ip: IpAddr,
    /// EVPN route distinguisher.
    pub route_distinguisher: String,
    /// Attached EVPN route targets.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub route_targets: BTreeSet<String>,
    /// Originating device name.
    pub origin_node: String,
    /// Route metric / MED.
    #[serde(default)]
    pub metric: u32,
    /// BGP ORIGIN path attribute (`Igp` for connected/network originations, `Incomplete` for redistributed; LV#118).
    #[serde(
        default = "default_evpn_origin",
        skip_serializing_if = "is_default_evpn_origin"
    )]
    pub origin: BgpOrigin,
    /// BGP `AS_PATH` carried across EVPN Type-5 / L3VPN advertisements (LV#114).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path: Vec<u32>,
}

/// IEEE 802.1Q VLAN tag rewrite action configured on a Layer 2 interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "op", content = "value", rename_all = "snake_case")]
pub enum VlanRewrite {
    /// Push an outer 802.1Q VLAN tag on ingress (pop on egress).
    Push(u16),
    /// Pop the outer 802.1Q VLAN tag on ingress (push on egress).
    Pop,
    /// Translate incoming VLAN ID `from` to local VLAN ID `to` (and reverse on egress).
    Swap(u16, u16),
}

impl VlanRewrite {
    /// Maps an internal/local VLAN ID to the wire-side VLAN ID emitted on egress.
    #[must_use]
    pub const fn to_wire_vlan(self, local_vlan: u16) -> Option<u16> {
        match self {
            Self::Push(tag) => {
                if local_vlan == tag {
                    None
                } else {
                    Some(local_vlan)
                }
            }
            Self::Pop => Some(local_vlan),
            Self::Swap(wire_vlan, translated_local) => {
                if local_vlan == translated_local {
                    Some(wire_vlan)
                } else {
                    Some(local_vlan)
                }
            }
        }
    }

    /// Maps a wire-side VLAN ID (`None` for untagged) to the local VLAN ID on ingress.
    #[must_use]
    pub const fn from_wire_vlan(self, wire_vlan: Option<u16>) -> Option<u16> {
        match self {
            Self::Push(tag) => Some(tag),
            Self::Pop => wire_vlan,
            Self::Swap(from_wire, to_local) => match wire_vlan {
                Some(v) if v == from_wire => Some(to_local),
                other => other,
            },
        }
    }
}

/// Multi-Chassis Link Aggregation (MLAG / Cisco NX-OS vPC) domain configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlagDomain {
    /// Domain identifier (e.g. `"MLAG-LEAF"` or `"10"`).
    pub domain_id: String,
    /// Local control-plane / SVI interface used for MLAG peering (e.g. `Vlan4094`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_interface: Option<String>,
    /// Peer keepalive / control-plane IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<IpAddr>,
    /// Inter-chassis peer-link LAG interface name (e.g. `Port-Channel1000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_link: Option<String>,
    /// Map of MLAG/vPC ID -> local member LAG interface name (e.g. `10 -> "Port-Channel10"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_lags: BTreeMap<u32, String>,
    /// Whether Arista EOS `reload-delay mode lacp standby` is enabled under MLAG (#10089).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reload_delay_lacp_standby: bool,
    /// Shared virtual system MAC address for the MLAG/VSX/vPC pair (e.g. AOS-CX `system-mac`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_mac: Option<String>,
    /// Chassis role within the MLAG/VSX/vPC domain (e.g. `"primary"` or `"secondary"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Local source IP address for the peer keepalive link (e.g. AOS-CX `keepalive peer ... source <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_source: Option<IpAddr>,
    /// VRF used for the peer keepalive link (e.g. AOS-CX `keepalive peer ... vrf <vrf>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_vrf: Option<String>,
    /// Synchronized control/management features between peers (e.g. AOS-CX `vsx-sync aaa dns ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_features: Vec<String>,
}

/// First-Hop Redundancy Protocol type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FhrpProtocol {
    /// Virtual Router Redundancy Protocol (RFC 5798).
    Vrrp,
    /// Cisco Hot Standby Router Protocol (RFC 2281).
    Hsrp,
    /// Aruba AOS-CX VSX / EVPN Anycast Active Gateway (`active-gateway ip <ip>`).
    ActiveGateway,
}

impl FhrpProtocol {
    /// Returns the canonical lowercase protocol name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vrrp => "vrrp",
            Self::Hsrp => "hsrp",
            Self::ActiveGateway => "active_gateway",
        }
    }
}

/// First-Hop Redundancy Protocol (VRRP / HSRP / Active-Gateway) group configured on an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirstHopRedundancyGroup {
    /// Protocol (`Vrrp`, `Hsrp`, or `ActiveGateway`).
    pub protocol: FhrpProtocol,
    /// Numeric VRRP/HSRP group ID (`0` for Active-Gateway).
    pub group_id: u16,
    /// Shared virtual gateway IP address.
    pub virtual_ip: IpAddr,
    /// Optional explicit virtual gateway MAC address (e.g. AOS-CX `active-gateway ip mac <mac>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_mac: Option<String>,
    /// Configured election priority (higher wins; defaults to 100).
    #[serde(default = "default_fhrp_priority")]
    pub priority: u16,
    /// Whether preemption is enabled.
    #[serde(default)]
    pub preempt: bool,
    /// Optional FHRP group authentication secret (redacted via [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<SecretValue>,
}

/// Overlay tunnel encapsulation mode (`tunnel mode ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// Point-to-point GRE over IPv4 (`tunnel mode gre ip`).
    GreIp,
    /// Multipoint GRE (mGRE / DMVPN) over IPv4 (`tunnel mode gre multipoint`).
    GreMultipoint,
    /// Point-to-point GRE over IPv6 (`tunnel mode gre ipv6`).
    GreIpv6,
    /// Multipoint GRE over IPv6 (`tunnel mode gre multipoint ipv6`).
    GreMultipointIpv6,
    /// IP-in-IP encapsulation (`tunnel mode ipip`).
    Ipip,
    /// `IPsec` over IPv4 (`tunnel mode ipsec ipv4`).
    IpsecIpv4,
    /// `IPsec` over IPv6 (`tunnel mode ipsec ipv6`).
    IpsecIpv6,
}

/// GRE / `IPsec` overlay tunnel interface configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Tunnel underlay source IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Tunnel underlay destination IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<IpAddr>,
    /// Optional tunnel encapsulation mode (`tunnel mode gre multipoint`, `gre ip`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<TunnelMode>,
    /// Optional GRE key (`tunnel key <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_key: Option<u32>,
    /// Optional `IPsec` protection profile name (`tunnel protection ipsec profile <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipsec_profile: Option<String>,
    /// Optional `IPsec` pre-shared key, redacted by default via [`SecretValue`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<SecretValue>,
}

impl TunnelConfig {
    /// Returns `true` if this tunnel has `IPsec` protection configured (profile, PSK, or `IPsec` mode).
    #[must_use]
    pub const fn is_ipsec(&self) -> bool {
        self.ipsec_profile.is_some()
            || self.pre_shared_key.is_some()
            || matches!(
                self.mode,
                Some(TunnelMode::IpsecIpv4 | TunnelMode::IpsecIpv6)
            )
    }
}
