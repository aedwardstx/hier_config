//! Policy forwarding and object-group IR models: ACL network/service
//! object-groups, static & dynamic NAT rules/pools, and Policy-Based Routing
//! (PBR) policies.

use crate::primitives::{IpProtocol, Ipv4Prefix, PortRange};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

/// Named IPv4 network object-group (`object-group network <name>`).
///
/// Holds CIDR prefixes (including `/32` host entries) and optional references
/// to nested [`NetworkObjectGroup`] names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkObjectGroup {
    /// Canonical object-group name.
    pub name: String,
    /// Directly configured IPv4 prefixes and `/32` host entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<Ipv4Prefix>,
    /// Names of nested [`NetworkObjectGroup`]s included via `group-object`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_groups: Vec<String>,
}

impl NetworkObjectGroup {
    /// Creates an empty [`NetworkObjectGroup`] with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            prefixes: Vec::new(),
            nested_groups: Vec::new(),
        }
    }
}

/// Single protocol/port/ICMP match entry inside a [`ServiceObjectGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceObjectEntry {
    /// IP protocol selector (`tcp`, `udp`, `icmp`, `ip`, etc.).
    #[serde(default)]
    pub protocol: IpProtocol,
    /// Source L4 port ranges (empty matches any source port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ports: Vec<PortRange>,
    /// Destination L4 port ranges (empty matches any destination port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRange>,
    /// Optional ICMP type selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<u8>,
    /// Optional ICMP code selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
}

impl Default for ServiceObjectEntry {
    fn default() -> Self {
        Self {
            protocol: IpProtocol::Any,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            icmp_type: None,
            icmp_code: None,
        }
    }
}

/// Named L4 service object-group (`object-group service <name>`).
///
/// Holds protocol/port/ICMP match entries and optional references to nested
/// [`ServiceObjectGroup`] names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceObjectGroup {
    /// Canonical object-group name.
    pub name: String,
    /// Directly configured protocol/port/ICMP entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ServiceObjectEntry>,
    /// Names of nested [`ServiceObjectGroup`]s included via `group-object`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_groups: Vec<String>,
}

impl ServiceObjectGroup {
    /// Creates an empty [`ServiceObjectGroup`] with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            entries: Vec::new(),
            nested_groups: Vec::new(),
        }
    }
}

/// Direction of a NAT address rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatDirection {
    /// Source IP translation (SNAT, e.g. `ip nat inside source ...`).
    Source,
    /// Destination IP translation (DNAT, e.g. `ip nat outside source ...` / inbound DNAT).
    Destination,
}

/// Kind of NAT translation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    /// Static 1:1 host or prefix translation.
    Static,
    /// Dynamic pool or interface-overload translation.
    DynamicPool,
}

/// Named IPv4 NAT address pool (`ip nat pool <name> <start> <end> ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatPool {
    /// Pool name.
    pub name: String,
    /// Inclusive first IPv4 address in the pool.
    pub start_ip: Ipv4Addr,
    /// Inclusive last IPv4 address in the pool.
    pub end_ip: Ipv4Addr,
    /// Subnet prefix length associated with the pool (`0..=32`).
    pub prefix_len: u8,
}

/// Vendor-neutral IPv4 NAT translation rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRule {
    /// Logical rule identifier (explicit or synthesized).
    pub name: String,
    /// Source or destination translation.
    pub direction: NatDirection,
    /// Static or dynamic pool/overload translation.
    pub kind: NatKind,
    /// Optional IPv4 ACL name matching packets eligible for this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_acl: Option<String>,
    /// Optional original IPv4 prefix matched by this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_prefix: Option<Ipv4Prefix>,
    /// Optional translated IPv4 prefix (for static 1:1 / prefix NAT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_prefix: Option<Ipv4Prefix>,
    /// Optional NAT pool name (for [`NatKind::DynamicPool`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    /// Optional interface scope (egress interface for SNAT/overload, ingress interface for DNAT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Optional VRF scope (`None` applies to all VRFs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Whether PAT/overload (`overload`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overload: bool,
}

/// Single ordered rule inside a [`PbrPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbrEntry {
    /// Optional sequence number (e.g. Cisco route-map sequence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Optional IPv4 ACL name matched by this entry (`None` matches all packets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_acl: Option<String>,
    /// Optional next-hop IP override (`set ip next-hop <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_next_hop: Option<IpAddr>,
    /// Optional target VRF override (`set vrf <vrf>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_next_vrf: Option<String>,
    /// Drop matching packets (`set interface Null0`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop: bool,
}

/// Named Policy-Based Routing (PBR) policy applied on interface ingress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbrPolicy {
    /// Canonical PBR policy name (e.g. route-map name).
    pub name: String,
    /// Ordered PBR entries evaluated top-down before standard FIB lookup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<PbrEntry>,
}

impl PbrPolicy {
    /// Creates an empty [`PbrPolicy`] with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            entries: Vec::new(),
        }
    }
}
