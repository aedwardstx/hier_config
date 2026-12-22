//! Policy forwarding and object-group IR models: ACL network/service
//! object-groups, static & dynamic NAT rules/pools, and Policy-Based Routing
//! (PBR) policies.

use crate::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

/// Named IPv4/IPv6/FQDN network object-group (`object-group network <name>`,
/// `object-group ipv6`, `config firewall address`, `config firewall addrgrp`).
///
/// Holds IPv4 and IPv6 CIDR prefixes, FQDN/wildcard-FQDN hostnames
/// (e.g. `api.example.com`, `*.example.com`) resolved via an external
/// point-in-time resolution table on `NetworkSnapshot`, and optional references
/// to nested [`NetworkObjectGroup`] names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkObjectGroup {
    /// Canonical object-group name.
    #[serde(default)]
    pub name: String,
    /// Directly configured IPv4 prefixes and `/32` host entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<Ipv4Prefix>,
    /// Directly configured IPv6 prefixes and `/128` host entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_prefixes: Vec<Ipv6Prefix>,
    /// Directly configured FQDN or wildcard-FQDN hostnames (e.g. `api.example.com`, `*.example.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fqdns: Vec<String>,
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
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: Vec::new(),
        }
    }

    /// Appends an IPv6 prefix to this object-group.
    #[must_use]
    pub fn with_ipv6_prefix(mut self, prefix: Ipv6Prefix) -> Self {
        self.ipv6_prefixes.push(prefix);
        self
    }

    /// Appends an FQDN or wildcard-FQDN hostname to this object-group.
    #[must_use]
    pub fn with_fqdn(mut self, fqdn: impl Into<String>) -> Self {
        self.fqdns.push(fqdn.into());
        self
    }
}

/// Single protocol/port/ICMP match entry inside a [`ServiceObjectGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ServiceObjectGroup {
    /// Canonical object-group name.
    #[serde(default)]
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
#[serde(deny_unknown_fields)]
pub struct NatPool {
    /// Pool name.
    #[serde(default)]
    pub name: String,
    /// Inclusive first IPv4 address in the pool.
    pub start_ip: Ipv4Addr,
    /// Inclusive last IPv4 address in the pool.
    pub end_ip: Ipv4Addr,
    /// Subnet prefix length associated with the pool (`0..=32`).
    pub prefix_len: u8,
}

/// Vendor-neutral IPv4/IPv6/NAT64/NAT66 NAT and L4 port-forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatRule {
    /// Logical rule identifier (explicit or synthesized).
    pub name: String,
    /// Source or destination translation.
    pub direction: NatDirection,
    /// Static or dynamic pool/overload translation.
    pub kind: NatKind,
    /// Optional ACL name matching packets eligible for this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_acl: Option<String>,
    /// Optional original IPv4 or IPv6 prefix matched by this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_prefix: Option<IpPrefix>,
    /// Optional translated IPv4 or IPv6 prefix (for static 1:1 / prefix NAT, NAT64, NAT66).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_prefix: Option<IpPrefix>,
    /// Optional IP protocol number matched for L4 port-forwarding (e.g. `6` = TCP, `17` = UDP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_protocol: Option<u8>,
    /// Optional original L4 port matched by this rule (destination port for DNAT, source port for SNAT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_port: Option<u16>,
    /// Optional translated L4 port emitted by this rule (port-forwarding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translated_port: Option<u16>,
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
    /// Optional route-map name matching packets eligible for this NAT rule (`route-map <name>`, #7137).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_route_map: Option<String>,
    /// Whether outside-initiated destination traffic to the pool is dynamically reverse-translated (`reversible`, #7137).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reversible: bool,
}

impl NatRule {
    /// Returns the matched IPv4 prefix, if `match_prefix` is IPv4.
    #[must_use]
    pub const fn match_ipv4_prefix(&self) -> Option<Ipv4Prefix> {
        match self.match_prefix {
            Some(IpPrefix::V4(pfx)) => Some(pfx),
            _ => None,
        }
    }

    /// Returns the translated IPv4 prefix, if `translated_prefix` is IPv4.
    #[must_use]
    pub const fn translated_ipv4_prefix(&self) -> Option<Ipv4Prefix> {
        match self.translated_prefix {
            Some(IpPrefix::V4(pfx)) => Some(pfx),
            _ => None,
        }
    }

    /// Returns the matched IPv6 prefix, if `match_prefix` is IPv6.
    #[must_use]
    pub const fn match_ipv6_prefix(&self) -> Option<Ipv6Prefix> {
        match self.match_prefix {
            Some(IpPrefix::V6(pfx)) => Some(pfx),
            _ => None,
        }
    }

    /// Returns the translated IPv6 prefix, if `translated_prefix` is IPv6.
    #[must_use]
    pub const fn translated_ipv6_prefix(&self) -> Option<Ipv6Prefix> {
        match self.translated_prefix {
            Some(IpPrefix::V6(pfx)) => Some(pfx),
            _ => None,
        }
    }

    /// Returns `true` when this rule translates across IPv6 and IPv4 (NAT64 / NAT46).
    #[must_use]
    pub const fn is_nat64(&self) -> bool {
        matches!(
            (self.match_prefix, self.translated_prefix),
            (Some(IpPrefix::V6(_)), Some(IpPrefix::V4(_)))
                | (Some(IpPrefix::V4(_)), Some(IpPrefix::V6(_)))
        )
    }

    /// Returns `true` when this rule translates IPv6 to IPv6 (NAT66 / `NPTv6`).
    #[must_use]
    pub const fn is_nat66(&self) -> bool {
        matches!(
            (self.match_prefix, self.translated_prefix),
            (Some(IpPrefix::V6(_)), Some(IpPrefix::V6(_)))
        )
    }

    /// Returns `true` when this rule performs L4 port translation.
    #[must_use]
    pub const fn has_port_translation(&self) -> bool {
        self.match_port.is_some() || self.translated_port.is_some()
    }
}

/// Single ordered next-hop candidate inside a [`PbrEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PbrNextHop {
    /// Next-hop IPv4 or IPv6 address.
    pub address: IpAddr,
    /// Optional [`crate::TrackObject`] ID gating availability (`verify-availability ... track <id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_id: Option<u32>,
    /// Optional VRF in which to resolve `address` (`set ip vrf <vrf> next-hop <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

impl PbrNextHop {
    /// Creates an untracked [`PbrNextHop`] in the ingress VRF.
    #[must_use]
    pub const fn new(address: IpAddr) -> Self {
        Self {
            address,
            track_id: None,
            vrf: None,
        }
    }

    /// Attaches a [`crate::TrackObject`] ID gating availability of this next-hop.
    #[must_use]
    pub const fn with_track_id(mut self, track_id: u32) -> Self {
        self.track_id = Some(track_id);
        self
    }

    /// Sets an explicit VRF in which to resolve this next-hop.
    #[must_use]
    pub fn with_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.vrf = Some(vrf.into());
        self
    }
}

/// Single ordered rule inside a [`PbrPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PbrEntry {
    /// Optional rule/term/class name (e.g. Junos FBF term, IOS-XR traffic class, PAN-OS PBF rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional sequence number (e.g. Cisco route-map sequence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u32>,
    /// Exempt matching packets from subsequent PBR entries and fall back immediately to normal FIB
    /// (`route-map <name> deny <seq>`, Junos FBF `then accept`, PAN-OS PBF `action no-pbf`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bypass: bool,
    /// Optional primary IPv4/IPv6 ACL name matched by this entry (`None` when unset or using `match_acls`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_acl: Option<String>,
    /// Additional or multiple IPv4/IPv6 ACL names matched with OR semantics (`match ip/ipv6 address <acl1> <acl2>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_acls: Vec<String>,
    /// Destination prefix-lists matched with OR semantics (`match ip/ipv6 address prefix-list <pl>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_prefix_lists: Vec<String>,
    /// Inline source IPv4/IPv6 prefixes matched with OR semantics (e.g. Junos FBF, PAN-OS PBF, XR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_prefixes: Vec<IpPrefix>,
    /// Inline destination IPv4/IPv6 prefixes matched with OR semantics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_prefixes: Vec<IpPrefix>,
    /// Optional inline IP protocol selector (`tcp`, `udp`, `icmp`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<IpProtocol>,
    /// Inline source L4 port ranges matched with OR semantics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ports: Vec<PortRange>,
    /// Inline destination L4 port ranges matched with OR semantics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRange>,
    /// Inline 6-bit DSCP values (`0..=63`) matched with OR semantics (`match dscp` / `from dscp`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dscps: Vec<u8>,
    /// Optional inclusive minimum L3 packet length (`match length <min> <max>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_length_min: Option<u16>,
    /// Optional inclusive maximum L3 packet length (`match length <min> <max>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_length_max: Option<u16>,
    /// Optional single next-hop IP override (`set ip/ipv6 next-hop <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_next_hop: Option<IpAddr>,
    /// Ordered next-hop candidates evaluated with track-object & L3 reachability failover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_hops: Vec<PbrNextHop>,
    /// Apply next-hop override ONLY when the VRF FIB has no explicit non-default (`prefix_len > 0`)
    /// route for `dst_ip` (`set ip/ipv6 default next-hop`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_next_hop: bool,
    /// Optional target VRF override (`set vrf <vrf>` / Junos FBF `then routing-instance <ri>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_next_vrf: Option<String>,
    /// Optional outbound point-to-point / tunnel interface override (`set interface <Tunnel0|...>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_interface: Option<String>,
    /// Drop matching packets (`set interface Null0` / `drop` / `discard`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop: bool,
}

impl PbrEntry {
    /// Returns all deduplicated ACL names referenced by `match_acl` and `match_acls` in order.
    #[must_use]
    pub fn effective_acls(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for name in self
            .match_acl
            .as_deref()
            .into_iter()
            .chain(self.match_acls.iter().map(String::as_str))
        {
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// Returns the ordered next-hop candidates (`next_hops` when non-empty, else `set_next_hop`).
    #[must_use]
    pub fn effective_next_hops(&self) -> std::borrow::Cow<'_, [PbrNextHop]> {
        if !self.next_hops.is_empty() {
            std::borrow::Cow::Borrowed(&self.next_hops)
        } else if let Some(ip) = self.set_next_hop {
            std::borrow::Cow::Owned(vec![PbrNextHop::new(ip)])
        } else {
            std::borrow::Cow::Borrowed(&[])
        }
    }

    /// Returns `true` if `pkt_len` satisfies `[packet_length_min, packet_length_max]` when configured.
    #[must_use]
    pub const fn matches_packet_length(&self, pkt_len: u16) -> bool {
        let min_ok = match self.packet_length_min {
            Some(lo) => pkt_len >= lo,
            None => true,
        };
        let max_ok = match self.packet_length_max {
            Some(hi) => pkt_len <= hi,
            None => true,
        };
        min_ok && max_ok
    }

    /// Returns `true` if any explicit packet-matching predicate is configured on this entry.
    #[must_use]
    pub fn has_match_criteria(&self) -> bool {
        self.match_acl.is_some()
            || !self.match_acls.is_empty()
            || !self.match_prefix_lists.is_empty()
            || !self.src_prefixes.is_empty()
            || !self.dst_prefixes.is_empty()
            || self.protocol.is_some_and(|p| p != IpProtocol::Any)
            || !self.src_ports.is_empty()
            || !self.dst_ports.is_empty()
            || !self.dscps.is_empty()
            || self.packet_length_min.is_some()
            || self.packet_length_max.is_some()
    }

    /// Returns `true` if this entry specifies any PBR forwarding, VRF, interface, bypass, or drop action.
    #[must_use]
    pub const fn has_action(&self) -> bool {
        self.bypass
            || self.drop
            || self.set_next_hop.is_some()
            || !self.next_hops.is_empty()
            || self.set_next_vrf.is_some()
            || self.set_interface.is_some()
    }
}

/// Named Policy-Based Routing (PBR) policy applied on interface ingress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PbrPolicy {
    /// Canonical PBR policy name (e.g. route-map name).
    #[serde(default)]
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
