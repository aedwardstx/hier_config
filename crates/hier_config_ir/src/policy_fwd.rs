//! Policy forwarding and object-group IR models: ACL network/service
//! object-groups, static & dynamic NAT rules/pools, and Policy-Based Routing
//! (PBR) policies.

use crate::catalog::SharedStr;
use crate::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::net::{IpAddr, Ipv4Addr};

const NO_INLINE_PREFIX: u8 = u8::MAX;

/// Cold-boxed overflow storage for [`NetworkObjectGroup`] when a group contains
/// more than one IPv4 prefix, or any IPv6 prefix, FQDN, or nested group reference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkObjectGroupExtra {
    /// Additional IPv4 prefixes beyond the inline first prefix.
    pub extra_prefixes: Vec<Ipv4Prefix>,
    /// Directly configured IPv6 prefixes and `/128` host entries.
    pub ipv6_prefixes: Vec<Ipv6Prefix>,
    /// Directly configured FQDN or wildcard-FQDN hostnames (e.g. `api.example.com`, `*.example.com`).
    pub fqdns: Vec<SharedStr>,
    /// Names of nested [`NetworkObjectGroup`]s included via `group-object`.
    pub nested_groups: Vec<SharedStr>,
}

impl NetworkObjectGroupExtra {
    /// Returns `true` when all overflow fields are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.extra_prefixes.is_empty()
            && self.ipv6_prefixes.is_empty()
            && self.fqdns.is_empty()
            && self.nested_groups.is_empty()
    }

    /// Shrinks internal vector capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.extra_prefixes.shrink_to_fit();
        self.ipv6_prefixes.shrink_to_fit();
        self.fqdns.shrink_to_fit();
        self.nested_groups.shrink_to_fit();
    }
}

/// Borrowing iterator over the IPv4 prefixes of a [`NetworkObjectGroup`].
#[derive(Debug, Clone)]
pub struct NetworkObjectGroupPrefixesIter<'a> {
    first: Option<Ipv4Prefix>,
    rest: std::slice::Iter<'a, Ipv4Prefix>,
}

impl Iterator for NetworkObjectGroupPrefixesIter<'_> {
    type Item = Ipv4Prefix;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }
        self.rest.next().copied()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = usize::from(self.first.is_some()) + self.rest.len();
        (len, Some(len))
    }
}

impl ExactSizeIterator for NetworkObjectGroupPrefixesIter<'_> {
    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.rest.len()
    }
}

impl std::iter::FusedIterator for NetworkObjectGroupPrefixesIter<'_> {}

/// Named IPv4/IPv6/FQDN network object-group (`object-group network <name>`,
/// `object-group ipv6`, `config firewall address`, `config firewall addrgrp`).
///
/// Compact `32 B` inline representation: stores `name` as an intern-friendly
/// [`SharedStr`] and a single IPv4 prefix inline with zero heap allocation,
/// cold-boxing overflow IPv4 prefixes, IPv6 prefixes, FQDNs, and nested groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkObjectGroup {
    /// Canonical object-group name (intern-friendly `SharedStr`).
    pub name: SharedStr,
    /// Cold-boxed overflow storage (`None` for 0- or 1-IPv4-prefix groups).
    pub extra: Option<Box<NetworkObjectGroupExtra>>,
    /// Raw IPv4 bits for the inline first prefix (valid when `first_prefix_len <= 32`).
    first_prefix_bits: u32,
    /// Prefix length for the inline first IPv4 prefix (`u8::MAX` = absent).
    first_prefix_len: u8,
}

impl Default for NetworkObjectGroup {
    fn default() -> Self {
        Self {
            name: SharedStr::new(),
            extra: None,
            first_prefix_bits: 0,
            first_prefix_len: NO_INLINE_PREFIX,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkObjectGroupWire {
    /// Canonical object-group name.
    #[serde(default)]
    name: SharedStr,
    /// Directly configured IPv4 prefixes and `/32` host entries.
    #[serde(default)]
    prefixes: Vec<Ipv4Prefix>,
    /// Directly configured IPv6 prefixes and `/128` host entries.
    #[serde(default)]
    ipv6_prefixes: Vec<Ipv6Prefix>,
    /// Directly configured FQDN or wildcard-FQDN hostnames (e.g. `api.example.com`, `*.example.com`).
    #[serde(default)]
    fqdns: Vec<SharedStr>,
    /// Names of nested [`NetworkObjectGroup`]s included via `group-object`.
    #[serde(default)]
    nested_groups: Vec<SharedStr>,
}

struct PrefixesSeq<'a>(&'a NetworkObjectGroup);

impl Serialize for PrefixesSeq<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.prefixes())
    }
}

impl Serialize for NetworkObjectGroup {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("NetworkObjectGroup", 5)?;
        st.serialize_field("name", &self.name)?;
        if self.has_prefixes() {
            st.serialize_field("prefixes", &PrefixesSeq(self))?;
        }
        if let Some(ex) = self.extra.as_deref() {
            if !ex.ipv6_prefixes.is_empty() {
                st.serialize_field("ipv6_prefixes", &ex.ipv6_prefixes)?;
            }
            if !ex.fqdns.is_empty() {
                st.serialize_field("fqdns", &ex.fqdns)?;
            }
            if !ex.nested_groups.is_empty() {
                st.serialize_field("nested_groups", &ex.nested_groups)?;
            }
        }
        st.end()
    }
}

impl<'de> Deserialize<'de> for NetworkObjectGroup {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = NetworkObjectGroupWire::deserialize(deserializer)?;
        let mut group = Self::new(w.name);
        let mut pfx_iter = w.prefixes.into_iter();
        if let Some(first) = pfx_iter.next() {
            group.first_prefix_bits = first.addr().to_bits();
            group.first_prefix_len = first.prefix_len();
        }
        let extra = NetworkObjectGroupExtra {
            extra_prefixes: pfx_iter.collect(),
            ipv6_prefixes: w.ipv6_prefixes,
            fqdns: w.fqdns,
            nested_groups: w.nested_groups,
        };
        if !extra.is_empty() {
            group.extra = Some(Box::new(extra));
        }
        Ok(group)
    }
}

impl NetworkObjectGroup {
    /// Creates an empty [`NetworkObjectGroup`] with the given name.
    pub fn new(name: impl Into<SharedStr>) -> Self {
        Self {
            name: name.into(),
            extra: None,
            first_prefix_bits: 0,
            first_prefix_len: NO_INLINE_PREFIX,
        }
    }

    /// Returns a mutable reference to [`NetworkObjectGroupExtra`], allocating on demand.
    pub fn extra_mut(&mut self) -> &mut NetworkObjectGroupExtra {
        self.extra
            .get_or_insert_with(|| Box::new(NetworkObjectGroupExtra::default()))
    }

    /// Returns the inline first IPv4 prefix, if present.
    #[must_use]
    pub const fn first_prefix(&self) -> Option<Ipv4Prefix> {
        if self.first_prefix_len == NO_INLINE_PREFIX {
            None
        } else {
            match Ipv4Prefix::new(
                Ipv4Addr::from_bits(self.first_prefix_bits),
                self.first_prefix_len,
            ) {
                Ok(p) => Some(p),
                Err(_) => None,
            }
        }
    }

    /// Returns `true` when at least one IPv4 prefix is configured.
    #[must_use]
    pub const fn has_prefixes(&self) -> bool {
        self.first_prefix_len != NO_INLINE_PREFIX
    }

    /// Returns the total number of directly configured IPv4 prefixes.
    #[must_use]
    pub fn prefix_count(&self) -> usize {
        if self.first_prefix_len == NO_INLINE_PREFIX {
            0
        } else {
            1 + self.extra.as_deref().map_or(0, |e| e.extra_prefixes.len())
        }
    }

    /// Returns an iterator over all directly configured IPv4 prefixes in order.
    pub fn prefixes(&self) -> NetworkObjectGroupPrefixesIter<'_> {
        NetworkObjectGroupPrefixesIter {
            first: self.first_prefix(),
            rest: self
                .extra
                .as_deref()
                .map_or_else(|| [].iter(), |e| e.extra_prefixes.iter()),
        }
    }

    /// Collects all directly configured IPv4 prefixes into a `Vec<Ipv4Prefix>`.
    #[must_use]
    pub fn prefixes_vec(&self) -> Vec<Ipv4Prefix> {
        self.prefixes().collect()
    }

    /// Appends an IPv4 prefix to this object-group.
    pub fn push_prefix(&mut self, prefix: Ipv4Prefix) {
        if self.first_prefix_len == NO_INLINE_PREFIX {
            self.first_prefix_bits = prefix.addr().to_bits();
            self.first_prefix_len = prefix.prefix_len();
        } else {
            self.extra_mut().extra_prefixes.push(prefix);
        }
    }

    /// Appends an IPv4 prefix only if it is not already present.
    pub fn push_prefix_unique(&mut self, prefix: Ipv4Prefix) {
        if !self.prefixes().any(|p| p == prefix) {
            self.push_prefix(prefix);
        }
    }

    /// Appends multiple IPv4 prefixes to this object-group.
    pub fn extend_prefixes(&mut self, iter: impl IntoIterator<Item = Ipv4Prefix>) {
        for p in iter {
            self.push_prefix(p);
        }
    }

    /// Replaces all directly configured IPv4 prefixes.
    pub fn set_prefixes(&mut self, prefixes: impl IntoIterator<Item = Ipv4Prefix>) {
        self.first_prefix_bits = 0;
        self.first_prefix_len = NO_INLINE_PREFIX;
        if let Some(ex) = &mut self.extra {
            ex.extra_prefixes.clear();
        }
        self.extend_prefixes(prefixes);
    }

    /// Appends an IPv4 prefix (fluent builder).
    #[must_use]
    pub fn with_prefix(mut self, prefix: Ipv4Prefix) -> Self {
        self.push_prefix(prefix);
        self
    }

    /// Returns the directly configured IPv6 prefixes.
    #[must_use]
    pub fn ipv6_prefixes(&self) -> &[Ipv6Prefix] {
        self.extra
            .as_deref()
            .map_or(&[], |e| e.ipv6_prefixes.as_slice())
    }

    /// Returns the directly configured FQDN / wildcard-FQDN hostnames.
    #[must_use]
    pub fn fqdns(&self) -> &[SharedStr] {
        self.extra.as_deref().map_or(&[], |e| e.fqdns.as_slice())
    }

    /// Returns the names of nested [`NetworkObjectGroup`]s.
    #[must_use]
    pub fn nested_groups(&self) -> &[SharedStr] {
        self.extra
            .as_deref()
            .map_or(&[], |e| e.nested_groups.as_slice())
    }

    /// Appends an IPv6 prefix to this object-group (fluent builder).
    #[must_use]
    pub fn with_ipv6_prefix(mut self, prefix: Ipv6Prefix) -> Self {
        self.extra_mut().ipv6_prefixes.push(prefix);
        self
    }

    /// Appends an FQDN or wildcard-FQDN hostname to this object-group (fluent builder).
    #[must_use]
    pub fn with_fqdn(mut self, fqdn: impl Into<SharedStr>) -> Self {
        self.extra_mut().fqdns.push(fqdn.into());
        self
    }

    /// Appends a nested object-group name (fluent builder).
    #[must_use]
    pub fn with_nested_group(mut self, nested: impl Into<SharedStr>) -> Self {
        self.extra_mut().nested_groups.push(nested.into());
        self
    }

    /// Appends multiple IPv4 prefixes (fluent builder).
    #[must_use]
    pub fn with_prefixes(mut self, prefixes: impl IntoIterator<Item = Ipv4Prefix>) -> Self {
        self.extend_prefixes(prefixes);
        self
    }

    /// Appends multiple IPv6 prefixes (fluent builder); allocates overflow storage
    /// only when at least one prefix is supplied.
    #[must_use]
    pub fn with_ipv6_prefixes(self, prefixes: impl IntoIterator<Item = Ipv6Prefix>) -> Self {
        prefixes.into_iter().fold(self, Self::with_ipv6_prefix)
    }

    /// Appends multiple FQDN / wildcard-FQDN hostnames (fluent builder).
    #[must_use]
    pub fn with_fqdns<S: Into<SharedStr>>(self, fqdns: impl IntoIterator<Item = S>) -> Self {
        fqdns.into_iter().fold(self, Self::with_fqdn)
    }

    /// Appends multiple nested object-group names (fluent builder).
    #[must_use]
    pub fn with_nested_groups<S: Into<SharedStr>>(
        self,
        nested: impl IntoIterator<Item = S>,
    ) -> Self {
        nested.into_iter().fold(self, Self::with_nested_group)
    }

    /// Drops empty overflow storage and shrinks internal vector capacities.
    pub fn shrink_to_fit(&mut self) {
        if let Some(ex) = &mut self.extra {
            if ex.is_empty() {
                self.extra = None;
            } else {
                ex.shrink_to_fit();
            }
        }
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
    /// Canonical object-group name (intern-friendly `SharedStr`).
    #[serde(default)]
    pub name: SharedStr,
    /// Directly configured protocol/port/ICMP entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ServiceObjectEntry>,
    /// Names of nested [`ServiceObjectGroup`]s included via `group-object`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_groups: Vec<String>,
}

impl ServiceObjectGroup {
    /// Creates an empty [`ServiceObjectGroup`] with the given name.
    pub fn new(name: impl Into<SharedStr>) -> Self {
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
