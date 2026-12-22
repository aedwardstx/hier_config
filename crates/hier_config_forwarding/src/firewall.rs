//! Security-zone policy evaluation, stateful firewall session tracking, and
//! symbolic BDD compilation for zone-to-zone firewall policies.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, IpProtocol, NatDirection, NeutralConfig,
    PortRange as IrPortRange, SecurityZone, ServiceObjectEntry, WebfilterUrlAction, ZonePolicyRule,
    resolve_firewall_application,
};
use hier_config_topology::{IsdbServiceEndpoint, RuntimeResolutions};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::acl::ShadowedLine;
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{Flow, HeaderSpace, PortRange as HsPortRange, TcpFlags};
use crate::nat::{resolve_network_object_group_with_resolutions, resolve_service_object_group};
use crate::trace_types::TraceHopStep;
use crate::trace_types::{
    L7AssumptionMode, Nat64SessionEntry, extract_unverified_l7_predicates,
    firewall_nodes_share_state,
};

/// Optional Layer 7 flow metadata (TLS SNI, HTTP `Host`, HTTP URL) used to
/// evaluate L7 webfilter / URL-filter profiles during concrete firewall checks.
///
/// Kept separate from [`Flow`] so [`Flow`] remains `Copy` on the L3/L4 hot path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct L7FlowContext {
    /// Optional TLS Server Name Indication (SNI) hostname.
    #[serde(default, alias = "sni", skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
    /// Optional HTTP `Host` header hostname.
    #[serde(default, alias = "host", skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    /// Optional full HTTP/HTTPS URL or host+path (e.g. `example.com/admin`).
    #[serde(default, alias = "url", skip_serializing_if = "Option::is_none")]
    pub http_url: Option<String>,
}

impl L7FlowContext {
    /// Creates an [`L7FlowContext`] with an HTTP URL.
    pub fn with_url(url: impl Into<String>) -> Self {
        Self {
            tls_sni: None,
            http_host: None,
            http_url: Some(url.into()),
        }
    }

    /// Creates an [`L7FlowContext`] with a TLS SNI / host name.
    pub fn with_host(host: impl Into<String>) -> Self {
        Self {
            tls_sni: None,
            http_host: Some(host.into()),
            http_url: None,
        }
    }

    /// Returns the effective L7 hostname (`http_host` preferred over `tls_sni`).
    #[must_use]
    pub fn effective_host(&self) -> Option<&str> {
        self.http_host.as_deref().or(self.tls_sni.as_deref())
    }
}

/// A single stateful firewall session installed when a forward packet matches
/// a stateful permit [`ZonePolicyRule`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FirewallSessionEntry {
    /// Device name where this session was installed.
    pub node: String,
    /// Forward flow source IP address.
    pub src_ip: IpAddr,
    /// Forward flow destination IP address.
    pub dst_ip: IpAddr,
    /// IP protocol number (e.g. `6` for TCP, `17` for UDP, `1` for ICMP).
    pub ip_protocol: u8,
    /// Forward flow source L4 port.
    pub src_port: u16,
    /// Forward flow destination L4 port.
    pub dst_port: u16,
    /// Security zone on which the forward packet entered `node`.
    pub ingress_zone: String,
    /// Security zone on which the forward packet exited `node`.
    pub egress_zone: String,
    /// Name of the [`ZonePolicyRule`] that created this session.
    pub rule_name: String,
}

fn matches_reversed_five_tuple(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    return_flow: Flow,
) -> bool {
    if src_ip != return_flow.dst_ip
        || dst_ip != return_flow.src_ip
        || ip_protocol != return_flow.ip_protocol
    {
        return false;
    }
    if ip_protocol == 6 {
        let bits = return_flow.tcp_flags.bits();
        // Reject unsolicited pure TCP SYN (SYN without ACK) as a stateful return packet (#8904).
        if (bits & TcpFlags::SYN) != 0 && (bits & TcpFlags::ACK) == 0 {
            return false;
        }
        return src_port == return_flow.dst_port && dst_port == return_flow.src_port;
    }
    if ip_protocol == 17 {
        src_port == return_flow.dst_port && dst_port == return_flow.src_port
    } else {
        true
    }
}

impl FirewallSessionEntry {
    /// Returns `true` if `return_flow` transitioning from `return_ingress_zone` to
    /// `return_egress_zone` on `node` matches the reverse direction of this session.
    pub fn matches_return(
        &self,
        node: &str,
        return_flow: Flow,
        return_ingress_zone: &str,
        return_egress_zone: &str,
    ) -> bool {
        self.node == node
            && self.ingress_zone == return_egress_zone
            && self.egress_zone == return_ingress_zone
            && self.matches_reversed_five_tuple(return_flow)
    }

    fn matches_reversed_five_tuple(&self, return_flow: Flow) -> bool {
        matches_reversed_five_tuple(
            self.src_ip,
            self.dst_ip,
            self.ip_protocol,
            self.src_port,
            self.dst_port,
            return_flow,
        )
    }
}

/// A stateful NAT translation session recorded during forward traversal so reverse
/// traffic in bidirectional reachability cleanly undoes SNAT/DNAT (#8859).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NatSessionEntry {
    /// Device name where the forward NAT translation occurred.
    pub node: String,
    /// Forward NAT direction (`Source` = SNAT, `Destination` = DNAT).
    pub forward_direction: NatDirection,
    /// Original (pre-NAT) IP address in the forward direction.
    pub original_ip: IpAddr,
    /// Translated (post-NAT) IP address in the forward direction.
    pub translated_ip: IpAddr,
    /// Original (pre-NAT) L4 port in the forward direction.
    pub original_port: u16,
    /// Translated (post-NAT) L4 port in the forward direction.
    pub translated_port: u16,
    /// IP protocol number (e.g. 6 = TCP, 17 = UDP, 1 = ICMP).
    pub ip_protocol: u8,
    /// Name of the NAT rule or virtual server that performed the forward translation.
    pub rule_name: String,
}

/// A stateful interface-scoped CBAC (`ip inspect`) session installed during forward
/// traversal so return traffic entering/exiting the inspected interface dynamically
/// bypasses its return ACL (#1296).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CbacSessionEntry {
    /// Device name where this CBAC session was installed.
    pub node: String,
    /// Canonical interface name carrying `ip inspect <NAME> in|out`.
    pub inspected_iface: String,
    /// `true` when inspected on egress (`ip inspect <NAME> out`), so return traffic
    /// entering `inspected_iface` on ingress bypasses its ingress ACL; `false` when
    /// inspected on ingress (`ip inspect <NAME> in`), bypassing egress ACL on return.
    pub inspected_on_egress: bool,
    /// Forward packet source IP at the inspection point.
    pub src_ip: IpAddr,
    /// Forward packet destination IP at the inspection point.
    pub dst_ip: IpAddr,
    /// Forward IP protocol number.
    pub ip_protocol: u8,
    /// Forward source L4 port.
    pub src_port: u16,
    /// Forward destination L4 port.
    pub dst_port: u16,
    /// Name of the `CbacInspectGroup`.
    pub group_name: String,
}

impl CbacSessionEntry {
    /// Returns `true` if `return_flow` on `(node, iface)` in `return_is_ingress`
    /// matches the reverse 5-tuple of this CBAC session.
    #[must_use]
    pub fn matches_return(
        &self,
        node: &str,
        iface: &str,
        return_is_ingress: bool,
        return_flow: Flow,
    ) -> bool {
        if self.node != node
            || self.inspected_iface != iface
            || self.inspected_on_egress != return_is_ingress
        {
            return false;
        }
        self.matches_reversed_five_tuple(return_flow)
    }

    #[must_use]
    fn matches_reversed_five_tuple(&self, return_flow: Flow) -> bool {
        matches_reversed_five_tuple(
            self.src_ip,
            self.dst_ip,
            self.ip_protocol,
            self.src_port,
            self.dst_port,
            return_flow,
        )
    }
}

/// Lightweight O(1) rollback checkpoint for [`FirewallSessionTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCheckpoint {
    entries: usize,
    nat: usize,
    cbac: usize,
    nat64: usize,
}

/// Table of active stateful firewall sessions across devices in a [`crate::Dataplane`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSessionTable {
    entries: Vec<FirewallSessionEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nat_entries: Vec<NatSessionEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cbac_entries: Vec<CbacSessionEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nat64_entries: Vec<Nat64SessionEntry>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    is_return_trace: bool,
}

impl FirewallSessionTable {
    /// Creates an empty [`FirewallSessionTable`].
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            nat_entries: Vec::new(),
            cbac_entries: Vec::new(),
            nat64_entries: Vec::new(),
            is_return_trace: false,
        }
    }

    /// Marks whether this table is currently being evaluated on a reverse return trace.
    pub const fn set_return_trace(&mut self, is_return: bool) {
        self.is_return_trace = is_return;
    }

    /// Captures the current lengths of all session tables for O(1) DFS backtracking.
    #[must_use]
    pub const fn checkpoint(&self) -> SessionCheckpoint {
        SessionCheckpoint {
            entries: self.entries.len(),
            nat: self.nat_entries.len(),
            cbac: self.cbac_entries.len(),
            nat64: self.nat64_entries.len(),
        }
    }

    /// Rolls back any sessions appended since `cp`.
    pub fn rollback(&mut self, cp: SessionCheckpoint) {
        self.entries.truncate(cp.entries);
        self.nat_entries.truncate(cp.nat);
        self.cbac_entries.truncate(cp.cbac);
        self.nat64_entries.truncate(cp.nat64);
    }

    /// Merges all session entries from `other` into `self`, deduplicating identical entries.
    pub fn merge_from(&mut self, other: &Self) {
        for e in &other.entries {
            if !self.entries.contains(e) {
                self.entries.push(e.clone());
            }
        }
        for e in &other.nat_entries {
            if !self.nat_entries.contains(e) {
                self.nat_entries.push(e.clone());
            }
        }
        for e in &other.cbac_entries {
            if !self.cbac_entries.contains(e) {
                self.cbac_entries.push(e.clone());
            }
        }
        for e in &other.nat64_entries {
            if !self.nat64_entries.contains(e) {
                self.nat64_entries.push(e.clone());
            }
        }
    }

    /// Returns `true` when currently evaluating a reverse return trace.
    #[must_use]
    pub const fn is_return_trace(&self) -> bool {
        self.is_return_trace
    }

    /// Returns all active stateful `NAT64` session entries.
    #[must_use]
    pub fn nat64_entries(&self) -> &[Nat64SessionEntry] {
        &self.nat64_entries
    }

    /// Inserts a forward `NAT64` session entry if not already present.
    pub fn insert_nat64_session(&mut self, entry: Nat64SessionEntry) {
        if !self.nat64_entries.contains(&entry) {
            self.nat64_entries.push(entry);
        }
    }

    /// Searches for an active `NAT64` session whose reverse IPv4 -> IPv6 translation matches.
    #[must_use]
    pub fn find_reverse_nat64(
        &self,
        node: &str,
        src_v4: std::net::Ipv4Addr,
        dst_v4: std::net::Ipv4Addr,
        ip_protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<&Nat64SessionEntry> {
        let is_l4 = matches!(ip_protocol, 6 | 17);
        self.nat64_entries.iter().rev().find(|e| {
            e.node == node
                && e.translated_dst_v4 == src_v4
                && e.translated_src_v4 == dst_v4
                && e.translated_proto == ip_protocol
                && (!is_l4 || (e.dst_port == src_port && e.src_port == dst_port))
        })
    }

    /// Returns all active session entries.
    pub fn entries(&self) -> &[FirewallSessionEntry] {
        &self.entries
    }

    /// Returns all active stateful NAT session entries.
    pub fn nat_entries(&self) -> &[NatSessionEntry] {
        &self.nat_entries
    }

    /// Returns all active CBAC (`ip inspect`) session entries (#1296).
    pub fn cbac_entries(&self) -> &[CbacSessionEntry] {
        &self.cbac_entries
    }

    /// Inserts a forward CBAC session entry if not already present (#1296).
    pub fn insert_cbac_session(&mut self, entry: CbacSessionEntry) {
        if !self.cbac_entries.contains(&entry) {
            self.cbac_entries.push(entry);
        }
    }

    /// Searches for an active CBAC session permitting `return_flow` on `(node, iface)`
    /// (`return_is_ingress == true` bypasses ingress ACL; `false` bypasses egress ACL).
    #[must_use]
    pub fn find_cbac_return_session(
        &self,
        node: &str,
        iface: &str,
        return_is_ingress: bool,
        return_flow: Flow,
    ) -> Option<&CbacSessionEntry> {
        self.cbac_entries
            .iter()
            .find(|entry| entry.matches_return(node, iface, return_is_ingress, return_flow))
    }

    /// Returns `true` if `flow` matches any established zone-firewall or CBAC session
    /// on `node` (used for ACL `tracked` connection-state matching, #8232).
    #[must_use]
    pub fn has_tracked_session(&self, node: &str, flow: Flow) -> bool {
        self.cbac_entries
            .iter()
            .any(|e| e.node == node && e.matches_reversed_five_tuple(flow))
            || self
                .entries
                .iter()
                .any(|e| e.node == node && e.matches_reversed_five_tuple(flow))
    }

    /// Returns the number of active session entries.
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no sessions are recorded.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts a forward stateful NAT session entry if not already present (#8859).
    pub fn insert_nat_session(&mut self, entry: NatSessionEntry) {
        if !self.nat_entries.contains(&entry) {
            self.nat_entries.push(entry);
        }
    }

    /// Searches for an active NAT session whose reverse translation applies on `node`
    /// in `reverse_direction` (`Destination` undoes forward SNAT; `Source` undoes forward DNAT).
    #[must_use]
    pub fn find_reverse_nat(
        &self,
        node: &str,
        reverse_direction: NatDirection,
        flow: Flow,
    ) -> Option<&NatSessionEntry> {
        let is_l4 = matches!(flow.ip_protocol, 6 | 17);
        let (expected_fwd, ip, port) = match reverse_direction {
            NatDirection::Destination => (NatDirection::Source, flow.dst_ip, flow.dst_port),
            NatDirection::Source => (NatDirection::Destination, flow.src_ip, flow.src_port),
        };
        self.nat_entries.iter().rev().find(|entry| {
            entry.node == node
                && entry.ip_protocol == flow.ip_protocol
                && entry.forward_direction == expected_fwd
                && entry.translated_ip == ip
                && (!is_l4 || entry.translated_port == port)
        })
    }

    /// Inserts a forward stateful session entry if an identical entry is not already present.
    pub fn insert_forward_session(
        &mut self,
        node: &str,
        flow: Flow,
        ingress_zone: &str,
        egress_zone: &str,
        rule_name: &str,
    ) {
        let entry = FirewallSessionEntry {
            node: node.to_string(),
            src_ip: flow.src_ip,
            dst_ip: flow.dst_ip,
            ip_protocol: flow.ip_protocol,
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            ingress_zone: ingress_zone.to_string(),
            egress_zone: egress_zone.to_string(),
            rule_name: rule_name.to_string(),
        };
        if !self.entries.contains(&entry) {
            self.entries.push(entry);
        }
    }

    /// Searches for an active session whose reverse direction matches `return_flow`
    /// transitioning from `return_ingress_zone` to `return_egress_zone` on `node`.
    pub fn find_return_session(
        &self,
        node: &str,
        return_flow: Flow,
        return_ingress_zone: &str,
        return_egress_zone: &str,
    ) -> Option<&FirewallSessionEntry> {
        self.entries.iter().find(|entry| {
            entry.matches_return(node, return_flow, return_ingress_zone, return_egress_zone)
        })
    }

    /// Searches for an active session on `node` OR any state-synced HA firewall peer in `snapshot`.
    #[must_use]
    pub fn find_return_session_ha(
        &self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        node: &str,
        return_flow: Flow,
        return_ingress_zone: &str,
        return_egress_zone: &str,
    ) -> Option<&FirewallSessionEntry> {
        self.entries.iter().find(|entry| {
            firewall_nodes_share_state(snapshot, &entry.node, node)
                && entry.ingress_zone == return_egress_zone
                && entry.egress_zone == return_ingress_zone
                && entry.matches_reversed_five_tuple(return_flow)
        })
    }

    /// Returns `true` if `flow` matches any established session on `node` or its synced HA peer.
    #[must_use]
    pub fn has_tracked_session_ha(
        &self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        node: &str,
        flow: Flow,
    ) -> bool {
        self.cbac_entries.iter().any(|e| {
            firewall_nodes_share_state(snapshot, &e.node, node)
                && e.matches_reversed_five_tuple(flow)
        }) || self.entries.iter().any(|e| {
            firewall_nodes_share_state(snapshot, &e.node, node)
                && e.matches_reversed_five_tuple(flow)
        })
    }

    /// Searches for an active `NAT64` session on `node` or any state-synced HA firewall peer
    /// in `snapshot` whose reverse IPv4 -> IPv6 translation matches.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn find_reverse_nat64_ha(
        &self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        node: &str,
        src_v4: std::net::Ipv4Addr,
        dst_v4: std::net::Ipv4Addr,
        ip_protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<&Nat64SessionEntry> {
        let is_l4 = matches!(ip_protocol, 6 | 17);
        self.nat64_entries.iter().rev().find(|e| {
            firewall_nodes_share_state(snapshot, &e.node, node)
                && e.translated_dst_v4 == src_v4
                && e.translated_src_v4 == dst_v4
                && e.translated_proto == ip_protocol
                && (!is_l4 || (e.dst_port == src_port && e.src_port == dst_port))
        })
    }

    /// Searches for an active CBAC session on `node` or any state-synced HA firewall peer
    /// in `snapshot` permitting `return_flow` on `(node, iface)`.
    #[must_use]
    pub fn find_cbac_return_session_ha(
        &self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        node: &str,
        iface: &str,
        return_is_ingress: bool,
        return_flow: Flow,
    ) -> Option<&CbacSessionEntry> {
        self.cbac_entries.iter().find(|entry| {
            firewall_nodes_share_state(snapshot, &entry.node, node)
                && entry.inspected_on_egress == return_is_ingress
                && (entry.node != node || entry.inspected_iface == iface)
                && entry.matches_reversed_five_tuple(return_flow)
        })
    }

    /// Searches for an active NAT session on `node` or its synced HA peer.
    #[must_use]
    pub fn find_reverse_nat_ha(
        &self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        node: &str,
        reverse_direction: NatDirection,
        flow: Flow,
    ) -> Option<&NatSessionEntry> {
        let is_l4 = matches!(flow.ip_protocol, 6 | 17);
        let (expected_fwd, ip, port) = match reverse_direction {
            NatDirection::Destination => (NatDirection::Source, flow.dst_ip, flow.dst_port),
            NatDirection::Source => (NatDirection::Destination, flow.src_ip, flow.src_port),
        };
        self.nat_entries.iter().rev().find(|entry| {
            firewall_nodes_share_state(snapshot, &entry.node, node)
                && entry.ip_protocol == flow.ip_protocol
                && entry.forward_direction == expected_fwd
                && entry.translated_ip == ip
                && (!is_l4 || entry.translated_port == port)
        })
    }
}

/// Outcome of evaluating a concrete [`Flow`] transitioning between two security zones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZonePolicyDecision {
    /// Ingress security zone name.
    pub src_zone: String,
    /// Egress security zone name.
    pub dst_zone: String,
    /// Resulting permit or deny action.
    pub action: AclAction,
    /// Matching rule name (`None` for implicit intra-zone or inter-zone default action).
    pub rule_name: Option<String>,
    /// `true` if permitted via an existing stateful return-flow session.
    pub matched_session: bool,
    /// `true` if the matched rule (or session) is stateful and should install/maintain a session.
    pub stateful: bool,
}

/// Compiled header-space BDDs for a `(src_zone, dst_zone)` policy pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledZonePolicy {
    /// BDD of all packets permitted from `src_zone` to `dst_zone`.
    pub permit_bdd: BddId,
    /// BDD of all packets denied from `src_zone` to `dst_zone`.
    pub deny_bdd: BddId,
    /// Subset of `permit_bdd` permitted by stateful rules (`rule.stateful == true` with
    /// `firewall_sessions.enabled == true`) that install a return-path session.
    pub stateful_permit_bdd: BddId,
}

/// Finds the [`SecurityZone`] containing `iface` on `config`, if any.
pub fn interface_security_zone<'a>(
    config: &'a NeutralConfig,
    iface: &str,
) -> Option<&'a SecurityZone> {
    config
        .security_zones()
        .into_iter()
        .flat_map(|m| m.values())
        .find(|zone| zone.interfaces.contains(iface))
}

/// Constructs the canonical reverse [`Flow`] for a forward packet (swapping IPs,
/// L4 ports, ICMP echo request -> reply, and transforming TCP flags: SYN -> SYN-ACK,
/// SYN-ACK -> ACK, established/unflagged -> ACK) (#8904).
pub const fn build_return_flow(flow: Flow) -> Flow {
    let icmp_type = match (flow.ip_protocol, flow.icmp_type) {
        (1, 8) => 0,
        (58, 128) => 129,
        (_, other) => other,
    };
    let tcp_flags = if flow.ip_protocol == 6 {
        let bits = flow.tcp_flags.bits();
        let has_syn = (bits & TcpFlags::SYN) != 0;
        let has_ack = (bits & TcpFlags::ACK) != 0;
        let has_rst = (bits & TcpFlags::RST) != 0;
        if has_syn && !has_ack {
            // Forward SYN -> reverse SYN-ACK.
            TcpFlags::from_bits(bits | TcpFlags::ACK)
        } else if has_syn && has_ack {
            // Forward SYN-ACK -> reverse ACK (clear SYN).
            TcpFlags::from_bits((bits & !TcpFlags::SYN) | TcpFlags::ACK)
        } else if !has_rst {
            // Forward established / unflagged TCP -> reverse ACK.
            TcpFlags::from_bits(bits | TcpFlags::ACK)
        } else {
            flow.tcp_flags
        }
    } else {
        flow.tcp_flags
    };
    Flow {
        src_ip: flow.dst_ip,
        dst_ip: flow.src_ip,
        ip_protocol: flow.ip_protocol,
        src_port: flow.dst_port,
        dst_port: flow.src_port,
        icmp_type,
        icmp_code: flow.icmp_code,
        tcp_flags,
    }
}

/// Canonical policy signature key deduplicating compiled zone-pair BDDs across
/// `(src_zone, dst_zone)` pairs that share the exact same applicable rule list and
/// default action (#8764).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ZonePolicySignature {
    rule_indices: Vec<usize>,
    default_action: AclAction,
}

/// Signature-deduplicated cache of [`CompiledZonePolicy`] BDDs avoiding `O(Z^2)`
/// compilation blowup on devices with hundreds or thousands of security zones (#8764).
#[derive(Debug, Clone, Default)]
pub struct ZonePolicyBddCache {
    by_signature: FxHashMap<ZonePolicySignature, CompiledZonePolicy>,
}

impl ZonePolicyBddCache {
    /// Creates an empty [`ZonePolicyBddCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of distinct non-trivial zone-policy signatures compiled.
    #[must_use]
    pub fn compiled_signature_count(&self) -> usize {
        self.by_signature.len()
    }

    /// Appends all cached BDD roots into `roots` for arena garbage collection.
    pub fn collect_roots(&self, roots: &mut Vec<BddId>) {
        for compiled in self.by_signature.values() {
            roots.push(compiled.permit_bdd);
            roots.push(compiled.deny_bdd);
            roots.push(compiled.stateful_permit_bdd);
        }
    }
}

/// Linear-time `O(Z + R + I)` index over a device's [`SecurityZone`]s and
/// [`ZonePolicyRule`]s, avoiding `O(Z^2)` zone-pair enumeration and per-lookup
/// linear scans on large multi-zone firewalls (#8764).
#[derive(Debug, Clone, Default)]
pub struct ZonePolicyIndex {
    iface_to_zone: FxHashMap<String, String>,
    zone_intra_action: FxHashMap<String, AclAction>,
    by_src_zone: FxHashMap<String, Vec<usize>>,
    wildcard_src: Vec<usize>,
    by_dst_zone: FxHashMap<String, Vec<usize>>,
    wildcard_dst: Vec<usize>,
}

impl ZonePolicyIndex {
    /// Builds a [`ZonePolicyIndex`] from `config` in `O(Z + R + I)` time and memory.
    #[must_use]
    pub fn from_config(config: &NeutralConfig) -> Self {
        let mut iface_to_zone = FxHashMap::default();
        let mut zone_intra_action = FxHashMap::default();
        for zone in config.security_zones().into_iter().flat_map(|m| m.values()) {
            zone_intra_action.insert(zone.name.clone(), zone.intra_zone_action);
            for iface in &zone.interfaces {
                iface_to_zone
                    .entry(iface.clone())
                    .or_insert_with(|| zone.name.clone());
            }
        }

        let mut by_src_zone: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut wildcard_src = Vec::new();
        let mut by_dst_zone: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut wildcard_dst = Vec::new();

        let index_zones = |zones: &hier_config_ir::SharedStrSet,
                           by_zone: &mut FxHashMap<String, Vec<usize>>,
                           wildcard: &mut Vec<usize>,
                           idx: usize| {
            if zones.is_empty() || zones.iter().any(|z| z.eq_ignore_ascii_case("any")) {
                wildcard.push(idx);
            } else {
                for z in zones {
                    by_zone.entry(z.to_string()).or_default().push(idx);
                }
            }
        };

        for (idx, rule) in config.zone_policies().iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            index_zones(&rule.src_zones, &mut by_src_zone, &mut wildcard_src, idx);
            index_zones(&rule.dst_zones, &mut by_dst_zone, &mut wildcard_dst, idx);
        }

        Self {
            iface_to_zone,
            zone_intra_action,
            by_src_zone,
            wildcard_src,
            by_dst_zone,
            wildcard_dst,
        }
    }

    /// Returns the security zone name containing `iface` in `O(1)`.
    #[must_use]
    pub fn interface_zone(&self, iface: &str) -> Option<&str> {
        self.iface_to_zone.get(iface).map(String::as_str)
    }

    /// Returns the default action for traffic transitioning from `src_zone` to `dst_zone`.
    #[must_use]
    pub fn default_action(&self, src_zone: &str, dst_zone: &str) -> AclAction {
        if src_zone == dst_zone {
            self.zone_intra_action
                .get(src_zone)
                .copied()
                .unwrap_or(AclAction::Permit)
        } else {
            AclAction::Deny
        }
    }

    /// Returns the sorted indices of enabled [`ZonePolicyRule`]s applicable to
    /// `(src_zone, dst_zone)` without scanning unrelated rules (#8764).
    #[must_use]
    pub fn applicable_rule_indices(&self, src_zone: &str, dst_zone: &str) -> Vec<usize> {
        let src_specific = self
            .by_src_zone
            .get(src_zone)
            .map_or(&[][..], Vec::as_slice);
        let dst_specific = self
            .by_dst_zone
            .get(dst_zone)
            .map_or(&[][..], Vec::as_slice);
        if src_specific.is_empty() && self.wildcard_src.is_empty() {
            return Vec::new();
        }
        if dst_specific.is_empty() && self.wildcard_dst.is_empty() {
            return Vec::new();
        }
        let src_all = merge_sorted_dedup(src_specific, &self.wildcard_src);
        let dst_all = merge_sorted_dedup(dst_specific, &self.wildcard_dst);
        intersect_sorted(&src_all, &dst_all)
    }

    /// Approximate heap bytes occupied by this [`ZonePolicyIndex`].
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let map_str_str: usize = self
            .iface_to_zone
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>()
            + self.iface_to_zone.capacity() * (size_of::<String>() * 2);
        let map_intra: usize = self
            .zone_intra_action
            .keys()
            .map(String::len)
            .sum::<usize>()
            + self.zone_intra_action.capacity() * (size_of::<String>() + size_of::<AclAction>());
        let vec_map_bytes = |m: &FxHashMap<String, Vec<usize>>| -> usize {
            m.iter()
                .map(|(k, v)| k.len() + v.capacity() * size_of::<usize>())
                .sum::<usize>()
                + m.capacity() * (size_of::<String>() + size_of::<Vec<usize>>())
        };
        map_str_str
            + map_intra
            + vec_map_bytes(&self.by_src_zone)
            + vec_map_bytes(&self.by_dst_zone)
            + self.wildcard_src.capacity() * size_of::<usize>()
            + self.wildcard_dst.capacity() * size_of::<usize>()
    }

    /// Compiles `(src_zone, dst_zone)` into permit/deny BDDs using `cache` so zone pairs
    /// with identical applicable rules share a single compiled BDD and default-only pairs
    /// return in `O(1)` without BDD allocation (#8764).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
    pub fn compile_zone_policy_cached(
        &self,
        arena: &mut BddArena,
        config: &NeutralConfig,
        src_zone: &str,
        dst_zone: &str,
        resolutions: Option<&RuntimeResolutions>,
        cache: &mut ZonePolicyBddCache,
    ) -> Result<CompiledZonePolicy, BddLimitError> {
        let rule_indices = self.applicable_rule_indices(src_zone, dst_zone);
        let default_action = self.default_action(src_zone, dst_zone);
        if rule_indices.is_empty() {
            return Ok(match default_action {
                AclAction::Permit => CompiledZonePolicy {
                    permit_bdd: BddId::TRUE,
                    deny_bdd: BddId::FALSE,
                    stateful_permit_bdd: BddId::FALSE,
                },
                AclAction::Deny => CompiledZonePolicy {
                    permit_bdd: BddId::FALSE,
                    deny_bdd: BddId::TRUE,
                    stateful_permit_bdd: BddId::FALSE,
                },
            });
        }
        let sig = ZonePolicySignature {
            rule_indices,
            default_action,
        };
        if let Some(&cached) = cache.by_signature.get(&sig) {
            return Ok(cached);
        }

        let compiled = compile_zone_rules_bdd(
            arena,
            config,
            sig.rule_indices
                .iter()
                .filter_map(|&idx| config.zone_policies().get(idx).map(std::sync::Arc::as_ref)),
            default_action,
            resolutions,
        )?;
        cache.by_signature.insert(sig, compiled);
        Ok(compiled)
    }

    /// Evaluates a concrete [`Flow`] transition on `(ingress_iface, egress_iface)` in
    /// `O(|applicable_rules|)` time using the inverted zone index (#8764).
    #[expect(clippy::too_many_arguments)]
    pub fn evaluate_transition(
        &self,
        node: &str,
        config: &NeutralConfig,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        flow: Flow,
        sessions: Option<&mut FirewallSessionTable>,
        resolutions: Option<&RuntimeResolutions>,
        l7: Option<&L7FlowContext>,
    ) -> Option<ZonePolicyDecision> {
        let ingress = ingress_iface?;
        let src_zone = self.interface_zone(ingress)?;
        let dst_zone = self.interface_zone(egress_iface)?;
        Some(finalize_zone_decision(
            node,
            config,
            src_zone,
            dst_zone,
            flow,
            sessions,
            l7,
            self.default_action(src_zone, dst_zone),
            || {
                self.applicable_rule_indices(src_zone, dst_zone)
                    .into_iter()
                    .filter_map(|idx| config.zone_policies().get(idx).map(std::sync::Arc::as_ref))
                    .find(|rule| {
                        zone_rule_matches_flow_with_context(rule, flow, config, resolutions)
                    })
            },
        ))
    }
}

fn merge_sorted_dedup(a: &[usize], b: &[usize]) -> Vec<usize> {
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

fn intersect_sorted(a: &[usize], b: &[usize]) -> Vec<usize> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

/// Evaluates security-zone policies for a packet on `node` entering `ingress_iface`
/// and exiting `egress_iface`.
///
/// Returns `None` if the device has no security zones/policies or either interface
/// does not belong to a security zone.
pub fn evaluate_zone_transition(
    node: &str,
    config: &NeutralConfig,
    ingress_iface: Option<&str>,
    egress_iface: &str,
    flow: Flow,
    sessions: Option<&mut FirewallSessionTable>,
) -> Option<ZonePolicyDecision> {
    evaluate_zone_transition_with_context(
        node,
        config,
        ingress_iface,
        egress_iface,
        flow,
        sessions,
        None,
        None,
    )
}

/// Evaluates security-zone policies for a packet on `node` with optional offline
/// FQDN/ISDB [`RuntimeResolutions`] and L7 [`L7FlowContext`] webfilter evaluation.
#[expect(clippy::too_many_arguments)]
pub fn evaluate_zone_transition_with_context(
    node: &str,
    config: &NeutralConfig,
    ingress_iface: Option<&str>,
    egress_iface: &str,
    flow: Flow,
    sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
) -> Option<ZonePolicyDecision> {
    if config.security_zones().is_none_or(BTreeMap::is_empty) && config.zone_policies().is_empty() {
        return None;
    }
    let ingress = ingress_iface?;
    let src_zone = interface_security_zone(config, ingress)?;
    let dst_zone = interface_security_zone(config, egress_iface)?;
    Some(evaluate_zone_pair_with_context(
        node,
        config,
        &src_zone.name,
        &dst_zone.name,
        flow,
        sessions,
        resolutions,
        l7,
    ))
}

#[expect(clippy::too_many_arguments)]
fn finalize_zone_decision<'a>(
    node: &str,
    config: &'a NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    sessions: Option<&mut FirewallSessionTable>,
    l7: Option<&L7FlowContext>,
    default_action: AclAction,
    find_rule: impl FnOnce() -> Option<&'a ZonePolicyRule>,
) -> ZonePolicyDecision {
    if config.firewall_sessions().enabled
        && config.firewall_sessions().match_return_flows
        && let Some(table) = sessions.as_deref()
        && let Some(hit) = table.find_return_session(node, flow, src_zone, dst_zone)
    {
        return ZonePolicyDecision {
            src_zone: src_zone.to_string(),
            dst_zone: dst_zone.to_string(),
            action: AclAction::Permit,
            rule_name: Some(hit.rule_name.clone()),
            matched_session: true,
            stateful: true,
        };
    }
    if let Some(rule) = find_rule() {
        let mut effective_action = rule.action;
        if effective_action == AclAction::Permit
            && let (Some(profile_name), Some(l7_ctx)) = (rule.webfilter_profile(), l7)
            && let Some(profile) = config
                .security
                .as_deref()
                .and_then(|s| s.webfilter_profiles.get(profile_name))
            && matches!(
                profile.evaluate_l7(l7_ctx.effective_host(), l7_ctx.http_url.as_deref()),
                Some(WebfilterUrlAction::Block)
            )
        {
            effective_action = AclAction::Deny;
        }
        if effective_action == AclAction::Permit
            && rule.stateful
            && config.firewall_sessions().enabled
            && let Some(table) = sessions
        {
            table.insert_forward_session(node, flow, src_zone, dst_zone, &rule.name);
        }
        return ZonePolicyDecision {
            src_zone: src_zone.to_string(),
            dst_zone: dst_zone.to_string(),
            action: effective_action,
            rule_name: Some(rule.name.to_string()),
            matched_session: false,
            stateful: rule.stateful,
        };
    }
    ZonePolicyDecision {
        src_zone: src_zone.to_string(),
        dst_zone: dst_zone.to_string(),
        action: default_action,
        rule_name: None,
        matched_session: false,
        stateful: false,
    }
}

fn zone_pair_default_action(config: &NeutralConfig, src_zone: &str, dst_zone: &str) -> AclAction {
    if src_zone == dst_zone {
        config
            .security_zones()
            .and_then(|m| m.get(src_zone))
            .map_or(AclAction::Permit, |z| z.intra_zone_action)
    } else {
        AclAction::Deny
    }
}

#[expect(clippy::too_many_arguments)]
fn eval_zone_rules_with_l7_mode(
    node: &str,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    mut sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
    mode: L7AssumptionMode,
) -> (ZonePolicyDecision, Option<TraceHopStep>) {
    for rule in config.zone_policies() {
        if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        let preds = extract_unverified_l7_predicates(config, rule, resolutions, l7);
        if preds.is_empty() {
            if zone_rule_matches_flow_with_meta(rule, flow, meta, config, resolutions) {
                let mut effective_action = rule.action;
                if effective_action == AclAction::Permit
                    && let (Some(profile_name), Some(l7_ctx)) = (rule.webfilter_profile(), l7)
                    && let Some(profile) = config
                        .security
                        .as_deref()
                        .and_then(|s| s.webfilter_profiles.get(profile_name))
                    && matches!(
                        profile.evaluate_l7(l7_ctx.effective_host(), l7_ctx.http_url.as_deref()),
                        Some(WebfilterUrlAction::Block)
                    )
                {
                    effective_action = AclAction::Deny;
                }
                if effective_action == AclAction::Permit
                    && rule.stateful
                    && config.firewall_sessions().enabled
                    && let Some(table) = sessions.as_deref_mut()
                {
                    table.insert_forward_session(node, flow, src_zone, dst_zone, &rule.name);
                }
                return (
                    ZonePolicyDecision {
                        src_zone: src_zone.to_string(),
                        dst_zone: dst_zone.to_string(),
                        action: effective_action,
                        rule_name: Some(rule.name.to_string()),
                        matched_session: false,
                        stateful: rule.stateful,
                    },
                    None,
                );
            }
            continue;
        }

        if !zone_rule_static_l3_l4_matches(rule, flow, config, resolutions) {
            continue;
        }
        let assumed_permit = mode == L7AssumptionMode::Optimistic;
        let cond_step = TraceHopStep::ConditionalL7Match {
            rule_name: rule.name.to_string(),
            predicates: preds,
            assumed_permit,
        };
        match (rule.action, mode) {
            (AclAction::Permit, L7AssumptionMode::Optimistic) => {
                if rule.stateful
                    && config.firewall_sessions().enabled
                    && let Some(table) = sessions
                {
                    table.insert_forward_session(node, flow, src_zone, dst_zone, &rule.name);
                }
                return (
                    ZonePolicyDecision {
                        src_zone: src_zone.to_string(),
                        dst_zone: dst_zone.to_string(),
                        action: AclAction::Permit,
                        rule_name: Some(rule.name.to_string()),
                        matched_session: false,
                        stateful: rule.stateful,
                    },
                    Some(cond_step),
                );
            }
            (AclAction::Permit | AclAction::Deny, L7AssumptionMode::Conservative) => {
                return (
                    ZonePolicyDecision {
                        src_zone: src_zone.to_string(),
                        dst_zone: dst_zone.to_string(),
                        action: AclAction::Deny,
                        rule_name: Some(rule.name.to_string()),
                        matched_session: false,
                        stateful: rule.stateful,
                    },
                    Some(cond_step),
                );
            }
            (AclAction::Deny, L7AssumptionMode::Optimistic) => {}
        }
    }

    (
        ZonePolicyDecision {
            src_zone: src_zone.to_string(),
            dst_zone: dst_zone.to_string(),
            action: zone_pair_default_action(config, src_zone, dst_zone),
            rule_name: None,
            matched_session: false,
            stateful: false,
        },
        None,
    )
}

/// Evaluates security-zone policies directly between named zones `(src_zone, dst_zone)`
/// on `node` with HA-cluster session sharing and [`L7AssumptionMode`] conditional tagging.
#[expect(clippy::too_many_arguments)]
pub fn evaluate_zone_pair_full(
    snapshot: Option<&hier_config_topology::NetworkSnapshot>,
    node: &str,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
    l7_mode: Option<L7AssumptionMode>,
) -> (ZonePolicyDecision, Option<TraceHopStep>) {
    evaluate_zone_pair_full_with_meta(
        snapshot,
        node,
        config,
        src_zone,
        dst_zone,
        flow,
        crate::trace_types::PacketMeta::default(),
        sessions,
        resolutions,
        l7,
        l7_mode,
    )
}

/// Evaluates security-zone policies directly between named zones `(src_zone, dst_zone)`
/// on `node` with [`crate::trace_types::PacketMeta`], HA-cluster session sharing, and
/// [`L7AssumptionMode`] conditional tagging.
#[expect(clippy::too_many_arguments)]
pub fn evaluate_zone_pair_full_with_meta(
    snapshot: Option<&hier_config_topology::NetworkSnapshot>,
    node: &str,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
    l7_mode: Option<L7AssumptionMode>,
) -> (ZonePolicyDecision, Option<TraceHopStep>) {
    if config.firewall_sessions().enabled
        && config.firewall_sessions().match_return_flows
        && let Some(table) = sessions.as_deref()
    {
        let find_hit = |candidate: Flow| match snapshot {
            Some(snap) => table.find_return_session_ha(snap, node, candidate, src_zone, dst_zone),
            None => table.find_return_session(node, candidate, src_zone, dst_zone),
        };
        let hit = find_hit(flow).or_else(|| {
            meta.pre_dnat_flow
                .filter(|&pre| pre != flow)
                .and_then(find_hit)
        });
        if let Some(hit) = hit {
            return (
                ZonePolicyDecision {
                    src_zone: src_zone.to_string(),
                    dst_zone: dst_zone.to_string(),
                    action: AclAction::Permit,
                    rule_name: Some(hit.rule_name.clone()),
                    matched_session: true,
                    stateful: true,
                },
                None,
            );
        }
    }

    if let Some(mode) = l7_mode {
        eval_zone_rules_with_l7_mode(
            node,
            config,
            src_zone,
            dst_zone,
            flow,
            meta,
            sessions,
            resolutions,
            l7,
            mode,
        )
    } else {
        (
            finalize_zone_decision(
                node,
                config,
                src_zone,
                dst_zone,
                flow,
                sessions,
                l7,
                zone_pair_default_action(config, src_zone, dst_zone),
                || {
                    find_first_matching_zone_rule_with_meta(
                        config,
                        src_zone,
                        dst_zone,
                        flow,
                        meta,
                        resolutions,
                    )
                },
            ),
            None,
        )
    }
}

/// Evaluates security-zone policies between `(src_zone, dst_zone)` using a prebuilt
/// [`ZonePolicyIndex`] in `O(|applicable|)` time instead of scanning all device rules.
#[expect(clippy::too_many_arguments)]
pub fn evaluate_zone_pair_full_with_index(
    snapshot: Option<&hier_config_topology::NetworkSnapshot>,
    node: &str,
    config: &NeutralConfig,
    index: &ZonePolicyIndex,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
    l7_mode: Option<L7AssumptionMode>,
) -> (ZonePolicyDecision, Option<TraceHopStep>) {
    if config.firewall_sessions().enabled
        && config.firewall_sessions().match_return_flows
        && let Some(table) = sessions.as_deref()
    {
        let find_hit = |candidate: Flow| match snapshot {
            Some(snap) => table.find_return_session_ha(snap, node, candidate, src_zone, dst_zone),
            None => table.find_return_session(node, candidate, src_zone, dst_zone),
        };
        let hit = find_hit(flow).or_else(|| {
            meta.pre_dnat_flow
                .filter(|&pre| pre != flow)
                .and_then(find_hit)
        });
        if let Some(hit) = hit {
            return (
                ZonePolicyDecision {
                    src_zone: src_zone.to_string(),
                    dst_zone: dst_zone.to_string(),
                    action: AclAction::Permit,
                    rule_name: Some(hit.rule_name.clone()),
                    matched_session: true,
                    stateful: true,
                },
                None,
            );
        }
    }

    let applicable = index.applicable_rule_indices(src_zone, dst_zone);
    let default_action = index.default_action(src_zone, dst_zone);
    if let Some(mode) = l7_mode {
        eval_zone_rules_with_l7_mode_indexed(
            node,
            config,
            &applicable,
            default_action,
            src_zone,
            dst_zone,
            flow,
            meta,
            sessions,
            resolutions,
            l7,
            mode,
        )
    } else {
        (
            finalize_zone_decision(
                node,
                config,
                src_zone,
                dst_zone,
                flow,
                sessions,
                l7,
                default_action,
                || {
                    find_first_matching_zone_rule_indexed(
                        config,
                        &applicable,
                        flow,
                        meta,
                        resolutions,
                    )
                },
            ),
            None,
        )
    }
}

#[expect(clippy::too_many_arguments)]
fn eval_zone_rules_with_l7_mode_indexed(
    node: &str,
    config: &NeutralConfig,
    applicable: &[usize],
    default_action: AclAction,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    mut sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
    mode: L7AssumptionMode,
) -> (ZonePolicyDecision, Option<TraceHopStep>) {
    let policies = config.zone_policies();
    for &idx in applicable {
        let Some(rule) = policies.get(idx).map(std::sync::Arc::as_ref) else {
            continue;
        };
        let preds = extract_unverified_l7_predicates(config, rule, resolutions, l7);
        if preds.is_empty() {
            if zone_rule_matches_flow_with_meta(rule, flow, meta, config, resolutions) {
                let mut effective_action = rule.action;
                if effective_action == AclAction::Permit
                    && let (Some(profile_name), Some(l7_ctx)) = (rule.webfilter_profile(), l7)
                    && let Some(profile) = config
                        .security
                        .as_deref()
                        .and_then(|s| s.webfilter_profiles.get(profile_name))
                    && matches!(
                        profile.evaluate_l7(l7_ctx.effective_host(), l7_ctx.http_url.as_deref()),
                        Some(WebfilterUrlAction::Block)
                    )
                {
                    effective_action = AclAction::Deny;
                }
                if effective_action == AclAction::Permit
                    && rule.stateful
                    && config.firewall_sessions().enabled
                    && let Some(table) = sessions.as_deref_mut()
                {
                    table.insert_forward_session(node, flow, src_zone, dst_zone, &rule.name);
                }
                return (
                    ZonePolicyDecision {
                        src_zone: src_zone.to_string(),
                        dst_zone: dst_zone.to_string(),
                        action: effective_action,
                        rule_name: Some(rule.name.to_string()),
                        matched_session: false,
                        stateful: rule.stateful,
                    },
                    None,
                );
            }
            continue;
        }

        if !zone_rule_static_l3_l4_matches(rule, flow, config, resolutions) {
            continue;
        }
        let assumed_permit = mode == L7AssumptionMode::Optimistic;
        let cond_step = TraceHopStep::ConditionalL7Match {
            rule_name: rule.name.to_string(),
            predicates: preds,
            assumed_permit,
        };
        match (rule.action, mode) {
            (AclAction::Permit, L7AssumptionMode::Optimistic) => {
                if rule.stateful
                    && config.firewall_sessions().enabled
                    && let Some(table) = sessions
                {
                    table.insert_forward_session(node, flow, src_zone, dst_zone, &rule.name);
                }
                return (
                    ZonePolicyDecision {
                        src_zone: src_zone.to_string(),
                        dst_zone: dst_zone.to_string(),
                        action: AclAction::Permit,
                        rule_name: Some(rule.name.to_string()),
                        matched_session: false,
                        stateful: rule.stateful,
                    },
                    Some(cond_step),
                );
            }
            (AclAction::Permit | AclAction::Deny, L7AssumptionMode::Conservative) => {
                return (
                    ZonePolicyDecision {
                        src_zone: src_zone.to_string(),
                        dst_zone: dst_zone.to_string(),
                        action: AclAction::Deny,
                        rule_name: Some(rule.name.to_string()),
                        matched_session: false,
                        stateful: rule.stateful,
                    },
                    Some(cond_step),
                );
            }
            (AclAction::Deny, L7AssumptionMode::Optimistic) => {}
        }
    }

    (
        ZonePolicyDecision {
            src_zone: src_zone.to_string(),
            dst_zone: dst_zone.to_string(),
            action: default_action,
            rule_name: None,
            matched_session: false,
            stateful: false,
        },
        None,
    )
}

fn find_first_matching_zone_rule_indexed<'a>(
    config: &'a NeutralConfig,
    applicable: &[usize],
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    resolutions: Option<&RuntimeResolutions>,
) -> Option<&'a ZonePolicyRule> {
    let policies = config.zone_policies();
    if let (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) = (flow.src_ip, flow.dst_ip)
        && applicable.len() >= 8
    {
        let src_bits = src_v4.to_bits();
        let dst_bits = dst_v4.to_bits();
        let is_tcp_udp = matches!(flow.ip_protocol, 6 | 17);
        let mut batch: [Option<&'a ZonePolicyRule>; 8] = [None; 8];
        let mut batch_len = 0usize;

        let flush_batch = |buf: &[Option<&'a ZonePolicyRule>; 8], len: usize| {
            buf.iter()
                .take(len)
                .flatten()
                .copied()
                .find(|r| zone_rule_matches_flow_with_meta(r, flow, meta, config, resolutions))
        };

        for &idx in applicable {
            let Some(rule) = policies.get(idx).map(std::sync::Arc::as_ref) else {
                continue;
            };
            if is_simd_ipv4_zone_rule(rule, is_tcp_udp) {
                batch[batch_len] = Some(rule);
                batch_len += 1;
                if batch_len == 8 {
                    let full = batch.map(|r| r.unwrap_or_else(|| unreachable!()));
                    if let Some(hit) = match_zone_batch_simd(&full, src_bits, dst_bits, flow) {
                        return Some(full[hit]);
                    }
                    batch_len = 0;
                }
            } else {
                if let Some(hit) = flush_batch(&batch, batch_len) {
                    return Some(hit);
                }
                batch_len = 0;
                if zone_rule_matches_flow_with_meta(rule, flow, meta, config, resolutions) {
                    return Some(rule);
                }
            }
        }
        return flush_batch(&batch, batch_len);
    }

    applicable
        .iter()
        .filter_map(|&idx| policies.get(idx).map(std::sync::Arc::as_ref))
        .find(|rule| zone_rule_matches_flow_with_meta(rule, flow, meta, config, resolutions))
}

fn zone_rule_static_l3_l4_matches(
    rule: &ZonePolicyRule,
    flow: Flow,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> bool {
    let addr_ok = |prefixes: &[IpPrefix],
                   ogs: &hier_config_ir::SharedStrSet,
                   negate: bool,
                   ip: IpAddr|
     -> bool {
        if prefixes.is_empty() && ogs.is_empty() {
            return !negate;
        }
        let has_unresolved_fqdn = ogs.iter().any(|g| {
            config
                .security
                .as_deref()
                .and_then(|s| s.network_object_groups.get(g))
                .is_some_and(|grp| {
                    !grp.has_prefixes()
                        && !grp.fqdns().is_empty()
                        && grp
                            .fqdns()
                            .iter()
                            .all(|fq| resolutions.and_then(|r| r.resolve_fqdn(fq)).is_none())
                })
        });
        if has_unresolved_fqdn && prefixes.is_empty() {
            return true;
        }
        zone_addr_matches_flow(prefixes, ogs, negate, ip, config, resolutions)
    };
    if !addr_ok(
        rule.src_prefixes(),
        &rule.src_object_groups,
        rule.negate_src_addresses,
        flow.src_ip,
    ) || !addr_ok(
        rule.dst_prefixes(),
        &rule.dst_object_groups,
        rule.negate_dst_addresses,
        flow.dst_ip,
    ) {
        return false;
    }
    if !zone_rule_proto_ports_match(rule, flow) {
        return false;
    }
    // Check any known L4 applications/groups on the rule if all expanded leaves are static L4 services.
    if !rule.applications.is_empty() {
        let empty_groups = hier_config_ir::CatalogMap::new();
        let groups = config
            .security
            .as_deref()
            .map_or(&empty_groups, |s| &s.application_groups);
        let all_static_l4 = rule.applications.iter().all(|a| {
            expand_application_name(a, groups).into_iter().all(|leaf| {
                matches!(leaf.to_ascii_lowercase().as_str(), "any" | "all")
                    || resolve_firewall_application(&leaf).is_some()
                    || config
                        .security
                        .as_deref()
                        .is_some_and(|s| s.service_object_groups.contains_key(&leaf))
            })
        });
        if all_static_l4 {
            return rule.applications.iter().any(|a| {
                application_or_group_matches_inner(
                    a,
                    flow,
                    Some(groups),
                    Some(config),
                    &mut BTreeSet::new(),
                )
            });
        }
    }
    true
}

/// Evaluates security-zone policies directly between named zones `(src_zone, dst_zone)`
/// on `node` (including control-plane `SELF` / `junos-host` transitions on `FibAction::Accept`).
#[expect(clippy::too_many_arguments)]
pub fn evaluate_zone_pair_with_context(
    node: &str,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    sessions: Option<&mut FirewallSessionTable>,
    resolutions: Option<&RuntimeResolutions>,
    l7: Option<&L7FlowContext>,
) -> ZonePolicyDecision {
    finalize_zone_decision(
        node,
        config,
        src_zone,
        dst_zone,
        flow,
        sessions,
        l7,
        zone_pair_default_action(config, src_zone, dst_zone),
        || find_first_matching_zone_rule(config, src_zone, dst_zone, flow, resolutions),
    )
}

/// Resolves the target security zone for locally accepted (`FibAction::Accept`) traffic
/// to `dst_ip` in `vrf` (`LV#34`):
/// 1. The security zone of the enabled interface in `vrf` owning `dst_ip`, if zoned;
/// 2. Otherwise the security zone of `lo0.0` / `lo0` in `vrf`, if zoned;
/// 3. Otherwise an explicit `SELF` / `junos-host` control-plane zone in `config`.
#[must_use]
pub fn resolve_local_accept_zone<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    dst_ip: IpAddr,
) -> Option<&'a str> {
    if config.security_zones().is_none_or(BTreeMap::is_empty) && config.zone_policies().is_empty() {
        return None;
    }
    let owning_iface = config.interfaces.values().find(|iface| {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            return false;
        }
        match dst_ip {
            IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
        }
    });
    if let Some(owner) = owning_iface
        && let Some(zone) = interface_security_zone(config, &owner.name)
    {
        return Some(zone.name.as_str());
    }
    for lo_name in ["lo0.0", "lo0"] {
        if let Some(lo_if) = config.interfaces.get(lo_name)
            && lo_if.is_enabled()
            && lo_if.vrf().unwrap_or(DEFAULT_VRF) == vrf
            && let Some(zone) = interface_security_zone(config, lo_name)
        {
            return Some(zone.name.as_str());
        }
    }
    for zone_name in config.security_zones().into_iter().flat_map(|m| m.keys()) {
        if zone_name.eq_ignore_ascii_case("junos-host") || zone_name.eq_ignore_ascii_case("self") {
            return Some(zone_name.as_str());
        }
    }
    for rule in config.zone_policies() {
        if !rule.enabled {
            continue;
        }
        for dz in &rule.dst_zones {
            if dz.eq_ignore_ascii_case("junos-host") {
                return Some(dz);
            }
        }
    }
    None
}

/// Evaluates whether a single [`ZonePolicyRule`]'s header selectors match `flow`.
pub fn zone_rule_matches_flow(rule: &ZonePolicyRule, flow: Flow) -> bool {
    zone_rule_matches_flow_with_groups(rule, flow, &hier_config_ir::CatalogMap::new())
}

fn is_simd_ipv4_zone_rule(rule: &ZonePolicyRule, flow_is_tcp_or_udp: bool) -> bool {
    !rule.negate_src_addresses
        && !rule.negate_dst_addresses
        && !rule.negate_services
        && rule.match_ipv4_acls().is_empty()
        && rule.match_ipv6_acls().is_empty()
        && rule.applications.is_empty()
        && rule.src_object_groups.is_empty()
        && rule.dst_object_groups.is_empty()
        && rule.internet_services().is_empty()
        && rule.src_prefixes().len() <= 1
        && rule
            .src_prefixes()
            .first()
            .is_none_or(|p| matches!(p, IpPrefix::V4(_)))
        && rule.dst_prefixes().len() <= 1
        && rule
            .dst_prefixes()
            .first()
            .is_none_or(|p| matches!(p, IpPrefix::V4(_)))
        && rule.ip_protocols().len() <= 1
        && rule
            .ip_protocols()
            .first()
            .is_none_or(|p| p.to_number() != Some(0))
        && (rule.dst_ports().is_empty() || (rule.dst_ports().len() == 1 && flow_is_tcp_or_udp))
}

fn match_zone_batch_simd(
    batch: &[&ZonePolicyRule; 8],
    src_ip: u32,
    dst_ip: u32,
    flow: Flow,
) -> Option<usize> {
    let mut src_nets = [0u32; 8];
    let mut src_masks = [0u32; 8];
    let mut dst_nets = [0u32; 8];
    let mut dst_masks = [0u32; 8];
    let mut protos = [0u8; 8];
    let src_port_lo = [0u16; 8];
    let src_port_hi = [u16::MAX; 8];
    let mut dst_port_lo = [0u16; 8];
    let mut dst_port_hi = [u16::MAX; 8];

    for (i, rule) in batch.iter().enumerate() {
        if let Some(IpPrefix::V4(p)) = rule.src_prefixes().first() {
            src_nets[i] = p.network().to_bits();
            src_masks[i] = p.mask_bits();
        }
        if let Some(IpPrefix::V4(p)) = rule.dst_prefixes().first() {
            dst_nets[i] = p.network().to_bits();
            dst_masks[i] = p.mask_bits();
        }
        if let Some(proto) = rule.ip_protocols().first() {
            protos[i] = proto.to_number().unwrap_or(0);
        }
        if let Some(r) = rule.dst_ports().first() {
            dst_port_lo[i] = r.start();
            dst_port_hi[i] = r.end();
        }
    }

    hier_config_simd::first_matching_ipv4_rule_simd(
        &src_nets,
        &src_masks,
        &dst_nets,
        &dst_masks,
        &protos,
        &src_port_lo,
        &src_port_hi,
        &dst_port_lo,
        &dst_port_hi,
        src_ip,
        dst_ip,
        flow.ip_protocol,
        flow.src_port,
        flow.dst_port,
    )
}

fn find_first_matching_zone_rule<'a>(
    config: &'a NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    resolutions: Option<&RuntimeResolutions>,
) -> Option<&'a ZonePolicyRule> {
    find_first_matching_zone_rule_with_meta(
        config,
        src_zone,
        dst_zone,
        flow,
        crate::trace_types::PacketMeta::default(),
        resolutions,
    )
}

fn find_first_matching_zone_rule_with_meta<'a>(
    config: &'a NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    resolutions: Option<&RuntimeResolutions>,
) -> Option<&'a ZonePolicyRule> {
    let policies = &config.zone_policies();
    if let (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) = (flow.src_ip, flow.dst_ip)
        && policies.len() >= 8
    {
        let src_bits = src_v4.to_bits();
        let dst_bits = dst_v4.to_bits();
        let is_tcp_udp = matches!(flow.ip_protocol, 6 | 17);
        let mut batch: [Option<&'a ZonePolicyRule>; 8] = [None; 8];
        let mut batch_len = 0usize;

        let flush_batch = |buf: &[Option<&'a ZonePolicyRule>; 8], len: usize| {
            buf.iter()
                .take(len)
                .flatten()
                .copied()
                .find(|r| zone_rule_matches_flow_with_meta(r, flow, meta, config, resolutions))
        };

        for rule_arc in *policies {
            let rule = rule_arc.as_ref();
            if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
                continue;
            }
            if is_simd_ipv4_zone_rule(rule, is_tcp_udp) {
                batch[batch_len] = Some(rule);
                batch_len += 1;
                if batch_len == 8 {
                    let full = batch.map(|r| r.unwrap_or_else(|| unreachable!()));
                    if let Some(hit) = match_zone_batch_simd(&full, src_bits, dst_bits, flow) {
                        return Some(full[hit]);
                    }
                    batch_len = 0;
                }
            } else {
                if let Some(hit) = flush_batch(&batch, batch_len) {
                    return Some(hit);
                }
                batch_len = 0;
                if zone_rule_matches_flow_with_meta(rule, flow, meta, config, resolutions) {
                    return Some(rule);
                }
            }
        }
        return flush_batch(&batch, batch_len);
    }

    policies.iter().map(std::sync::Arc::as_ref).find(|rule| {
        rule.enabled
            && rule.matches_zones(src_zone, dst_zone)
            && zone_rule_matches_flow_with_meta(rule, flow, meta, config, resolutions)
    })
}

fn zone_addr_matches_flow(
    prefixes: &[IpPrefix],
    object_groups: &hier_config_ir::SharedStrSet,
    negate: bool,
    ip: IpAddr,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> bool {
    if prefixes.is_empty() && object_groups.is_empty() {
        return !negate;
    }
    let matched = prefixes.iter().any(|pfx| ip_prefix_contains(*pfx, ip))
        || object_groups.iter().any(|group| {
            resolve_network_object_group_with_resolutions(config, group, resolutions)
                .into_iter()
                .any(|pfx| ip_prefix_contains(pfx, ip))
        });
    negate != matched
}

/// Evaluates whether a single [`ZonePolicyRule`]'s header selectors match `flow`,
/// resolving object-groups (including FQDN resolutions), ISDB services, and
/// application groups from `config` and `resolutions`.
#[must_use]
pub fn zone_rule_matches_flow_with_context(
    rule: &ZonePolicyRule,
    flow: Flow,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> bool {
    zone_rule_matches_flow_with_meta(
        rule,
        flow,
        crate::trace_types::PacketMeta::default(),
        config,
        resolutions,
    )
}

fn zone_rule_matches_flow_with_meta(
    rule: &ZonePolicyRule,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> bool {
    if !zone_addr_matches_flow(
        rule.src_prefixes(),
        &rule.src_object_groups,
        rule.negate_src_addresses,
        flow.src_ip,
        config,
        resolutions,
    ) || !zone_addr_matches_flow(
        rule.dst_prefixes(),
        &rule.dst_object_groups,
        rule.negate_dst_addresses,
        flow.dst_ip,
        config,
        resolutions,
    ) {
        return false;
    }

    if !rule.internet_services().is_empty() {
        let isdb_match = resolutions.is_some_and(|res| {
            rule.internet_services().iter().any(|svc| {
                res.resolve_isdb(svc)
                    .is_some_and(|eps| eps.iter().any(|ep| isdb_endpoint_matches_flow(ep, flow)))
            })
        });
        if !isdb_match {
            return false;
        }
    }

    let has_acls = !rule.match_ipv4_acls().is_empty() || !rule.match_ipv6_acls().is_empty();
    let has_svc = !rule.ip_protocols().is_empty()
        || !rule.dst_ports().is_empty()
        || !rule.applications.is_empty();

    let groups = config.security.as_deref().map(|s| &s.application_groups);
    let app_matches = |app: &str| {
        let mut visited = BTreeSet::new();
        application_or_group_matches_inner(app, flow, groups, Some(config), &mut visited)
    };
    let app_ok = if rule.applications.is_empty() {
        true
    } else if rule.match_all_selectors {
        rule.applications.iter().all(app_matches)
    } else {
        rule.applications.iter().any(app_matches)
    };
    let svc_ok = zone_rule_proto_ports_match(rule, flow) && app_ok;

    let service_matched = if has_acls {
        let acls_ok = zone_rule_acls_match_flow(rule, flow, meta, config, resolutions);
        if rule.match_all_selectors {
            acls_ok && svc_ok
        } else if has_svc {
            acls_ok || svc_ok
        } else {
            acls_ok
        }
    } else {
        svc_ok
    };
    if rule.negate_services {
        !service_matched
    } else {
        service_matched
    }
}

fn zone_rule_acls_match_flow(
    rule: &ZonePolicyRule,
    flow: Flow,
    meta: crate::trace_types::PacketMeta,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> bool {
    let eval = |acl_name: &String| {
        if flow.dst_ip.is_ipv6() {
            config
                .ipv6_acls()
                .and_then(|m| m.get(acl_name))
                .is_some_and(|acl6| {
                    crate::acl::test_ipv6_filter_full_with_resolutions(
                        Some(config),
                        resolutions,
                        acl6,
                        flow,
                        meta,
                        None,
                        None,
                    )
                    .action
                        == AclAction::Permit
                })
        } else {
            config
                .ipv4_acls()
                .and_then(|m| m.get(acl_name))
                .is_some_and(|acl| {
                    crate::acl::test_filter_full_with_resolutions(
                        Some(config),
                        resolutions,
                        acl,
                        flow,
                        meta,
                        None,
                        None,
                    )
                    .action
                        == AclAction::Permit
                })
        }
    };
    let (active, other) = if flow.dst_ip.is_ipv6() {
        (rule.match_ipv6_acls(), rule.match_ipv4_acls())
    } else {
        (rule.match_ipv4_acls(), rule.match_ipv6_acls())
    };
    if rule.match_all_selectors {
        other.is_empty() && active.iter().all(eval)
    } else {
        active.iter().any(eval)
    }
}

fn zone_rule_proto_ports_match(rule: &ZonePolicyRule, flow: Flow) -> bool {
    let proto_ok = rule.ip_protocols().is_empty()
        || rule
            .ip_protocols()
            .iter()
            .any(|proto| protocol_matches(*proto, flow.ip_protocol));
    let port_ok = rule.dst_ports().is_empty()
        || (matches!(flow.ip_protocol, 6 | 17)
            && rule.dst_ports().iter().any(|r| r.contains(flow.dst_port)));
    proto_ok && port_ok
}

const fn isdb_endpoint_matches_flow(ep: &IsdbServiceEndpoint, flow: Flow) -> bool {
    if !ip_prefix_contains(ep.prefix, flow.dst_ip) {
        return false;
    }
    if !protocol_matches(ep.protocol, flow.ip_protocol) {
        return false;
    }
    if let Some(port_range) = ep.dst_port {
        if !matches!(flow.ip_protocol, 6 | 17) {
            return false;
        }
        return port_range.contains(flow.dst_port);
    }
    true
}

/// Evaluates whether a single [`ZonePolicyRule`]'s header selectors match `flow`,
/// recursively expanding any referenced [`ApplicationGroup`]s with cycle protection.
pub fn zone_rule_matches_flow_with_groups(
    rule: &ZonePolicyRule,
    flow: Flow,
    application_groups: &hier_config_ir::CatalogMap<ApplicationGroup>,
) -> bool {
    for (prefixes, ogs, negate, ip) in [
        (
            rule.src_prefixes(),
            &rule.src_object_groups,
            rule.negate_src_addresses,
            flow.src_ip,
        ),
        (
            rule.dst_prefixes(),
            &rule.dst_object_groups,
            rule.negate_dst_addresses,
            flow.dst_ip,
        ),
    ] {
        if !prefixes.is_empty() {
            if negate == prefixes.iter().any(|pfx| ip_prefix_contains(*pfx, ip)) {
                return false;
            }
        } else if ogs.is_empty() && negate {
            return false;
        }
    }

    let app_ok = rule.applications.is_empty()
        || rule.applications.iter().any(|app| {
            let mut visited = BTreeSet::new();
            application_or_group_matches_inner(
                app,
                flow,
                Some(application_groups),
                None,
                &mut visited,
            )
        });
    let service_matched = zone_rule_proto_ports_match(rule, flow) && app_ok;
    if rule.negate_services {
        !service_matched
    } else {
        service_matched
    }
}

/// Recursively expands `name` against `application_groups` into leaf application
/// identifiers, guarding against reference cycles.
#[must_use]
pub fn expand_application_name(
    name: &str,
    application_groups: &hier_config_ir::CatalogMap<ApplicationGroup>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut leaves = Vec::new();
    collect_expanded_applications(name, application_groups, &mut visited, &mut leaves);
    leaves
}

fn collect_expanded_applications<'a>(
    name: &'a str,
    application_groups: &'a hier_config_ir::CatalogMap<ApplicationGroup>,
    visited: &mut BTreeSet<&'a str>,
    leaves: &mut Vec<String>,
) {
    if let Some(group) = application_groups.get(name) {
        if !visited.insert(group.name.as_str()) {
            return;
        }
        for member in &group.members {
            collect_expanded_applications(member, application_groups, visited, leaves);
        }
    } else {
        leaves.push(name.to_string());
    }
}

fn application_or_group_matches_inner<'a>(
    app: &'a str,
    flow: Flow,
    application_groups: Option<&'a hier_config_ir::CatalogMap<ApplicationGroup>>,
    config: Option<&'a NeutralConfig>,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if let Some(group) = application_groups.and_then(|g| g.get(app)) {
        if !visited.insert(group.name.as_str()) {
            return false;
        }
        return group.members.iter().any(|m| {
            application_or_group_matches_inner(m, flow, application_groups, config, visited)
        });
    }
    if application_matches_flow(app, flow) {
        return true;
    }
    if let Some(cfg) = config
        && cfg
            .security
            .as_deref()
            .is_some_and(|s| s.service_object_groups.contains_key(app))
    {
        return resolve_service_object_group(cfg, app)
            .into_iter()
            .any(|entry| service_object_entry_matches_flow(&entry, flow));
    }
    false
}

fn service_object_entry_matches_flow(entry: &ServiceObjectEntry, flow: Flow) -> bool {
    if (!entry.src_ports.is_empty() || !entry.dst_ports.is_empty())
        && !matches!(flow.ip_protocol, 6 | 17)
    {
        return false;
    }
    crate::acl::common_l4_matches(
        entry.protocol,
        &entry.src_ports,
        &entry.dst_ports,
        None,
        entry.icmp_type,
        entry.icmp_code,
        flow,
    )
}

pub const fn ip_prefix_contains(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(v4_pfx), IpAddr::V4(v4_ip)) => v4_pfx.contains(v4_ip),
        (IpPrefix::V6(v6_pfx), IpAddr::V6(v6_ip)) => v6_pfx.contains(v6_ip),
        _ => false,
    }
}

const fn protocol_matches(proto: IpProtocol, flow_proto: u8) -> bool {
    match proto.to_number() {
        None => true,
        Some(n) => flow_proto == n,
    }
}

fn application_matches_flow(app: &str, flow: Flow) -> bool {
    if app.trim().eq_ignore_ascii_case("dns") {
        return matches!(flow.ip_protocol, 6 | 17) && flow.dst_port == 53;
    }
    let Some((proto, port)) = resolve_firewall_application(app) else {
        return false;
    };
    if !protocol_matches(proto, flow.ip_protocol) {
        return false;
    }
    if let Some(port_range) = port {
        if !matches!(flow.ip_protocol, 6 | 17) {
            return false;
        }
        return port_range.contains(flow.dst_port);
    }
    true
}

/// Compiles all [`ZonePolicyRule`] entries applicable to `(src_zone, dst_zone)`
/// on `config` into permit/deny header-space BDDs.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_zone_policy_to_bdds(
    arena: &mut BddArena,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
) -> Result<CompiledZonePolicy, BddLimitError> {
    compile_zone_policy_to_bdds_with_resolutions(arena, config, src_zone, dst_zone, None)
}

fn compile_zone_rules_bdd<'a>(
    arena: &mut BddArena,
    config: &NeutralConfig,
    rules: impl IntoIterator<Item = &'a ZonePolicyRule>,
    default_action: AclAction,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledZonePolicy, BddLimitError> {
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;
    let mut stateful_permit_bdd = BddId::FALSE;
    let sessions_enabled = config.firewall_sessions().enabled;

    for rule in rules {
        let rule_bdd = encode_zone_rule_bdd(arena, rule, config, resolutions)?;
        let effective = arena.diff(rule_bdd, matched)?;
        match rule.action {
            AclAction::Permit => {
                permit_bdd = arena.or(permit_bdd, effective)?;
                if sessions_enabled && rule.stateful {
                    stateful_permit_bdd = arena.or(stateful_permit_bdd, effective)?;
                }
            }
            AclAction::Deny => deny_bdd = arena.or(deny_bdd, effective)?,
        }
        matched = arena.or(matched, rule_bdd)?;
    }

    let remaining = arena.diff(BddId::TRUE, matched)?;
    match default_action {
        AclAction::Permit => permit_bdd = arena.or(permit_bdd, remaining)?,
        AclAction::Deny => deny_bdd = arena.or(deny_bdd, remaining)?,
    }

    Ok(CompiledZonePolicy {
        permit_bdd,
        deny_bdd,
        stateful_permit_bdd,
    })
}

/// Like [`compile_zone_policy_to_bdds`], additionally hydrating FQDN and ISDB
/// selectors from `resolutions`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn compile_zone_policy_to_bdds_with_resolutions(
    arena: &mut BddArena,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<CompiledZonePolicy, BddLimitError> {
    compile_zone_rules_bdd(
        arena,
        config,
        config
            .zone_policies()
            .iter()
            .map(std::sync::Arc::as_ref)
            .filter(|rule| rule.enabled && rule.matches_zones(src_zone, dst_zone)),
        zone_pair_default_action(config, src_zone, dst_zone),
        resolutions,
    )
}

/// Identifies shadowed or independently unmatchable [`ZonePolicyRule`] entries
/// applicable to `(src_zone, dst_zone)` on `config`.
///
/// Uses the same header-space BDD encoding as [`compile_zone_policy_to_bdds`].
/// Disabled rules (`!rule.enabled`) are skipped. Returned [`ShadowedLine`]
/// `line_index` and `blocking_lines` values are zero-based indices into
/// `config.zone_policies()`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn zone_policy_line_reachability(
    arena: &mut BddArena,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    zone_policy_line_reachability_with_resolutions(arena, config, src_zone, dst_zone, None)
}

/// Like [`zone_policy_line_reachability`], additionally hydrating FQDN and ISDB
/// selectors from `resolutions`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn zone_policy_line_reachability_with_resolutions(
    arena: &mut BddArena,
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<Vec<ShadowedLine>, BddLimitError> {
    let mut covered = BddId::FALSE;
    let mut prior_effective_bdds: Vec<(usize, BddId)> = Vec::new();
    let mut shadowed = Vec::new();

    for (idx, rule) in config.zone_policies().iter().enumerate() {
        if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        let rule_bdd = encode_zone_rule_bdd(arena, rule, config, resolutions)?;
        if !arena.is_sat(rule_bdd) {
            shadowed.push(ShadowedLine {
                line_index: idx,
                line_name: Some(rule.name.to_string()),
                blocking_lines: Vec::new(),
                independently_unmatchable: true,
            });
            continue;
        }
        let uncovered = arena.diff(rule_bdd, covered)?;
        if arena.is_sat(uncovered) {
            prior_effective_bdds.push((idx, uncovered));
            covered = arena.or(covered, rule_bdd)?;
        } else {
            let mut blocking_lines = Vec::new();
            for &(prev_idx, prev_eff) in &prior_effective_bdds {
                let overlap = arena.and(prev_eff, rule_bdd)?;
                if arena.is_sat(overlap) {
                    blocking_lines.push(prev_idx);
                }
            }
            shadowed.push(ShadowedLine {
                line_index: idx,
                line_name: Some(rule.name.to_string()),
                blocking_lines,
                independently_unmatchable: false,
            });
        }
    }

    Ok(shadowed)
}

fn encode_zone_addr_bdd(
    arena: &mut BddArena,
    prefixes: &[IpPrefix],
    object_groups: &hier_config_ir::SharedStrSet,
    negate: bool,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
    is_src: bool,
) -> Result<BddId, BddLimitError> {
    if prefixes.is_empty() && object_groups.is_empty() {
        return Ok(if negate { BddId::FALSE } else { BddId::TRUE });
    }
    let mut disj = BddId::FALSE;
    for &pfx in prefixes {
        let bdd = encode_ir_prefix(arena, pfx, is_src)?;
        disj = arena.or(disj, bdd)?;
    }
    for group in object_groups {
        for ip_pfx in resolve_network_object_group_with_resolutions(config, group, resolutions) {
            let bdd = encode_ir_prefix(arena, ip_pfx, is_src)?;
            disj = arena.or(disj, bdd)?;
        }
    }
    if negate {
        arena.diff(BddId::TRUE, disj)
    } else {
        Ok(disj)
    }
}

fn encode_zone_rule_bdd(
    arena: &mut BddArena,
    rule: &ZonePolicyRule,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for (prefixes, ogs, negate, is_src) in [
        (
            rule.src_prefixes(),
            &rule.src_object_groups,
            rule.negate_src_addresses,
            true,
        ),
        (
            rule.dst_prefixes(),
            &rule.dst_object_groups,
            rule.negate_dst_addresses,
            false,
        ),
    ] {
        let addr_bdd =
            encode_zone_addr_bdd(arena, prefixes, ogs, negate, config, resolutions, is_src)?;
        if addr_bdd.is_false() {
            return Ok(BddId::FALSE);
        }
        acc = arena.and(acc, addr_bdd)?;
    }

    if !rule.internet_services().is_empty() {
        let disj = encode_zone_isdb_services(arena, rule.internet_services(), resolutions)?;
        acc = arena.and(acc, disj)?;
    }

    let has_acls = !rule.match_ipv4_acls().is_empty() || !rule.match_ipv6_acls().is_empty();
    let has_svc = !rule.ip_protocols().is_empty()
        || !rule.dst_ports().is_empty()
        || !rule.applications.is_empty();

    let service_bdd = encode_zone_rule_service_bdd(arena, rule, config)?;

    let mut combined_bdd = if has_acls {
        let acl_bdd = encode_zone_rule_acls_bdd(arena, rule, config)?;
        if rule.match_all_selectors {
            arena.and(acl_bdd, service_bdd)?
        } else if has_svc {
            arena.or(acl_bdd, service_bdd)?
        } else {
            acl_bdd
        }
    } else {
        service_bdd
    };

    if rule.negate_services {
        combined_bdd = arena.diff(BddId::TRUE, combined_bdd)?;
    }
    acc = arena.and(acc, combined_bdd)?;

    Ok(acc)
}

fn encode_zone_rule_service_bdd(
    arena: &mut BddArena,
    rule: &ZonePolicyRule,
    config: &NeutralConfig,
) -> Result<BddId, BddLimitError> {
    let mut service_bdd = BddId::TRUE;
    if !rule.ip_protocols().is_empty() {
        let mut disj = BddId::FALSE;
        for &proto in rule.ip_protocols() {
            let bdd = encode_ip_protocol(arena, proto)?;
            disj = arena.or(disj, bdd)?;
        }
        service_bdd = arena.and(service_bdd, disj)?;
    }

    if !rule.dst_ports().is_empty() {
        let l4 = encode_tcp_or_udp(arena)?;
        service_bdd = arena.and(service_bdd, l4)?;
        let mut disj = BddId::FALSE;
        for &range in rule.dst_ports() {
            let bdd = encode_dst_ir_port_range(arena, range)?;
            disj = arena.or(disj, bdd)?;
        }
        service_bdd = arena.and(service_bdd, disj)?;
    }

    if !rule.applications.is_empty() {
        let empty_apps = hier_config_ir::CatalogMap::new();
        let app_groups = config
            .security
            .as_deref()
            .map_or(&empty_apps, |s| &s.application_groups);
        let mut app_bdd = if rule.match_all_selectors {
            BddId::TRUE
        } else {
            BddId::FALSE
        };
        for app in &rule.applications {
            let mut group_disj = BddId::FALSE;
            for leaf in expand_application_name(app, app_groups) {
                let leaf_bdd = encode_zone_application_leaf(arena, &leaf, config)?;
                group_disj = arena.or(group_disj, leaf_bdd)?;
            }
            app_bdd = if rule.match_all_selectors {
                arena.and(app_bdd, group_disj)?
            } else {
                arena.or(app_bdd, group_disj)?
            };
        }
        service_bdd = arena.and(service_bdd, app_bdd)?;
    }
    Ok(service_bdd)
}

fn encode_zone_rule_acls_bdd(
    arena: &mut BddArena,
    rule: &ZonePolicyRule,
    config: &NeutralConfig,
) -> Result<BddId, BddLimitError> {
    let all = rule.match_all_selectors;
    if all && !rule.match_ipv4_acls().is_empty() && !rule.match_ipv6_acls().is_empty() {
        return Ok(BddId::FALSE);
    }
    let mut acc = if all { BddId::TRUE } else { BddId::FALSE };
    for (acls, is_v6) in [
        (rule.match_ipv4_acls(), false),
        (rule.match_ipv6_acls(), true),
    ] {
        for acl_name in acls {
            let Some(bdd) =
                crate::nat_pbr::compile_named_acl_permit_bdd(arena, config, acl_name, is_v6)?
            else {
                if all {
                    return Ok(BddId::FALSE);
                }
                continue;
            };
            acc = if all {
                arena.and(acc, bdd)?
            } else {
                arena.or(acc, bdd)?
            };
        }
    }
    Ok(acc)
}

fn encode_zone_isdb_services(
    arena: &mut BddArena,
    services: &hier_config_ir::SharedStrSet,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<BddId, BddLimitError> {
    let Some(res) = resolutions else {
        return Ok(BddId::FALSE);
    };
    let mut disj = BddId::FALSE;
    for svc in services {
        let Some(endpoints) = res.resolve_isdb(svc) else {
            continue;
        };
        for ep in endpoints {
            let mut ep_bdd = encode_ir_prefix(arena, ep.prefix, false)?;
            let proto_bdd = encode_ip_protocol(arena, ep.protocol)?;
            ep_bdd = arena.and(ep_bdd, proto_bdd)?;
            if let Some(port_range) = ep.dst_port {
                let l4 = encode_tcp_or_udp(arena)?;
                let port_bdd = encode_dst_ir_port_range(arena, port_range)?;
                ep_bdd = arena.and(ep_bdd, l4)?;
                ep_bdd = arena.and(ep_bdd, port_bdd)?;
            }
            disj = arena.or(disj, ep_bdd)?;
        }
    }
    Ok(disj)
}

fn encode_zone_application_leaf(
    arena: &mut BddArena,
    leaf: &str,
    config: &NeutralConfig,
) -> Result<BddId, BddLimitError> {
    if leaf.trim().eq_ignore_ascii_case("dns") {
        let l4 = encode_tcp_or_udp(arena)?;
        let port_bdd = encode_dst_ir_port_range(arena, IrPortRange::single(53))?;
        return arena.and(l4, port_bdd);
    }
    if let Some((proto, port)) = resolve_firewall_application(leaf) {
        let mut app_bdd = encode_ip_protocol(arena, proto)?;
        if let Some(range) = port {
            let port_bdd = encode_dst_ir_port_range(arena, range)?;
            app_bdd = arena.and(app_bdd, port_bdd)?;
        }
        return Ok(app_bdd);
    }
    if config
        .security
        .as_deref()
        .is_some_and(|s| s.service_object_groups.contains_key(leaf))
    {
        let mut disj = BddId::FALSE;
        for entry in resolve_service_object_group(config, leaf) {
            let entry_bdd = encode_service_object_entry(arena, &entry)?;
            disj = arena.or(disj, entry_bdd)?;
        }
        return Ok(disj);
    }
    Ok(BddId::FALSE)
}

fn encode_tcp_or_udp(arena: &mut BddArena) -> Result<BddId, BddLimitError> {
    let tcp = HeaderSpace::encode_ip_protocol(arena, 6)?;
    let udp = HeaderSpace::encode_ip_protocol(arena, 17)?;
    arena.or(tcp, udp)
}

fn encode_service_object_entry(
    arena: &mut BddArena,
    entry: &ServiceObjectEntry,
) -> Result<BddId, BddLimitError> {
    let acc = if !entry.src_ports.is_empty() || !entry.dst_ports.is_empty() {
        encode_tcp_or_udp(arena)?
    } else {
        BddId::TRUE
    };
    crate::acl::encode_common_l4(
        arena,
        acc,
        entry.protocol,
        &entry.src_ports,
        &entry.dst_ports,
        None,
        entry.icmp_type,
        entry.icmp_code,
    )
}

/// Encodes an IR IP prefix as a source or destination header-space BDD.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD node allocation exceeds `arena.max_nodes()`.
pub fn encode_ir_prefix(
    arena: &mut BddArena,
    prefix: IpPrefix,
    is_src: bool,
) -> Result<BddId, BddLimitError> {
    fn encode_family<F: crate::ip_family::IpFamily>(
        arena: &mut BddArena,
        p: F::IrPrefix,
        is_src: bool,
    ) -> Result<BddId, BddLimitError> {
        let Ok(hs) = F::ir_prefix_to_dp(p) else {
            return Ok(BddId::FALSE);
        };
        if is_src {
            F::encode_src_prefix_bdd(arena, hs)
        } else {
            F::encode_dst_prefix_bdd(arena, hs)
        }
    }
    match prefix {
        IpPrefix::V4(v4) => encode_family::<crate::ip_family::Ipv4>(arena, v4, is_src),
        IpPrefix::V6(v6) => encode_family::<crate::ip_family::Ipv6>(arena, v6, is_src),
    }
}

fn encode_ip_protocol(arena: &mut BddArena, proto: IpProtocol) -> Result<BddId, BddLimitError> {
    match proto.to_number() {
        None => Ok(BddId::TRUE),
        Some(n) => HeaderSpace::encode_ip_protocol(arena, n),
    }
}

fn encode_dst_ir_port_range(
    arena: &mut BddArena,
    range: IrPortRange,
) -> Result<BddId, BddLimitError> {
    let Ok(hs) = HsPortRange::new(range.start(), range.end()) else {
        return Ok(BddId::FALSE);
    };
    HeaderSpace::encode_dst_port_range(arena, hs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn make_flow(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, sport: u16, dport: u16) -> Flow {
        Flow {
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            ip_protocol: proto,
            src_port: sport,
            dst_port: dport,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(if proto == 6 { TcpFlags::SYN } else { 0 }),
        }
    }

    fn tcp_flow(dst_port: u16) -> Flow {
        make_flow(
            Ipv4Addr::new(10, 0, 1, 10),
            Ipv4Addr::new(198, 51, 100, 50),
            6,
            49152,
            dst_port,
        )
    }

    fn udp_flow(dst_port: u16) -> Flow {
        make_flow(
            Ipv4Addr::new(10, 0, 1, 10),
            Ipv4Addr::new(198, 51, 100, 50),
            17,
            53000,
            dst_port,
        )
    }

    fn trust_untrust_cfg(trust_if: &str, untrust_if: &str) -> NeutralConfig {
        let mut cfg = NeutralConfig::new();
        for (name, iface) in [("TRUST", trust_if), ("UNTRUST", untrust_if)] {
            cfg.security_mut().security_zones.insert(
                name.to_string(),
                SecurityZone::new(name).with_interface(iface),
            );
        }
        cfg
    }

    fn push_rule(cfg: &mut NeutralConfig, rule: ZonePolicyRule) {
        cfg.security_mut().zone_policies.push(Arc::new(rule));
    }

    fn tu_rule(name: impl Into<String>, action: AclAction) -> ZonePolicyRule {
        ZonePolicyRule::new(name, action)
            .with_src_zone("TRUST")
            .with_dst_zone("UNTRUST")
    }

    #[test]
    fn application_group_recursive_expansion_flow_matching_and_bdd() {
        let mut cfg = trust_untrust_cfg("ethernet1/1", "ethernet1/2");
        for (name, members) in [
            ("WEB_LEAF", vec!["web-browsing", "ssl"]),
            ("CORP_APPS", vec!["WEB_LEAF", "dns", "tcp/8443"]),
        ] {
            cfg.security_mut().application_groups.insert(
                name.to_string(),
                ApplicationGroup {
                    name: name.to_string(),
                    members: members.into_iter().map(str::to_string).collect(),
                },
            );
        }
        push_rule(
            &mut cfg,
            tu_rule("allow-corp", AclAction::Permit).with_application("CORP_APPS"),
        );

        assert_eq!(
            expand_application_name(
                "CORP_APPS",
                &cfg.security.as_deref().unwrap().application_groups,
            ),
            vec!["web-browsing", "ssl", "dns", "tcp/8443"]
        );

        let eval = |flow: Flow, label: &str| {
            evaluate_zone_transition("fw1", &cfg, Some("ethernet1/1"), "ethernet1/2", flow, None)
                .expect(label)
                .action
        };
        assert_eq!(eval(tcp_flow(443), "https"), AclAction::Permit);
        assert_eq!(eval(tcp_flow(80), "http"), AclAction::Permit);
        assert_eq!(eval(udp_flow(53), "dns udp"), AclAction::Permit);
        assert_eq!(eval(tcp_flow(53), "dns tcp"), AclAction::Permit);
        assert_eq!(eval(tcp_flow(8443), "custom tcp"), AclAction::Permit);
        assert_eq!(eval(tcp_flow(22), "ssh"), AclAction::Deny);

        // BDD compilation also expands ApplicationGroup
        let mut arena = BddArena::new();
        let compiled =
            compile_zone_policy_to_bdds(&mut arena, &cfg, "TRUST", "UNTRUST").expect("bdd");
        assert_ne!(compiled.permit_bdd, BddId::FALSE);
    }

    #[test]
    fn application_group_cycle_guard_terminates_cleanly() {
        let mut groups = hier_config_ir::CatalogMap::new();
        for (name, members) in [("GRP_A", vec!["GRP_B"]), ("GRP_B", vec!["GRP_A", "ssl"])] {
            groups.insert(
                name.to_string(),
                ApplicationGroup {
                    name: name.to_string(),
                    members: members.into_iter().map(str::to_string).collect(),
                },
            );
        }

        let rule = ZonePolicyRule::new("cyclic", AclAction::Permit).with_application("GRP_A");
        assert!(zone_rule_matches_flow_with_groups(
            &rule,
            tcp_flow(443),
            &groups
        ));
        assert!(!zone_rule_matches_flow_with_groups(
            &rule,
            tcp_flow(22),
            &groups
        ));
    }

    #[test]
    fn zone_policy_line_reachability_detects_single_rule_shadowing_and_skips_disabled() {
        let mut cfg = NeutralConfig::new();
        cfg.security_mut().network_object_groups.insert(
            "CORP_NET".to_string(),
            Arc::new(hier_config_ir::NetworkObjectGroup {
                name: "CORP_NET".to_string(),
                prefixes: vec!["10.0.0.0/16".parse().expect("prefix")],
                ipv6_prefixes: Vec::new(),
                fqdns: Vec::new(),
                nested_groups: Vec::new(),
            }),
        );
        // Rule 0: disabled permit-any (must NOT shadow later rules)
        push_rule(
            &mut cfg,
            tu_rule("disabled-any", AclAction::Permit).with_enabled(false),
        );
        // Rule 1: permit CORP_NET -> any https
        push_rule(
            &mut cfg,
            tu_rule("allow-corp-https", AclAction::Permit)
                .with_src_object_group("CORP_NET")
                .with_application("https"),
        );
        // Rule 2: shadowed subset 10.0.1.0/24 -> any tcp/443
        push_rule(
            &mut cfg,
            tu_rule("deny-branch-https", AclAction::Deny)
                .with_src_prefix("10.0.1.0/24".parse().expect("prefix"))
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(IrPortRange::single(443)),
        );
        // Rule 3: independently unmatchable (unknown application)
        push_rule(
            &mut cfg,
            tu_rule("unknown-app", AclAction::Permit).with_application("nonexistent-app-xyz"),
        );

        let mut arena = BddArena::new();
        let shadowed =
            zone_policy_line_reachability(&mut arena, &cfg, "TRUST", "UNTRUST").expect("reach");
        assert_eq!(shadowed.len(), 2);
        assert_eq!(shadowed[0].line_index, 2);
        assert_eq!(shadowed[0].line_name.as_deref(), Some("deny-branch-https"));
        assert_eq!(shadowed[0].blocking_lines, vec![1]);
        assert!(!shadowed[0].independently_unmatchable);

        assert_eq!(shadowed[1].line_index, 3);
        assert_eq!(shadowed[1].line_name.as_deref(), Some("unknown-app"));
        assert_eq!(shadowed[1].blocking_lines.len(), 0);
        assert!(shadowed[1].independently_unmatchable);
    }

    #[test]
    fn zone_policy_line_reachability_detects_multi_rule_union_shadowing() {
        let mut cfg = NeutralConfig::new();
        // Rule 0 + Rule 1 together cover 10.0.0.0/24 completely; Rule 2 is shadowed by their union
        for (name, action, pfx) in [
            ("allow-low-half", AclAction::Permit, "10.0.0.0/25"),
            ("allow-high-half", AclAction::Permit, "10.0.0.128/25"),
            ("deny-full-24", AclAction::Deny, "10.0.0.0/24"),
        ] {
            push_rule(
                &mut cfg,
                tu_rule(name, action).with_src_prefix(pfx.parse().expect("prefix")),
            );
        }

        let mut arena = BddArena::new();
        let shadowed =
            zone_policy_line_reachability(&mut arena, &cfg, "TRUST", "UNTRUST").expect("reach");
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].line_index, 2);
        assert_eq!(shadowed[0].line_name.as_deref(), Some("deny-full-24"));
        assert_eq!(shadowed[0].blocking_lines, vec![0, 1]);
        assert!(!shadowed[0].independently_unmatchable);
    }

    #[test]
    fn zone_policy_line_reachability_isolates_distinct_zone_pairs() {
        let mut cfg = NeutralConfig::new();
        push_rule(&mut cfg, tu_rule("trust-to-untrust-all", AclAction::Permit));
        push_rule(
            &mut cfg,
            ZonePolicyRule::new("dmz-to-untrust-https", AclAction::Permit)
                .with_src_zone("DMZ")
                .with_dst_zone("UNTRUST")
                .with_application("https"),
        );

        let mut arena = BddArena::new();
        assert_eq!(
            zone_policy_line_reachability(&mut arena, &cfg, "TRUST", "UNTRUST")
                .expect("trust")
                .len(),
            0
        );
        assert_eq!(
            zone_policy_line_reachability(&mut arena, &cfg, "DMZ", "UNTRUST")
                .expect("dmz")
                .len(),
            0
        );
    }

    #[test]
    fn zone_policy_negate_src_dst_and_service_concrete_and_bdd_agree() {
        let mut cfg = trust_untrust_cfg("port1", "port2");

        // Add 8 dummy non-matching rules first so policies.len() >= 8 exercises the SIMD path
        // and verifies negated rules bypass the SIMD fast path cleanly.
        for i in 0..8u8 {
            push_rule(
                &mut cfg,
                tu_rule(format!("dummy-{i}"), AclAction::Deny).with_src_prefix(
                    format!("203.0.113.{}/32", i + 1)
                        .parse()
                        .expect("dummy prefix"),
                ),
            );
        }

        // Permit traffic where src NOT in 10.0.1.0/24, dst NOT in 198.51.100.0/24, service NOT HTTPS
        push_rule(
            &mut cfg,
            tu_rule("allow-negated", AclAction::Permit)
                .with_src_prefix("10.0.1.0/24".parse().expect("src"))
                .with_negate_src_addresses(true)
                .with_dst_prefix("198.51.100.0/24".parse().expect("dst"))
                .with_negate_dst_addresses(true)
                .with_application("HTTPS")
                .with_negate_services(true),
        );

        let mut arena = BddArena::new();
        let compiled =
            compile_zone_policy_to_bdds(&mut arena, &cfg, "TRUST", "UNTRUST").expect("bdd");

        let mk_flow = |src, dst, proto, dport| make_flow(src, dst, proto, 50000, dport);
        let (outside_src, inside_src) = (Ipv4Addr::new(10, 0, 2, 10), Ipv4Addr::new(10, 0, 1, 10));
        let (outside_dst, inside_dst) = (
            Ipv4Addr::new(192, 0, 2, 50),
            Ipv4Addr::new(198, 51, 100, 50),
        );

        let cases = [
            (
                mk_flow(outside_src, outside_dst, 6, 80),
                AclAction::Permit,
                "outside src, outside dst, non-https tcp/80",
            ),
            (
                mk_flow(outside_src, outside_dst, 17, 53),
                AclAction::Permit,
                "outside src, outside dst, udp/53",
            ),
            (
                mk_flow(inside_src, outside_dst, 6, 80),
                AclAction::Deny,
                "inside negated src",
            ),
            (
                mk_flow(outside_src, inside_dst, 6, 80),
                AclAction::Deny,
                "inside negated dst",
            ),
            (
                mk_flow(outside_src, outside_dst, 6, 443),
                AclAction::Deny,
                "matches negated service HTTPS",
            ),
        ];

        for (flow, expected, label) in cases {
            let decision =
                evaluate_zone_transition("fw1", &cfg, Some("port1"), "port2", flow, None)
                    .expect("decision");
            assert_eq!(decision.action, expected, "concrete mismatch for {label}");

            let bdd_perm = HeaderSpace::eval_flow(&arena, compiled.permit_bdd, flow);
            assert_eq!(
                bdd_perm,
                expected == AclAction::Permit,
                "BDD mismatch for {label}"
            );
        }
    }
}
