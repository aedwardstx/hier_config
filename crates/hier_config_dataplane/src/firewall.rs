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

use crate::acl::{
    ShadowedLine, compile_acl_to_bdds_with_config, compile_ipv6_acl_to_bdds,
    test_filter_with_config, test_ipv6_filter_with_config,
};
use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{
    Flow, HeaderSpace, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags,
};
use crate::nat_pbr::{
    expand_ipv6_object_groups_cow, resolve_network_object_group_with_resolutions,
    resolve_service_object_group,
};

/// Optional Layer 7 flow metadata (TLS SNI, HTTP `Host`, HTTP URL) used to
/// evaluate L7 webfilter / URL-filter profiles during concrete firewall checks.
///
/// Kept separate from [`Flow`] so [`Flow`] remains `Copy` on the L3/L4 hot path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct L7FlowContext {
    /// Optional TLS Server Name Indication (SNI) hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
    /// Optional HTTP `Host` header hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    /// Optional full HTTP/HTTPS URL or host+path (e.g. `example.com/admin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
        let zones_match = self.node == node
            && self.ingress_zone == return_egress_zone
            && self.egress_zone == return_ingress_zone;
        let l3_proto_match = self.src_ip == return_flow.dst_ip
            && self.dst_ip == return_flow.src_ip
            && self.ip_protocol == return_flow.ip_protocol;
        if !zones_match || !l3_proto_match {
            return false;
        }
        if self.ip_protocol == 6 {
            let bits = return_flow.tcp_flags.bits();
            // Reject unsolicited pure TCP SYN (SYN without ACK) as a stateful return packet (#8904).
            let is_unsolicited_syn = (bits & TcpFlags::SYN) != 0 && (bits & TcpFlags::ACK) == 0;
            if is_unsolicited_syn {
                return false;
            }
            return self.src_port == return_flow.dst_port && self.dst_port == return_flow.src_port;
        }
        if self.ip_protocol == 17 {
            self.src_port == return_flow.dst_port && self.dst_port == return_flow.src_port
        } else {
            true
        }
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
        if self.src_ip != return_flow.dst_ip
            || self.dst_ip != return_flow.src_ip
            || self.ip_protocol != return_flow.ip_protocol
        {
            return false;
        }
        if self.ip_protocol == 6 {
            let bits = return_flow.tcp_flags.bits();
            let is_unsolicited_syn = (bits & TcpFlags::SYN) != 0 && (bits & TcpFlags::ACK) == 0;
            if is_unsolicited_syn {
                return false;
            }
            return self.src_port == return_flow.dst_port && self.dst_port == return_flow.src_port;
        }
        if self.ip_protocol == 17 {
            self.src_port == return_flow.dst_port && self.dst_port == return_flow.src_port
        } else {
            true
        }
    }
}

/// Table of active stateful firewall sessions across devices in a [`crate::Dataplane`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSessionTable {
    entries: Vec<FirewallSessionEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nat_entries: Vec<NatSessionEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cbac_entries: Vec<CbacSessionEntry>,
}

impl FirewallSessionTable {
    /// Creates an empty [`FirewallSessionTable`].
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            nat_entries: Vec::new(),
            cbac_entries: Vec::new(),
        }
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
        let cbac_hit = self
            .cbac_entries
            .iter()
            .any(|e| e.node == node && e.matches_reversed_five_tuple(flow));
        if cbac_hit {
            return true;
        }
        self.entries.iter().any(|e| {
            if e.node != node
                || e.src_ip != flow.dst_ip
                || e.dst_ip != flow.src_ip
                || e.ip_protocol != flow.ip_protocol
            {
                return false;
            }
            if e.ip_protocol == 6 {
                let bits = flow.tcp_flags.bits();
                if (bits & TcpFlags::SYN) != 0 && (bits & TcpFlags::ACK) == 0 {
                    return false;
                }
                return e.src_port == flow.dst_port && e.dst_port == flow.src_port;
            }
            if e.ip_protocol == 17 {
                e.src_port == flow.dst_port && e.dst_port == flow.src_port
            } else {
                true
            }
        })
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
        self.nat_entries.iter().rev().find(|entry| {
            if entry.node != node || entry.ip_protocol != flow.ip_protocol {
                return false;
            }
            match reverse_direction {
                // Return ingress: undo forward Source NAT (dst_ip == translated_src_ip).
                NatDirection::Destination => {
                    entry.forward_direction == NatDirection::Source
                        && entry.translated_ip == flow.dst_ip
                        && (!is_l4 || entry.translated_port == flow.dst_port)
                }
                // Return egress: undo forward Destination NAT (src_ip == translated_dst_ip).
                NatDirection::Source => {
                    entry.forward_direction == NatDirection::Destination
                        && entry.translated_ip == flow.src_ip
                        && (!is_l4 || entry.translated_port == flow.src_port)
                }
            }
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
}

/// Compiled header-space BDDs for a `(src_zone, dst_zone)` policy pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledZonePolicy {
    /// BDD of all packets permitted from `src_zone` to `dst_zone`.
    pub permit_bdd: BddId,
    /// BDD of all packets denied from `src_zone` to `dst_zone`.
    pub deny_bdd: BddId,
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

        for (idx, rule) in config.zone_policies().iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let src_wild = rule.src_zones.is_empty()
                || rule.src_zones.iter().any(|z| z.eq_ignore_ascii_case("any"));
            if src_wild {
                wildcard_src.push(idx);
            } else {
                for z in &rule.src_zones {
                    by_src_zone.entry(z.to_string()).or_default().push(idx);
                }
            }

            let dst_wild = rule.dst_zones.is_empty()
                || rule.dst_zones.iter().any(|z| z.eq_ignore_ascii_case("any"));
            if dst_wild {
                wildcard_dst.push(idx);
            } else {
                for z in &rule.dst_zones {
                    by_dst_zone.entry(z.to_string()).or_default().push(idx);
                }
            }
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
                },
                AclAction::Deny => CompiledZonePolicy {
                    permit_bdd: BddId::FALSE,
                    deny_bdd: BddId::TRUE,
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

        let mut matched = BddId::FALSE;
        let mut permit_bdd = BddId::FALSE;
        let mut deny_bdd = BddId::FALSE;
        for &idx in &sig.rule_indices {
            let Some(rule) = config.zone_policies().get(idx) else {
                continue;
            };
            let rule_bdd = encode_zone_rule_bdd(arena, rule, config, resolutions)?;
            let effective = arena.diff(rule_bdd, matched)?;
            match rule.action {
                AclAction::Permit => permit_bdd = arena.or(permit_bdd, effective)?,
                AclAction::Deny => deny_bdd = arena.or(deny_bdd, effective)?,
            }
            matched = arena.or(matched, rule_bdd)?;
        }
        let remaining = arena.diff(BddId::TRUE, matched)?;
        match default_action {
            AclAction::Permit => permit_bdd = arena.or(permit_bdd, remaining)?,
            AclAction::Deny => deny_bdd = arena.or(deny_bdd, remaining)?,
        }
        let compiled = CompiledZonePolicy {
            permit_bdd,
            deny_bdd,
        };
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

        if config.firewall_sessions().enabled
            && config.firewall_sessions().match_return_flows
            && let Some(table) = sessions.as_deref()
            && let Some(hit) = table.find_return_session(node, flow, src_zone, dst_zone)
        {
            return Some(ZonePolicyDecision {
                src_zone: src_zone.to_string(),
                dst_zone: dst_zone.to_string(),
                action: AclAction::Permit,
                rule_name: Some(hit.rule_name.clone()),
                matched_session: true,
            });
        }

        let rule_indices = self.applicable_rule_indices(src_zone, dst_zone);
        for idx in rule_indices {
            let Some(rule) = config.zone_policies().get(idx) else {
                continue;
            };
            if !zone_rule_matches_flow_with_context(rule, flow, config, resolutions) {
                continue;
            }
            let mut effective_action = rule.action;
            if effective_action == AclAction::Permit
                && let (Some(profile_name), Some(l7_ctx)) = (&rule.webfilter_profile, l7)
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
            return Some(ZonePolicyDecision {
                src_zone: src_zone.to_string(),
                dst_zone: dst_zone.to_string(),
                action: effective_action,
                rule_name: Some(rule.name.clone()),
                matched_session: false,
            });
        }

        Some(ZonePolicyDecision {
            src_zone: src_zone.to_string(),
            dst_zone: dst_zone.to_string(),
            action: self.default_action(src_zone, dst_zone),
            rule_name: None,
            matched_session: false,
        })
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
        };
    }

    if let Some(matched_rule) =
        find_first_matching_zone_rule(config, src_zone, dst_zone, flow, resolutions)
    {
        let mut effective_action = matched_rule.action;
        if effective_action == AclAction::Permit
            && let (Some(profile_name), Some(l7_ctx)) = (&matched_rule.webfilter_profile, l7)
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
            && matched_rule.stateful
            && config.firewall_sessions().enabled
            && let Some(table) = sessions
        {
            table.insert_forward_session(node, flow, src_zone, dst_zone, &matched_rule.name);
        }
        return ZonePolicyDecision {
            src_zone: src_zone.to_string(),
            dst_zone: dst_zone.to_string(),
            action: effective_action,
            rule_name: Some(matched_rule.name.clone()),
            matched_session: false,
        };
    }

    let default_action = if src_zone == dst_zone {
        config
            .security_zones()
            .and_then(|m| m.get(src_zone))
            .map_or(AclAction::Permit, |z| z.intra_zone_action)
    } else {
        AclAction::Deny
    };

    ZonePolicyDecision {
        src_zone: src_zone.to_string(),
        dst_zone: dst_zone.to_string(),
        action: default_action,
        rule_name: None,
        matched_session: false,
    }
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
    zone_rule_matches_flow_with_groups(rule, flow, &BTreeMap::new())
}

fn is_simd_ipv4_zone_rule(rule: &ZonePolicyRule, flow_is_tcp_or_udp: bool) -> bool {
    !rule.negate_src_addresses
        && !rule.negate_dst_addresses
        && !rule.negate_services
        && rule.match_ipv4_acls.is_empty()
        && rule.match_ipv6_acls.is_empty()
        && rule.applications.is_empty()
        && rule.src_object_groups.is_empty()
        && rule.dst_object_groups.is_empty()
        && rule.internet_services.is_empty()
        && rule.src_prefixes.len() <= 1
        && rule
            .src_prefixes
            .first()
            .is_none_or(|p| matches!(p, IpPrefix::V4(_)))
        && rule.dst_prefixes.len() <= 1
        && rule
            .dst_prefixes
            .first()
            .is_none_or(|p| matches!(p, IpPrefix::V4(_)))
        && rule.ip_protocols.len() <= 1
        && rule
            .ip_protocols
            .first()
            .is_none_or(|p| p.to_number() != Some(0))
        && (rule.dst_ports.is_empty() || (rule.dst_ports.len() == 1 && flow_is_tcp_or_udp))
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
        if let Some(IpPrefix::V4(p)) = rule.src_prefixes.first() {
            src_nets[i] = p.network().to_bits();
            src_masks[i] = p.mask_bits();
        }
        if let Some(IpPrefix::V4(p)) = rule.dst_prefixes.first() {
            dst_nets[i] = p.network().to_bits();
            dst_masks[i] = p.mask_bits();
        }
        if let Some(proto) = rule.ip_protocols.first() {
            protos[i] = proto.to_number().unwrap_or(0);
        }
        if let Some(r) = rule.dst_ports.first() {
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
    let policies = &config.zone_policies();
    if let (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) = (flow.src_ip, flow.dst_ip)
        && policies.len() >= 8
    {
        let src_bits = src_v4.to_bits();
        let dst_bits = dst_v4.to_bits();
        let is_tcp_udp = matches!(flow.ip_protocol, 6 | 17);
        let mut batch: [Option<&'a ZonePolicyRule>; 8] = [None; 8];
        let mut batch_len = 0usize;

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
                for pending in batch.iter().take(batch_len).flatten() {
                    if zone_rule_matches_flow_with_context(pending, flow, config, resolutions) {
                        return Some(pending);
                    }
                }
                batch_len = 0;
                if zone_rule_matches_flow_with_context(rule, flow, config, resolutions) {
                    return Some(rule);
                }
            }
        }
        for pending in batch.iter().take(batch_len).flatten() {
            if zone_rule_matches_flow_with_context(pending, flow, config, resolutions) {
                return Some(pending);
            }
        }
        return None;
    }

    policies.iter().map(std::sync::Arc::as_ref).find(|rule| {
        rule.enabled
            && rule.matches_zones(src_zone, dst_zone)
            && zone_rule_matches_flow_with_context(rule, flow, config, resolutions)
    })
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
    if !rule.src_prefixes.is_empty() || !rule.src_object_groups.is_empty() {
        let direct_match = rule
            .src_prefixes
            .iter()
            .any(|pfx| ip_prefix_contains(*pfx, flow.src_ip));
        let group_match = !direct_match
            && rule.src_object_groups.iter().any(|group| {
                resolve_network_object_group_with_resolutions(config, group, resolutions)
                    .into_iter()
                    .any(|pfx| ip_prefix_contains(pfx, flow.src_ip))
            });
        let matched = direct_match || group_match;
        if rule.negate_src_addresses == matched {
            return false;
        }
    } else if rule.negate_src_addresses {
        return false;
    }

    if !rule.dst_prefixes.is_empty() || !rule.dst_object_groups.is_empty() {
        let direct_match = rule
            .dst_prefixes
            .iter()
            .any(|pfx| ip_prefix_contains(*pfx, flow.dst_ip));
        let group_match = !direct_match
            && rule.dst_object_groups.iter().any(|group| {
                resolve_network_object_group_with_resolutions(config, group, resolutions)
                    .into_iter()
                    .any(|pfx| ip_prefix_contains(pfx, flow.dst_ip))
            });
        let matched = direct_match || group_match;
        if rule.negate_dst_addresses == matched {
            return false;
        }
    } else if rule.negate_dst_addresses {
        return false;
    }

    if !rule.internet_services.is_empty() {
        let isdb_match = resolutions.is_some_and(|res| {
            rule.internet_services.iter().any(|svc| {
                res.resolve_isdb(svc)
                    .is_some_and(|eps| eps.iter().any(|ep| isdb_endpoint_matches_flow(ep, flow)))
            })
        });
        if !isdb_match {
            return false;
        }
    }

    let has_acls = !rule.match_ipv4_acls.is_empty() || !rule.match_ipv6_acls.is_empty();
    let has_svc = !rule.ip_protocols.is_empty()
        || !rule.dst_ports.is_empty()
        || !rule.applications.is_empty();

    let proto_ok = rule.ip_protocols.is_empty()
        || rule
            .ip_protocols
            .iter()
            .any(|proto| protocol_matches(*proto, flow.ip_protocol));
    let port_ok = rule.dst_ports.is_empty()
        || (matches!(flow.ip_protocol, 6 | 17)
            && rule.dst_ports.iter().any(|r| r.contains(flow.dst_port)));
    let app_ok = if rule.applications.is_empty() {
        true
    } else if rule.match_all_selectors {
        rule.applications.iter().all(|app| {
            let mut visited = BTreeSet::new();
            application_or_group_matches_flow_with_config(app, flow, config, &mut visited)
        })
    } else {
        rule.applications.iter().any(|app| {
            let mut visited = BTreeSet::new();
            application_or_group_matches_flow_with_config(app, flow, config, &mut visited)
        })
    };
    let svc_ok = proto_ok && port_ok && app_ok;

    let service_matched = if has_acls {
        let acls_ok = zone_rule_acls_match_flow(rule, flow, config);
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

fn zone_rule_acls_match_flow(rule: &ZonePolicyRule, flow: Flow, config: &NeutralConfig) -> bool {
    let eval_v4 = |acl_name: &str| -> bool {
        config
            .ipv4_acls()
            .and_then(|m| m.get(acl_name))
            .is_some_and(|acl| {
                test_filter_with_config(config, acl, flow).action == AclAction::Permit
            })
    };
    let eval_v6 = |acl_name: &str| -> bool {
        config
            .ipv6_acls()
            .and_then(|m| m.get(acl_name))
            .is_some_and(|acl6| {
                test_ipv6_filter_with_config(config, acl6, flow).action == AclAction::Permit
            })
    };
    if rule.match_all_selectors {
        if !rule.match_ipv4_acls.is_empty() && !rule.match_ipv6_acls.is_empty() {
            return false;
        }
        if flow.dst_ip.is_ipv6() {
            rule.match_ipv4_acls.is_empty() && rule.match_ipv6_acls.iter().all(|name| eval_v6(name))
        } else {
            rule.match_ipv6_acls.is_empty() && rule.match_ipv4_acls.iter().all(|name| eval_v4(name))
        }
    } else if flow.dst_ip.is_ipv6() {
        rule.match_ipv6_acls.iter().any(|name| eval_v6(name))
    } else {
        rule.match_ipv4_acls.iter().any(|name| eval_v4(name))
    }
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
    application_groups: &BTreeMap<String, ApplicationGroup>,
) -> bool {
    if !rule.src_prefixes.is_empty() {
        let matched = rule
            .src_prefixes
            .iter()
            .any(|pfx| ip_prefix_contains(*pfx, flow.src_ip));
        if rule.negate_src_addresses == matched {
            return false;
        }
    } else if rule.src_object_groups.is_empty() && rule.negate_src_addresses {
        return false;
    }

    if !rule.dst_prefixes.is_empty() {
        let matched = rule
            .dst_prefixes
            .iter()
            .any(|pfx| ip_prefix_contains(*pfx, flow.dst_ip));
        if rule.negate_dst_addresses == matched {
            return false;
        }
    } else if rule.dst_object_groups.is_empty() && rule.negate_dst_addresses {
        return false;
    }

    let proto_ok = rule.ip_protocols.is_empty()
        || rule
            .ip_protocols
            .iter()
            .any(|proto| protocol_matches(*proto, flow.ip_protocol));
    let port_ok = rule.dst_ports.is_empty()
        || (matches!(flow.ip_protocol, 6 | 17)
            && rule.dst_ports.iter().any(|r| r.contains(flow.dst_port)));
    let app_ok = rule.applications.is_empty()
        || rule.applications.iter().any(|app| {
            let mut visited = BTreeSet::new();
            application_or_group_matches_flow(app, flow, application_groups, &mut visited)
        });
    let service_matched = proto_ok && port_ok && app_ok;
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
    application_groups: &BTreeMap<String, ApplicationGroup>,
) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut leaves = Vec::new();
    collect_expanded_applications(name, application_groups, &mut visited, &mut leaves);
    leaves
}

fn collect_expanded_applications<'a>(
    name: &'a str,
    application_groups: &'a BTreeMap<String, ApplicationGroup>,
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

fn application_or_group_matches_flow_with_config<'a>(
    app: &'a str,
    flow: Flow,
    config: &'a NeutralConfig,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.application_groups.get(app))
    {
        if !visited.insert(group.name.as_str()) {
            return false;
        }
        return group
            .members
            .iter()
            .any(|m| application_or_group_matches_flow_with_config(m, flow, config, visited));
    }
    if application_matches_flow(app, flow) {
        return true;
    }
    if config
        .security
        .as_deref()
        .is_some_and(|s| s.service_object_groups.contains_key(app))
    {
        return resolve_service_object_group(config, app)
            .into_iter()
            .any(|entry| service_object_entry_matches_flow(&entry, flow));
    }
    false
}

fn service_object_entry_matches_flow(entry: &ServiceObjectEntry, flow: Flow) -> bool {
    if !protocol_matches(entry.protocol, flow.ip_protocol) {
        return false;
    }
    if !entry.src_ports.is_empty() {
        if !matches!(flow.ip_protocol, 6 | 17) {
            return false;
        }
        if !entry.src_ports.iter().any(|r| r.contains(flow.src_port)) {
            return false;
        }
    }
    if !entry.dst_ports.is_empty() {
        if !matches!(flow.ip_protocol, 6 | 17) {
            return false;
        }
        if !entry.dst_ports.iter().any(|r| r.contains(flow.dst_port)) {
            return false;
        }
    }
    true
}

fn application_or_group_matches_flow<'a>(
    app: &'a str,
    flow: Flow,
    application_groups: &'a BTreeMap<String, ApplicationGroup>,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if let Some(group) = application_groups.get(app) {
        if !visited.insert(group.name.as_str()) {
            return false;
        }
        return group
            .members
            .iter()
            .any(|m| application_or_group_matches_flow(m, flow, application_groups, visited));
    }
    application_matches_flow(app, flow)
}

const fn ip_prefix_contains(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(v4_pfx), IpAddr::V4(v4_ip)) => v4_pfx.contains(v4_ip),
        (IpPrefix::V6(v6_pfx), IpAddr::V6(v6_ip)) => v6_pfx.contains(v6_ip),
        _ => false,
    }
}

const fn protocol_matches(proto: IpProtocol, flow_proto: u8) -> bool {
    match proto {
        IpProtocol::Any => true,
        IpProtocol::Icmp => flow_proto == 1,
        IpProtocol::Igmp => flow_proto == 2,
        IpProtocol::Tcp => flow_proto == 6,
        IpProtocol::Udp => flow_proto == 17,
        IpProtocol::Gre => flow_proto == 47,
        IpProtocol::Esp => flow_proto == 50,
        IpProtocol::Ah => flow_proto == 51,
        IpProtocol::Icmpv6 => flow_proto == 58,
        IpProtocol::Ospf => flow_proto == 89,
        IpProtocol::Number(n) => flow_proto == n,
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
    let mut matched = BddId::FALSE;
    let mut permit_bdd = BddId::FALSE;
    let mut deny_bdd = BddId::FALSE;

    for rule in config.zone_policies() {
        if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        let rule_bdd = encode_zone_rule_bdd(arena, rule, config, resolutions)?;
        let effective = arena.diff(rule_bdd, matched)?;
        match rule.action {
            AclAction::Permit => permit_bdd = arena.or(permit_bdd, effective)?,
            AclAction::Deny => deny_bdd = arena.or(deny_bdd, effective)?,
        }
        matched = arena.or(matched, rule_bdd)?;
    }

    let remaining = arena.diff(BddId::TRUE, matched)?;
    let default_action = if src_zone == dst_zone {
        config
            .security_zones()
            .and_then(|m| m.get(src_zone))
            .map_or(AclAction::Permit, |z| z.intra_zone_action)
    } else {
        AclAction::Deny
    };

    match default_action {
        AclAction::Permit => permit_bdd = arena.or(permit_bdd, remaining)?,
        AclAction::Deny => deny_bdd = arena.or(deny_bdd, remaining)?,
    }

    Ok(CompiledZonePolicy {
        permit_bdd,
        deny_bdd,
    })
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
                line_name: Some(rule.name.clone()),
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
                line_name: Some(rule.name.clone()),
                blocking_lines,
                independently_unmatchable: false,
            });
        }
    }

    Ok(shadowed)
}

fn encode_zone_rule_bdd(
    arena: &mut BddArena,
    rule: &ZonePolicyRule,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;

    if !rule.src_prefixes.is_empty() || !rule.src_object_groups.is_empty() {
        let mut disj = encode_zone_prefix_set(
            arena,
            &rule.src_prefixes,
            &rule.src_object_groups,
            config,
            resolutions,
            true,
        )?;
        if rule.negate_src_addresses {
            disj = arena.diff(BddId::TRUE, disj)?;
        }
        acc = arena.and(acc, disj)?;
    } else if rule.negate_src_addresses {
        return Ok(BddId::FALSE);
    }

    if !rule.dst_prefixes.is_empty() || !rule.dst_object_groups.is_empty() {
        let mut disj = encode_zone_prefix_set(
            arena,
            &rule.dst_prefixes,
            &rule.dst_object_groups,
            config,
            resolutions,
            false,
        )?;
        if rule.negate_dst_addresses {
            disj = arena.diff(BddId::TRUE, disj)?;
        }
        acc = arena.and(acc, disj)?;
    } else if rule.negate_dst_addresses {
        return Ok(BddId::FALSE);
    }

    if !rule.internet_services.is_empty() {
        let disj = encode_zone_isdb_services(arena, &rule.internet_services, resolutions)?;
        acc = arena.and(acc, disj)?;
    }

    let has_acls = !rule.match_ipv4_acls.is_empty() || !rule.match_ipv6_acls.is_empty();
    let has_svc = !rule.ip_protocols.is_empty()
        || !rule.dst_ports.is_empty()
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
    if !rule.ip_protocols.is_empty() {
        let mut disj = BddId::FALSE;
        for &proto in &rule.ip_protocols {
            let bdd = encode_ip_protocol(arena, proto)?;
            disj = arena.or(disj, bdd)?;
        }
        service_bdd = arena.and(service_bdd, disj)?;
    }

    if !rule.dst_ports.is_empty() {
        let l4 = encode_tcp_or_udp(arena)?;
        service_bdd = arena.and(service_bdd, l4)?;
        let mut disj = BddId::FALSE;
        for &range in &rule.dst_ports {
            let bdd = encode_dst_ir_port_range(arena, range)?;
            disj = arena.or(disj, bdd)?;
        }
        service_bdd = arena.and(service_bdd, disj)?;
    }

    if !rule.applications.is_empty() {
        let app_bdd = if rule.match_all_selectors {
            let mut conj = BddId::TRUE;
            let empty_apps = BTreeMap::new();
            let app_groups = config
                .security
                .as_deref()
                .map_or(&empty_apps, |s| &s.application_groups);
            for app in &rule.applications {
                let mut group_disj = BddId::FALSE;
                for leaf in expand_application_name(app, app_groups) {
                    let leaf_bdd = encode_zone_application_leaf(arena, &leaf, config)?;
                    group_disj = arena.or(group_disj, leaf_bdd)?;
                }
                conj = arena.and(conj, group_disj)?;
            }
            conj
        } else {
            encode_zone_applications(arena, &rule.applications, config)?
        };
        service_bdd = arena.and(service_bdd, app_bdd)?;
    }
    Ok(service_bdd)
}

fn encode_zone_rule_acls_bdd(
    arena: &mut BddArena,
    rule: &ZonePolicyRule,
    config: &NeutralConfig,
) -> Result<BddId, BddLimitError> {
    if rule.match_all_selectors {
        if !rule.match_ipv4_acls.is_empty() && !rule.match_ipv6_acls.is_empty() {
            return Ok(BddId::FALSE);
        }
        let mut conj = BddId::TRUE;
        for acl_name in &rule.match_ipv4_acls {
            let Some(acl) = config.ipv4_acls().and_then(|m| m.get(acl_name)) else {
                return Ok(BddId::FALSE);
            };
            let compiled = compile_acl_to_bdds_with_config(arena, config, acl)?;
            conj = arena.and(conj, compiled.permit_bdd)?;
        }
        for acl_name in &rule.match_ipv6_acls {
            let Some(acl6) = config.ipv6_acls().and_then(|m| m.get(acl_name)) else {
                return Ok(BddId::FALSE);
            };
            let expanded = expand_ipv6_object_groups_cow(config, acl6);
            let compiled = compile_ipv6_acl_to_bdds(arena, &expanded)?;
            conj = arena.and(conj, compiled.permit_bdd)?;
        }
        Ok(conj)
    } else {
        let mut disj = BddId::FALSE;
        for acl_name in &rule.match_ipv4_acls {
            if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(acl_name)) {
                let compiled = compile_acl_to_bdds_with_config(arena, config, acl)?;
                disj = arena.or(disj, compiled.permit_bdd)?;
            }
        }
        for acl_name in &rule.match_ipv6_acls {
            if let Some(acl6) = config.ipv6_acls().and_then(|m| m.get(acl_name)) {
                let expanded = expand_ipv6_object_groups_cow(config, acl6);
                let compiled = compile_ipv6_acl_to_bdds(arena, &expanded)?;
                disj = arena.or(disj, compiled.permit_bdd)?;
            }
        }
        Ok(disj)
    }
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
            let mut ep_bdd = encode_dst_ir_prefix(arena, ep.prefix)?;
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

fn encode_zone_prefix_set(
    arena: &mut BddArena,
    prefixes: &[IpPrefix],
    object_groups: &hier_config_ir::SharedStrSet,
    config: &NeutralConfig,
    resolutions: Option<&RuntimeResolutions>,
    is_src: bool,
) -> Result<BddId, BddLimitError> {
    let mut disj = BddId::FALSE;
    for &pfx in prefixes {
        let bdd = if is_src {
            encode_src_ir_prefix(arena, pfx)?
        } else {
            encode_dst_ir_prefix(arena, pfx)?
        };
        disj = arena.or(disj, bdd)?;
    }
    for group in object_groups {
        for ip_pfx in resolve_network_object_group_with_resolutions(config, group, resolutions) {
            let bdd = if is_src {
                encode_src_ir_prefix(arena, ip_pfx)?
            } else {
                encode_dst_ir_prefix(arena, ip_pfx)?
            };
            disj = arena.or(disj, bdd)?;
        }
    }
    Ok(disj)
}

fn encode_zone_applications(
    arena: &mut BddArena,
    applications: &hier_config_ir::SharedStrSet,
    config: &NeutralConfig,
) -> Result<BddId, BddLimitError> {
    let mut disj = BddId::FALSE;
    let empty_apps = BTreeMap::new();
    let app_groups = config
        .security
        .as_deref()
        .map_or(&empty_apps, |s| &s.application_groups);
    for app in applications {
        for leaf in expand_application_name(app, app_groups) {
            let leaf_bdd = encode_zone_application_leaf(arena, &leaf, config)?;
            disj = arena.or(disj, leaf_bdd)?;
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
    let mut acc = encode_ip_protocol(arena, entry.protocol)?;
    if !entry.src_ports.is_empty() {
        let tcp = HeaderSpace::encode_ip_protocol(arena, 6)?;
        let udp = HeaderSpace::encode_ip_protocol(arena, 17)?;
        let l4 = arena.or(tcp, udp)?;
        acc = arena.and(acc, l4)?;
        let mut disj = BddId::FALSE;
        for &range in &entry.src_ports {
            let Ok(hs) = HsPortRange::new(range.start(), range.end()) else {
                continue;
            };
            let bdd = HeaderSpace::encode_src_port_range(arena, hs)?;
            disj = arena.or(disj, bdd)?;
        }
        acc = arena.and(acc, disj)?;
    }
    if !entry.dst_ports.is_empty() {
        let tcp = HeaderSpace::encode_ip_protocol(arena, 6)?;
        let udp = HeaderSpace::encode_ip_protocol(arena, 17)?;
        let l4 = arena.or(tcp, udp)?;
        acc = arena.and(acc, l4)?;
        let mut disj = BddId::FALSE;
        for &range in &entry.dst_ports {
            let bdd = encode_dst_ir_port_range(arena, range)?;
            disj = arena.or(disj, bdd)?;
        }
        acc = arena.and(acc, disj)?;
    }
    if let Some(icmp_type) = entry.icmp_type {
        let t = HeaderSpace::encode_icmp_type(arena, icmp_type)?;
        acc = arena.and(acc, t)?;
    }
    if let Some(icmp_code) = entry.icmp_code {
        let c = HeaderSpace::encode_icmp_code(arena, icmp_code)?;
        acc = arena.and(acc, c)?;
    }
    Ok(acc)
}

fn encode_src_ir_prefix(arena: &mut BddArena, prefix: IpPrefix) -> Result<BddId, BddLimitError> {
    match prefix {
        IpPrefix::V4(v4) => {
            let Ok(hs) = HsIpv4Prefix::new(v4.addr(), v4.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_src_ipv4_prefix(arena, hs)
        }
        IpPrefix::V6(v6) => {
            let Ok(hs) = HsIpv6Prefix::new(v6.addr(), v6.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_src_ipv6_prefix(arena, hs)
        }
    }
}

fn encode_dst_ir_prefix(arena: &mut BddArena, prefix: IpPrefix) -> Result<BddId, BddLimitError> {
    match prefix {
        IpPrefix::V4(v4) => {
            let Ok(hs) = HsIpv4Prefix::new(v4.addr(), v4.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_dst_ipv4_prefix(arena, hs)
        }
        IpPrefix::V6(v6) => {
            let Ok(hs) = HsIpv6Prefix::new(v6.addr(), v6.prefix_len()) else {
                return Ok(BddId::FALSE);
            };
            HeaderSpace::encode_dst_ipv6_prefix(arena, hs)
        }
    }
}

fn encode_ip_protocol(arena: &mut BddArena, proto: IpProtocol) -> Result<BddId, BddLimitError> {
    match proto {
        IpProtocol::Any => Ok(BddId::TRUE),
        IpProtocol::Icmp => HeaderSpace::encode_ip_protocol(arena, 1),
        IpProtocol::Igmp => HeaderSpace::encode_ip_protocol(arena, 2),
        IpProtocol::Tcp => HeaderSpace::encode_ip_protocol(arena, 6),
        IpProtocol::Udp => HeaderSpace::encode_ip_protocol(arena, 17),
        IpProtocol::Gre => HeaderSpace::encode_ip_protocol(arena, 47),
        IpProtocol::Esp => HeaderSpace::encode_ip_protocol(arena, 50),
        IpProtocol::Ah => HeaderSpace::encode_ip_protocol(arena, 51),
        IpProtocol::Icmpv6 => HeaderSpace::encode_ip_protocol(arena, 58),
        IpProtocol::Ospf => HeaderSpace::encode_ip_protocol(arena, 89),
        IpProtocol::Number(n) => HeaderSpace::encode_ip_protocol(arena, n),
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

    fn tcp_flow(dst_port: u16) -> Flow {
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
            ip_protocol: 6,
            src_port: 49152,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        }
    }

    fn udp_flow(dst_port: u16) -> Flow {
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
            ip_protocol: 17,
            src_port: 53000,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(0),
        }
    }

    #[test]
    fn application_group_recursive_expansion_flow_matching_and_bdd() {
        let mut cfg = NeutralConfig::new();
        cfg.security_mut().security_zones.insert(
            "TRUST".to_string(),
            SecurityZone::new("TRUST").with_interface("ethernet1/1"),
        );
        cfg.security_mut().security_zones.insert(
            "UNTRUST".to_string(),
            SecurityZone::new("UNTRUST").with_interface("ethernet1/2"),
        );
        cfg.security_mut().application_groups.insert(
            "WEB_LEAF".to_string(),
            ApplicationGroup {
                name: "WEB_LEAF".to_string(),
                members: vec!["web-browsing".to_string(), "ssl".to_string()],
            },
        );
        cfg.security_mut().application_groups.insert(
            "CORP_APPS".to_string(),
            ApplicationGroup {
                name: "CORP_APPS".to_string(),
                members: vec![
                    "WEB_LEAF".to_string(),
                    "dns".to_string(),
                    "tcp/8443".to_string(),
                ],
            },
        );
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-corp", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_application("CORP_APPS"),
        ));

        assert_eq!(
            expand_application_name(
                "CORP_APPS",
                &cfg.security.as_deref().unwrap().application_groups,
            ),
            vec!["web-browsing", "ssl", "dns", "tcp/8443"]
        );

        // ssl -> tcp/443 permitted
        let d_https = evaluate_zone_transition(
            "fw1",
            &cfg,
            Some("ethernet1/1"),
            "ethernet1/2",
            tcp_flow(443),
            None,
        )
        .expect("https");
        assert_eq!(d_https.action, AclAction::Permit);

        // web-browsing -> tcp/80 permitted
        let d_http = evaluate_zone_transition(
            "fw1",
            &cfg,
            Some("ethernet1/1"),
            "ethernet1/2",
            tcp_flow(80),
            None,
        )
        .expect("http");
        assert_eq!(d_http.action, AclAction::Permit);

        // dns -> udp/53 and tcp/53 both permitted
        assert_eq!(
            evaluate_zone_transition(
                "fw1",
                &cfg,
                Some("ethernet1/1"),
                "ethernet1/2",
                udp_flow(53),
                None,
            )
            .expect("dns udp")
            .action,
            AclAction::Permit
        );
        assert_eq!(
            evaluate_zone_transition(
                "fw1",
                &cfg,
                Some("ethernet1/1"),
                "ethernet1/2",
                tcp_flow(53),
                None,
            )
            .expect("dns tcp")
            .action,
            AclAction::Permit
        );

        // tcp/8443 permitted
        assert_eq!(
            evaluate_zone_transition(
                "fw1",
                &cfg,
                Some("ethernet1/1"),
                "ethernet1/2",
                tcp_flow(8443),
                None,
            )
            .expect("custom tcp")
            .action,
            AclAction::Permit
        );

        // ssh -> tcp/22 denied
        let d_ssh = evaluate_zone_transition(
            "fw1",
            &cfg,
            Some("ethernet1/1"),
            "ethernet1/2",
            tcp_flow(22),
            None,
        )
        .expect("ssh");
        assert_eq!(d_ssh.action, AclAction::Deny);

        // BDD compilation also expands ApplicationGroup
        let mut arena = BddArena::new();
        let compiled =
            compile_zone_policy_to_bdds(&mut arena, &cfg, "TRUST", "UNTRUST").expect("bdd");
        assert_ne!(compiled.permit_bdd, BddId::FALSE);
    }

    #[test]
    fn application_group_cycle_guard_terminates_cleanly() {
        let mut groups = BTreeMap::new();
        groups.insert(
            "GRP_A".to_string(),
            ApplicationGroup {
                name: "GRP_A".to_string(),
                members: vec!["GRP_B".to_string()],
            },
        );
        groups.insert(
            "GRP_B".to_string(),
            ApplicationGroup {
                name: "GRP_B".to_string(),
                members: vec!["GRP_A".to_string(), "ssl".to_string()],
            },
        );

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
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("disabled-any", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_enabled(false),
        ));
        // Rule 1: permit CORP_NET -> any https
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-corp-https", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_object_group("CORP_NET")
                .with_application("https"),
        ));
        // Rule 2: shadowed subset 10.0.1.0/24 -> any tcp/443
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("deny-branch-https", AclAction::Deny)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.1.0/24".parse().expect("prefix"))
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(IrPortRange::single(443)),
        ));
        // Rule 3: independently unmatchable (unknown application)
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("unknown-app", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_application("nonexistent-app-xyz"),
        ));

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
        assert!(shadowed[1].blocking_lines.is_empty());
        assert!(shadowed[1].independently_unmatchable);
    }

    #[test]
    fn zone_policy_line_reachability_detects_multi_rule_union_shadowing() {
        let mut cfg = NeutralConfig::new();
        // Rule 0 + Rule 1 together cover 10.0.0.0/24 completely
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-low-half", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.0.0/25".parse().expect("prefix")),
        ));
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-high-half", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.0.128/25".parse().expect("prefix")),
        ));
        // Rule 2: shadowed by the union of Rule 0 and Rule 1
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("deny-full-24", AclAction::Deny)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.0.0/24".parse().expect("prefix")),
        ));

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
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("trust-to-untrust-all", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST"),
        ));
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("dmz-to-untrust-https", AclAction::Permit)
                .with_src_zone("DMZ")
                .with_dst_zone("UNTRUST")
                .with_application("https"),
        ));

        let mut arena = BddArena::new();
        assert!(
            zone_policy_line_reachability(&mut arena, &cfg, "TRUST", "UNTRUST")
                .expect("trust")
                .is_empty()
        );
        assert!(
            zone_policy_line_reachability(&mut arena, &cfg, "DMZ", "UNTRUST")
                .expect("dmz")
                .is_empty()
        );
    }

    #[test]
    fn zone_policy_negate_src_dst_and_service_concrete_and_bdd_agree() {
        let mut cfg = NeutralConfig::new();
        cfg.security_mut().security_zones.insert(
            "TRUST".to_string(),
            SecurityZone::new("TRUST").with_interface("port1"),
        );
        cfg.security_mut().security_zones.insert(
            "UNTRUST".to_string(),
            SecurityZone::new("UNTRUST").with_interface("port2"),
        );

        // Add 8 dummy non-matching rules first so policies.len() >= 8 exercises the SIMD path
        // and verifies negated rules bypass the SIMD fast path cleanly.
        for i in 0..8u8 {
            cfg.security_mut().zone_policies.push(Arc::new(
                ZonePolicyRule::new(format!("dummy-{i}"), AclAction::Deny)
                    .with_src_zone("TRUST")
                    .with_dst_zone("UNTRUST")
                    .with_src_prefix(
                        format!("203.0.113.{}/32", i + 1)
                            .parse()
                            .expect("dummy prefix"),
                    ),
            ));
        }

        // Permit traffic where:
        //   src NOT in 10.0.1.0/24
        //   dst NOT in 198.51.100.0/24
        //   service NOT HTTPS (tcp/443)
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-negated", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix("10.0.1.0/24".parse().expect("src"))
                .with_negate_src_addresses(true)
                .with_dst_prefix("198.51.100.0/24".parse().expect("dst"))
                .with_negate_dst_addresses(true)
                .with_application("HTTPS")
                .with_negate_services(true),
        ));

        let mut arena = BddArena::new();
        let compiled =
            compile_zone_policy_to_bdds(&mut arena, &cfg, "TRUST", "UNTRUST").expect("bdd");

        let mk_flow = |src: Ipv4Addr, dst: Ipv4Addr, proto: u8, dport: u16| Flow {
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            ip_protocol: proto,
            src_port: 50000,
            dst_port: dport,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        };

        let cases = [
            // All three negated predicates satisfied -> PERMIT
            (
                mk_flow(
                    Ipv4Addr::new(10, 0, 2, 10),
                    Ipv4Addr::new(192, 0, 2, 50),
                    6,
                    80,
                ),
                AclAction::Permit,
                "outside src, outside dst, non-https tcp/80",
            ),
            // UDP/53 also not HTTPS -> PERMIT
            (
                mk_flow(
                    Ipv4Addr::new(10, 0, 2, 10),
                    Ipv4Addr::new(192, 0, 2, 50),
                    17,
                    53,
                ),
                AclAction::Permit,
                "outside src, outside dst, udp/53",
            ),
            // Src in 10.0.1.0/24 -> fails negate_src -> DENY
            (
                mk_flow(
                    Ipv4Addr::new(10, 0, 1, 10),
                    Ipv4Addr::new(192, 0, 2, 50),
                    6,
                    80,
                ),
                AclAction::Deny,
                "inside negated src",
            ),
            // Dst in 198.51.100.0/24 -> fails negate_dst -> DENY
            (
                mk_flow(
                    Ipv4Addr::new(10, 0, 2, 10),
                    Ipv4Addr::new(198, 51, 100, 50),
                    6,
                    80,
                ),
                AclAction::Deny,
                "inside negated dst",
            ),
            // Service is HTTPS (tcp/443) -> fails negate_services -> DENY
            (
                mk_flow(
                    Ipv4Addr::new(10, 0, 2, 10),
                    Ipv4Addr::new(192, 0, 2, 50),
                    6,
                    443,
                ),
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
