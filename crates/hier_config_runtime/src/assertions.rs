//! Structured pass/fail assertions evaluator for `GET /api/v1/snapshots/{id}/assertions`
//! and `POST /api/v1/snapshots/{id}/assertions/run`.
//!
//! Combines built-in fleet health & hygiene assertions, declarative scenario `checks`,
//! embedded scenario `audit_suite`, and optional custom [`NetworkAuditSuite`] JSON policies,
//! attaching structured [`AssertionFailureDiagnosis`] root-cause attribution (blame location,
//! 3-stage zero-row disambiguation, and concrete witness hop traces) and sorting failing
//! assertions to the top.

use std::collections::{BTreeMap, BTreeSet};

use hier_config_dataplane::{Dataplane, FlowDisposition, Trace};
pub use hier_config_questions::audit::batch_planner::AssertionBatchMetrics;
use hier_config_questions::audit::batch_planner::{SharedTableCache, SnapshotQueryIndex};
use hier_config_questions::{AuditFinding, NetworkAuditSuite};
use hier_config_questions_core::{AnswerRow, AnswerTable, AnswerValue};
use hier_config_symbolic::Flow;
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::datasets::LoadedDataset;
use crate::error::ServerError;
use crate::questions::{
    dispatch_question, dispatch_resiliency_with_cached_failover, expand_node_patterns,
};
use crate::reachability::{RichTraceHopDto, enrich_trace_hops};

/// Maximum number of devices hydrated in a single lazy connected-component cone batch.
pub const MAX_LAZY_BATCH_DEVICES: usize = 64;

/// Soft memory ceiling (512 MiB) for a single lazy connected-component cone batch.
pub const MAX_LAZY_BATCH_MEMORY_BYTES: usize = 512 * 1024 * 1024;

/// Conservative per-device memory estimate (bytes) used to bound lazy cone batch sizes.
const ESTIMATED_BYTES_PER_LAZY_DEVICE: usize = 4 * 1024 * 1024;

/// Pinpoints the exact device, interface, VRF, ACL/policy rule, and CLI line responsible
/// for an assertion failure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AssertionBlameLocation {
    /// Device hostname responsible for the drop or misconfiguration.
    pub device: String,
    /// Optional ingress/egress interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Optional VRF name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Optional ACL, firewall zone policy, route-policy, or structure name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// Optional 1-based rule index or sequence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_seq: Option<u32>,
    /// Optional human-readable matched line or diagnostic snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
}

/// Disambiguates *why* a table/RIB/session assertion observed zero matching rows:
/// 1. `"empty_node_scope"` — the `nodes` filter matched 0 devices in the snapshot.
/// 2. `"adjacency_obstructed"` — nodes matched, but underlying BGP/OSPF/IS-IS/IPsec/VXLAN
///    adjacencies failed to establish.
/// 3. `"row_filter_rejected"` — rows existed before filtering, but `row_filter` or `expect`
///    predicates rejected all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ZeroRowStageDiagnosis {
    /// Disambiguation stage (`"empty_node_scope"` | `"adjacency_obstructed"` | `"row_filter_rejected"`).
    pub stage: String,
    /// Number of devices matched by the assertion's node filter.
    pub matched_nodes_count: usize,
    /// Total rows returned by the underlying question prior to `row_filter` / `expect.rows`.
    pub total_rows_before_filter: usize,
    /// Sample obstructed peer descriptions when `stage == "adjacency_obstructed"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obstructed_peers: Vec<String>,
    /// Actionable explanation of why zero rows matched.
    pub explanation: String,
}

/// Concrete witness 5-tuple and enriched hop trace proving an assertion failure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AssertionWitnessDto {
    /// Concrete witness source IP address.
    pub src_ip: String,
    /// Concrete witness destination IP address.
    pub dst_ip: String,
    /// Protocol name (`"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`, or number).
    pub protocol: String,
    /// Optional L4 source port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    /// Optional L4 destination port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    /// Enriched hop-by-hop trace cards for 1-click "Open Witness in Studio".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hops: Vec<RichTraceHopDto>,
}

/// Structured source-configuration provenance citation attached to hop cards
/// and assertion failure diagnoses (`file:L12-L15` + verbatim vendor stanza).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ConfigCitationDto {
    /// Canonical device hostname owning the cited stanza.
    pub device: String,
    /// Optional source file path or logical filename for the device configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// 1-based inclusive starting line number in the raw configuration text.
    pub line_start: usize,
    /// 1-based inclusive ending line number in the raw configuration text.
    pub line_end: usize,
    /// Verbatim vendor configuration stanza extracted from `line_start..=line_end`.
    pub stanza: String,
}

impl From<hier_config_ir::ConfigCitation> for ConfigCitationDto {
    fn from(c: hier_config_ir::ConfigCitation) -> Self {
        Self {
            device: c.device,
            source_file: c.source_file,
            line_start: c.line_start,
            line_end: c.line_end,
            stanza: c.stanza,
        }
    }
}

impl From<&hier_config_ir::ConfigCitation> for ConfigCitationDto {
    fn from(c: &hier_config_ir::ConfigCitation) -> Self {
        Self {
            device: c.device.clone(),
            source_file: c.source_file.clone(),
            line_start: c.line_start,
            line_end: c.line_end,
            stanza: c.stanza.clone(),
        }
    }
}

/// Structured root-cause diagnosis attached to failing [`AssertionItem`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AssertionFailureDiagnosis {
    /// Canonical machine-readable failure classification (`"BLOCKED_BY_ACL"`,
    /// `"BLOCKED_BY_ZONE_POLICY"`, `"BLOCKED_BY_COPP_OR_LO0"`, `"NO_ROUTE"`,
    /// `"NULL_ROUTED"`, `"MTU_EXCEEDED"`, `"ASYMMETRIC_FIREWALL_DROP"`,
    /// `"MPLS_LSP_BROKEN"`, `"VXLAN_UNDERLAY_BLOCKED"`, `"TTL_EXCEEDED_MULTIHOP"`,
    /// `"GTSM_TTL_TOO_LOW"`, `"BOTH_PEERS_PASSIVE"`, `"ISOLATION_BREACHED"`,
    /// `"EMPTY_NODE_SCOPE"`, `"ADJACENCY_OBSTRUCTED"`, `"ROW_FILTER_REJECTED"`, etc.).
    pub failure_kind: String,
    /// Optional pinpoint blame location (`device`, `interface`, `vrf`, `rule_name`, `rule_seq`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blame: Option<AssertionBlameLocation>,
    /// Optional 3-stage zero-row disambiguation for table/RIB/session assertions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_row_stage: Option<ZeroRowStageDiagnosis>,
    /// Optional concrete packet witness and enriched hop trace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<AssertionWitnessDto>,
    /// Concise root-cause explanation suitable for operators and AI agents.
    pub explanation: String,
    /// Optional resolved source-configuration provenance citations (`file:L12-L15` + stanza).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<ConfigCitationDto>,
}

/// Canonical 7 primary assertion pillars `(slug, label)` in display order.
pub const CANONICAL_ASSERTION_PILLARS: &[(&str, &str)] = &[
    ("routing", "Routing"),
    ("reachability", "Reachability"),
    ("security", "Security"),
    ("resiliency", "Resiliency"),
    ("fabric_overlay", "Fabric & Overlay"),
    ("cloud_wan", "Cloud & WAN"),
    ("hygiene", "Hygiene"),
];

/// Canonical 3 operator persona facet tags `(slug, label)` in display order.
pub const CANONICAL_PERSONA_TAGS: &[(&str, &str)] = &[
    ("enterprise", "Enterprise"),
    ("service_provider", "Service Provider"),
    ("hyperscaler", "Hyperscaler"),
];

/// Canonical 18 technical sub-domain facet tags `(slug, label)` in display order.
pub const CANONICAL_TECHNICAL_TAGS: &[(&str, &str)] = &[
    ("bgp_peering", "BGP & Peering"),
    ("route_leak_rpki", "Route-Leak & RPKI"),
    ("igp_convergence", "IGP & Convergence"),
    ("route_policy", "Route Policy"),
    ("zero_trust", "Zero-Trust"),
    ("firewall_acl_nat", "Firewall, ACL & NAT"),
    ("copp_hardening", "CoPP & Hardening"),
    ("spof_blast_radius", "SPOF & Blast Radius"),
    ("ha_mlag_fhrp", "HA, MLAG & FHRP"),
    ("bfd_recovery_slo", "BFD & Recovery SLO"),
    ("clos_ecmp", "Clos & ECMP"),
    ("evpn_vxlan", "EVPN & VXLAN"),
    ("mpls_sr_srv6", "MPLS, SR-TE & SRv6"),
    ("mtu_pmtud", "MTU & PMTUD"),
    ("multicast_mvpn", "Multicast & MVPN"),
    ("multi_cloud", "Multi-Cloud"),
    ("sdwan_wan", "SD-WAN & Tunnels"),
    ("config_epistemic", "Config & Epistemic"),
];

const ACRONYM_WORDS: &[&str] = &[
    "acl", "bfd", "bgp", "cde", "clos", "copp", "dmvpn", "ecmp", "evpn", "fhrp", "gre", "gtsm",
    "ha", "hsrp", "igp", "ip", "ipsec", "ipv4", "ipv6", "isis", "l2", "l3", "l3vpn", "ldp", "lo0",
    "md5", "mlag", "mpls", "mtu", "mvpn", "nac", "nat", "nat64", "nfv", "ospf", "pbr", "pci",
    "pim", "pmtud", "qos", "rib", "rpki", "rsvp", "sdwan", "sla", "slo", "snmp", "sp", "spof",
    "sr", "srv6", "ssh", "stp", "tacacs", "tcam", "tcp", "udp", "vip", "vlan", "vpc", "vpn", "vrf",
    "vrrp", "vxlan", "wan",
];

fn title_case_slug(raw: &str) -> String {
    let words: Vec<String> = raw
        .split(['_', '-', ' ', '/'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let lower = w.to_ascii_lowercase();
            if ACRONYM_WORDS.contains(&lower.as_str()) {
                lower.to_ascii_uppercase()
            } else {
                let mut chars = lower.chars();
                match chars.next() {
                    Some(first) => {
                        let mut s = first.to_uppercase().to_string();
                        s.push_str(chars.as_str());
                        s
                    }
                    None => String::new(),
                }
            }
        })
        .collect();
    if words.is_empty() {
        "General".to_string()
    } else {
        words.join(" ")
    }
}

/// Formats a canonical or custom assertion pillar slug into a clean operator-facing label.
#[must_use]
pub fn format_assertion_pillar_label(slug: &str) -> String {
    let key = slug.trim().to_ascii_lowercase();
    for &(s, label) in CANONICAL_ASSERTION_PILLARS {
        if s == key {
            return label.to_string();
        }
    }
    title_case_slug(&key)
}

/// Formats a persona, technical sub-domain, or custom assertion tag into a clean human-readable label.
#[must_use]
pub fn format_assertion_tag_label(slug: &str) -> String {
    let key = slug.trim().to_ascii_lowercase();
    for &(s, label) in CANONICAL_PERSONA_TAGS
        .iter()
        .chain(CANONICAL_TECHNICAL_TAGS.iter())
    {
        if s == key {
            return label.to_string();
        }
    }
    title_case_slug(&key)
}

fn push_unique_tag(tags: &mut Vec<String>, tag: &str) {
    if !tag.is_empty() && !tags.iter().any(|existing| existing == tag) {
        tags.push(tag.to_string());
    }
}

fn push_normalized_tag(tags: &mut Vec<String>, raw: &str) {
    let cleaned = raw
        .trim()
        .to_ascii_lowercase()
        .replace(['-', ' ', '/'], "_");
    if cleaned.is_empty() {
        return;
    }
    match cleaned.as_str() {
        "sp" | "sp_core" | "sp_l3vpn" => push_unique_tag(tags, "service_provider"),
        "sp_mpls" => {
            push_unique_tag(tags, "service_provider");
            push_unique_tag(tags, "mpls_sr_srv6");
        }
        "enterprise_campus" | "campus" => push_unique_tag(tags, "enterprise"),
        "hyperscaler_clos" | "dc_clos" => {
            push_unique_tag(tags, "hyperscaler");
            push_unique_tag(tags, "clos_ecmp");
        }
        "bgp" | "ebgp" | "ibgp" | "peering" => push_unique_tag(tags, "bgp_peering"),
        "rpki" | "route_leak" | "bogon" => push_unique_tag(tags, "route_leak_rpki"),
        "ospf" | "isis" | "igp" | "eigrp" | "rip" => push_unique_tag(tags, "igp_convergence"),
        "policy" | "route_map" | "prefix_list" => push_unique_tag(tags, "route_policy"),
        "acl" | "firewall" | "nat" | "nat64" | "filter" | "zone_policy" => {
            push_unique_tag(tags, "firewall_acl_nat");
        }
        "copp" | "hardening" | "control_plane" => push_unique_tag(tags, "copp_hardening"),
        "spof" | "blast_radius" => push_unique_tag(tags, "spof_blast_radius"),
        "ha" | "mlag" | "vpc" | "fhrp" | "vrrp" | "hsrp" | "stp" => {
            push_unique_tag(tags, "ha_mlag_fhrp");
        }
        "bfd" | "recovery" | "slo" | "failover" => push_unique_tag(tags, "bfd_recovery_slo"),
        "clos" | "ecmp" | "multipath" => push_unique_tag(tags, "clos_ecmp"),
        "evpn" | "vxlan" => push_unique_tag(tags, "evpn_vxlan"),
        "mpls" | "sr" | "sr_te" | "srv6" | "ldp" | "rsvp" => {
            push_unique_tag(tags, "mpls_sr_srv6");
        }
        "mtu" | "pmtud" => push_unique_tag(tags, "mtu_pmtud"),
        "multicast" | "pim" | "mvpn" | "igmp" => push_unique_tag(tags, "multicast_mvpn"),
        "cloud" | "aws" | "azure" | "gcp" => push_unique_tag(tags, "multi_cloud"),
        "sdwan" | "wan" | "wan_overlay" | "tunnels" | "ipsec" | "dmvpn" | "gre" => {
            push_unique_tag(tags, "sdwan_wan");
        }
        "epistemic" | "config" | "hygiene" | "inventory" => {
            push_unique_tag(tags, "config_epistemic");
        }
        other => push_unique_tag(tags, other),
    }
}

#[allow(clippy::too_many_lines)]
fn infer_from_question_or_type(q_raw: &str, tags: &mut Vec<String>) -> &'static str {
    let q = q_raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match q.as_str() {
        "network_can_reach"
        | "traceroute"
        | "traceroute_question"
        | "reachability"
        | "differential_reachability" => "reachability",
        "bidirectional_reachability" | "bidirectional_traceroute" => {
            push_unique_tag(tags, "firewall_acl_nat");
            "reachability"
        }
        "network_cannot_reach" | "waypoint_required" => {
            push_unique_tag(tags, "zero_trust");
            push_unique_tag(tags, "firewall_acl_nat");
            "security"
        }
        "no_shadowed_acls" | "filter_line_reachability" | "search_filters" | "test_filters" => {
            push_unique_tag(tags, "firewall_acl_nat");
            "security"
        }
        "zero_control_plane_security_issues" | "control_plane_security" => {
            push_unique_tag(tags, "copp_hardening");
            push_unique_tag(tags, "bgp_peering");
            "security"
        }
        "bgp_adjacency"
        | "bgp_session_compatibility"
        | "bgp_session_status"
        | "bgp_sessions"
        | "bgp_edges"
        | "bgp_rib"
        | "bgp_peer_configuration"
        | "bgp_process_configuration" => {
            push_unique_tag(tags, "bgp_peering");
            "routing"
        }
        "route_leak_contained" | "route_leak_simulation" => {
            push_unique_tag(tags, "route_leak_rpki");
            push_unique_tag(tags, "bgp_peering");
            "routing"
        }
        "ospf_adjacency"
        | "ospf_session_compatibility"
        | "ospf_session_status"
        | "ospf_sessions"
        | "ospf_edges"
        | "ospf_interface_configuration"
        | "ospf_area_configuration"
        | "ospf_process_configuration"
        | "isis_adjacency"
        | "isis_session_compatibility"
        | "isis_sessions"
        | "isis_edges"
        | "l3_adjacency"
        | "l3_edges"
        | "no_forwarding_loops"
        | "detect_loops"
        | "forwarding_loops"
        | "routes"
        | "lpm_routes"
        | "adjacency_obstructions" => {
            push_unique_tag(tags, "igp_convergence");
            "routing"
        }
        "no_protocol_adjacency" => {
            push_unique_tag(tags, "bgp_peering");
            push_unique_tag(tags, "zero_trust");
            "security"
        }
        "prefix_tracer" => {
            push_unique_tag(tags, "bgp_peering");
            push_unique_tag(tags, "route_policy");
            "routing"
        }
        "test_route_policies" | "search_route_policies" | "policy_path" | "defined_structures" => {
            push_unique_tag(tags, "route_policy");
            "routing"
        }
        "no_connectivity_regression"
        | "zero_resiliency_issues"
        | "resiliency_scanner"
        | "resiliency_issues"
        | "resiliency_posture" => {
            push_unique_tag(tags, "spof_blast_radius");
            push_unique_tag(tags, "ha_mlag_fhrp");
            push_unique_tag(tags, "bfd_recovery_slo");
            "resiliency"
        }
        "mlag_properties"
        | "stp_topology"
        | "stp_root_bridge"
        | "vrrp_properties"
        | "hsrp_properties"
        | "vrrp_hsrp_properties" => {
            push_unique_tag(tags, "ha_mlag_fhrp");
            "resiliency"
        }
        "multipath_consistency"
        | "loopback_multipath_consistency"
        | "subnet_multipath_consistency" => {
            push_unique_tag(tags, "clos_ecmp");
            "fabric_overlay"
        }
        "evpn_rib" | "vxlan_vni_properties" | "vxlan_edges" | "vxlan_underlay_reachability" => {
            push_unique_tag(tags, "evpn_vxlan");
            "fabric_overlay"
        }
        "ipsec_session_status" | "ipsec_edges" | "sdwan_sla_compliance" => {
            push_unique_tag(tags, "sdwan_wan");
            "cloud_wan"
        }
        "zero_undefined_references"
        | "undefined_references"
        | "unused_structures"
        | "unknowns_ledger"
        | "site_symmetry" => {
            push_unique_tag(tags, "config_epistemic");
            "hygiene"
        }
        "management_posture" => {
            push_unique_tag(tags, "copp_hardening");
            push_unique_tag(tags, "config_epistemic");
            "hygiene"
        }
        _ => {
            if q.contains("rpki") || q.contains("leak") {
                push_unique_tag(tags, "route_leak_rpki");
                return "routing";
            }
            if q.contains("bgp") {
                push_unique_tag(tags, "bgp_peering");
                return "routing";
            }
            if q.contains("ospf") || q.contains("isis") || q.contains("eigrp") || q.contains("rip")
            {
                push_unique_tag(tags, "igp_convergence");
                return "routing";
            }
            if q.contains("bfd") {
                push_unique_tag(tags, "bfd_recovery_slo");
                return "resiliency";
            }
            if q.contains("mlag")
                || q.contains("vrrp")
                || q.contains("hsrp")
                || q.contains("fhrp")
                || q.contains("stp")
            {
                push_unique_tag(tags, "ha_mlag_fhrp");
                return "resiliency";
            }
            if q.contains("resilien") || q.contains("spof") || q.contains("failover") {
                push_unique_tag(tags, "spof_blast_radius");
                return "resiliency";
            }
            if q.contains("evpn") || q.contains("vxlan") {
                push_unique_tag(tags, "evpn_vxlan");
                return "fabric_overlay";
            }
            if q.contains("multipath") || q.contains("ecmp") || q.contains("clos") {
                push_unique_tag(tags, "clos_ecmp");
                return "fabric_overlay";
            }
            if q.contains("mpls")
                || q.contains("srv6")
                || q.contains("sr_te")
                || q.contains("l3vpn")
                || q.contains("ldp")
            {
                push_unique_tag(tags, "mpls_sr_srv6");
                return "fabric_overlay";
            }
            if q.contains("multicast") || q.contains("pim") || q.contains("mvpn") {
                push_unique_tag(tags, "multicast_mvpn");
                return "fabric_overlay";
            }
            if q.contains("mtu") || q.contains("pmtud") {
                push_unique_tag(tags, "mtu_pmtud");
                return "fabric_overlay";
            }
            if q.contains("cloud") || q.contains("aws") || q.contains("azure") || q.contains("gcp")
            {
                push_unique_tag(tags, "multi_cloud");
                return "cloud_wan";
            }
            if q.contains("sdwan")
                || q.contains("ipsec")
                || q.contains("dmvpn")
                || q.contains("tunnel")
            {
                push_unique_tag(tags, "sdwan_wan");
                return "cloud_wan";
            }
            if q.contains("acl")
                || q.contains("filter")
                || q.contains("nat")
                || q.contains("zone")
                || q.contains("firewall")
            {
                push_unique_tag(tags, "firewall_acl_nat");
                return "security";
            }
            if q.contains("nac") || q.contains("dot1x") || q.contains("zero_trust") {
                push_unique_tag(tags, "zero_trust");
                return "security";
            }
            if q.contains("copp") {
                push_unique_tag(tags, "copp_hardening");
                return "security";
            }
            if q.contains("reach") || q.contains("trace") || q.contains("vip") || q.contains("slb")
            {
                return "reachability";
            }
            if q.contains("route_polic") || q.contains("policy") {
                push_unique_tag(tags, "route_policy");
                return "routing";
            }
            push_unique_tag(tags, "config_epistemic");
            "hygiene"
        }
    }
}

/// Normalizes raw assertion categories and question/audit types into one of the 7 canonical
/// operator pillars (`routing`, `reachability`, `security`, `resiliency`, `fabric_overlay`,
/// `cloud_wan`, `hygiene`) plus deduplicated persona & technical facet tags.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn canonicalize_category_and_tags(
    raw_cat: Option<&str>,
    question_or_type: &str,
    explicit_tags: &[String],
) -> (String, Vec<String>) {
    let mut tags: Vec<String> = Vec::new();
    for t in explicit_tags {
        push_normalized_tag(&mut tags, t);
    }

    let mut q_tags: Vec<String> = Vec::new();
    let q_pillar = infer_from_question_or_type(question_or_type, &mut q_tags);

    let cat_norm =
        raw_cat.map_or_default(|s| s.trim().to_ascii_lowercase().replace(['-', ' '], "_"));

    let pillar = match cat_norm.as_str() {
        "routing" => "routing",
        "reachability" | "reachability_positive" | "forwarding" => "reachability",
        "security" => "security",
        "resiliency" => "resiliency",
        "fabric_overlay" => "fabric_overlay",
        "cloud_wan" => "cloud_wan",
        "hygiene" => "hygiene",
        "rib_convergence" | "bgp" | "obstruction_diagnosis" => {
            push_unique_tag(&mut tags, "bgp_peering");
            "routing"
        }
        "routing_igp" | "ospf" | "isis" | "igp" => {
            push_unique_tag(&mut tags, "igp_convergence");
            "routing"
        }
        "policy_verification" | "policy" => {
            push_unique_tag(&mut tags, "route_policy");
            "routing"
        }
        "route_leak" | "rpki" => {
            push_unique_tag(&mut tags, "route_leak_rpki");
            "routing"
        }
        "bidirectional" => {
            push_unique_tag(&mut tags, "firewall_acl_nat");
            "reachability"
        }
        "load_balancer_nfv" | "services" => {
            push_unique_tag(&mut tags, "enterprise");
            "reachability"
        }
        "reachability_negative" => {
            push_unique_tag(&mut tags, "zero_trust");
            push_unique_tag(&mut tags, "firewall_acl_nat");
            "security"
        }
        "zero_trust" => {
            push_unique_tag(&mut tags, "zero_trust");
            push_unique_tag(&mut tags, "enterprise");
            "security"
        }
        "filter_verification" | "tcam" => {
            push_unique_tag(&mut tags, "firewall_acl_nat");
            "security"
        }
        "failover" | "perturbation_resiliency" | "perturbation_remediation" => {
            push_unique_tag(&mut tags, "spof_blast_radius");
            push_unique_tag(&mut tags, "bfd_recovery_slo");
            "resiliency"
        }
        "ha" | "switching" => {
            push_unique_tag(&mut tags, "ha_mlag_fhrp");
            push_unique_tag(&mut tags, "enterprise");
            "resiliency"
        }
        "hyperscaler_clos" | "hyperscaler" => {
            push_unique_tag(&mut tags, "clos_ecmp");
            push_unique_tag(&mut tags, "hyperscaler");
            "fabric_overlay"
        }
        "evpn_vxlan" | "overlay" => {
            push_unique_tag(&mut tags, "evpn_vxlan");
            push_unique_tag(&mut tags, "hyperscaler");
            "fabric_overlay"
        }
        "multipath" => {
            push_unique_tag(&mut tags, "clos_ecmp");
            "fabric_overlay"
        }
        "sp_core" | "sp_mpls" | "mpls" | "srv6" | "ipv6" => {
            push_unique_tag(&mut tags, "mpls_sr_srv6");
            push_unique_tag(&mut tags, "service_provider");
            "fabric_overlay"
        }
        "sp_l3vpn" => {
            push_unique_tag(&mut tags, "mpls_sr_srv6");
            push_unique_tag(&mut tags, "bgp_peering");
            push_unique_tag(&mut tags, "service_provider");
            "fabric_overlay"
        }
        "srv6_nat64" => {
            push_unique_tag(&mut tags, "mpls_sr_srv6");
            push_unique_tag(&mut tags, "firewall_acl_nat");
            push_unique_tag(&mut tags, "service_provider");
            "fabric_overlay"
        }
        "multicast" => {
            push_unique_tag(&mut tags, "multicast_mvpn");
            push_unique_tag(&mut tags, "service_provider");
            "fabric_overlay"
        }
        "multi_cloud" | "cloud" => {
            push_unique_tag(&mut tags, "multi_cloud");
            push_unique_tag(&mut tags, "hyperscaler");
            "cloud_wan"
        }
        "wan_overlay" | "tunnels" | "sdwan" => {
            push_unique_tag(&mut tags, "sdwan_wan");
            push_unique_tag(&mut tags, "enterprise");
            "cloud_wan"
        }
        "enterprise_campus" | "enterprise" => {
            push_unique_tag(&mut tags, "enterprise");
            q_pillar
        }
        "symbolic_bdd" => {
            push_unique_tag(&mut tags, "config_epistemic");
            q_pillar
        }
        "hygiene_posture" | "management" => {
            push_unique_tag(&mut tags, "copp_hardening");
            push_unique_tag(&mut tags, "config_epistemic");
            "hygiene"
        }
        "epistemic" | "inventory" | "specifiers" | "specifier" | "topology_tables" | "topology"
        | "answer" => {
            push_unique_tag(&mut tags, "config_epistemic");
            "hygiene"
        }
        "" | "scenario" | "custom" | "audit" | "assertions" => q_pillar,
        other => {
            push_normalized_tag(&mut tags, other);
            q_pillar
        }
    };

    // Merge question-derived technical tags when they match the pillar or when no technical tags exist yet.
    let has_tech_tag = tags
        .iter()
        .any(|t| !CANONICAL_PERSONA_TAGS.iter().any(|&(p, _)| p == t));
    for qt in q_tags {
        if !has_tech_tag || qt != "config_epistemic" {
            push_unique_tag(&mut tags, &qt);
        }
    }

    (pillar.to_string(), tags)
}

fn enrich_context_tags(text_hint: &str, nodes: &[String], tags: &mut Vec<String>) {
    let lower = text_hint.to_ascii_lowercase();
    for node in nodes {
        let nl = node.to_ascii_lowercase();
        if nl.starts_with("ent-") || nl.starts_with("campus-") || nl.starts_with("branch-") {
            push_unique_tag(tags, "enterprise");
        } else if nl.starts_with("sp-") || nl.starts_with("pe-") || nl.starts_with("p-") {
            push_unique_tag(tags, "service_provider");
        } else if nl.starts_with("dc-")
            || nl.starts_with("clos-")
            || nl.starts_with("spine-")
            || nl.starts_with("leaf-")
            || nl.starts_with("aws-")
            || nl.starts_with("az-")
            || nl.starts_with("gcp-")
        {
            push_unique_tag(tags, "hyperscaler");
        }
    }
    if lower.contains("ent-") || lower.contains("campus") || lower.contains("branch") {
        push_unique_tag(tags, "enterprise");
    }
    if lower.contains("sp-")
        || lower.contains("l3vpn")
        || lower.contains("mpls")
        || lower.contains("srv6")
    {
        push_unique_tag(tags, "service_provider");
    }
    if lower.contains("dc-")
        || lower.contains("clos")
        || lower.contains("spine")
        || lower.contains("evpn")
    {
        push_unique_tag(tags, "hyperscaler");
    }
    if lower.contains("rpki")
        || lower.contains("route-leak")
        || lower.contains("route_leak")
        || lower.contains("bogon")
    {
        push_unique_tag(tags, "route_leak_rpki");
    }
    if lower.contains("mtu") || lower.contains("pmtud") || lower.contains("jumbo") {
        push_unique_tag(tags, "mtu_pmtud");
    }
    if lower.contains("bfd") || lower.contains("recovery") || lower.contains("slo") {
        push_unique_tag(tags, "bfd_recovery_slo");
    }
    if lower.contains("spof") || lower.contains("blast") {
        push_unique_tag(tags, "spof_blast_radius");
    }
    if lower.contains("copp")
        || lower.contains("protect_re")
        || lower.contains("gtsm")
        || lower.contains("md5")
    {
        push_unique_tag(tags, "copp_hardening");
    }
}

/// Structured, human-auditable rule definition and sample witness rows attached to an
/// [`AssertionItem`], enabling operators to inspect the exact query, scope, parameters,
/// expectation predicate, and returned witness rows without guessing from row counts alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AssertionRuleDto {
    /// Rule origin (`"scenario_check"`, `"audit_suite"`, `"custom_suite"`, `"attached_suite"`, `"builtin"`).
    pub kind: String,
    /// Underlying question name or audit assertion type (e.g. `"test_filters_checked"`, `"network_cannot_reach"`).
    pub question: String,
    /// Explicit target devices / hosts scoped by this rule (empty when fleet-wide).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<String>,
    /// Raw JSON parameters passed to the underlying question or audit assertion.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub params: Value,
    /// Raw JSON expectation predicate (`expect` object for scenario/suite checks or audit invariant).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub expect: Value,
    /// Up to 8 sample rows returned by the underlying question (concrete witness data).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_rows: Vec<BTreeMap<String, Value>>,
    /// Total rows returned by the underlying question before sample capping.
    #[serde(default)]
    pub total_rows: usize,
}

/// A single structured pass/fail assertion result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AssertionItem {
    /// Machine-readable or human-readable assertion name.
    pub name: String,
    /// Canonical primary operator pillar (`"routing"`, `"reachability"`, `"security"`,
    /// `"resiliency"`, `"fabric_overlay"`, `"cloud_wan"`, `"hygiene"`).
    pub category: String,
    /// Multi-tag persona & technical sub-domain facets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// `true` if the assertion passed, `false` if it failed.
    pub passed: bool,
    /// Severity level (`"critical"`, `"high"`, `"medium"`, `"low"`, `"info"`).
    pub severity: String,
    /// Concise single-line summary.
    pub summary: String,
    /// Detailed explanation or sample offending rows.
    pub details: String,
    /// Expected condition.
    pub expected: String,
    /// Observed actual outcome.
    pub actual: String,
    /// Structured root-cause diagnosis populated when `passed == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<AssertionFailureDiagnosis>,
    /// Structured rule definition (`question`, `params`, `expect`) and sample witness rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<AssertionRuleDto>,
}

/// Optional request body for `POST /api/v1/snapshots/{id}/assertions/run`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RunAssertionsRequest {
    /// Optional custom `NetworkAuditSuite` JSON policy to evaluate alongside built-in checks.
    #[serde(default)]
    pub suite: Option<Value>,
    /// Optional attached suite ID (from `GET /api/v1/snapshots/{id}/assertions/suites`, or `"all"`).
    #[serde(default)]
    pub suite_id: Option<String>,
    /// Optional device names or glob patterns (e.g. `["site01-*"]`) to scope evaluation.
    #[serde(default)]
    pub nodes: Vec<String>,
}

/// Aggregated pass/fail assertions response with failing assertions sorted FIRST.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AssertionsResponse {
    /// Snapshot ID evaluated.
    pub snapshot_id: String,
    /// `true` only when every evaluated assertion passed.
    pub passed: bool,
    /// Total number of assertions evaluated.
    pub total: usize,
    /// Number of passing assertions.
    pub passed_count: usize,
    /// Number of failing assertions.
    pub failed_count: usize,
    /// Evaluated assertions sorted with failures (`passed == false`) FIRST.
    pub assertions: Vec<AssertionItem>,
    /// Monotonic server revision.
    pub revision: u64,
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn proto_name(proto: u8) -> String {
    match proto {
        1 => "icmp".to_string(),
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        47 => "gre".to_string(),
        50 => "esp".to_string(),
        51 => "ah".to_string(),
        58 => "icmpv6".to_string(),
        89 => "ospf".to_string(),
        other => other.to_string(),
    }
}

struct IncompatSummary {
    count: usize,
    samples: Vec<String>,
    first_blame: Option<AssertionBlameLocation>,
}

fn count_incompatible(table: &AnswerTable, col: &str, ok_values: &[&str]) -> IncompatSummary {
    let mut samples = Vec::new();
    let mut first_blame = None;
    for row in table.iter_cow() {
        let status = row
            .get(col)
            .or_else(|| row.get("status"))
            .and_then(AnswerValue::as_str)
            .unwrap_or("UNKNOWN");
        let is_passive_stub = status.eq_ignore_ascii_case("PASSIVE")
            && (row
                .get("remote_node")
                .is_none_or(|v| matches!(v, AnswerValue::Null))
                || row
                    .get("remote_area")
                    .is_none_or(|v| matches!(v, AnswerValue::Null)));
        if !is_passive_stub && !ok_values.iter().any(|ok| status.eq_ignore_ascii_case(ok)) {
            let node = row
                .get("node")
                .or_else(|| row.get("local_node"))
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            let remote = row
                .get("remote_node")
                .or_else(|| row.get("remote_ip"))
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            if first_blame.is_none() {
                first_blame = Some(AssertionBlameLocation {
                    device: node.to_string(),
                    interface: row
                        .get("local_interface")
                        .or_else(|| row.get("interface"))
                        .and_then(AnswerValue::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    vrf: row
                        .get("vrf")
                        .and_then(AnswerValue::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string),
                    rule_name: None,
                    rule_seq: None,
                    line: Some(format!("{node} -> {remote}: {status}")),
                });
            }
            samples.push(format!("{node} -> {remote}: {status}"));
        }
    }
    IncompatSummary {
        count: samples.len(),
        samples,
        first_blame,
    }
}

#[derive(Default)]
struct CountAccum {
    count: usize,
    blame: Option<AssertionBlameLocation>,
}

impl CountAccum {
    fn add_table(&mut self, tbl: &AnswerTable) {
        self.count += tbl.len();
        if self.blame.is_none() {
            self.blame = extract_first_row_blame(tbl);
        }
    }
}

#[derive(Default)]
struct SessionAccum {
    total: usize,
    bad: usize,
    samples: Vec<String>,
    blame: Option<AssertionBlameLocation>,
}

impl SessionAccum {
    fn add_table(&mut self, tbl: &AnswerTable, col: &str, ok_values: &[&str], sample_cap: usize) {
        self.total += tbl.len();
        let inc = count_incompatible(tbl, col, ok_values);
        self.bad += inc.count;
        if self.blame.is_none() {
            self.blame = inc.first_blame;
        }
        for s in inc.samples {
            if self.samples.len() < sample_cap {
                self.samples.push(s);
            }
        }
    }

    fn into_item(
        self,
        name: &str,
        category: &str,
        tags: &[&str],
        proto: &str,
        ok_detail: &str,
    ) -> AssertionItem {
        let passed = self.bad == 0;
        let details = if passed {
            format!("Evaluated {} {ok_detail}", self.total)
        } else {
            self.samples.join("; ")
        };
        let diagnosis = (!passed).then(|| AssertionFailureDiagnosis {
            failure_kind: format!("{}_SESSION_INCOMPATIBLE", proto.replace('-', "_")),
            blame: self.blame,
            zero_row_stage: None,
            witness: None,
            explanation: format!(
                "{} of {} {proto} session(s) failed compatibility: {details}",
                self.bad, self.total
            ),
            citations: Vec::new(),
        });
        AssertionItem {
            name: name.to_string(),
            category: category.to_string(),
            tags: tags.iter().map(|t| (*t).to_string()).collect(),
            passed,
            severity: "high".to_string(),
            summary: if self.total == 0 {
                format!("No {proto} sessions configured")
            } else if passed {
                format!("All {} {proto} session(s) are compatible", self.total)
            } else {
                format!(
                    "{}/{} {proto} session(s) incompatible",
                    self.bad, self.total
                )
            },
            details,
            expected: format!("0 incompatible {proto} sessions"),
            actual: format!("{} incompatible of {}", self.bad, self.total),
            diagnosis,
            rule: Some(AssertionRuleDto {
                kind: "builtin".to_string(),
                question: name.to_string(),
                target_nodes: Vec::new(),
                params: Value::Object(serde_json::Map::new()),
                expect: serde_json::json!({ "max_incompatible": 0 }),
                sample_rows: Vec::new(),
                total_rows: self.total,
            }),
        }
    }
}

#[derive(Default)]
struct HygieneAccumulator {
    loops: CountAccum,
    bgp: SessionAccum,
    ospf: SessionAccum,
    isis: SessionAccum,
    resiliency: CountAccum,
    resiliency_samples: Vec<String>,
    cp_security: CountAccum,
    cp_security_samples: Vec<String>,
    undef: CountAccum,
    undef_samples: Vec<String>,
    shadow: CountAccum,
    multipath: CountAccum,
    mgmt: CountAccum,
}

impl HygieneAccumulator {
    #[allow(clippy::too_many_lines)]
    fn accumulate_with_shared_tables(
        &mut self,
        snap: &NetworkSnapshot,
        dp: &Dataplane,
        sample_cap: usize,
        shared_tables: &SharedTableCache,
    ) {
        // Run each internally-parallel heavy check sequentially (each already saturates
        // CPU cores via its own worker pool) so peak live BddArena/FddArena/Dataplane
        // fork memory stays bounded instead of multiplying across nested thread pools.
        let _ = shared_tables.detect_loops(dp);
        let _ = shared_tables.resiliency_table(dp);
        let _ = shared_tables.filter_line_reachability(snap, None);
        let _ = shared_tables.multipath_consistency(dp);
        let _ = shared_tables.bgp_compat(dp);
        let _ = shared_tables.ospf_compat(dp);
        let _ = shared_tables.isis_compat(dp);
        let _ = shared_tables.cp_security_table(snap);
        let _ = shared_tables.undefined_references(snap);
        let _ = shared_tables.management_posture(snap);

        if let Ok(tbl) = shared_tables.detect_loops(dp) {
            self.loops.add_table(tbl);
        }
        self.bgp.add_table(
            &shared_tables.bgp_compat(dp).table,
            "status",
            &["UNIQUE_MATCH"],
            sample_cap,
        );
        self.ospf.add_table(
            &shared_tables.ospf_compat(dp).table,
            "status",
            &["UNIQUE_MATCH"],
            sample_cap,
        );
        self.isis.add_table(
            &shared_tables.isis_compat(dp).table,
            "status",
            &["UNIQUE_MATCH"],
            sample_cap,
        );

        let cp_tbl = shared_tables.cp_security_table(snap);
        self.cp_security.add_table(cp_tbl);
        for r in cp_tbl.slice_iter(0, sample_cap.saturating_sub(self.cp_security_samples.len())) {
            let node = r.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let sum = r
                .get("summary")
                .and_then(AnswerValue::as_str)
                .unwrap_or("control-plane security finding");
            self.cp_security_samples.push(format!("{node}: {sum}"));
        }

        let undef_tbl = shared_tables.undefined_references(snap);
        self.undef.add_table(undef_tbl);
        for r in undef_tbl.slice_iter(0, sample_cap.saturating_sub(self.undef_samples.len())) {
            let node = r.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let sname = r
                .get("structure_name")
                .or_else(|| r.get("name"))
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            self.undef_samples.push(format!("{node}: {sname}"));
        }

        self.mgmt.add_table(shared_tables.management_posture(snap));

        let res_tbl = shared_tables.resiliency_table(dp);
        self.resiliency.add_table(res_tbl);
        for r in res_tbl.slice_iter(0, sample_cap.saturating_sub(self.resiliency_samples.len())) {
            let node = r.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
            let res = r
                .get("resource")
                .and_then(AnswerValue::as_str)
                .unwrap_or("?");
            let sum = r
                .get("summary")
                .and_then(AnswerValue::as_str)
                .unwrap_or("resiliency finding");
            self.resiliency_samples
                .push(format!("{node} [{res}]: {sum}"));
        }

        if let Ok(tbl) = shared_tables.filter_line_reachability(snap, None) {
            self.shadow.add_table(tbl);
        }
        if let Ok(tbl) = shared_tables.multipath_consistency(dp) {
            self.multipath.add_table(tbl);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn push_items(self, loop_ok_details: &str, items: &mut Vec<AssertionItem>) {
        let lc = self.loops.count;
        items.push(zero_count_assertion(
            "zero_forwarding_loops",
            "routing",
            &["igp_convergence", "bgp_peering"],
            "critical",
            lc,
            "No forwarding loops detected",
            format!("{lc} forwarding loop(s) detected"),
            loop_ok_details,
            format!("Detected {lc} routing/forwarding loop flow class(es) in converged FIBs."),
            "0 forwarding loops",
            format!("{lc} forwarding loop(s)"),
            "ROUTING_LOOP",
            self.loops.blame,
        ));
        items.push(self.bgp.into_item(
            "bgp_session_compatibility",
            "routing",
            &["bgp_peering"],
            "BGP",
            "BGP peerings; all matched UNIQUE_MATCH.",
        ));
        items.push(self.ospf.into_item(
            "ospf_session_compatibility",
            "routing",
            &["igp_convergence"],
            "OSPF",
            "OSPF adjacencies; zero mismatches.",
        ));
        items.push(self.isis.into_item(
            "isis_session_compatibility",
            "routing",
            &["igp_convergence"],
            "IS-IS",
            "IS-IS adjacencies; zero mismatches.",
        ));
        let rc = self.resiliency.count;
        items.push(zero_count_assertion(
            "resiliency_posture",
            "resiliency",
            &[
                "spof_blast_radius",
                "ha_mlag_fhrp",
                "bfd_recovery_slo",
                "enterprise",
                "service_provider",
                "hyperscaler",
            ],
            "high",
            rc,
            "Resiliency & HA posture checks passed",
            format!("{rc} resiliency / SPOF / HA posture issue(s) found"),
            "Zero single points of failure, MLAG orphans, untracked statics, or recovery SLO violations.",
            self.resiliency_samples.join("; "),
            "0 resiliency posture issues",
            format!("{rc} issue(s)"),
            "RESILIENCY_POSTURE_ISSUE",
            self.resiliency.blame,
        ));
        let cpc = self.cp_security.count;
        items.push(zero_count_assertion(
            "control_plane_security",
            "security",
            &[
                "copp_hardening",
                "bgp_peering",
                "enterprise",
                "service_provider",
                "hyperscaler",
            ],
            "high",
            cpc,
            "Control-plane security & peering hardening checks passed",
            format!("{cpc} control-plane security finding(s) found"),
            "BGP authentication, max-prefix limits, eBGP policies, and CoPP posture verified.",
            self.cp_security_samples.join("; "),
            "0 control-plane security findings",
            format!("{cpc} finding(s)"),
            "CONTROL_PLANE_SECURITY_ISSUE",
            self.cp_security.blame,
        ));
        let uc = self.undef.count;
        items.push(zero_count_assertion(
            "zero_undefined_references",
            "hygiene",
            &["config_epistemic"],
            "high",
            uc,
            "No undefined structure references",
            format!("{uc} undefined structure reference(s) found"),
            "All referenced ACLs, prefix-lists, route-policies, and VRFs are defined.",
            self.undef_samples.join("; "),
            "0 undefined references",
            format!("{uc} undefined reference(s)"),
            "UNDEFINED_REFERENCE",
            self.undef.blame,
        ));
        let sc = self.shadow.count;
        items.push(zero_count_assertion(
            "zero_shadowed_acl_lines",
            "security",
            &["firewall_acl_nat"],
            "medium",
            sc,
            "No shadowed or unreachable ACL lines",
            format!("{sc} shadowed/unreachable ACL line(s) found"),
            "BDD filter-line reachability confirmed every ACL entry is reachable.",
            format!("{sc} ACL entries are completely shadowed by earlier rules."),
            "0 shadowed ACL lines",
            format!("{sc} shadowed line(s)"),
            "SHADOWED_ACL_LINE",
            self.shadow.blame,
        ));
        let mc = self.multipath.count;
        items.push(zero_count_assertion(
            "multipath_consistency",
            "fabric_overlay",
            &["clos_ecmp", "hyperscaler"],
            "medium",
            mc,
            "All ECMP paths have consistent forwarding dispositions",
            format!("{mc} ECMP multipath inconsistency(ies) detected"),
            "No flow equivalence classes diverge across equal-cost paths.",
            format!("Found {mc} flow class(es) with inconsistent ECMP dispositions."),
            "0 multipath inconsistencies",
            format!("{mc} inconsistency(ies)"),
            "MULTIPATH_INCONSISTENCY",
            self.multipath.blame,
        ));
        let mg = self.mgmt.count;
        items.push(zero_count_assertion(
            "management_posture",
            "hygiene",
            &["copp_hardening", "config_epistemic"],
            "low",
            mg,
            "Management plane posture checks passed",
            format!("{mg} management posture finding(s)"),
            "No insecure management-plane findings reported.",
            format!("{mg} device management posture check(s) flagged issues."),
            "0 management posture failures",
            format!("{mg} finding(s)"),
            "MANAGEMENT_POSTURE_FAILURE",
            self.mgmt.blame,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn zero_count_assertion(
    name: &str,
    category: &str,
    tags: &[&str],
    severity: &str,
    count: usize,
    ok_summary: &str,
    fail_summary: String,
    ok_details: &str,
    fail_details: String,
    expected: &str,
    actual: String,
    failure_kind: &str,
    blame: Option<AssertionBlameLocation>,
) -> AssertionItem {
    let passed = count == 0;
    let diagnosis = (!passed).then(|| AssertionFailureDiagnosis {
        failure_kind: failure_kind.to_string(),
        blame,
        zero_row_stage: None,
        witness: None,
        explanation: format!("{fail_summary}: {fail_details}"),
        citations: Vec::new(),
    });
    AssertionItem {
        name: name.to_string(),
        category: category.to_string(),
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
        passed,
        severity: severity.to_string(),
        summary: if passed {
            ok_summary.to_string()
        } else {
            fail_summary
        },
        details: if passed {
            ok_details.to_string()
        } else {
            fail_details
        },
        expected: expected.to_string(),
        actual,
        diagnosis,
        rule: Some(AssertionRuleDto {
            kind: "builtin".to_string(),
            question: name.to_string(),
            target_nodes: Vec::new(),
            params: Value::Object(serde_json::Map::new()),
            expect: serde_json::json!({ "max_findings": 0 }),
            sample_rows: Vec::new(),
            total_rows: count,
        }),
    }
}

/// Evaluates built-in fleet health & hygiene assertions, any scenario-defined `checks`,
/// and an optional custom `NetworkAuditSuite` JSON payload against `dataset`.
///
/// For large lazy file-backed fleets (`> 120` devices) on passive `GET /assertions` loads
/// when no explicit `scope_nodes` or custom suite are supplied, returns a fast zero-hydration
/// metadata/inventory assertion summary so initial SSR page renders remain sub-second.
/// Explicit `POST /assertions/run` calls use [`run_assertions_explicit`] to stream across
/// connected-component batches with zero device-count caps.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if an explicitly supplied custom audit suite JSON is invalid.
pub fn evaluate_assertions(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    revision: u64,
) -> Result<AssertionsResponse, ServerError> {
    evaluate_assertions_scoped(dataset, custom_suite, &[], revision)
}

fn nonempty_suite(custom_suite: Option<&Value>) -> Option<&Value> {
    custom_suite.filter(|v| !v.is_null() && v.as_object().is_some_and(|o| !o.is_empty()))
}

/// Evaluates assertions optionally scoped to `scope_nodes` (exact names or `*`/`?` globs).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if an explicitly supplied custom audit suite JSON is invalid
/// or if `scope_nodes` matches zero devices on a large lazy fleet.
pub fn evaluate_assertions_scoped(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    scope_nodes: &[String],
    revision: u64,
) -> Result<AssertionsResponse, ServerError> {
    evaluate_assertions_with_metrics(dataset, custom_suite, scope_nodes, revision).map(|(r, _)| r)
}

/// Like [`evaluate_assertions_scoped`], but also returns [`AssertionBatchMetrics`] describing
/// Stage 1 table reuse, Stage 2 reachability bucket coalescing, and lazy cone batch bounds.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if an explicitly supplied custom audit suite JSON is invalid
/// or if `scope_nodes` matches zero devices on a large lazy fleet.
pub fn evaluate_assertions_with_metrics(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    scope_nodes: &[String],
    revision: u64,
) -> Result<(AssertionsResponse, AssertionBatchMetrics), ServerError> {
    let has_custom = nonempty_suite(custom_suite).is_some();

    if dataset.is_large_lazy_fleet() {
        if scope_nodes.is_empty() && !has_custom {
            let resp = build_lazy_fleet_assertions(dataset, revision);
            let metrics = AssertionBatchMetrics {
                total_assertions: resp.total,
                ..AssertionBatchMetrics::default()
            };
            return Ok((resp, metrics));
        }
        return run_assertions_on_lazy_fleet_with_metrics(
            dataset,
            custom_suite,
            scope_nodes,
            revision,
        );
    }

    let snapshot = dataset.snapshot()?;
    let dataplane = dataset.dataplane()?;
    evaluate_assertions_on_snapshot_with_metrics(
        dataset,
        &snapshot,
        &dataplane,
        custom_suite,
        revision,
    )
}

/// Explicitly runs full assertions (`POST /api/v1/snapshots/{id}/assertions/run`) with
/// **zero 60-device caps or refusals**:
/// - Eager/scenario snapshots of any size (100, 250, 500+ devices) execute directly against
///   their full converged [`Dataplane`].
/// - Multi-thousand-device lazy repos stream across connected-component / site-cohort batches
///   (`<= 64` devices / `<= 512 MiB`) using ephemeral snapshots & dataplanes so peak RAM stays
///   bounded and `live_dataplanes == 0`.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if `custom_suite` JSON is invalid or an explicit
/// `scope_nodes` filter matches zero devices.
pub fn run_assertions_explicit(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    scope_nodes: &[String],
    revision: u64,
) -> Result<AssertionsResponse, ServerError> {
    run_assertions_explicit_with_metrics(dataset, custom_suite, scope_nodes, revision)
        .map(|(r, _)| r)
}

/// Like [`run_assertions_explicit`], returning both [`AssertionsResponse`] and
/// [`AssertionBatchMetrics`].
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if `custom_suite` JSON is invalid or an explicit
/// `scope_nodes` filter matches zero devices.
pub fn run_assertions_explicit_with_metrics(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    scope_nodes: &[String],
    revision: u64,
) -> Result<(AssertionsResponse, AssertionBatchMetrics), ServerError> {
    if dataset.is_large_lazy_fleet() {
        return run_assertions_on_lazy_fleet_with_metrics(
            dataset,
            custom_suite,
            scope_nodes,
            revision,
        );
    }
    let snapshot = dataset.snapshot()?;
    let dataplane = dataset.dataplane()?;
    evaluate_assertions_on_snapshot_with_metrics(
        dataset,
        &snapshot,
        &dataplane,
        custom_suite,
        revision,
    )
}

fn parse_audit_suite_tolerant(
    suite_val: &Value,
    err_prefix: &str,
) -> Result<NetworkAuditSuite, ServerError> {
    match serde_json::from_value::<NetworkAuditSuite>(suite_val.clone()) {
        Ok(suite) => Ok(suite),
        Err(first_err) => {
            let mut stripped = suite_val.clone();
            let mut changed = false;
            if let Some(arr) = stripped
                .as_object_mut()
                .and_then(|o| o.get_mut("assertions"))
                .and_then(Value::as_array_mut)
            {
                for entry in arr {
                    if let Some(obj) = entry.as_object_mut() {
                        for meta_key in ["category", "severity", "tags", "description"] {
                            if obj.remove(meta_key).is_some() {
                                changed = true;
                            }
                        }
                    }
                }
            }
            if changed && let Ok(suite) = serde_json::from_value::<NetworkAuditSuite>(stripped) {
                return Ok(suite);
            }
            Err(ServerError::BadRequest(format!(
                "{err_prefix}: {first_err}"
            )))
        }
    }
}

fn extract_audit_entry_nodes(entry: &Value) -> Vec<String> {
    let mut nodes = Vec::new();
    for key in ["device_a", "device_b", "node", "peer_node"] {
        if let Some(s) = entry.get(key).and_then(Value::as_str) {
            nodes.push(s.to_string());
        }
    }
    for arr_key in ["nodes", "waypoints"] {
        if let Some(arr) = entry.get(arr_key).and_then(Value::as_array) {
            nodes.extend(
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string),
            );
        }
    }
    for ep_key in ["src", "dst"] {
        if let Some(ep) = entry.get(ep_key) {
            match ep.get("value") {
                Some(Value::String(s)) => nodes.push(s.clone()),
                Some(Value::Array(arr)) => {
                    if let Some(s) = arr.first().and_then(Value::as_str) {
                        nodes.push(s.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    nodes
}

fn extract_raw_audit_meta(
    suite_val: Option<&Value>,
    finding_name: &str,
) -> (String, Vec<String>, Option<String>) {
    let entry = suite_val
        .and_then(|v| v.get("assertions"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|item| item.get("name").and_then(Value::as_str) == Some(finding_name))
        });

    if let Some(obj) = entry {
        let raw_cat = obj.get("category").and_then(Value::as_str);
        let raw_sev = obj
            .get("severity")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let rtype = obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or(finding_name);
        let explicit_tags: Vec<String> =
            obj.get("tags")
                .and_then(Value::as_array)
                .map_or_default(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                });
        let (pillar, mut tags) = canonicalize_category_and_tags(raw_cat, rtype, &explicit_tags);
        let entry_nodes = extract_audit_entry_nodes(obj);
        enrich_context_tags(finding_name, &entry_nodes, &mut tags);
        (pillar, tags, raw_sev)
    } else {
        let (pillar, mut tags) = canonicalize_category_and_tags(None, finding_name, &[]);
        enrich_context_tags(finding_name, &[], &mut tags);
        (pillar, tags, None)
    }
}

#[allow(clippy::too_many_lines)]
fn run_assertions_on_lazy_fleet_with_metrics(
    dataset: &LoadedDataset,
    custom_suite: Option<&Value>,
    scope_nodes: &[String],
    revision: u64,
) -> Result<(AssertionsResponse, AssertionBatchMetrics), ServerError> {
    let mem_bounded_devices = (MAX_LAZY_BATCH_MEMORY_BYTES / ESTIMATED_BYTES_PER_LAZY_DEVICE)
        .clamp(1, MAX_LAZY_BATCH_DEVICES);

    // Validate custom suite syntax upfront before hydrating any batches.
    let clean_suite_val = nonempty_suite(custom_suite);
    let parsed_custom_suite = if let Some(suite_val) = clean_suite_val {
        Some(parse_audit_suite_tolerant(
            suite_val,
            "invalid audit suite JSON",
        )?)
    } else {
        None
    };

    if !scope_nodes.is_empty() {
        let matched = dataset.match_device_names(scope_nodes);
        if matched.is_empty() {
            return Err(ServerError::BadRequest(format!(
                "scope_nodes matched 0 devices in snapshot '{}'",
                dataset.id
            )));
        }
        if matched.len() <= mem_bounded_devices {
            let scoped_snap = dataset.build_scoped_snapshot(&matched)?;
            let scoped_dp = Dataplane::from_snapshot(&scoped_snap);
            return evaluate_assertions_on_snapshot_with_metrics(
                dataset,
                &scoped_snap,
                &scoped_dp,
                custom_suite,
                revision,
            );
        }
        return stream_lazy_batches_assertions(
            dataset,
            Some(&matched),
            parsed_custom_suite.as_ref(),
            clean_suite_val,
            mem_bounded_devices,
            revision,
        );
    }

    stream_lazy_batches_assertions(
        dataset,
        None,
        parsed_custom_suite.as_ref(),
        clean_suite_val,
        mem_bounded_devices,
        revision,
    )
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn stream_lazy_batches_assertions(
    dataset: &LoadedDataset,
    filter_nodes: Option<&[String]>,
    custom_suite: Option<&NetworkAuditSuite>,
    custom_suite_val: Option<&Value>,
    target_batch: usize,
    revision: u64,
) -> Result<(AssertionsResponse, AssertionBatchMetrics), ServerError> {
    let batch_cap = target_batch.clamp(1, MAX_LAZY_BATCH_DEVICES);
    let raw_batches = dataset.partition_lazy_connected_batches(filter_nodes, batch_cap);
    // Guarantee every single hydrated batch strictly obeys `<= batch_cap` devices.
    let mut batches: Vec<Vec<String>> = Vec::with_capacity(raw_batches.len());
    for batch in raw_batches {
        if batch.is_empty() {
            continue;
        }
        if batch.len() <= batch_cap {
            batches.push(batch);
        } else {
            for chunk in batch.chunks(batch_cap) {
                batches.push(chunk.to_vec());
            }
        }
    }

    let mut hygiene = HygieneAccumulator::default();
    let mut agg_metrics = AssertionBatchMetrics::default();

    // Track merged custom audit findings by original_idx across connected batches:
    // fail if any batch fails (retaining first failure witness/diagnosis), pass if at least
    // one batch evaluated cleanly without failing.
    let mut custom_merged: Vec<Option<AssertionItem>> =
        vec![None; custom_suite.map_or(0, NetworkAuditSuite::len)];

    for batch in &batches {
        if batch.is_empty() {
            continue;
        }
        agg_metrics.cone_batches_executed += 1;
        agg_metrics.peak_batch_devices = agg_metrics.peak_batch_devices.max(batch.len());

        let snap = dataset.build_ephemeral_snapshot(batch)?;
        let dp = Dataplane::from_snapshot(&snap);
        let query_index = SnapshotQueryIndex::build(&snap, Some(&dp));
        let shared_tables = SharedTableCache::new();

        if dataset.builtin_hygiene_checks {
            hygiene.accumulate_with_shared_tables(&snap, &dp, 8, &shared_tables);
        }

        if let Some(suite) = custom_suite {
            let (report, suite_metrics) =
                suite.evaluate_with_plan(&snap, &dp, &query_index, &shared_tables);
            agg_metrics.reachability_buckets += suite_metrics.reachability_buckets;
            agg_metrics.factored_buckets += suite_metrics.factored_buckets;
            agg_metrics.bdd_buckets += suite_metrics.bdd_buckets;

            for (idx, finding) in report.findings.into_iter().enumerate() {
                let item = audit_finding_to_item(&snap, &dp, finding, custom_suite_val);
                let Some(slot) = custom_merged.get_mut(idx) else {
                    continue;
                };
                match slot.as_ref() {
                    None => *slot = Some(item),
                    Some(existing) if existing.passed && !item.passed => {
                        let is_out_of_cohort = item.summary.contains("matched no")
                            || item.summary.contains("0 start")
                            || item.summary.contains("resolved to 0 locations");
                        if !is_out_of_cohort {
                            *slot = Some(item);
                        }
                    }
                    Some(existing) if !existing.passed && item.passed => {
                        let prev_out_of_cohort = existing.summary.contains("matched no")
                            || existing.summary.contains("0 start")
                            || existing.summary.contains("resolved to 0 locations");
                        if prev_out_of_cohort {
                            *slot = Some(item);
                        }
                    }
                    _ => {}
                }
            }
        }

        agg_metrics.shared_table_hits += shared_tables.hits();
        agg_metrics.shared_table_computes += shared_tables.computes();
        // `snap` and `dp` drop here before the next connected-component batch is hydrated.
    }

    let mut items: Vec<AssertionItem> = Vec::new();
    if dataset.builtin_hygiene_checks {
        hygiene.push_items(
            "Symbolic dataplane loop detection found zero cycles across all connected cohorts.",
            &mut items,
        );
    }

    items.extend(custom_merged.into_iter().flatten());
    agg_metrics.total_assertions = items.len();

    Ok((
        finalize_assertions_response(&dataset.id, items, revision),
        agg_metrics,
    ))
}

#[allow(clippy::too_many_lines)]
fn build_lazy_fleet_assertions(dataset: &LoadedDataset, revision: u64) -> AssertionsResponse {
    let summaries = dataset.lazy_device_summaries();
    let total_devices = summaries.len();
    let stats = dataset.lazy_stats();

    let mut sites: BTreeSet<&str> = BTreeSet::new();
    let mut platforms: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &summaries {
        sites.insert(s.site.as_str());
        let plat = s.platform.as_deref().unwrap_or("Generic");
        *platforms.entry(plat).or_default() += 1;
    }

    let generic_count = platforms.get("Generic").copied().unwrap_or(0);
    let known_count = total_devices.saturating_sub(generic_count);
    let l1_edges = dataset
        .layer1_topology
        .as_ref()
        .map_or(0, |l1| l1.edges().len());

    let mut items = vec![
        AssertionItem {
            name: "fleet_inventory_discovered".to_string(),
            category: "hygiene".to_string(),
            tags: vec!["config_epistemic".to_string()],
            passed: total_devices > 0,
            severity: "info".to_string(),
            summary: format!(
                "Discovered {total_devices} devices across {} site(s) ({} hydrated)",
                sites.len(),
                stats.hydrated_devices
            ),
            details: format!(
                "Large lazy fleet overview (0 full-fleet convergence). Platforms detected: {}.",
                platforms
                    .iter()
                    .take(8)
                    .map(|(p, c)| format!("{p}: {c}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            expected: ">= 1 device discovered".to_string(),
            actual: format!("{total_devices} device(s), {} site(s)", sites.len()),
            diagnosis: None,
            rule: None,
        },
        AssertionItem {
            name: "platform_detection_coverage".to_string(),
            category: "hygiene".to_string(),
            tags: vec!["config_epistemic".to_string()],
            passed: generic_count == 0 || known_count > 0,
            severity: if generic_count > 0 { "low" } else { "info" }.to_string(),
            summary: format!(
                "{known_count}/{total_devices} devices matched a specific vendor platform ({generic_count} generic)"
            ),
            details: format!(
                "Zero-parse 4 KB header sniffing classified {known_count} device(s) into vendor-specific platforms and {generic_count} as Generic."
            ),
            expected: "Vendor platforms identified".to_string(),
            actual: format!("{known_count} vendor-matched, {generic_count} generic"),
            diagnosis: None,
            rule: None,
        },
        AssertionItem {
            name: "layer1_topology_sidecar".to_string(),
            category: "routing".to_string(),
            tags: vec!["igp_convergence".to_string()],
            passed: true,
            severity: "info".to_string(),
            summary: if l1_edges > 0 {
                format!("{l1_edges} explicit Layer 1 sidecar edge(s) loaded")
            } else {
                "No Layer 1 sidecar provided (using site/cohort grouping)".to_string()
            },
            details: "Explicit layer1_topology.json enables instant multi-hop transit-cone drill-down without full-fleet hydration.".to_string(),
            expected: "Optional L1 sidecar metadata".to_string(),
            actual: format!("{l1_edges} L1 edge(s)"),
            diagnosis: None,
            rule: None,
        },
    ];

    let embedded_count = dataset
        .embedded_audit_suite
        .as_ref()
        .and_then(|v| v.get("assertions"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if embedded_count > 0 || !dataset.scenario_checks.is_empty() {
        let total_attached = embedded_count + dataset.scenario_checks.len();
        items.push(AssertionItem {
            name: "attached_assertion_suite_ready".to_string(),
            category: "hygiene".to_string(),
            tags: vec!["config_epistemic".to_string()],
            passed: true,
            severity: "info".to_string(),
            summary: format!(
                "{total_attached} attached assertion(s) ready — click Re-run Assertions or Scan Full Fleet to evaluate across {total_devices} devices"
            ),
            details: format!(
                "Deferred during initial page load so large lazy fleets ({total_devices} devices) open instantaneously. Use Re-run Assertions (with an optional node scope) or Scan Full Fleet to execute all {total_attached} attached assertion(s) in bounded 64-device batches."
            ),
            expected: "Instant zero-hydration overview".to_string(),
            actual: format!("{total_attached} attached assertion(s) queued for on-demand run"),
            diagnosis: None,
            rule: None,
        });
    }

    append_deferred_lazy_assertions(
        &dataset.id,
        total_devices,
        stats.hydrated_devices,
        &mut items,
    );
    finalize_assertions_response(&dataset.id, items, revision)
}

#[allow(clippy::too_many_lines)]
fn append_deferred_lazy_assertions(
    snapshot_id: &str,
    total_devices: usize,
    hydrated_devices: usize,
    items: &mut Vec<AssertionItem>,
) {
    let deferred_specs: [(&str, &str, &[&str], &str); 10] = [
        (
            "zero_forwarding_loops",
            "routing",
            &["igp_convergence", "bgp_peering"],
            "Forwarding loop detection",
        ),
        (
            "bgp_session_compatibility",
            "routing",
            &["bgp_peering"],
            "BGP session compatibility",
        ),
        (
            "ospf_session_compatibility",
            "routing",
            &["igp_convergence"],
            "OSPF session compatibility",
        ),
        (
            "isis_session_compatibility",
            "routing",
            &["igp_convergence"],
            "IS-IS session compatibility",
        ),
        (
            "resiliency_posture",
            "resiliency",
            &[
                "spof_blast_radius",
                "ha_mlag_fhrp",
                "bfd_recovery_slo",
                "enterprise",
                "service_provider",
                "hyperscaler",
            ],
            "Resiliency & SPOF / HA / BFD SLO posture",
        ),
        (
            "control_plane_security",
            "security",
            &[
                "copp_hardening",
                "bgp_peering",
                "enterprise",
                "service_provider",
                "hyperscaler",
            ],
            "Control-plane security & peering hardening",
        ),
        (
            "zero_undefined_references",
            "hygiene",
            &["config_epistemic"],
            "Undefined structure references",
        ),
        (
            "zero_shadowed_acl_lines",
            "security",
            &["firewall_acl_nat"],
            "Shadowed ACL line reachability",
        ),
        (
            "multipath_consistency",
            "fabric_overlay",
            &["clos_ecmp", "hyperscaler"],
            "ECMP multipath consistency",
        ),
        (
            "management_posture",
            "hygiene",
            &["copp_hardening", "config_epistemic"],
            "Management-plane security posture",
        ),
    ];
    for (name, category, tags, label) in deferred_specs {
        items.push(AssertionItem {
            name: name.to_string(),
            category: category.to_string(),
            tags: tags.iter().map(|t| (*t).to_string()).collect(),
            passed: true,
            severity: "info".to_string(),
            summary: format!(
                "{label} ready for streaming evaluation across {total_devices}-device lazy fleet"
            ),
            details: format!(
                "Deferred during initial overview load to keep UI sub-second. Invoke POST /api/v1/snapshots/{snapshot_id}/assertions/run (unscoped for full-fleet connected-batch streaming, or with {{\"nodes\": [\"<pattern>\"]}} for uncapped cohort/cone evaluation)."
            ),
            expected: "On-demand streaming or scoped evaluation".to_string(),
            actual: format!("deferred ({hydrated_devices} / {total_devices} hydrated)"),
            diagnosis: None,
            rule: Some(AssertionRuleDto {
                kind: "builtin".to_string(),
                question: name.to_string(),
                target_nodes: Vec::new(),
                params: Value::Object(serde_json::Map::new()),
                expect: serde_json::json!({ "mode": "on_demand_streaming" }),
                sample_rows: Vec::new(),
                total_rows: 0,
            }),
        });
    }
}

#[derive(Serialize)]
struct ScenarioCheckDetails<'a> {
    question: &'a str,
    params: &'a Value,
    expect: &'a Value,
    total_rows: usize,
    sample_rows: &'a [BTreeMap<String, Value>],
}

fn has_no_filter_params(params: &Value) -> bool {
    match params {
        Value::Null => true,
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn try_serve_shared_table<'a>(
    question: &str,
    params: &Value,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    shared_tables: &'a SharedTableCache,
) -> Option<Result<&'a AnswerTable, ServerError>> {
    if !has_no_filter_params(params) {
        return None;
    }
    match question.trim().to_ascii_lowercase().as_str() {
        "detect_loops" | "forwarding_loops" => Some(
            shared_tables
                .detect_loops(dataplane)
                .as_ref()
                .map_err(|e| ServerError::Internal(e.clone())),
        ),
        "bgp_session_compatibility" => Some(Ok(&shared_tables.bgp_compat(dataplane).table)),
        "ospf_session_compatibility" => Some(Ok(&shared_tables.ospf_compat(dataplane).table)),
        "isis_session_compatibility" => Some(Ok(&shared_tables.isis_compat(dataplane).table)),
        "isis_edges" => Some(Ok(&shared_tables.isis_edges(dataplane).table)),
        "undefined_references" => Some(Ok(shared_tables.undefined_references(snapshot))),
        "filter_line_reachability" => Some(
            shared_tables
                .filter_line_reachability(snapshot, None)
                .as_ref()
                .map_err(|e| ServerError::Internal(e.clone())),
        ),
        "multipath_consistency" => Some(
            shared_tables
                .multipath_consistency(dataplane)
                .as_ref()
                .map_err(|e| ServerError::Internal(e.clone())),
        ),
        "control_plane_security" => Some(Ok(shared_tables.cp_security_table(snapshot))),
        "resiliency_issues" | "resiliency_scanner" => {
            Some(Ok(shared_tables.resiliency_table(dataplane)))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn evaluate_assertions_on_snapshot_with_metrics(
    dataset: &LoadedDataset,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    custom_suite: Option<&Value>,
    revision: u64,
) -> Result<(AssertionsResponse, AssertionBatchMetrics), ServerError> {
    let mut items: Vec<AssertionItem> = Vec::new();
    let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
    let shared_tables = SharedTableCache::new();
    let mut reachability_buckets = 0usize;
    let mut factored_buckets = 0usize;
    let mut bdd_buckets = 0usize;

    let eval_hygiene = || {
        let mut h_items: Vec<AssertionItem> = Vec::new();
        if dataset.builtin_hygiene_checks {
            let mut hygiene = HygieneAccumulator::default();
            hygiene.accumulate_with_shared_tables(snapshot, dataplane, 5, &shared_tables);
            hygiene.push_items(
                "Symbolic dataplane loop detection found zero cycles.",
                &mut h_items,
            );
        }
        h_items
    };

    // 9. Scenario-defined checks (when loaded from a declarative JSON scenario), evaluated in parallel.
    if dataset.scenario_checks.is_empty() {
        items.extend(eval_hygiene());
    } else {
        let eval_one = |idx: usize| -> AssertionItem {
            let check = &dataset.scenario_checks[idx];
            let label = check
                .id
                .clone()
                .unwrap_or_else(|| format!("scenario_check_{}_{}", idx + 1, check.question));
            let q_hint = if check.question == "assertions" {
                check
                    .params
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or(&check.question)
            } else {
                check.question.as_str()
            };
            let check_nodes = extract_check_nodes(&check.params);
            let (category, mut tags) =
                canonicalize_category_and_tags(check.category.as_deref(), q_hint, &check.tags);
            let hint_text = format!(
                "{} {}",
                label,
                check.description.as_deref().unwrap_or_default()
            );
            enrich_context_tags(&hint_text, &check_nodes, &mut tags);
            let fail_sev = check.severity.clone().unwrap_or_else(|| "high".to_string());

            let shared_ref = try_serve_shared_table(
                &check.question,
                &check.params,
                snapshot,
                dataplane,
                &shared_tables,
            );
            let owned_table_res: Option<Result<AnswerTable, ServerError>> = if shared_ref.is_none()
            {
                if matches!(
                    check.question.as_str(),
                    "resiliency_issues" | "resiliency_scanner"
                ) && check
                    .params
                    .get("probe_flows")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
                {
                    let cached = shared_tables.resiliency_failover(dataplane);
                    Some(Ok(dispatch_resiliency_with_cached_failover(
                        snapshot,
                        dataplane,
                        &check.params,
                        cached,
                    )))
                } else {
                    Some(dispatch_question(
                        dataset,
                        &check.question,
                        &[],
                        &check.params,
                    ))
                }
            } else {
                None
            };
            let table_res: Result<&AnswerTable, ServerError> = match (&shared_ref, &owned_table_res)
            {
                (Some(Ok(t)), _) => Ok(*t),
                (None, Some(Ok(t))) => Ok(t),
                (Some(Err(e)), _) | (None, Some(Err(e))) => {
                    Err(ServerError::Internal(e.to_string()))
                }
                (None, None) => unreachable!(),
            };
            match table_res {
                Ok(table) => {
                    let rows = table.len();
                    let eval = evaluate_scenario_expect(&check.expect, table);
                    let passed = eval.passed;
                    let expected_str = eval.expected_desc;
                    let diagnosis = if passed {
                        None
                    } else {
                        Some(diagnose_table_assertion_failure(
                            dataset,
                            Some(snapshot),
                            &check.question,
                            &check_nodes,
                            table,
                            eval.filtered_row_count,
                            eval.expects_positive_rows,
                            &expected_str,
                        ))
                    };
                    let summary = if let Some(desc) = &check.description
                        && !desc.trim().is_empty()
                    {
                        if passed {
                            format!("{desc} — passed ({rows} rows)")
                        } else {
                            format!("{desc} — failed (expected {expected_str}, got {rows} rows)")
                        }
                    } else if passed {
                        format!("Scenario check '{}' passed ({rows} rows)", check.question)
                    } else {
                        format!(
                            "Scenario check '{}' failed (expected {expected_str}, got {rows} rows)",
                            check.question
                        )
                    };
                    let sample_rows = extract_table_sample_rows(table, 8);
                    let actual_str = format_actual_row_summary(rows, &sample_rows);
                    let details_json = serde_json::to_string(&ScenarioCheckDetails {
                        question: &check.question,
                        params: &check.params,
                        expect: &check.expect,
                        total_rows: rows,
                        sample_rows: &sample_rows,
                    })
                    .unwrap_or_else(|_| format!("Executed scenario check '{}'", check.question));
                    AssertionItem {
                        name: label,
                        category,
                        tags,
                        passed,
                        severity: if passed { "info".to_string() } else { fail_sev },
                        summary,
                        details: details_json,
                        expected: expected_str,
                        actual: actual_str,
                        diagnosis,
                        rule: Some(AssertionRuleDto {
                            kind: "scenario_check".to_string(),
                            question: check.question.clone(),
                            target_nodes: check_nodes,
                            params: check.params.clone(),
                            expect: check.expect.clone(),
                            sample_rows,
                            total_rows: rows,
                        }),
                    }
                }
                Err(err) => {
                    let err_msg = err.to_string();
                    AssertionItem {
                        name: label,
                        category,
                        tags,
                        passed: false,
                        severity: fail_sev,
                        summary: format!("Scenario check '{}' errored", check.question),
                        details: err_msg.clone(),
                        expected: "successful check execution".to_string(),
                        actual: format!("error: {err_msg}"),
                        diagnosis: Some(AssertionFailureDiagnosis {
                            failure_kind: "CHECK_EXECUTION_ERROR".to_string(),
                            blame: None,
                            zero_row_stage: None,
                            witness: None,
                            explanation: err_msg,
                            citations: Vec::new(),
                        }),
                        rule: Some(AssertionRuleDto {
                            kind: "scenario_check".to_string(),
                            question: check.question.clone(),
                            target_nodes: check_nodes,
                            params: check.params.clone(),
                            expect: check.expect.clone(),
                            sample_rows: Vec::new(),
                            total_rows: 0,
                        }),
                    }
                }
            }
        };
        let total = dataset.scenario_checks.len();
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .min(8)
            .min(total);
        let embedded_val = nonempty_suite(dataset.embedded_audit_suite.as_ref());
        let parsed_embedded = if let Some(val) = embedded_val {
            Some((
                val,
                parse_audit_suite_tolerant(val, "invalid embedded audit suite JSON")?,
            ))
        } else {
            None
        };
        if workers <= 1 {
            items.extend(eval_hygiene());
            for idx in 0..total {
                items.push(eval_one(idx));
            }
            if let Some((val, suite)) = parsed_embedded {
                let (report, m) =
                    suite.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables);
                reachability_buckets += m.reachability_buckets;
                factored_buckets += m.factored_buckets;
                bdd_buckets += m.bdd_buckets;
                for finding in report.findings {
                    items.push(audit_finding_to_item(
                        snapshot,
                        dataplane,
                        finding,
                        Some(val),
                    ));
                }
            }
        } else {
            let hygiene_items = eval_hygiene();
            let embedded_res = parsed_embedded.map(|(val, suite)| {
                let (report, m) =
                    suite.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables);
                let converted = report
                    .findings
                    .into_iter()
                    .map(|finding| audit_finding_to_item(snapshot, dataplane, finding, Some(val)))
                    .collect::<Vec<_>>();
                (converted, m)
            });
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let slots: Vec<std::sync::Mutex<Option<AssertionItem>>> =
                (0..total).map(|_| std::sync::Mutex::new(None)).collect();
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if idx >= total {
                                break;
                            }
                            let item = eval_one(idx);
                            if let Ok(mut guard) = slots[idx].lock() {
                                *guard = Some(item);
                            }
                        }
                    });
                }
            });
            items.extend(hygiene_items);
            for slot in slots {
                if let Ok(Some(item)) = slot.into_inner() {
                    items.push(item);
                }
            }
            if let Some((e_items, m)) = embedded_res {
                reachability_buckets += m.reachability_buckets;
                factored_buckets += m.factored_buckets;
                bdd_buckets += m.bdd_buckets;
                items.extend(e_items);
            }
        }
    }

    // 9.5. Scenario-embedded NetworkAuditSuite JSON policy (when scenario_checks was empty)
    if dataset.scenario_checks.is_empty()
        && let Some(embedded_val) = nonempty_suite(dataset.embedded_audit_suite.as_ref())
    {
        let suite = parse_audit_suite_tolerant(embedded_val, "invalid embedded audit suite JSON")?;
        let (report, m) =
            suite.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables);
        reachability_buckets += m.reachability_buckets;
        factored_buckets += m.factored_buckets;
        bdd_buckets += m.bdd_buckets;
        for finding in report.findings {
            items.push(audit_finding_to_item(
                snapshot,
                dataplane,
                finding,
                Some(embedded_val),
            ));
        }
    }

    // 10. Optional custom NetworkAuditSuite JSON policy
    if let Some(suite_val) = nonempty_suite(custom_suite) {
        let suite = parse_audit_suite_tolerant(suite_val, "invalid audit suite JSON")?;
        let (report, m) =
            suite.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables);
        reachability_buckets += m.reachability_buckets;
        factored_buckets += m.factored_buckets;
        bdd_buckets += m.bdd_buckets;
        for finding in report.findings {
            items.push(audit_finding_to_item(
                snapshot,
                dataplane,
                finding,
                Some(suite_val),
            ));
        }
    }

    let metrics = AssertionBatchMetrics {
        shared_table_hits: shared_tables.hits(),
        shared_table_computes: shared_tables.computes(),
        reachability_buckets,
        factored_buckets,
        bdd_buckets,
        total_assertions: items.len(),
        peak_batch_devices: snapshot.devices().len(),
        cone_batches_executed: 1,
    };

    Ok((
        finalize_assertions_response(&dataset.id, items, revision),
        metrics,
    ))
}

fn extract_table_sample_rows(table: &AnswerTable, max_rows: usize) -> Vec<BTreeMap<String, Value>> {
    table
        .slice_iter(0, max_rows)
        .filter_map(|row| {
            let val = serde_json::to_value(row.as_ref()).ok()?;
            let obj = val
                .get("values")
                .and_then(Value::as_object)
                .or_else(|| val.as_object())?;
            let mut map = BTreeMap::new();
            for (k, v) in obj {
                map.insert(k.clone(), v.clone());
            }
            Some(map)
        })
        .collect()
}

fn format_actual_row_summary(total_rows: usize, sample_rows: &[BTreeMap<String, Value>]) -> String {
    if total_rows == 0 {
        return "0 row(s)".to_string();
    }
    let Some(first) = sample_rows.first() else {
        return format!("{total_rows} row(s)");
    };
    let preview: Vec<String> = first
        .iter()
        .filter(|(_, v)| !v.is_null())
        .take(4)
        .map(|(k, v)| match v {
            Value::String(s) => {
                let truncated = if s.len() > 48 {
                    format!("{}…", &s[..48])
                } else {
                    s.clone()
                };
                format!("{k}={truncated}")
            }
            other => format!("{k}={other}"),
        })
        .collect();
    if preview.is_empty() {
        format!("{total_rows} row(s)")
    } else if total_rows == 1 {
        format!("1 row ({})", preview.join(", "))
    } else {
        format!("{total_rows} rows (first: {})", preview.join(", "))
    }
}

fn audit_finding_to_item(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    finding: AuditFinding,
    suite_val: Option<&Value>,
) -> AssertionItem {
    let (category, tags, raw_sev) = extract_raw_audit_meta(suite_val, &finding.name);
    let raw_entry = suite_val
        .and_then(|v| v.get("assertions"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().find(|item| {
                item.get("name").and_then(Value::as_str) == Some(finding.name.as_str())
            })
        });
    let rtype = raw_entry
        .and_then(|o| o.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("audit_assertion")
        .to_string();
    let target_nodes = raw_entry.map_or_else(Vec::new, extract_audit_entry_nodes);
    let mut sample_rows = Vec::new();
    if let Some(flow) = finding.witness_flow {
        let mut row = BTreeMap::new();
        row.insert("src_ip".to_string(), Value::String(flow.src_ip.to_string()));
        row.insert("dst_ip".to_string(), Value::String(flow.dst_ip.to_string()));
        row.insert(
            "protocol".to_string(),
            Value::String(proto_name(flow.ip_protocol)),
        );
        if flow.dst_port != 0 {
            row.insert("dst_port".to_string(), Value::from(flow.dst_port));
        }
        if let Some(trace) = &finding.witness_trace {
            row.insert(
                "disposition".to_string(),
                Value::String(format!("{:?}", trace.disposition)),
            );
            let path: Vec<String> = trace.hops.iter().map(|h| h.node.clone()).collect();
            row.insert("path".to_string(), Value::String(path.join(" -> ")));
        }
        sample_rows.push(row);
    }
    let diagnosis = if finding.passed {
        None
    } else {
        Some(diagnose_audit_finding(snapshot, dataplane, &finding))
    };
    let severity = if finding.passed {
        "info".to_string()
    } else {
        raw_sev.unwrap_or_else(|| "critical".to_string())
    };
    let params_val = raw_entry.cloned().unwrap_or(Value::Null);
    let expect_val = serde_json::json!({
        "type": rtype,
        "invariant": "audit assertion passes",
    });
    let details_json = if params_val.is_null() {
        finding.summary.clone()
    } else {
        serde_json::to_string_pretty(&serde_json::json!({
            "audit_rule": params_val,
            "summary": finding.summary,
            "witness": sample_rows,
        }))
        .unwrap_or_else(|_| finding.summary.clone())
    };
    AssertionItem {
        name: finding.name,
        category,
        tags,
        passed: finding.passed,
        severity,
        summary: finding.summary,
        details: details_json,
        expected: format!("audit invariant '{rtype}' passes"),
        actual: if finding.passed {
            "passed".to_string()
        } else {
            "failed".to_string()
        },
        diagnosis,
        rule: Some(AssertionRuleDto {
            kind: "audit_suite".to_string(),
            question: rtype,
            target_nodes,
            params: params_val,
            expect: expect_val,
            total_rows: sample_rows.len(),
            sample_rows,
        }),
    }
}

fn diagnose_audit_finding(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    finding: &AuditFinding,
) -> AssertionFailureDiagnosis {
    let enriched_hops: Vec<RichTraceHopDto> = finding.witness_trace.as_ref().map_or_default(|tr| {
        enrich_trace_hops(snapshot, dataplane, tr, None, &[], None, None, 1, 1)
    });

    let witness = build_witness_dto(finding.witness_flow, &enriched_hops);
    let (failure_kind, blame) = classify_trace_and_summary(
        &finding.summary,
        finding.witness_trace.as_ref(),
        &enriched_hops,
    );

    let mut citations: Vec<ConfigCitationDto> = finding
        .citations
        .iter()
        .map(ConfigCitationDto::from)
        .collect();
    if citations.is_empty() {
        for hop in &enriched_hops {
            for cit in &hop.citations {
                if !citations.contains(cit) {
                    citations.push(cit.clone());
                }
            }
        }
    }
    if citations.is_empty()
        && let Some(b) = &blame
    {
        let seq_str = b.rule_seq.map(|s| s.to_string());
        let (kind, ident, det) = if let Some(rule) = &b.rule_name {
            (
                hier_config_questions_core::CitationKind::Acl,
                rule.as_str(),
                seq_str.as_deref(),
            )
        } else if let Some(iface) = &b.interface {
            (
                hier_config_questions_core::CitationKind::Interface,
                iface.as_str(),
                None,
            )
        } else {
            (
                hier_config_questions_core::CitationKind::Generic,
                b.device.as_str(),
                None,
            )
        };
        if let Some(cit) = hier_config_questions_core::resolve_stanza_citation(
            snapshot, &b.device, kind, ident, det,
        ) {
            citations.push(ConfigCitationDto::from(cit));
        }
    }

    AssertionFailureDiagnosis {
        failure_kind,
        blame,
        zero_row_stage: None,
        witness,
        explanation: finding.summary.clone(),
        citations,
    }
}

fn build_witness_dto(flow: Option<Flow>, hops: &[RichTraceHopDto]) -> Option<AssertionWitnessDto> {
    let f = flow?;
    let is_port_proto = matches!(f.ip_protocol, 6 | 17 | 132);
    Some(AssertionWitnessDto {
        src_ip: f.src_ip.to_string(),
        dst_ip: f.dst_ip.to_string(),
        protocol: proto_name(f.ip_protocol),
        src_port: is_port_proto.then_some(f.src_port),
        dst_port: is_port_proto.then_some(f.dst_port),
        hops: hops.to_vec(),
    })
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn classify_trace_and_summary(
    summary: &str,
    trace: Option<&Trace>,
    hops: &[RichTraceHopDto],
) -> (String, Option<AssertionBlameLocation>) {
    let sum_lower = summary.to_ascii_lowercase();
    let last_hop = hops.last();

    let mut blame = last_hop.map(|h| {
        let iface = h
            .egress_interface
            .clone()
            .or_else(|| h.ingress_interface.clone());
        let rule_seq = h
            .acl_line
            .as_deref()
            .and_then(|s| s.split_whitespace().next())
            .and_then(|tok| {
                tok.trim_matches(|c: char| !c.is_ascii_digit())
                    .parse::<u32>()
                    .ok()
            });
        AssertionBlameLocation {
            device: h.node.clone(),
            interface: iface,
            vrf: (!h.vrf.is_empty()).then(|| h.vrf.clone()),
            rule_name: h.acl_name.clone(),
            rule_seq,
            line: h.acl_line.clone().or_else(|| h.action.clone()),
        }
    });

    // If no trace hop existed, try extracting a leading `device:` token from summary.
    if blame.is_none()
        && let Some((cand, _)) = summary.split_once(':')
    {
        let trimmed = cand.trim();
        if !trimmed.is_empty() && !trimmed.contains(' ') {
            blame = Some(AssertionBlameLocation {
                device: trimmed.to_string(),
                ..AssertionBlameLocation::default()
            });
        }
    }

    // Check explicit classification markers in enriched hops & trace disposition first.
    if let Some(h) = last_hop {
        if h.security_verdict.as_deref() == Some("COPP_DROP")
            || sum_lower.contains("copp")
            || sum_lower.contains("lo0")
        {
            return ("BLOCKED_BY_COPP_OR_LO0".to_string(), blame);
        }
        if h.mtu_ok == Some(false) {
            return ("MTU_EXCEEDED".to_string(), blame);
        }
        if (h.zone_in.is_some() || h.zone_out.is_some())
            && h.security_verdict.as_deref() == Some("DENY")
        {
            return ("BLOCKED_BY_ZONE_POLICY".to_string(), blame);
        }
        if h.security_verdict.as_deref() == Some("DENY") {
            return ("BLOCKED_BY_ACL".to_string(), blame);
        }
    }

    if let Some(tr) = trace {
        match tr.disposition {
            FlowDisposition::Accepted
            | FlowDisposition::DeliveredToSubnet
            | FlowDisposition::ExitsNetwork => {
                if sum_lower.contains("isolat")
                    || sum_lower.contains("no flows")
                    || sum_lower.contains("unexpectedly")
                    || sum_lower.contains("forbidden")
                {
                    return ("ISOLATION_BREACHED".to_string(), blame);
                }
            }
            FlowDisposition::DeniedIn | FlowDisposition::DeniedOut => {
                if last_hop.is_some_and(|h| h.zone_in.is_some() || h.zone_out.is_some()) {
                    return ("BLOCKED_BY_ZONE_POLICY".to_string(), blame);
                }
                return ("BLOCKED_BY_ACL".to_string(), blame);
            }
            FlowDisposition::NoRoute => return ("NO_ROUTE".to_string(), blame),
            FlowDisposition::NullRouted => return ("NULL_ROUTED".to_string(), blame),
            FlowDisposition::Loop => {
                if sum_lower.contains("tunnel") || sum_lower.contains("recursive") {
                    return ("TUNNEL_RECURSIVE_ROUTING_LOOP".to_string(), blame);
                }
                return ("ROUTING_LOOP".to_string(), blame);
            }
            FlowDisposition::NeighborUnreachable => {
                return ("NEIGHBOR_UNREACHABLE".to_string(), blame);
            }
            FlowDisposition::InsufficientInfo => {
                return ("INSUFFICIENT_INFO".to_string(), blame);
            }
            #[allow(unreachable_patterns)]
            other => {
                let dbg = format!("{other:?}").to_ascii_uppercase();
                if dbg.contains("MTU") {
                    return ("MTU_EXCEEDED".to_string(), blame);
                }
                if dbg.contains("MPLS") {
                    return ("MPLS_LSP_BROKEN".to_string(), blame);
                }
                if dbg.contains("TTL") {
                    return ("TTL_EXCEEDED_MULTIHOP".to_string(), blame);
                }
                if dbg.contains("ASYMMETRIC") {
                    return ("ASYMMETRIC_FIREWALL_DROP".to_string(), blame);
                }
            }
        }
    }

    if sum_lower.contains("both_peers_passive") || sum_lower.contains("both peers passive") {
        return ("BOTH_PEERS_PASSIVE".to_string(), blame);
    }
    if sum_lower.contains("gtsm") {
        return ("GTSM_TTL_TOO_LOW".to_string(), blame);
    }
    if sum_lower.contains("ttl") && sum_lower.contains("multihop") {
        return ("TTL_EXCEEDED_MULTIHOP".to_string(), blame);
    }
    if sum_lower.contains("asymmetric") {
        return ("ASYMMETRIC_FIREWALL_DROP".to_string(), blame);
    }
    if sum_lower.contains("vxlan") && sum_lower.contains("underlay") {
        return ("VXLAN_UNDERLAY_BLOCKED".to_string(), blame);
    }
    if sum_lower.contains("ipsec") {
        return ("IPSEC_TUNNEL_DOWN".to_string(), blame);
    }
    if sum_lower.contains("mpls") {
        return ("MPLS_LSP_BROKEN".to_string(), blame);
    }
    if sum_lower.contains("mtu") {
        return ("MTU_EXCEEDED".to_string(), blame);
    }
    if sum_lower.contains("nat") {
        return ("NAT_CORRUPTED_5TUPLE".to_string(), blame);
    }
    if sum_lower.contains("fhrp") || sum_lower.contains("vrrp") || sum_lower.contains("hsrp") {
        return ("FHRP_SPLIT_BRAIN".to_string(), blame);
    }
    if sum_lower.contains("parent") && sum_lower.contains("tunnel") {
        return ("BLOCKED_BY_PARENT_TUNNEL_DOWN".to_string(), blame);
    }
    if sum_lower.contains("no_route") || sum_lower.contains("no route") {
        return ("NO_ROUTE".to_string(), blame);
    }
    if sum_lower.contains("denied") || sum_lower.contains("acl") {
        return ("BLOCKED_BY_ACL".to_string(), blame);
    }
    if sum_lower.contains("bgp") || sum_lower.contains("ospf") || sum_lower.contains("isis") {
        return ("ADJACENCY_OBSTRUCTED".to_string(), blame);
    }

    ("AUDIT_ASSERTION_FAILED".to_string(), blame)
}

fn extract_first_row_blame(table: &AnswerTable) -> Option<AssertionBlameLocation> {
    let row = table.slice_iter(0, 1).next()?;
    let device = [
        "blame_device",
        "node",
        "Node",
        "device",
        "Device",
        "src_node",
        "start_location",
    ]
    .into_iter()
    .find_map(|k| row.get(k).and_then(AnswerValue::as_str))
    .filter(|s| !s.is_empty())?;
    let interface = [
        "blame_interface",
        "interface",
        "local_interface",
        "ingress_interface",
    ]
    .into_iter()
    .find_map(|k| row.get(k).and_then(AnswerValue::as_str))
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
    let vrf = ["vrf", "VRF"]
        .into_iter()
        .find_map(|k| row.get(k).and_then(AnswerValue::as_str))
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let rule_name = [
        "blame_rule",
        "filter_name",
        "structure_name",
        "policy_name",
        "obstruction_kind",
        "name",
    ]
    .into_iter()
    .find_map(|k| row.get(k).and_then(AnswerValue::as_str))
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
    let rule_seq = row
        .get("matched_line")
        .or_else(|| row.get("unreachable_line_index"))
        .and_then(AnswerValue::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let line = row
        .get("unreachable_line_name")
        .or_else(|| row.get("summary"))
        .or_else(|| row.get("reason"))
        .and_then(AnswerValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    Some(AssertionBlameLocation {
        device: device.to_string(),
        interface,
        vrf,
        rule_name,
        rule_seq,
        line,
    })
}

fn extract_check_nodes(params: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for list_key in ["nodes", "src_nodes", "start_nodes"] {
        match params.get(list_key) {
            Some(Value::Array(arr)) => {
                out.extend(
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string),
                );
            }
            Some(Value::String(s)) if !s.trim().is_empty() => out.push(s.clone()),
            _ => {}
        }
        if !out.is_empty() {
            break;
        }
    }
    if out.is_empty()
        && let Some(n) = params
            .get("node")
            .or_else(|| params.get("start_node"))
            .or_else(|| params.get("peer_node"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
    {
        out.push(n.to_string());
    }
    out
}

fn is_adjacency_dependent_question(q: &str) -> bool {
    matches!(
        q.trim().to_ascii_lowercase().as_str(),
        "routes"
            | "lpm_routes"
            | "bgp_rib"
            | "evpn_rib"
            | "prefix_tracer"
            | "bgp_session_compatibility"
            | "bgp_sessions"
            | "bgp_session_status"
            | "bgp_edges"
            | "ospf_session_compatibility"
            | "ospf_session_status"
            | "ospf_sessions"
            | "ospf_edges"
            | "isis_session_compatibility"
            | "isis_sessions"
            | "isis_edges"
            | "ipsec_session_status"
            | "ipsec_edges"
            | "vxlan_edges"
            | "vxlan_underlay_reachability"
    )
}

/// Builds a structured [`AssertionFailureDiagnosis`] for declarative question / table rules,
/// performing 3-stage zero-row disambiguation (`empty_node_scope` vs. `adjacency_obstructed`
/// vs. `row_filter_rejected`) whenever zero matching rows caused the failure.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn diagnose_table_assertion_failure(
    dataset: &LoadedDataset,
    snapshot_opt: Option<&NetworkSnapshot>,
    question_name: &str,
    scope_nodes: &[String],
    raw_table: &AnswerTable,
    filtered_row_count: usize,
    expects_positive_rows: bool,
    expected_desc: &str,
) -> AssertionFailureDiagnosis {
    let total_before_filter = raw_table.len();
    let matched_nodes_count = if scope_nodes.is_empty() {
        snapshot_opt.map_or_else(|| dataset.device_count(), |s| s.devices().len())
    } else if let Some(snap) = snapshot_opt {
        let known: BTreeSet<&str> = snap
            .devices()
            .keys()
            .chain(snap.hosts().keys())
            .map(String::as_str)
            .collect();
        expand_node_patterns(snap, scope_nodes)
            .into_iter()
            .filter(|n| known.contains(n.as_str()))
            .count()
    } else {
        dataset.match_device_names(scope_nodes).len()
    };

    if filtered_row_count == 0 && expects_positive_rows {
        // Stage 1: Empty Node Scope (`nodes` pattern matched 0 devices in snapshot)
        if !scope_nodes.is_empty() && matched_nodes_count == 0 {
            let explanation = format!(
                "Node filter {:?} matched 0 devices in snapshot '{}' (expected {expected_desc}).",
                scope_nodes, dataset.id
            );
            return AssertionFailureDiagnosis {
                failure_kind: "EMPTY_NODE_SCOPE".to_string(),
                blame: None,
                zero_row_stage: Some(ZeroRowStageDiagnosis {
                    stage: "empty_node_scope".to_string(),
                    matched_nodes_count: 0,
                    total_rows_before_filter: total_before_filter,
                    obstructed_peers: Vec::new(),
                    explanation: explanation.clone(),
                }),
                witness: None,
                explanation,
                citations: Vec::new(),
            };
        }

        // Stage 3: Row Filter Rejected (`total_rows_before_filter > 0`, `filtered_row_count == 0`)
        if total_before_filter > 0 {
            let explanation = format!(
                "Question '{question_name}' produced {total_before_filter} raw row(s) across {matched_nodes_count} device(s), but 0 row(s) matched the row filter / expected row predicate ({expected_desc})."
            );
            return AssertionFailureDiagnosis {
                failure_kind: "ROW_FILTER_REJECTED".to_string(),
                blame: extract_first_row_blame(raw_table),
                zero_row_stage: Some(ZeroRowStageDiagnosis {
                    stage: "row_filter_rejected".to_string(),
                    matched_nodes_count,
                    total_rows_before_filter: total_before_filter,
                    obstructed_peers: Vec::new(),
                    explanation: explanation.clone(),
                }),
                witness: None,
                explanation,
                citations: Vec::new(),
            };
        }

        // Stage 2: Adjacency Obstructed (`total_rows_before_filter == 0` on routing/session table while adjacencies are obstructed)
        if is_adjacency_dependent_question(question_name)
            && let Ok(obs_tbl) =
                dispatch_question(dataset, "adjacency_obstructions", scope_nodes, &Value::Null)
            && !obs_tbl.is_empty()
        {
            let obstructed_peers: Vec<String> = obs_tbl
                .slice_iter(0, 8)
                .map(|r| {
                    let proto = r
                        .get("protocol")
                        .and_then(AnswerValue::as_str)
                        .unwrap_or("?");
                    let node = r.get("node").and_then(AnswerValue::as_str).unwrap_or("?");
                    let peer = r.get("peer").and_then(AnswerValue::as_str).unwrap_or("?");
                    let kind = r
                        .get("obstruction_kind")
                        .and_then(AnswerValue::as_str)
                        .unwrap_or("OBSTRUCTED");
                    format!("{proto}:{node}->{peer} ({kind})")
                })
                .collect();
            let explanation = format!(
                "Question '{question_name}' returned 0 rows because {} underlying adjacency(ies) failed to establish: {}.",
                obs_tbl.len(),
                obstructed_peers.join(", ")
            );
            return AssertionFailureDiagnosis {
                failure_kind: "ADJACENCY_OBSTRUCTED".to_string(),
                blame: extract_first_row_blame(&obs_tbl),
                zero_row_stage: Some(ZeroRowStageDiagnosis {
                    stage: "adjacency_obstructed".to_string(),
                    matched_nodes_count,
                    total_rows_before_filter: 0,
                    obstructed_peers,
                    explanation: explanation.clone(),
                }),
                witness: None,
                explanation,
                citations: Vec::new(),
            };
        }
    }

    let blame = extract_first_row_blame(raw_table);
    let explanation = format!(
        "Question '{question_name}' observed {filtered_row_count} matching row(s) (raw total {total_before_filter}), violating expectation '{expected_desc}'."
    );
    AssertionFailureDiagnosis {
        failure_kind: if filtered_row_count > 0 && !expects_positive_rows {
            "UNEXPECTED_MATCHING_ROWS".to_string()
        } else {
            "EXPECTATION_MISMATCH".to_string()
        },
        blame,
        zero_row_stage: None,
        witness: None,
        explanation,
        citations: Vec::new(),
    }
}

fn finalize_assertions_response(
    snapshot_id: &str,
    items: Vec<AssertionItem>,
    revision: u64,
) -> AssertionsResponse {
    // Sort failing assertions (`passed == false`) FIRST, then by severity_rank, then by
    // deterministic `original_idx` (preserving exact input order for ties).
    let mut indexed: Vec<(usize, AssertionItem)> = items.into_iter().enumerate().collect();
    indexed.sort_by(|(idx_a, a), (idx_b, b)| {
        a.passed
            .cmp(&b.passed)
            .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
            .then_with(|| idx_a.cmp(idx_b))
    });
    let sorted_items: Vec<AssertionItem> = indexed.into_iter().map(|(_, item)| item).collect();

    let total = sorted_items.len();
    let failed_count = sorted_items.iter().filter(|a| !a.passed).count();
    let passed_count = total - failed_count;

    AssertionsResponse {
        snapshot_id: snapshot_id.to_string(),
        passed: failed_count == 0,
        total,
        passed_count,
        failed_count,
        assertions: sorted_items,
        revision,
    }
}

fn expect_usize(expect: &Value, key: &str) -> Option<usize> {
    expect
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn row_disp_str(row: &AnswerRow) -> Option<&str> {
    row.get("disposition")
        .or_else(|| row.get("forward_disposition"))
        .or_else(|| row.get("Forward_Disposition"))
        .and_then(AnswerValue::as_str)
}

struct ScenarioExpectOutcome {
    passed: bool,
    expected_desc: String,
    filtered_row_count: usize,
    expects_positive_rows: bool,
}

fn row_matches_expect_obj(row: &AnswerRow, expected_obj: &serde_json::Map<String, Value>) -> bool {
    let Ok(Value::Object(top_map)) = serde_json::to_value(row) else {
        return false;
    };
    let actual_map = top_map
        .get("values")
        .and_then(Value::as_object)
        .unwrap_or(&top_map);
    expected_obj.iter().all(|(k, exp_v)| {
        let Some(act_v) = actual_map.get(k).or_else(|| {
            actual_map
                .iter()
                .find(|(ak, _)| ak.eq_ignore_ascii_case(k))
                .map(|(_, v)| v)
        }) else {
            return false;
        };
        match (act_v, exp_v) {
            (Value::String(a), Value::String(e)) => a.eq_ignore_ascii_case(e),
            _ => act_v == exp_v,
        }
    })
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn evaluate_scenario_expect(expect: &Value, table: &AnswerTable) -> ScenarioExpectOutcome {
    let rows = table.len();
    let mut checks_desc = Vec::new();
    let mut ok = true;
    let mut filtered_row_count = rows;
    let mut expects_positive_rows = false;

    if let Some(mode) = expect.get("mode").and_then(Value::as_str) {
        if mode.eq_ignore_ascii_case("non_empty") {
            checks_desc.push("mode == non_empty".to_string());
            ok &= !table.is_empty();
        } else if mode.eq_ignore_ascii_case("empty") {
            checks_desc.push("mode == empty".to_string());
            ok &= table.is_empty();
        }
    }

    if let Some(exact) = expect_usize(expect, "row_count") {
        checks_desc.push(format!("row_count == {exact}"));
        ok &= rows == exact;
        if exact > 0 {
            expects_positive_rows = true;
        }
    }
    if let Some(min) =
        expect_usize(expect, "min_rows").or_else(|| expect_usize(expect, "row_count_min"))
    {
        checks_desc.push(format!("rows >= {min}"));
        ok &= rows >= min;
        if min > 0 {
            expects_positive_rows = true;
        }
    }
    if let Some(max) =
        expect_usize(expect, "max_rows").or_else(|| expect_usize(expect, "row_count_max"))
    {
        checks_desc.push(format!("rows <= {max}"));
        ok &= rows <= max;
    }
    if let Some(empty) = expect.get("empty").and_then(Value::as_bool) {
        checks_desc.push(format!("empty == {empty}"));
        ok &= table.is_empty() == empty;
        if !empty {
            expects_positive_rows = true;
        }
    }
    if let Some(disp) = expect.get("disposition").and_then(Value::as_str) {
        checks_desc.push(format!("disposition == {disp}"));
        expects_positive_rows = true;
        let matching = table
            .iter_cow()
            .filter(|r| row_disp_str(r.as_ref()).is_some_and(|d| d.eq_ignore_ascii_case(disp)))
            .count();
        filtered_row_count = matching;
        ok &= matching > 0;
    }
    if let Some(disps) = expect.get("dispositions").and_then(Value::as_array) {
        let allowed: Vec<&str> = disps.iter().filter_map(Value::as_str).collect();
        if !allowed.is_empty() {
            checks_desc.push(format!("dispositions in {allowed:?}"));
            expects_positive_rows = true;
            ok &= !table.is_empty()
                && table.iter_cow().all(|r| {
                    row_disp_str(r.as_ref())
                        .is_some_and(|d| allowed.iter().any(|a| d.eq_ignore_ascii_case(a)))
                });
        }
    }
    if let Some(forb) = expect
        .get("forbidden_dispositions")
        .and_then(Value::as_array)
    {
        let forbidden: Vec<&str> = forb.iter().filter_map(Value::as_str).collect();
        if !forbidden.is_empty() {
            checks_desc.push(format!("no disposition in {forbidden:?}"));
            ok &= !table.iter_cow().any(|r| {
                row_disp_str(r.as_ref())
                    .is_some_and(|d| forbidden.iter().any(|f| d.eq_ignore_ascii_case(f)))
            });
        }
    }
    if let Some(verdict) = expect.get("verdict").and_then(Value::as_str) {
        checks_desc.push(format!("verdict == {verdict}"));
        let matches_verdict = table.is_empty()
            || table.iter_cow().all(|r| {
                r.get("epistemic_verdict")
                    .or_else(|| r.get("verdict"))
                    .or_else(|| r.get("Verdict"))
                    .and_then(AnswerValue::as_str)
                    .is_none_or(|v| v.eq_ignore_ascii_case(verdict))
            });
        ok &= matches_verdict;
    }
    if let Some(exp_passed) = expect.get("passed").and_then(Value::as_bool) {
        checks_desc.push(format!("passed == {exp_passed}"));
        expects_positive_rows = true;
        let all_match = !table.is_empty()
            && table.iter_cow().all(|r| {
                r.get("passed")
                    .and_then(AnswerValue::as_bool)
                    .is_some_and(|b| b == exp_passed)
            });
        if !all_match {
            filtered_row_count = 0;
        }
        ok &= all_match;
    }
    if let Some(exp_rows) = expect
        .get("rows")
        .or_else(|| expect.get("contains_rows"))
        .or_else(|| expect.get("rows_contain"))
        .and_then(Value::as_array)
        && !exp_rows.is_empty()
    {
        let exact_mode = expect
            .get("mode")
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("exact"));
        if exact_mode {
            checks_desc.push(format!("exact {} row(s)", exp_rows.len()));
            ok &= rows == exp_rows.len();
        } else {
            checks_desc.push(format!("contains {} expected row(s)", exp_rows.len()));
        }
        expects_positive_rows = true;
        let mut matched_expected = 0usize;
        for exp_item in exp_rows {
            if let Some(exp_obj) = exp_item.as_object()
                && table
                    .iter_cow()
                    .any(|r| row_matches_expect_obj(r.as_ref(), exp_obj))
            {
                matched_expected += 1;
            }
        }
        filtered_row_count = matched_expected;
        ok &= matched_expected == exp_rows.len();
    }
    if let Some(abs_rows) = expect.get("absent_rows").and_then(Value::as_array) {
        checks_desc.push(format!("excludes {} absent row(s)", abs_rows.len()));
        for abs_item in abs_rows {
            if let Some(abs_map) = abs_item.as_object() {
                ok &= !table
                    .iter_cow()
                    .any(|r| row_matches_expect_obj(r.as_ref(), abs_map));
            }
        }
    }
    if checks_desc.is_empty() {
        checks_desc.push("check executed".to_string());
    }
    ScenarioExpectOutcome {
        passed: ok,
        expected_desc: checks_desc.join(", "),
        filtered_row_count,
        expects_positive_rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_questions_core::{AnswerColumn, AnswerColumnType, AnswerRow};

    #[test]
    fn scenario_expect_evaluates_positive_and_negative_dispositions_and_absent_rows() {
        let cols = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("disposition", AnswerColumnType::String),
        ];
        let rows = vec![
            AnswerRow::new()
                .with_value("node", "r1")
                .with_value("disposition", "denied_in"),
        ];
        let tbl = AnswerTable::new("reachability", cols).with_rows(rows);

        let neg_pass = serde_json::json!({
            "dispositions": ["denied_in"],
            "forbidden_dispositions": ["accepted", "delivered_to_subnet", "exits_network"],
            "absent_rows": [{ "disposition": "accepted" }]
        });
        assert!(evaluate_scenario_expect(&neg_pass, &tbl).passed);

        let pos_fail = serde_json::json!({ "disposition": "accepted" });
        assert!(!evaluate_scenario_expect(&pos_fail, &tbl).passed);

        let empty_tbl = AnswerTable::new("reachability", Vec::new());
        assert!(
            !evaluate_scenario_expect(&serde_json::json!({ "mode": "non_empty" }), &empty_tbl)
                .passed
        );
        assert!(
            evaluate_scenario_expect(&serde_json::json!({ "mode": "empty" }), &empty_tbl).passed
        );
    }
}
