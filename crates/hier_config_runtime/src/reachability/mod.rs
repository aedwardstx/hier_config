//! Unified Reachability Studio & API coordinator (`POST /reachability/resolve-endpoint`
//! and `POST /reachability/analyze`).
//!
//! Provides:
//! - Smart endpoint auto-resolution (`IP`, `CIDR`, `VIP`, `fe80::%iface@node`, `node[iface]`,
//!   `@vrf(...)`, `role:...`, globs, and regexes) with multi-VRF & link-local ambiguity notices.
//! - Demand-driven uncapped transit-cone hydration for multi-thousand-device lazy repos.
//! - Unified `trace`, `symbolic`, `matrix`, and `control_plane_session` execution with
//!   dual-stack policy-drift detection, BDD header-cube summarization, encap-aware MTU,
//!   stateful vs. asymmetric firewall return checks, IPv6 PMTUD verification, what-if
//!   failure/stage diffs, and 1-click `NetworkAssertion` JSON generation.

mod engine;
mod resolver;

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_dataplane::StartLocation;
use hier_config_questions::StagedNetwork;
use hier_config_questions_core::HeaderConstraint;
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::ServerError;

pub use engine::{analyze_reachability, enrich_trace_branch, enrich_trace_hops};
pub use resolver::resolve_endpoint_spec;

/// Serializable DTO for a changed flow equivalence class.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct FlowChangeDto {
    /// Originating location.
    pub start_location: String,
    /// Concrete witness flow description.
    pub flow: String,
    /// Baseline disposition.
    pub reference_disposition: String,
    /// Staged candidate disposition.
    pub candidate_disposition: String,
}

/// Resolved staged candidate overlay returned by [`StageLookup`].
#[derive(Debug, Clone)]
pub struct StagedOverlay {
    /// Live Copy-on-Write staged overlay.
    pub staged: Arc<StagedNetwork>,
    /// Devices modified in this stage.
    pub scope_nodes: Vec<String>,
}

/// Transport-agnostic lookup trait for resolving a staged what-if session.
pub trait StageLookup {
    /// Resolves `(snapshot_id, stage_id)` into a [`StagedOverlay`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::NotFound`] if the stage does not exist or has expired.
    fn get_stage_overlay(
        &self,
        snapshot_id: &str,
        stage_id: &str,
    ) -> Result<StagedOverlay, ServerError>;
}

/// No-op [`StageLookup`] implementation for callers without staged sessions.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoStages;

impl StageLookup for NoStages {
    fn get_stage_overlay(
        &self,
        snapshot_id: &str,
        stage_id: &str,
    ) -> Result<StagedOverlay, ServerError> {
        Err(ServerError::NotFound(format!(
            "stage '{stage_id}' not found for snapshot '{snapshot_id}'"
        )))
    }
}

fn default_analyze_mode() -> String {
    "trace".to_string()
}

const fn default_true() -> bool {
    true
}

/// Request payload for `POST /api/v1/snapshots/{id}/reachability/resolve-endpoint`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ResolveEndpointRequest {
    /// Endpoint specifier: IPv4/IPv6 address, CIDR, `fe80::1%Ethernet1@rtr1`, `node[iface]`,
    /// `@vrf(PCI)`, `role:firewall`, hostname, glob (`leaf-*`), or regex (`^dc-pci-.*`).
    pub spec: String,
    /// Endpoint role (`"src"` or `"dst"`, defaults to `"src"`).
    #[serde(default)]
    pub role: Option<String>,
    /// Optional explicit VRF disambiguator override.
    #[serde(default)]
    pub vrf: Option<String>,
}

/// Concrete resolved `(node, vrf, interface, family)` anchor for an endpoint specifier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ResolvedEndpointAnchor {
    /// Device or end-host name.
    pub node: String,
    /// Effective VRF name, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Resolved interface name, if scoped to or entering via an interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Resolved IPv4 addresses (`A.B.C.D` or `A.B.C.D/L`).
    #[serde(default)]
    pub ipv4: Vec<String>,
    /// Resolved IPv6 addresses.
    #[serde(default)]
    pub ipv6: Vec<String>,
    /// Security zone bound to the resolved interface, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Resolution role (`"ip_owner"`, `"connected_subnet_lpm"`, `"vrrp_active"`, `"hsrp_active"`,
    /// `"anycast_vip"`, `"host"`, `"device"`, `"interface"`, `"link_local"`, `"external_ip"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_role: Option<String>,
}

/// Configured BGP peer summary returned by endpoint resolution to auto-populate Session Check UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ResolvedBgpPeerDto {
    /// Configured neighbor IPv4 or IPv6 address.
    pub peer_ip: String,
    /// Owning device hostname in the snapshot, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_node: Option<String>,
    /// Remote autonomous system number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_as: Option<u32>,
    /// Local autonomous system number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_as: Option<u32>,
    /// BGP VRF instance name (`"default"` for global).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Active BGP address families (e.g. `["ipv4_unicast", "evpn"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address_families: Vec<String>,
    /// Configured `ebgp-multihop` TTL limit, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ebgp_multihop: Option<u8>,
    /// Configured `update-source` interface or IP, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_source: Option<String>,
}

/// Response payload for `POST /api/v1/snapshots/{id}/reachability/resolve-endpoint`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ResolveEndpointResponse {
    /// Original specifier echoed back.
    pub spec: String,
    /// Resolved concrete network anchors.
    pub resolved: Vec<ResolvedEndpointAnchor>,
    /// Detected IP address families (`"ipv4"`, `"ipv6"`).
    pub ip_families: Vec<String>,
    /// Ambiguity or disambiguation warnings (e.g. multi-VRF overlap, unscoped `fe80::` link-local).
    pub ambiguities: Vec<String>,
    /// Configured BGP peers on the resolved device(s) for Session Check mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bgp_peers: Vec<ResolvedBgpPeerDto>,
    /// Concrete dataplane [`StartLocation`]s when used as a source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
    pub start_locations: Vec<StartLocation>,
    /// Concrete symbolic [`HeaderConstraint`] destination prefixes when used as a destination.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub dst_headers: HeaderConstraint,
}

/// Waypoint and transit-avoidance constraints for reachability queries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ReachabilityPathConstraintsDto {
    /// Nodes (or globs) that every valid path MUST traverse.
    #[serde(default, alias = "required_transit_nodes")]
    pub required_transit: Vec<String>,
    /// Nodes (or globs) that valid paths MUST NOT traverse.
    #[serde(default, alias = "forbidden_transit_nodes")]
    pub forbidden_transit: Vec<String>,
}

/// Ephemeral failure, staging, WAN-default, and SLA overrides for what-if reachability analysis.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ReachabilityWhatIfDto {
    /// Optional stage session ID from `POST /api/v1/snapshots/{id}/stages`.
    #[serde(default)]
    pub stage_id: Option<String>,
    /// Simulated failed device hostnames.
    #[serde(default)]
    pub fail_nodes: Vec<String>,
    /// Simulated failed links (`"node:iface"`, `"node[iface]"`, `"n1[i1]-n2[i2]"`, or `{"node":..,"interface":..}`).
    #[serde(default)]
    pub fail_edges: Vec<serde_json::Value>,
    /// Synthesize `0.0.0.0/0` & `::/0` external exit routes on WAN/border edges lacking defaults.
    #[serde(default)]
    pub assume_wan_default: bool,
    /// Optional link/track SLA overrides (`track:<node>:<id> -> bool` or interface SLA metrics).
    #[serde(default)]
    pub sla_overrides: BTreeMap<String, serde_json::Value>,
}

/// Unified request payload for `POST /api/v1/snapshots/{id}/reachability/analyze`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[allow(clippy::struct_excessive_bools)]
pub struct ReachabilityAnalyzeRequest {
    /// Execution mode: `"trace"` | `"symbolic"` | `"matrix"` | `"control_plane_session"`.
    #[serde(default = "default_analyze_mode")]
    pub mode: String,
    /// Source endpoint specifier (`IP`, `CIDR`, `fe80::%iface@node`, `node[iface]`, `@vrf(...)`, glob).
    #[serde(default)]
    pub src: String,
    /// Destination endpoint specifier (`IP`, `CIDR`, `node[iface]`, `@vrf(...)`, glob).
    #[serde(default)]
    pub dst: String,
    /// Address family selector: `"v4"` | `"v6"` | `"dual"` (defaults to auto/dual when omitted).
    #[serde(default)]
    pub ip_version: Option<String>,
    /// Optional explicit source IP / CIDR filter(s).
    #[serde(default)]
    pub src_ips: Vec<String>,
    /// Optional single source IP alias.
    #[serde(default)]
    pub src_ip: Option<String>,
    /// Optional explicit destination IP / CIDR filter(s).
    #[serde(default)]
    pub dst_ips: Vec<String>,
    /// Optional single destination IP alias.
    #[serde(default)]
    pub dst_ip: Option<String>,
    /// Allowed IP protocols (`"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`, `"gre"`, `"esp"`, or number).
    #[serde(default, alias = "ip_protocols")]
    pub protocols: Vec<String>,
    /// Optional single protocol alias.
    #[serde(default)]
    pub protocol: Option<String>,
    /// Allowed source L4 ports or `"start-end"` ranges.
    #[serde(default)]
    pub src_ports: Vec<serde_json::Value>,
    /// Optional single source L4 port alias.
    #[serde(default)]
    pub src_port: Option<u16>,
    /// Allowed destination L4 ports or `"start-end"` ranges.
    #[serde(default)]
    pub dst_ports: Vec<serde_json::Value>,
    /// Optional single destination L4 port alias.
    #[serde(default)]
    pub dst_port: Option<u16>,
    /// Optional 6-bit IP DSCP value (`0..=63`).
    #[serde(default)]
    pub dscp: Option<u8>,
    /// Optional TCP flags (`["SYN"]`, `["SYN", "ACK"]`, etc.).
    #[serde(default)]
    pub tcp_flags: Vec<String>,
    /// Optional ICMP / `ICMPv6` message type.
    #[serde(default)]
    pub icmp_type: Option<u8>,
    /// Optional ICMP / `ICMPv6` message code.
    #[serde(default)]
    pub icmp_code: Option<u8>,
    /// Optional initial IPv4 TTL / IPv6 Hop-Limit (`1..=255`, default `64`).
    #[serde(default)]
    pub ttl: Option<u8>,
    /// Optional ingress MPLS label stack (outermost first) for direct LFIB/L3VPN label tests.
    #[serde(default)]
    pub mpls_label_stack: Vec<u32>,
    /// Optional Layer 3 IP payload packet size in bytes (e.g. `1500`, `9000`) for encap-aware MTU audit.
    #[serde(default)]
    pub packet_size_bytes: Option<u32>,
    /// Optional IPv4 Don't-Fragment (`DF`) bit (`true` = drop when `wire_bytes > effective_mtu`).
    #[serde(default)]
    pub df_bit: Option<bool>,
    /// Also evaluate reverse return path (`dst -> src`).
    #[serde(default)]
    pub bidirectional: bool,
    /// Track stateful firewall/NAT sessions on forward pass when evaluating `bidirectional` return.
    #[serde(default = "default_true")]
    pub stateful_firewall: bool,
    /// Verify `ICMPv6 Type 2 (Packet Too Big)` return reachability for IPv6 PMTUD.
    #[serde(default)]
    pub check_ipv6_pmtud: bool,
    /// Bypass configured ACLs and firewall zone policies (`FilterSkipped` attribution).
    #[serde(default)]
    pub ignore_filters: bool,
    /// Optional waypoint (`required_transit`) and avoidance (`forbidden_transit`) constraints.
    #[serde(default)]
    pub path_constraints: Option<ReachabilityPathConstraintsDto>,
    /// Optional what-if failure / stage / WAN-default / SLA overlay.
    #[serde(default)]
    pub what_if: Option<ReachabilityWhatIfDto>,
    /// User verification intent: `"must_reach"` | `"must_isolate"` | `"session_must_establish"` | `"explore"`.
    #[serde(default)]
    pub intent: Option<String>,
}

/// Dual-stack IPv4 vs. IPv6 comparison summary surfacing policy drift.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DualStackSummaryDto {
    /// IPv4 reachability verdict (`"accepted"`, `"denied"`, `"no_route"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_verdict: Option<String>,
    /// IPv6 reachability verdict (`"accepted"`, `"denied"`, `"no_route"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_verdict: Option<String>,
    /// `true` when IPv4 and IPv6 have conflicting reachability dispositions (e.g. v4 blocked, v6 open).
    pub policy_drift: bool,
    /// Concise human-readable explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Enriched hop-by-hop packet, forwarding, MPLS/SRv6/NAT, security, and MTU card DTO
/// (backward-compatible superset of `TraceHopWire` in `path_viz.ts`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RichTraceHopDto {
    /// Device or end-host hostname.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// Ingress interface name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_interface: Option<String>,
    /// Egress interface name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_interface: Option<String>,
    /// Ingress security zone, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_in: Option<String>,
    /// Egress security zone, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_out: Option<String>,
    /// Packet TTL / Hop-Limit at this hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    /// Longest-prefix-matched RIB/FIB prefix at this hop, if routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_prefix: Option<String>,
    /// Winning route protocol (`"connected"`, `"ospf"`, `"ebgp"`, `"ibgp"`, `"isis"`, `"mpls_lfib"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_protocol: Option<String>,
    /// 1-based ECMP branch index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecmp_index: Option<usize>,
    /// Total ECMP branches evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecmp_total: Option<usize>,
    /// Matched ACL or security-zone policy name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_name: Option<String>,
    /// Matched ACL line index / rule name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_line: Option<String>,
    /// Security / `CoPP` verdict: `"PERMIT"`, `"DENY"`, `"MPLS_BYPASSED"`, `"COPP_DROP"`, `"FILTER_SKIPPED"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_verdict: Option<String>,
    /// Pre-NAT / pre-NAT64 address/port summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_pre: Option<String>,
    /// Post-NAT / post-NAT64 address/port summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_post: Option<String>,
    /// Human-readable encapsulation badge (`"MPLS [16004]"`, `"VXLAN VNI 10100"`, `"SRv6 uSID"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encap: Option<String>,
    /// VXLAN VNI if encapsulated over VXLAN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vni: Option<u32>,
    /// Live MPLS label stack (outermost first) at this hop.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mpls_labels: Vec<u32>,
    /// MPLS label operation (`"PUSH [16004]"`, `"SWAP 16004->16009"`, `"POP php"`, `"FRR TI-LFA"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls_action: Option<String>,
    /// Active `SRv6` SID list at this hop.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv6_sids: Vec<String>,
    /// `SRv6` action summary (`"H.Encaps.Red"`, `"End.DT4"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv6_action: Option<String>,
    /// Encapsulation-aware MTU check outcome (`true` = clears MTU, `false` = exceeds MTU).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu_ok: Option<bool>,
    /// Effective egress interface IP/MPLS MTU in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_mtu: Option<u32>,
    /// Total wire packet bytes including MPLS/VXLAN/SRv6/tunnel overhead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_packet_bytes: Option<u32>,
    /// Hop epistemic confidence (`"proven"`, `"conditional"`, `"unverifiable"`).
    pub epistemic_verdict: String,
    /// Terminal hop disposition if packet terminated at this hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    /// Concise primary action taken at this hop (`"forwarded"`, `"accepted"`, `"denied_in"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Raw underlying `TraceHopStep` records serialized as JSON.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<serde_json::Value>,
    /// Optional resolved source-configuration provenance citations for this hop.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<crate::assertions::ConfigCitationDto>,
}

/// Single ECMP trace branch with enriched hop cards.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RichTraceBranchDto {
    /// Final disposition (`"accepted"`, `"delivered_to_subnet"`, `"denied_in"`, `"mtu_exceeded"`, etc.).
    pub disposition: String,
    /// Address family (`"ipv4"` or `"ipv6"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_family: Option<String>,
    /// Originating location label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_location: Option<String>,
    /// Concrete 5-tuple packet traced on this branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<serde_json::Value>,
    /// Enriched hop timeline.
    pub hops: Vec<RichTraceHopDto>,
}

/// Individual pass/fail row inside the BGP / Control-Plane Session Checklist.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SessionChecklistRowDto {
    /// Check identifier / label.
    pub name: String,
    /// `true` if check passed.
    pub passed: bool,
    /// Detailed explanation.
    pub detail: String,
}

/// Deep BGP / control-plane session bring-up verification report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SessionCheckReportDto {
    /// `true` iff the session can reach `ESTABLISHED` (at least one valid initiator direction succeeds).
    pub established: bool,
    /// Which TCP/179 initiator directions succeed (`"both"`, `"forward_only"`, `"reverse_only"`, `"none"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_direction: Option<String>,
    /// Structured 7-point checklist (`ASN/AF`, `Auth/Passive`, `No-NAT`, `TTL/GTSM`, `Fwd SYN`, `Ret SYN-ACK`, `CoPP/lo0`).
    pub checks: Vec<SessionChecklistRowDto>,
    /// Forward initiator (`src -> dst:179`) traces.
    #[serde(default)]
    pub forward_traces: Vec<RichTraceBranchDto>,
    /// Return `SYN-ACK` (or reverse initiator) traces.
    #[serde(default)]
    pub return_traces: Vec<RichTraceBranchDto>,
}

/// Cell in the `Source Group × Destination Group` symbolic Cohort Reachability Matrix.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CohortMatrixCellDto {
    /// Source device / subnet / cohort label.
    pub src_group: String,
    /// Destination device / subnet / cohort label.
    pub dst_group: String,
    /// Overall verdict (`"permitted"`, `"partial"`, `"blocked"`, `"no_route"`, `"conditional"`).
    pub verdict: String,
    /// IPv4 sub-verdict, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_verdict: Option<String>,
    /// IPv6 sub-verdict, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_verdict: Option<String>,
    /// Concise cell summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Representative concrete witness flow + trace for `▶ Trace Witness`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<serde_json::Value>,
}

/// Human-readable BDD equivalence-class header cube (`TCP 443 -> accepted`, etc.).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct HeaderCubeSummaryDto {
    /// `"permit"` or `"deny"`.
    pub action: String,
    /// `"ipv4"` or `"ipv6"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<String>,
    /// Protocol summary (`"TCP"`, `"UDP"`, `"ICMP"`, `"ICMPv6"`, `"ANY"`, etc.).
    pub protocol: String,
    /// Source IP prefix / range summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ips: Option<String>,
    /// Destination IP prefix / range summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ips: Option<String>,
    /// Destination L4 port / ICMP type summary (`"443"`, `"80, 443"`, `"any"`, `"echo-request"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
    /// Blame ACL / zone policy / router when `action == "deny"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<String>,
    /// Exact dataplane disposition (`"accepted"`, `"denied_in"`, `"no_route"`, etc.).
    pub disposition: String,
    /// Concrete packet witness + hop trace for `▶ Trace Witness`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<serde_json::Value>,
}

/// Differential blast-radius summary comparing baseline vs. staged/failed network state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct WhatIfDiffDto {
    /// Total changed flow equivalence classes.
    pub changed_flow_count: usize,
    /// Number of flow equivalence classes that lost reachability (`accepted -> dropped`).
    #[serde(default)]
    pub dropped_count: usize,
    /// Number of flow equivalence classes that gained reachability (`dropped -> accepted`).
    #[serde(default)]
    pub added_count: usize,
    /// Flows that lost reachability (`accepted -> dropped`).
    pub lost_flows: Vec<FlowChangeDto>,
    /// Flows that newly gained reachability (`dropped -> accepted`).
    pub gained_flows: Vec<FlowChangeDto>,
    /// Control-plane BGP/OSPF/IS-IS sessions whose status changed under the perturbation.
    #[serde(default)]
    pub session_impacts: Vec<serde_json::Value>,
}

/// Unified response payload for `POST /api/v1/snapshots/{id}/reachability/analyze`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ReachabilityAnalyzeResponse {
    /// Executed mode (`"trace"`, `"symbolic"`, `"matrix"`, `"control_plane_session"`).
    pub mode: String,
    /// `true` when forward (and return, when `bidirectional == true`) reachability or session check succeeded.
    pub accepted: bool,
    /// Whether user `intent` (`"must_reach"`, `"must_isolate"`, `"session_must_establish"`) was satisfied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_satisfied: Option<bool>,
    /// Path-scoped epistemic confidence verdict (`"proven"`, `"conditional"`, `"unverifiable"`).
    pub epistemic_verdict: String,
    /// Resolved source endpoint details & ambiguities.
    pub resolved_src: ResolveEndpointResponse,
    /// Resolved destination endpoint details & ambiguities.
    pub resolved_dst: ResolveEndpointResponse,
    /// Dual-stack IPv4 vs. IPv6 comparison summary, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dual_stack: Option<DualStackSummaryDto>,
    /// Enriched forward ECMP trace branches.
    #[serde(default)]
    pub forward_traces: Vec<RichTraceBranchDto>,
    /// Enriched reverse return trace branches (when `bidirectional == true` or `control_plane_session`).
    #[serde(default)]
    pub return_traces: Vec<RichTraceBranchDto>,
    /// `true` when reverse traffic takes an asymmetric device path or hits an unsynced stateful firewall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asymmetric_return: Option<bool>,
    /// `ICMPv6 Type 2 (Packet Too Big)` return reachability outcome when `check_ipv6_pmtud == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_pmtud_ok: Option<bool>,
    /// Explanation of `ipv6_pmtud_ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_pmtud_detail: Option<String>,
    /// Control-plane BGP session checklist (populated in `"control_plane_session"` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_check: Option<SessionCheckReportDto>,
    /// Cohort × Cohort matrix cells (populated in `"matrix"` mode or multi-endpoint symbolic queries).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matrix: Vec<CohortMatrixCellDto>,
    /// Summarized BDD header cubes (populated in `"symbolic"` and `"matrix"` modes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_cubes: Vec<HeaderCubeSummaryDto>,
    /// Differential blast-radius report when `what_if` perturbations or `stage_id` are supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what_if_diff: Option<WhatIfDiffDto>,
    /// Sorted unique device hostnames traversed across forward and return traces (for 1-click `Isolate Path`).
    #[serde(default)]
    pub traversed_nodes: Vec<String>,
    /// Number of devices hydrated in the active transit cone / snapshot.
    pub hydrated_cone_devices: usize,
    /// Path-scoped Unknowns Ledger JSON table.
    pub unknowns: serde_json::Value,
    /// Ready-to-save declarative `NetworkAssertion` JSON snippet for 1-click `Save as Assertion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_json: Option<serde_json::Value>,
}
