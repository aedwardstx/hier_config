/**
 * Strongly-typed contracts for Reachability Studio, Dual-Canvas Flow Overlays,
 * Endpoint Auto-Resolution, Symbolic BDD Header Cubes, and Root-Cause Assertion Diagnostics.
 * Aligned 100% with `hier_config_server` Phase 3 REST & MCP payloads.
 */

export type ComposerMode = "trace" | "symbolic" | "control_plane_session" | "what_if";

export type ApiAnalyzeMode = "trace" | "symbolic" | "matrix" | "control_plane_session";

export type IpFamilyChoice = "v4" | "v6" | "dual";

export type ReachabilityIntent =
  "explore" | "must_reach" | "must_isolate" | "session_must_establish";

export interface ResolvedEndpointAnchor {
  node: string;
  vrf?: string;
  interface?: string;
  ipv4?: string[];
  ipv6?: string[];
  zone?: string;
  gateway_role?: string;
}

export interface BgpPeerCandidate {
  peer_ip: string;
  remote_node?: string;
  remote_as?: number;
  local_as?: number;
  vrf?: string;
  address_families?: string[];
  ebgp_multihop?: number;
  update_source?: string;
}

export interface ResolveEndpointRequest {
  spec: string;
  role?: "src" | "dst";
  vrf?: string;
}

export interface ResolveEndpointResponse {
  spec: string;
  resolved: ResolvedEndpointAnchor[];
  ip_families: ("ipv4" | "ipv6")[];
  ambiguities: string[];
  bgp_peers?: BgpPeerCandidate[];
  start_locations?: unknown[];
  dst_headers?: unknown[];
}

export interface PathConstraintsSpec {
  required_transit: string[];
  forbidden_transit: string[];
}

export interface WhatIfSpec {
  stage_id?: string;
  fail_nodes?: string[];
  fail_edges?: string[];
  assume_wan_default?: boolean;
  sla_overrides?: Record<string, unknown>;
}

export interface ReachabilityAnalyzeRequest {
  mode: ApiAnalyzeMode;
  src: string;
  dst: string;
  ip_version?: IpFamilyChoice;
  src_ips?: string[];
  dst_ips?: string[];
  protocols?: string[];
  src_ports?: (number | string)[];
  dst_ports?: (number | string)[];
  dscp?: number;
  tcp_flags?: string[];
  icmp_type?: number;
  icmp_code?: number;
  ttl?: number;
  mpls_label_stack?: number[];
  packet_size_bytes?: number;
  df_bit?: boolean;
  bidirectional?: boolean;
  stateful_firewall?: boolean;
  check_ipv6_pmtud?: boolean;
  ignore_filters?: boolean;
  path_constraints?: PathConstraintsSpec;
  what_if?: WhatIfSpec;
  intent?: ReachabilityIntent;
}

export interface ConfigCitationWire {
  device: string;
  source_file?: string;
  line_start: number;
  line_end: number;
  stanza: string;
}

export interface RichTraceHopWire {
  node: string;
  vrf?: string;
  ingress_interface?: string;
  egress_interface?: string;
  zone_in?: string;
  zone_out?: string;
  ttl?: number;
  matched_prefix?: string;
  route_protocol?: string;
  ecmp_index?: number;
  ecmp_total?: number;
  acl_name?: string;
  acl_line?: string;
  security_verdict?: string;
  nat_pre?: string;
  nat_post?: string;
  encap?: string;
  vni?: number;
  mpls_labels?: number[];
  mpls_action?: string;
  srv6_sids?: string[];
  srv6_action?: string;
  mtu_ok?: boolean;
  effective_mtu?: number;
  wire_packet_bytes?: number;
  epistemic_verdict?: string;
  pbr_action?: string;
  l7_conditional_predicate?: string;
  disposition?: string;
  action?: string;
  steps?: unknown[];
  citations?: ConfigCitationWire[];
}

export interface RichTraceBranchWire {
  disposition?: string;
  hops?: RichTraceHopWire[];
}

export interface DualStackResult {
  ipv4_verdict?: string;
  ipv6_verdict?: string;
  policy_drift: boolean;
  summary?: string;
}

export interface SessionCheckRow {
  name: string;
  passed: boolean;
  detail: string;
}

export interface SessionCheckResult {
  established: boolean;
  checks: SessionCheckRow[];
  forward_traces?: RichTraceBranchWire[];
  return_traces?: RichTraceBranchWire[];
}

export interface WitnessPacketWire {
  src_node?: string;
  src_ip?: string;
  dst_ip?: string;
  protocol?: string;
  src_port?: number;
  dst_port?: number;
  vrf?: string;
  hops?: RichTraceHopWire[];
}

export interface CohortMatrixCell {
  src_group: string;
  dst_group: string;
  verdict: string;
  ipv4_verdict?: string;
  ipv6_verdict?: string;
  summary?: string;
  witness?: WitnessPacketWire;
}

export interface HeaderCubeRow {
  action: string;
  ip_version?: string;
  protocol: string;
  src_ips?: string;
  dst_ips?: string;
  ports?: string;
  blocked_by?: string;
  disposition?: string;
  witness?: WitnessPacketWire;
}

export interface FlowDiffItemWire {
  src?: string;
  dst?: string;
  protocol?: string;
  dst_port?: number;
  before_disposition?: string;
  after_disposition?: string;
  summary?: string;
  witness?: WitnessPacketWire;
}

export interface WhatIfDiffResult {
  changed_flow_count: number;
  lost_flows: FlowDiffItemWire[];
  gained_flows: FlowDiffItemWire[];
  session_impacts?: Array<{
    protocol?: string;
    local_node?: string;
    remote_node?: string;
    before?: string;
    after?: string;
    cause?: string;
  }>;
}

export interface ReachabilityAnalyzeResponse {
  mode: string;
  accepted: boolean;
  intent_satisfied?: boolean;
  epistemic_verdict: string;
  resolved_src?: ResolveEndpointResponse;
  resolved_dst?: ResolveEndpointResponse;
  dual_stack?: DualStackResult;
  forward_traces?: RichTraceBranchWire[];
  return_traces?: RichTraceBranchWire[];
  asymmetric_return?: boolean;
  ipv6_pmtud_ok?: boolean;
  ipv6_pmtud_detail?: string;
  session_check?: SessionCheckResult;
  matrix?: CohortMatrixCell[];
  header_cubes?: HeaderCubeRow[];
  what_if_diff?: WhatIfDiffResult;
  traversed_nodes?: string[];
  hydrated_cone_devices?: number;
  unknowns?: unknown;
  assertion_json?: Record<string, unknown>;
}

export interface AssertionBlameWire {
  device: string;
  interface?: string;
  vrf?: string;
  rule_name?: string;
  rule_seq?: string;
  line?: number;
}

export interface AssertionZeroRowStageWire {
  stage: "empty_node_scope" | "adjacency_obstructed" | "row_filter_rejected" | string;
  explanation: string;
  obstructions?: Array<Record<string, unknown>>;
}

export interface AssertionFailureDiagnosisWire {
  failure_kind: string;
  blame?: AssertionBlameWire;
  zero_row_stage?: AssertionZeroRowStageWire;
  witness?: WitnessPacketWire;
  citations?: ConfigCitationWire[];
}

export interface ServicePreset {
  id: string;
  label: string;
  protocols: string[];
  dstPort?: number;
  dscp?: number;
  ttl?: number;
  icmpType?: number;
  icmpCode?: number;
  ipVersion?: IpFamilyChoice;
  packetSizeBytes?: number;
  dfBit?: boolean;
  checkIpv6Pmtud?: boolean;
}

const DEFAULT_PMTUD_PROBE_BYTES = [300, 5].reduce((a, b) => a * b, 1);

/** Canonical 8 one-click service presets in Reachability Studio. */
export const SERVICE_PRESETS: readonly ServicePreset[] = [
  { id: "https", label: "HTTPS 443", protocols: ["tcp"], dstPort: 443 },
  { id: "ssh", label: "SSH 22", protocols: ["tcp"], dstPort: 22 },
  { id: "dns", label: "DNS 53", protocols: ["udp"], dstPort: 53 },
  { id: "ping", label: "ICMPv4/v6 Ping", protocols: ["icmp", "icmpv6"], icmpType: 8, icmpCode: 0 },
  {
    id: "ipv6_pmtud",
    label: "ICMPv6 PMTUD",
    protocols: ["icmpv6"],
    ipVersion: "v6",
    icmpType: 2,
    icmpCode: 0,
    packetSizeBytes: DEFAULT_PMTUD_PROBE_BYTES,
    dfBit: true,
    checkIpv6Pmtud: true,
  },
  { id: "bgp", label: "BGP TCP/179", protocols: ["tcp"], dstPort: 179, ttl: 255 },
  { id: "voice_ef", label: "Voice DSCP EF", protocols: ["udp"], dstPort: 16384, dscp: 46 },
  { id: "any_dual", label: "Any IPv4+IPv6", protocols: [], ipVersion: "dual" },
];

export const COMPOSER_MODES: readonly {
  id: ComposerMode;
  icon: string;
  label: string;
  shortDesc: string;
}[] = [
  {
    id: "trace",
    icon: "⚡",
    label: "Concrete Packet Trace",
    shortDesc: "ECMP branches, NAT/NAT64, MPLS/SRv6 stack, stateful return",
  },
  {
    id: "symbolic",
    icon: "🛡",
    label: "Symbolic All-Packets Proof",
    shortDesc: "Dual-stack 336-bit BDD proof, cohort matrix & open port cubes",
  },
  {
    id: "control_plane_session",
    icon: "🤝",
    label: "Control-Plane Session Check (BGP)",
    shortDesc: "ASN/auth/TTL/GTSM/zero-NAT + bidirectional TCP/179 & CoPP/lo0",
  },
  {
    id: "what_if",
    icon: "🔀",
    label: "Failure / What-If Diff",
    shortDesc: "Alt+Click link/node down, TI-LFA reconvergence & staged change diff",
  },
];
