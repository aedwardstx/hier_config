//! Layered Model Context Protocol (MCP) surface over Streamable HTTP (`POST /mcp`)
//! and local IDE `stdio` (`hier-config-server mcp-stdio`), sharing the exact same
//! [`ApplicationService`], [`Principal`] capability gate, and `SnapshotRegistry`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use hier_config_viz::GraphOptions;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hier_config_runtime::credentials::{ScanCredentialsRequest, scan_credentials};
use hier_config_runtime::reachability::{
    ReachabilityAnalyzeRequest, ReachabilityPathConstraintsDto, ReachabilityWhatIfDto,
    ResolveEndpointRequest,
};
use hier_config_runtime::{Capability, Principal, ServerError};

use hier_config_topology::SnapshotFork;

use crate::registry::AppState;
use crate::service::{
    ApplicationService, CreateStageRequest, ForkSnapshotRequest, QuestionRequest, TraceRequest,
    parse_lens_param,
};

/// JSON-RPC 2.0 request envelope for MCP.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// Protocol version (`"2.0"`).
    #[serde(default = "default_jsonrpc")]
    pub jsonrpc: String,
    /// Optional request ID (absent for notifications).
    #[serde(default)]
    pub id: Option<Value>,
    /// MCP method name.
    pub method: String,
    /// Optional method parameters.
    #[serde(default)]
    pub params: Value,
}

fn default_jsonrpc() -> String {
    "2.0".to_string()
}

/// JSON-RPC 2.0 response envelope for MCP.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    /// Protocol version (`"2.0"`).
    pub jsonrpc: &'static str,
    /// Request ID echoed back.
    pub id: Value,
    /// Result payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

impl JsonRpcResponse {
    const fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(json!({ "code": code, "message": message.into() })),
        }
    }
}

/// Axum handler for `POST /mcp` (Streamable HTTP transport, opt-in via `--enable-mcp`).
pub async fn mcp_http_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    Json(handle_mcp_request(&state.service(), &principal, &req))
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP loop on stdin/stdout for local IDEs.
///
/// # Errors
///
/// Returns [`io::Error`] if reading stdin or writing stdout fails.
pub fn run_mcp_stdio(state: &Arc<AppState>, principal: &Principal) -> io::Result<()> {
    let svc = state.service();
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => handle_mcp_request(&svc, principal, &req),
            Err(err) => JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}")),
        };
        let encoded = serde_json::to_string(&response).unwrap_or_else(|_| "{}".to_string());
        writeln!(stdout, "{encoded}")?;
        stdout.flush()?;
    }
    Ok(())
}

/// Dispatches a single MCP JSON-RPC 2.0 request against [`ApplicationService`].
pub fn handle_mcp_request(
    svc: &ApplicationService,
    principal: &Principal,
    req: &JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id.clone().unwrap_or(Value::Null);
    match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": "hier-config-server",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": list_mcp_tools(principal) })),
        "tools/call" => handle_tool_call(svc, principal, id, &req.params),
        "resources/list" => JsonRpcResponse::ok(
            id,
            json!({
                "resources": [
                    {
                        "uri": "hier://snapshots",
                        "name": "Loaded Snapshots",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "hier://datasets",
                        "name": "Discoverable Examples & JSON Scenarios",
                        "mimeType": "application/json"
                    }
                ]
            }),
        ),
        "resources/read" => handle_resource_read(svc, principal, id, &req.params),
        other => JsonRpcResponse::err(id, -32601, format!("method '{other}' not found")),
    }
}

fn tool_def(name: &str, description: &str, required: &[&str], properties: Value) -> Value {
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_string(), json!("object"));
    if !required.is_empty() {
        schema.insert("required".to_string(), json!(required));
    }
    schema.insert("properties".to_string(), properties);
    json!({ "name": name, "description": description, "inputSchema": schema })
}

fn trace_props() -> Value {
    json!({
        "snapshot_id": { "type": "string" },
        "start_node": { "type": "string" },
        "src_ip": { "type": "string" },
        "dst_ip": { "type": "string" },
        "protocol": { "type": "string" },
        "dst_port": { "type": "integer" }
    })
}

#[allow(clippy::too_many_lines)]
fn list_mcp_tools(principal: &Principal) -> Vec<Value> {
    let mut tools = vec![
        tool_def(
            "list_datasets",
            "List discoverable examples/ directories and declarative JSON scenarios.",
            &[],
            json!({}),
        ),
        tool_def(
            "load_dataset",
            "Load an example:<dir>, scenario:<stem>, or repo:<subpath> dataset into the active SnapshotRegistry.",
            &["id"],
            json!({ "id": { "type": "string" } }),
        ),
        tool_def(
            "load_directory",
            "Load any sandbox-allowed local directory of network configs with automatic per-file platform detection.",
            &["path"],
            json!({ "path": { "type": "string" }, "name": { "type": "string" }, "id": { "type": "string" } }),
        ),
        tool_def(
            "evaluate_assertions",
            "Evaluate built-in fleet health & hygiene assertions, scenario checks, and optional custom audit suite (failures sorted first).",
            &["snapshot_id"],
            json!({ "snapshot_id": { "type": "string" }, "suite": { "type": "object" } }),
        ),
        tool_def(
            "list_relationships",
            "List rich network relationships (BGP, OSPF, IS-IS, L3, L2, STP, VLANs, LAG, VXLAN, ACL/NAT/zone security) with down/mismatched sorted first.",
            &["snapshot_id"],
            json!({ "snapshot_id": { "type": "string" } }),
        ),
        tool_def(
            "snapshot_summary",
            "Return devices, lazy hydration stats, and preset queries for a snapshot.",
            &["snapshot_id"],
            json!({ "snapshot_id": { "type": "string" } }),
        ),
        tool_def(
            "get_device_model",
            "Return a single device's redacted NeutralConfig, residual CLI lines, unknowns ledger, and authoritative structure_usage (unused objects & reverse references).",
            &["snapshot_id", "device"],
            json!({
                "snapshot_id": { "type": "string" },
                "device": { "type": "string" }
            }),
        ),
        tool_def(
            "query_topology_and_ribs",
            "Run a named hier_config verification question (routes, bgp_session_compatibility, adjacency_obstructions, interfaces, stp_topology, unknowns_ledger, etc.).",
            &["snapshot_id", "question"],
            json!({
                "snapshot_id": { "type": "string" },
                "question": { "type": "string" },
                "nodes": { "type": "array", "items": { "type": "string" } },
                "params": { "type": "object", "description": "Question-specific filter parameters (vrf, prefix, ip, dst_ip, dst_port, protocol, required_transit_nodes, forbidden_transit_nodes, etc.)." },
                "reference": { "type": "string", "description": "Optional reference snapshot ID; returns a differential table (snapshot_id is the candidate)." },
                "include_unchanged": { "type": "boolean", "description": "Differential only: include rows identical in both snapshots." },
                "include_one_table_keys": { "type": "boolean", "description": "Differential only: include rows present in one snapshot only (default true)." }
            }),
        ),
        tool_def(
            "fork_snapshot",
            "Fork a loaded snapshot into a what-if snapshot: deactivate nodes, interfaces, or links, restore inherited items, or overlay add_files configs from a sandbox-allowed directory.",
            &["snapshot_id"],
            json!({
                "snapshot_id": { "type": "string", "description": "Base snapshot ID." },
                "new_snapshot_id": { "type": "string", "description": "Optional fork ID (default fork:<base>:<n>)." },
                "spec": { "type": "object", "description": "SnapshotFork spec: deactivate_nodes, restore_nodes, deactivate_interfaces ([{node, interface}]), restore_interfaces, deactivate_links, add_files, overwrite." }
            }),
        ),
        tool_def(
            "delete_snapshot",
            "Remove a loaded snapshot (for example a what-if fork) from the registry. Requires mutate capability.",
            &["snapshot_id"],
            json!({ "snapshot_id": { "type": "string" } }),
        ),
        tool_def(
            "resolve_network_endpoint",
            "Resolve any IP, CIDR, VRRP/HSRP/LB VIP, fe80::%iface@node, node[iface], @vrf(...), role:..., or device glob into concrete (node, vrf, interface, family) anchors with multi-VRF and link-local ambiguity warnings.",
            &["snapshot_id", "spec"],
            json!({
                "snapshot_id": { "type": "string" },
                "spec": { "type": "string" },
                "role": { "type": "string", "enum": ["src", "dst"] },
                "vrf": { "type": "string" }
            }),
        ),
        tool_def(
            "trace_packet_bidirectional",
            "Trace concrete IPv4, IPv6, or dual-stack packets forward and reverse with stateful firewall/NAT session tracking, MPLS/SRv6 label actions, encap-aware MTU, IPv6 PMTUD checks, and waypoint/what-if overlays.",
            &["snapshot_id", "src", "dst"],
            json!({
                "snapshot_id": { "type": "string" },
                "src": { "type": "string" },
                "dst": { "type": "string" },
                "ip_version": { "type": "string", "enum": ["v4", "v6", "dual"] },
                "protocol": { "type": "string" },
                "src_port": { "type": "integer" },
                "dst_port": { "type": "integer" },
                "dscp": { "type": "integer" },
                "tcp_flags": { "type": "array", "items": { "type": "string" } },
                "icmp_type": { "type": "integer" },
                "icmp_code": { "type": "integer" },
                "ttl": { "type": "integer" },
                "mpls_label_stack": { "type": "array", "items": { "type": "integer" } },
                "packet_size_bytes": { "type": "integer" },
                "df_bit": { "type": "boolean" },
                "bidirectional": { "type": "boolean" },
                "stateful_firewall": { "type": "boolean" },
                "check_ipv6_pmtud": { "type": "boolean" },
                "ignore_filters": { "type": "boolean" },
                "required_transit_nodes": { "type": "array", "items": { "type": "string" } },
                "forbidden_transit_nodes": { "type": "array", "items": { "type": "string" } },
                "what_if": { "type": "object" },
                "intent": { "type": "string", "enum": ["must_reach", "must_isolate", "session_must_establish", "explore"] }
            }),
        ),
        tool_def(
            "verify_bgp_session_reachability",
            "Verify end-to-end eBGP/iBGP control-plane session establishment across the 7-point checklist: ASN/AF match, MD5/active initiator, TCP/179 SYN + SYN-ACK reachability, TTL/ebgp-multihop & GTSM, CoPP/lo0 filters, path MTU, and VXLAN/IPsec underlay.",
            &["snapshot_id", "speaker", "peer"],
            json!({
                "snapshot_id": { "type": "string" },
                "speaker": { "type": "string" },
                "peer": { "type": "string" },
                "vrf": { "type": "string" },
                "ip_version": { "type": "string", "enum": ["v4", "v6", "dual"] },
                "ttl": { "type": "integer" },
                "packet_size_bytes": { "type": "integer" },
                "df_bit": { "type": "boolean" },
                "ignore_filters": { "type": "boolean" },
                "what_if": { "type": "object" },
                "intent": { "type": "string" }
            }),
        ),
        tool_def(
            "verify_reachability_symbolic",
            "Run all-packets BDD symbolic reachability or multi-cohort matrix verification with human-readable header-cube summaries, dual-stack policy-drift detection, waypoint constraints, and ready-to-save NetworkAssertion JSON generation.",
            &["snapshot_id", "src", "dst"],
            json!({
                "snapshot_id": { "type": "string" },
                "src": { "type": "string" },
                "dst": { "type": "string" },
                "mode": { "type": "string", "enum": ["symbolic", "matrix"] },
                "ip_version": { "type": "string", "enum": ["v4", "v6", "dual"] },
                "protocols": { "type": "array", "items": { "type": "string" } },
                "protocol": { "type": "string" },
                "src_ports": { "type": "array" },
                "dst_ports": { "type": "array" },
                "dst_port": { "type": "integer" },
                "icmp_type": { "type": "integer" },
                "icmp_code": { "type": "integer" },
                "tcp_flags": { "type": "array", "items": { "type": "string" } },
                "ignore_filters": { "type": "boolean" },
                "required_transit_nodes": { "type": "array", "items": { "type": "string" } },
                "forbidden_transit_nodes": { "type": "array", "items": { "type": "string" } },
                "what_if": { "type": "object" },
                "intent": { "type": "string", "enum": ["must_reach", "must_isolate", "session_must_establish", "explore"] }
            }),
        ),
        tool_def(
            "diff_reachability_whatif",
            "Simulate node/link failures, WAN default-route injection, SLA overrides, or staged CLI edits and return exact regressed and newly exposed flow witnesses.",
            &["snapshot_id"],
            json!({
                "snapshot_id": { "type": "string" },
                "src": { "type": "string" },
                "dst": { "type": "string" },
                "mode": { "type": "string", "enum": ["symbolic", "trace", "matrix"] },
                "ip_version": { "type": "string", "enum": ["v4", "v6", "dual"] },
                "protocols": { "type": "array", "items": { "type": "string" } },
                "dst_port": { "type": "integer" },
                "stage_id": { "type": "string" },
                "cli_patches": { "type": "object" },
                "fail_nodes": { "type": "array", "items": { "type": "string" } },
                "fail_edges": { "type": "array", "items": { "type": "string" } },
                "assume_wan_default": { "type": "boolean" },
                "sla_overrides": { "type": "object" }
            }),
        ),
        tool_def(
            "trace_and_explain_flow",
            "Trace a concrete packet across the network with ECMP hops and epistemic verdict.",
            &["snapshot_id", "start_node", "src_ip", "dst_ip"],
            trace_props(),
        ),
        tool_def(
            "analyze_firewall_policy_placement",
            "Analyze firewall enforcement points, pre/post-NAT 5-tuples, and asymmetric return paths.",
            &["snapshot_id", "start_node", "src_ip", "dst_ip"],
            trace_props(),
        ),
        tool_def(
            "render_topology_diagram",
            "Render a VisualGraph topology diagram in mermaid, dot, svg, or json for one of the 6 semantic lenses.",
            &["snapshot_id"],
            json!({
                "snapshot_id": { "type": "string" },
                "lens": { "type": "string" },
                "fold": { "type": "boolean" },
                "format": { "type": "string" }
            }),
        ),
        tool_def(
            "get_diagnostics_bundle",
            "Return the sanitized, deduplicated Pareto-ranked diagnostics & warning capture bundle (JSON + Markdown + JSONL file path).",
            &[],
            json!({}),
        ),
        tool_def(
            "export_residual_agent_bundle",
            "Export a privacy-safe, Pareto-ranked structural residual & diagnostic agent bundle (zero customer IPs, hostnames, or secrets) with synthetic vendor CLI reproducers and declarative scenario skeletons.",
            &["snapshot_id"],
            json!({
                "snapshot_id": { "type": "string" },
                "top_n": { "type": "integer", "description": "Maximum number of Pareto-ranked residual clusters to return (default: 25)." },
                "platform": { "type": "string", "description": "Optional platform filter (e.g. CISCO_IOS, ARISTA_EOS, JUNIPER_JUNOS, FORTINET_FORTIOS)." }
            }),
        ),
        tool_def(
            "safe_prune",
            "Automated Dead-Config & Technical-Debt Decommissioner: identifies unused structures, shadowed ACL rules, and dormant orphan VLANs/SVIs, proves exact behavioral equivalence (differential_reachability == ∅, differential_routes == ∅, BGP RIB parity), and emits minimal vendor CLI remediation + rollback scripts.",
            &["snapshot_id"],
            json!({
                "snapshot_id": { "type": "string" },
                "nodes": { "type": "array", "items": { "type": "string" }, "description": "Optional device name / glob filter." },
                "categories": { "type": "array", "items": { "type": "string" }, "description": "Optional category filter: unused_structures, shadowed_rules, orphan_vlans." },
                "fallback_per_candidate": { "type": "boolean", "description": "Evaluate candidates individually if a batch prune introduces a behavioral delta (default: true)." }
            }),
        ),
        tool_def(
            "segmentation_audit",
            "PCI DSS v4.0.1 / Purdue (IEC 62443) zone-conduit segmentation verification: symbolic dual-stack isolation proofs with counterexamples, optional N-1 failover proofs, conduit ledger and Purdue conduit-legality laws, PCI three-tier scope with Scope-Reduction Optimizer, expired-conduit prune pack, and an unsigned evidence bundle.",
            &["snapshot_id", "policy"],
            json!({
                "snapshot_id": { "type": "string" },
                "policy": { "type": "object", "description": "Zone/conduit policy document (zones[], conduits[], default_inter_zone)." },
                "views": { "type": "array", "items": { "type": "string" }, "description": "Sections to compute: audit (default), scope, prune, evidence, viz (compliance-lens overlay), all." },
                "as_of": { "type": "string", "description": "Evaluation date YYYY-MM-DD for review/expiry checks." },
                "checks": { "type": "array", "items": { "type": "string" }, "description": "Restrict to these check ids." },
                "failover": { "type": "boolean", "description": "Run N-1 failover isolation proofs." },
                "max_failure_scenarios": { "type": "integer" },
                "min_severity": { "type": "string", "description": "info, low, medium, high, or critical." }
            }),
        ),
        tool_def(
            "scan_credentials",
            "Read-only pre-commit & deploy-guard scanner: detects unredacted raw credentials, PEM private keys, and leftover $HC_HMAC$/$HC_ENC$/<REDACTED> placeholders without ever decrypting or exposing secret values.",
            &["config_text"],
            json!({
                "config_text": { "type": "string", "description": "Device configuration text to audit for unredacted secrets and placeholders." },
                "platform": { "type": "string", "description": "Optional platform identifier (e.g. cisco_ios, juniper_junos, arista_eos); auto-detected when omitted." }
            }),
        ),
        tool_def(
            "analyze_compliance",
            "Run Semantic Compliance Diamond (change_delta, convergence_gap, rollback_drift, residual_delta, risk_tier), optional tag domain confinement, stepwise S_0..S_k hazard trajectory, and automated safe stanza reordering.",
            &["platform", "running_text", "intended_text"],
            json!({
                "platform": { "type": "string", "description": "Target vendor platform (e.g. cisco_ios, arista_eos, juniper_junos)." },
                "running_text": { "type": "string", "description": "Running device configuration text (S_0)." },
                "intended_text": { "type": "string", "description": "Intended target configuration text." },
                "include_tags": { "type": "array", "items": { "type": "string" } },
                "exclude_tags": { "type": "array", "items": { "type": "string" } },
                "stepwise": { "type": "boolean", "description": "Evaluate intermediate S_0..S_k trajectory." },
                "reorder": { "type": "boolean", "description": "Suggest safe topological stanza reordering." },
                "allowed_domains": { "type": "array", "items": { "type": "string" }, "description": "Optional allowed NeutralConfig domains for confinement check." },
                "forbidden_domains": { "type": "array", "items": { "type": "string" }, "description": "Optional forbidden NeutralConfig domains for confinement check." },
                "tag": { "type": "string", "description": "Optional tag name label for confinement report." }
            }),
        ),
    ];

    if principal.capability.allows(Capability::Mutate) {
        tools.push(tool_def(
            "create_whatif_stage",
            "Create an ephemeral in-memory StagedNetwork what-if overlay without modifying disk configs.",
            &["snapshot_id", "cli_patches"],
            json!({ "snapshot_id": { "type": "string" }, "cli_patches": { "type": "object" } }),
        ));
        tools.push(tool_def(
            "propose_and_verify_change",
            "Stage a candidate CLI change in memory, compute differential reachability witness flows, and return redacted minimal remediation + rollback CLI.",
            &["snapshot_id", "device", "cli_patch"],
            json!({
                "snapshot_id": { "type": "string" },
                "device": { "type": "string" },
                "cli_patch": { "type": "string" }
            }),
        ));
    }

    tools
}

fn to_pretty_json<T: Serialize>(val: &T) -> Result<String, ServerError> {
    serde_json::to_string_pretty(val).map_err(|e| ServerError::Internal(e.to_string()))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn opt_str_list(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
}

fn handle_resource_read(
    svc: &ApplicationService,
    principal: &Principal,
    id: Value,
    params: &Value,
) -> JsonRpcResponse {
    let uri = opt_str(params, "uri").unwrap_or("");
    let result = match uri {
        "hier://snapshots" => svc
            .list_snapshots(principal)
            .and_then(|v| to_pretty_json(&v)),
        "hier://datasets" => svc
            .list_datasets(principal)
            .and_then(|v| to_pretty_json(&v)),
        other => Err(ServerError::NotFound(format!("unknown resource '{other}'"))),
    };

    match result {
        Ok(text) => JsonRpcResponse::ok(
            id,
            json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }),
        ),
        Err(err) => JsonRpcResponse::err(id, -32002, err.to_string()),
    }
}

fn handle_tool_call(
    svc: &ApplicationService,
    principal: &Principal,
    id: Value,
    params: &Value,
) -> JsonRpcResponse {
    let name = opt_str(params, "name").unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match execute_mcp_tool(svc, principal, name, &args) {
        Ok(text) => JsonRpcResponse::ok(
            id,
            json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
        ),
        Err(ServerError::Forbidden(msg)) => JsonRpcResponse::err(id, -32003, msg),
        Err(err) => JsonRpcResponse::ok(
            id,
            json!({ "content": [{ "type": "text", "text": err.to_string() }], "isError": true }),
        ),
    }
}

fn required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ServerError> {
    opt_str(args, key)
        .ok_or_else(|| ServerError::BadRequest(format!("missing required string argument '{key}'")))
}

fn parse_trace_args(args: &Value) -> Result<TraceRequest, ServerError> {
    Ok(TraceRequest {
        start_node: required_str(args, "start_node")?.to_string(),
        start_vrf: opt_str(args, "start_vrf").map(ToString::to_string),
        start_interface: opt_str(args, "start_interface").map(ToString::to_string),
        src_ip: required_str(args, "src_ip")?.to_string(),
        dst_ip: required_str(args, "dst_ip")?.to_string(),
        protocol: opt_str(args, "protocol").unwrap_or("tcp").to_string(),
        dst_port: args
            .get("dst_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(443),
    })
}

fn arg_str_list(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
}

fn parse_mcp_analyze_args(
    args: &Value,
    default_mode: &str,
    default_bidirectional: bool,
) -> ReachabilityAnalyzeRequest {
    let mut req: ReachabilityAnalyzeRequest =
        serde_json::from_value(args.clone()).unwrap_or_default();
    if args.get("mode").and_then(Value::as_str).is_none() {
        req.mode = default_mode.to_string();
    }
    if args.get("bidirectional").is_none() && default_bidirectional {
        req.bidirectional = true;
    }
    let req_transit = arg_str_list(args, "required_transit_nodes");
    let forb_transit = arg_str_list(args, "forbidden_transit_nodes");
    if (!req_transit.is_empty() || !forb_transit.is_empty()) && req.path_constraints.is_none() {
        req.path_constraints = Some(ReachabilityPathConstraintsDto {
            required_transit: req_transit,
            forbidden_transit: forb_transit,
        });
    }
    req
}

fn parse_cli_patches(args: &Value) -> BTreeMap<String, String> {
    args.get("cli_patches")
        .and_then(Value::as_object)
        .map_or_default(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
}

fn create_stage_with_patches(
    svc: &ApplicationService,
    principal: &Principal,
    sid: &str,
    cli_patches: BTreeMap<String, String>,
) -> Result<crate::service::StageCreatedResponse, ServerError> {
    svc.create_stage(
        principal,
        sid,
        &CreateStageRequest {
            cli_patches,
            ..CreateStageRequest::default()
        },
    )
}

fn parse_fork_request(args: &Value) -> Result<ForkSnapshotRequest, ServerError> {
    let spec = match args.get("spec").filter(|v| !v.is_null()) {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| ServerError::BadRequest(format!("invalid fork spec: {e}")))?,
        None => SnapshotFork::default(),
    };
    Ok(ForkSnapshotRequest {
        id: opt_str(args, "new_snapshot_id").map(ToString::to_string),
        spec,
    })
}

#[allow(clippy::too_many_lines)]
fn execute_mcp_tool(
    svc: &ApplicationService,
    principal: &Principal,
    name: &str,
    args: &Value,
) -> Result<String, ServerError> {
    let sid = || required_str(args, "snapshot_id");
    match name {
        "list_datasets" => to_pretty_json(&svc.list_datasets(principal)?),
        "load_dataset" => to_pretty_json(&svc.load_dataset(principal, required_str(args, "id")?)?),
        "load_directory" => to_pretty_json(&svc.load_directory(
            principal,
            required_str(args, "path")?,
            opt_str(args, "id").map(ToString::to_string),
            opt_str(args, "name").map(ToString::to_string),
        )?),
        "evaluate_assertions" => to_pretty_json(&svc.run_assertions(
            principal,
            sid()?,
            args.get("suite").filter(|v| !v.is_null()),
            &arg_str_list(args, "nodes"),
        )?),
        "list_relationships" => to_pretty_json(&svc.get_relationships(principal, sid()?)?),
        "snapshot_summary" => to_pretty_json(&svc.snapshot_summary(principal, sid()?)?),
        "get_device_model" => to_pretty_json(&svc.get_device_model(
            principal,
            sid()?,
            required_str(args, "device")?,
        )?),
        "query_topology_and_ribs" => to_pretty_json(
            &svc.run_question(
                principal,
                sid()?,
                &QuestionRequest {
                    question: required_str(args, "question")?.to_string(),
                    nodes: arg_str_list(args, "nodes"),
                    params: args.get("params").cloned().unwrap_or(Value::Null),
                    reference: opt_str(args, "reference").map(ToString::to_string),
                    include_unchanged: args
                        .get("include_unchanged")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    include_one_table_keys: args
                        .get("include_one_table_keys")
                        .and_then(Value::as_bool),
                },
            )?,
        ),
        "fork_snapshot" => {
            to_pretty_json(&svc.fork_snapshot(principal, sid()?, &parse_fork_request(args)?)?)
        }
        "delete_snapshot" => {
            let id = sid()?;
            svc.delete_snapshot(principal, id)?;
            to_pretty_json(&json!({ "deleted": id }))
        }
        "resolve_network_endpoint" => to_pretty_json(&svc.resolve_endpoint(
            principal,
            sid()?,
            &ResolveEndpointRequest {
                spec: required_str(args, "spec")?.to_string(),
                role: opt_str(args, "role").map(ToString::to_string),
                vrf: opt_str(args, "vrf").map(ToString::to_string),
            },
        )?),
        "trace_packet_bidirectional" | "verify_reachability_symbolic" => {
            let is_trace = name == "trace_packet_bidirectional";
            let mode = if is_trace {
                "trace"
            } else {
                opt_str(args, "mode").unwrap_or("symbolic")
            };
            let mut req = parse_mcp_analyze_args(args, mode, is_trace);
            req.src = required_str(args, "src")?.to_string();
            req.dst = required_str(args, "dst")?.to_string();
            to_pretty_json(&svc.analyze_reachability(principal, sid()?, &req)?)
        }
        "verify_bgp_session_reachability" => {
            let speaker = opt_str(args, "speaker")
                .or_else(|| opt_str(args, "src"))
                .ok_or_else(|| {
                    ServerError::BadRequest(
                        "missing required string argument 'speaker'".to_string(),
                    )
                })?;
            let peer = opt_str(args, "peer")
                .or_else(|| opt_str(args, "dst"))
                .ok_or_else(|| {
                    ServerError::BadRequest("missing required string argument 'peer'".to_string())
                })?;
            let mut req = parse_mcp_analyze_args(args, "control_plane_session", true);
            req.mode = "control_plane_session".to_string();
            req.src = if let Some(vrf) = opt_str(args, "vrf").filter(|s| !s.is_empty())
                && !speaker.contains("@vrf")
            {
                format!("{speaker}@vrf({vrf})")
            } else {
                speaker.to_string()
            };
            req.dst = peer.to_string();
            to_pretty_json(&svc.analyze_reachability(principal, sid()?, &req)?)
        }
        "diff_reachability_whatif" => {
            let snap_id = sid()?;
            let mut req =
                parse_mcp_analyze_args(args, opt_str(args, "mode").unwrap_or("symbolic"), false);
            let mut wi = req.what_if.take().unwrap_or_default();
            if let Some(st) = opt_str(args, "stage_id").filter(|s| !s.is_empty()) {
                wi.stage_id = Some(st.to_string());
            } else {
                let cli_patches = parse_cli_patches(args);
                if !cli_patches.is_empty() {
                    wi.stage_id = Some(
                        create_stage_with_patches(svc, principal, snap_id, cli_patches)?.stage_id,
                    );
                }
            }
            let fnodes = arg_str_list(args, "fail_nodes");
            if !fnodes.is_empty() {
                wi.fail_nodes = fnodes;
            }
            if let Some(fedges) = args.get("fail_edges").and_then(Value::as_array)
                && !fedges.is_empty()
            {
                wi.fail_edges.clone_from(fedges);
            }
            if let Some(awd) = args.get("assume_wan_default").and_then(Value::as_bool) {
                wi.assume_wan_default = awd;
            }
            if let Some(sla) = args.get("sla_overrides").and_then(Value::as_object) {
                wi.sla_overrides
                    .extend(sla.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
            req.what_if = Some(ReachabilityWhatIfDto { ..wi });
            to_pretty_json(&svc.analyze_reachability(principal, snap_id, &req)?)
        }
        "trace_and_explain_flow" => {
            to_pretty_json(&svc.trace_flow(principal, sid()?, &parse_trace_args(args)?)?)
        }
        "analyze_firewall_policy_placement" => {
            to_pretty_json(&svc.policy_path(principal, sid()?, &parse_trace_args(args)?)?)
        }
        "render_topology_diagram" => {
            let graph = svc.get_graph(
                principal,
                sid()?,
                &GraphOptions {
                    lens: parse_lens_param(opt_str(args, "lens"))?,
                    fold_symmetry: args.get("fold").and_then(Value::as_bool).unwrap_or(false),
                    ..GraphOptions::default()
                },
            )?;
            match opt_str(args, "format").unwrap_or("mermaid") {
                "dot" => Ok(graph.to_dot()),
                "svg" => Ok(graph.to_svg()),
                "json" => to_pretty_json(&graph),
                _ => Ok(graph.to_mermaid()),
            }
        }
        "get_diagnostics_bundle" => {
            principal.require(Capability::ReadOnly)?;
            to_pretty_json(&svc.diagnostics().agent_bundle())
        }
        "export_residual_agent_bundle" => {
            let top_n = args
                .get("top_n")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok());
            let platform = opt_str(args, "platform");
            to_pretty_json(&svc.residual_agent_bundle(principal, sid()?, top_n, platform)?)
        }
        "safe_prune" => {
            let req = crate::prune_api::SafePruneRequest {
                nodes: opt_str_list(args, "nodes"),
                categories: opt_str_list(args, "categories"),
                max_bdd_nodes: args
                    .get("max_bdd_nodes")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok()),
                fallback_per_candidate: args
                    .get("fallback_per_candidate")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            };
            to_pretty_json(&crate::prune_api::run_safe_prune_for_snapshot(
                svc,
                principal,
                sid()?,
                &req,
            )?)
        }
        "segmentation_audit" => {
            let req: crate::segmentation_api::SegmentationApiRequest =
                serde_json::from_value(args.clone())
                    .map_err(|e| ServerError::BadRequest(format!("invalid arguments: {e}")))?;
            to_pretty_json(&crate::segmentation_api::run_segmentation_for_snapshot(
                svc,
                principal,
                sid()?,
                &req,
            )?)
        }
        "scan_credentials" => {
            let plain_svc = hier_config_credentials::CredentialService::new_plain();
            let req = ScanCredentialsRequest {
                platform: opt_str(args, "platform").map(ToString::to_string),
                config_text: required_str(args, "config_text")?.to_string(),
            };
            to_pretty_json(&scan_credentials(&plain_svc, principal, &req)?)
        }
        "analyze_compliance" => {
            let allowed_domains = arg_str_list(args, "allowed_domains");
            let forbidden_domains = arg_str_list(args, "forbidden_domains");
            let confinement = if !allowed_domains.is_empty() || !forbidden_domains.is_empty() {
                Some(crate::compliance_api::TagConfinementContractDto {
                    tag: opt_str(args, "tag").unwrap_or("default").to_string(),
                    allowed_domains,
                    forbidden_domains,
                })
            } else {
                None
            };
            let req = crate::compliance_api::ComplianceAnalyzeRequest {
                platform: required_str(args, "platform")?.to_string(),
                running_text: required_str(args, "running_text")?.to_string(),
                intended_text: required_str(args, "intended_text")?.to_string(),
                include_tags: arg_str_list(args, "include_tags"),
                exclude_tags: arg_str_list(args, "exclude_tags"),
                stepwise: args
                    .get("stepwise")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                reorder: args
                    .get("reorder")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                confinement,
            };
            to_pretty_json(&crate::compliance_api::analyze_compliance(principal, &req)?)
        }
        "create_whatif_stage" => to_pretty_json(&create_stage_with_patches(
            svc,
            principal,
            sid()?,
            parse_cli_patches(args),
        )?),
        "propose_and_verify_change" => {
            let snap_id = sid()?;
            let created = create_stage_with_patches(
                svc,
                principal,
                snap_id,
                BTreeMap::from([(
                    required_str(args, "device")?.to_string(),
                    required_str(args, "cli_patch")?.to_string(),
                )]),
            )?;
            let diff = svc.stage_diff_reachability(principal, snap_id, &created.stage_id)?;
            let remediation = svc.stage_remediation(principal, snap_id, &created.stage_id)?;
            to_pretty_json(&json!({
                "stage": created,
                "reachability_diff": diff,
                "remediation": remediation,
            }))
        }
        other => Err(ServerError::BadRequest(format!(
            "unknown MCP tool '{other}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::registry::SnapshotRegistry;

    fn assert_valid_tool_schema(tool: &Value) -> String {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .expect("tool must have string name");
        assert!(!name.is_empty(), "tool name must not be empty");

        let desc = tool
            .get("description")
            .and_then(Value::as_str)
            .expect("tool must have string description");
        assert!(!desc.is_empty(), "MCP tool '{name}' has empty description");

        let schema = tool
            .get("inputSchema")
            .and_then(Value::as_object)
            .expect("tool must have inputSchema object");
        assert_eq!(
            schema.get("type").and_then(Value::as_str),
            Some("object"),
            "MCP tool '{name}' inputSchema.type must be 'object'"
        );
        let props = schema
            .get("properties")
            .and_then(Value::as_object)
            .expect("inputSchema must have properties object");
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for req_field in required {
                let key = req_field.as_str().expect("required entry must be string");
                assert!(
                    props.contains_key(key),
                    "MCP tool '{name}' requires '{key}' which is missing from properties"
                );
            }
        }
        name.to_string()
    }

    #[test]
    fn mcp_tools_schema_and_dispatch_parity() {
        let admin = Principal::local_default(false);
        let readonly = Principal::local_default(true);
        let admin_tools = list_mcp_tools(&admin);
        let readonly_tools = list_mcp_tools(&readonly);

        assert!(
            admin_tools.len() > readonly_tools.len(),
            "admin capability should expose mutation tools beyond read-only tools"
        );

        let registry = Arc::new(SnapshotRegistry::new(None, None));
        let svc = ApplicationService::new(registry);
        let mut names = BTreeSet::new();

        for tool in &admin_tools {
            let name = assert_valid_tool_schema(tool);
            assert!(names.insert(name.clone()), "duplicate MCP tool '{name}'");

            // Prove every listed tool is handled by `execute_mcp_tool` (no silent drift).
            let res = execute_mcp_tool(&svc, &admin, &name, &json!({}));
            if let Err(ServerError::BadRequest(msg)) = res {
                assert!(
                    !msg.contains("unknown MCP tool"),
                    "MCP tool '{name}' listed in tools/list fell through execute_mcp_tool: {msg}"
                );
            }
        }

        assert!(
            names.contains("query_topology_and_ribs"),
            "query_topology_and_ribs tool must be registered"
        );
        let unknown_err = execute_mcp_tool(&svc, &admin, "__nonexistent_mcp_tool__", &json!({}))
            .expect_err("unknown MCP tool must return BadRequest");
        assert!(
            matches!(unknown_err, ServerError::BadRequest(ref m) if m.contains("unknown MCP tool")),
            "expected unknown MCP tool error, got: {unknown_err:?}"
        );
    }
}
