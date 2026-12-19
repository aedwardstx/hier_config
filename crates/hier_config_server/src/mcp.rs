//! Layered Model Context Protocol (MCP) surface over Streamable HTTP (`POST /mcp`)
//! and local IDE `stdio` (`hier-config-server mcp-stdio`), sharing the exact same
//! [`ApplicationService`], [`Principal`] capability gate, and [`SnapshotRegistry`].

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use hier_config_viz::GraphOptions;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::{Capability, Principal};
use crate::error::ServerError;
use crate::registry::AppState;
use crate::service::{
    ApplicationService, CreateStageRequest, QuestionRequest, TraceRequest, parse_lens_param,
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
    let svc = ApplicationService::new(Arc::clone(&state.registry));
    Json(handle_mcp_request(&svc, &principal, &req))
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP loop on stdin/stdout for local IDEs.
///
/// # Errors
///
/// Returns [`io::Error`] if reading stdin or writing stdout fails.
pub fn run_mcp_stdio(state: &Arc<AppState>, principal: &Principal) -> io::Result<()> {
    let svc = ApplicationService::new(Arc::clone(&state.registry));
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

#[allow(clippy::too_many_lines)]
fn list_mcp_tools(principal: &Principal) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "list_datasets",
            "description": "List discoverable examples/ directories and declarative JSON scenarios.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "load_dataset",
            "description": "Load an example:<dir>, scenario:<stem>, or repo:<subpath> dataset into the active SnapshotRegistry.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": { "id": { "type": "string" } }
            }
        }),
        json!({
            "name": "load_directory",
            "description": "Load any sandbox-allowed local directory of network configs with automatic per-file platform detection.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "name": { "type": "string" },
                    "id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "evaluate_assertions",
            "description": "Evaluate built-in fleet health & hygiene assertions, scenario checks, and optional custom audit suite (failures sorted first).",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "suite": { "type": "object" }
                }
            }
        }),
        json!({
            "name": "list_relationships",
            "description": "List rich network relationships (BGP, OSPF, IS-IS, L3, L2, STP, VLANs, LAG, VXLAN, ACL/NAT/zone security) with down/mismatched sorted first.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id"],
                "properties": {
                    "snapshot_id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "snapshot_summary",
            "description": "Return devices, lazy hydration stats, and preset queries for a snapshot.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id"],
                "properties": { "snapshot_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "query_topology_and_ribs",
            "description": "Run a named hier_config verification question (routes, bgp_session_compatibility, interfaces, stp_topology, unknowns_ledger, etc.).",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id", "question"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "question": { "type": "string" },
                    "nodes": { "type": "array", "items": { "type": "string" } }
                }
            }
        }),
        json!({
            "name": "trace_and_explain_flow",
            "description": "Trace a concrete packet across the network with ECMP hops and epistemic verdict.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id", "start_node", "src_ip", "dst_ip"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "start_node": { "type": "string" },
                    "src_ip": { "type": "string" },
                    "dst_ip": { "type": "string" },
                    "protocol": { "type": "string" },
                    "dst_port": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "analyze_firewall_policy_placement",
            "description": "Analyze firewall enforcement points, pre/post-NAT 5-tuples, and asymmetric return paths.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id", "start_node", "src_ip", "dst_ip"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "start_node": { "type": "string" },
                    "src_ip": { "type": "string" },
                    "dst_ip": { "type": "string" },
                    "protocol": { "type": "string" },
                    "dst_port": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "render_topology_diagram",
            "description": "Render a VisualGraph topology diagram in mermaid, dot, svg, or json for one of the 6 semantic lenses.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "lens": { "type": "string" },
                    "fold": { "type": "boolean" },
                    "format": { "type": "string" }
                }
            }
        }),
    ];

    if principal.capability.allows(Capability::Mutate) {
        tools.push(json!({
            "name": "create_whatif_stage",
            "description": "Create an ephemeral in-memory StagedNetwork what-if overlay without modifying disk configs.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id", "cli_patches"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "cli_patches": { "type": "object" }
                }
            }
        }));
        tools.push(json!({
            "name": "propose_and_verify_change",
            "description": "Stage a candidate CLI change in memory, compute differential reachability witness flows, and return redacted minimal remediation + rollback CLI.",
            "inputSchema": {
                "type": "object",
                "required": ["snapshot_id", "device", "cli_patch"],
                "properties": {
                    "snapshot_id": { "type": "string" },
                    "device": { "type": "string" },
                    "cli_patch": { "type": "string" }
                }
            }
        }));
    }

    tools
}

fn handle_resource_read(
    svc: &ApplicationService,
    principal: &Principal,
    id: Value,
    params: &Value,
) -> JsonRpcResponse {
    let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
    let result = match uri {
        "hier://snapshots" => svc.list_snapshots(principal).and_then(|v| {
            serde_json::to_string_pretty(&v).map_err(|e| ServerError::Internal(e.to_string()))
        }),
        "hier://datasets" => svc.list_datasets(principal).and_then(|v| {
            serde_json::to_string_pretty(&v).map_err(|e| ServerError::Internal(e.to_string()))
        }),
        other => Err(ServerError::NotFound(format!("unknown resource '{other}'"))),
    };

    match result {
        Ok(text) => JsonRpcResponse::ok(
            id,
            json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text
                }]
            }),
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
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let output = execute_mcp_tool(svc, principal, name, &args);
    match output {
        Ok(text) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
        Err(ServerError::Forbidden(msg)) => JsonRpcResponse::err(id, -32003, msg),
        Err(err) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [{ "type": "text", "text": err.to_string() }],
                "isError": true
            }),
        ),
    }
}

fn required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ServerError> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ServerError::BadRequest(format!("missing required string argument '{key}'")))
}

fn parse_trace_args(args: &Value) -> Result<TraceRequest, ServerError> {
    Ok(TraceRequest {
        start_node: required_str(args, "start_node")?.to_string(),
        start_vrf: args
            .get("start_vrf")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        start_interface: args
            .get("start_interface")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        src_ip: required_str(args, "src_ip")?.to_string(),
        dst_ip: required_str(args, "dst_ip")?.to_string(),
        protocol: args
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_string(),
        dst_port: args
            .get("dst_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(443),
    })
}

#[allow(clippy::too_many_lines)]
fn execute_mcp_tool(
    svc: &ApplicationService,
    principal: &Principal,
    name: &str,
    args: &Value,
) -> Result<String, ServerError> {
    match name {
        "list_datasets" => {
            let entries = svc.list_datasets(principal)?;
            serde_json::to_string_pretty(&entries).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "load_dataset" => {
            let ds_id = required_str(args, "id")?;
            let summary = svc.load_dataset(principal, ds_id)?;
            serde_json::to_string_pretty(&summary).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "load_directory" => {
            let path = required_str(args, "path")?;
            let display_name = args
                .get("name")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let summary = svc.load_directory(principal, path, id, display_name)?;
            serde_json::to_string_pretty(&summary).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "evaluate_assertions" => {
            let sid = required_str(args, "snapshot_id")?;
            let suite = args.get("suite").filter(|v| !v.is_null());
            let resp = svc.evaluate_assertions(principal, sid, suite)?;
            serde_json::to_string_pretty(&resp).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "list_relationships" => {
            let sid = required_str(args, "snapshot_id")?;
            let resp = svc.get_relationships(principal, sid)?;
            serde_json::to_string_pretty(&resp).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "snapshot_summary" => {
            let sid = required_str(args, "snapshot_id")?;
            let summary = svc.snapshot_summary(principal, sid)?;
            serde_json::to_string_pretty(&summary).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "query_topology_and_ribs" => {
            let sid = required_str(args, "snapshot_id")?;
            let question = required_str(args, "question")?.to_string();
            let nodes = args
                .get("nodes")
                .and_then(Value::as_array)
                .map_or_default(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                });
            let resp = svc.run_question(
                principal,
                sid,
                &QuestionRequest {
                    question,
                    nodes,
                    params: args.get("params").cloned().unwrap_or(Value::Null),
                },
            )?;
            serde_json::to_string_pretty(&resp).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "trace_and_explain_flow" => {
            let sid = required_str(args, "snapshot_id")?;
            let req = parse_trace_args(args)?;
            let report = svc.trace_flow(principal, sid, &req)?;
            serde_json::to_string_pretty(&report).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "analyze_firewall_policy_placement" => {
            let sid = required_str(args, "snapshot_id")?;
            let req = parse_trace_args(args)?;
            let report = svc.policy_path(principal, sid, &req)?;
            serde_json::to_string_pretty(&report).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "render_topology_diagram" => {
            let sid = required_str(args, "snapshot_id")?;
            let lens = parse_lens_param(args.get("lens").and_then(Value::as_str))?;
            let fold = args.get("fold").and_then(Value::as_bool).unwrap_or(false);
            let format = args
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or("mermaid");
            let graph = svc.get_graph(
                principal,
                sid,
                &GraphOptions {
                    lens,
                    fold_symmetry: fold,
                    ..GraphOptions::default()
                },
            )?;
            match format {
                "dot" => Ok(graph.to_dot()),
                "svg" => Ok(graph.to_svg()),
                "json" => serde_json::to_string_pretty(&graph)
                    .map_err(|e| ServerError::Internal(e.to_string())),
                _ => Ok(graph.to_mermaid()),
            }
        }
        "create_whatif_stage" => {
            let sid = required_str(args, "snapshot_id")?;
            let mut cli_patches = BTreeMap::new();
            if let Some(obj) = args.get("cli_patches").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        cli_patches.insert(k.clone(), s.to_string());
                    }
                }
            }
            let created = svc.create_stage(
                principal,
                sid,
                &CreateStageRequest {
                    cli_patches,
                    ..CreateStageRequest::default()
                },
            )?;
            serde_json::to_string_pretty(&created).map_err(|e| ServerError::Internal(e.to_string()))
        }
        "propose_and_verify_change" => {
            let sid = required_str(args, "snapshot_id")?;
            let device = required_str(args, "device")?.to_string();
            let cli_patch = required_str(args, "cli_patch")?.to_string();
            let mut cli_patches = BTreeMap::new();
            cli_patches.insert(device, cli_patch);
            let created = svc.create_stage(
                principal,
                sid,
                &CreateStageRequest {
                    cli_patches,
                    ..CreateStageRequest::default()
                },
            )?;
            let diff = svc.stage_diff_reachability(principal, sid, &created.stage_id)?;
            let remediation = svc.stage_remediation(principal, sid, &created.stage_id)?;
            serde_json::to_string_pretty(&json!({
                "stage": created,
                "reachability_diff": diff,
                "remediation": remediation,
            }))
            .map_err(|e| ServerError::Internal(e.to_string()))
        }
        other => Err(ServerError::BadRequest(format!(
            "unknown MCP tool '{other}'"
        ))),
    }
}
