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
    let svc = ApplicationService::with_diagnostics(
        Arc::clone(&state.registry),
        Arc::clone(&state.diagnostics),
    );
    Json(handle_mcp_request(&svc, &principal, &req))
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP loop on stdin/stdout for local IDEs.
///
/// # Errors
///
/// Returns [`io::Error`] if reading stdin or writing stdout fails.
pub fn run_mcp_stdio(state: &Arc<AppState>, principal: &Principal) -> io::Result<()> {
    let svc = ApplicationService::with_diagnostics(
        Arc::clone(&state.registry),
        Arc::clone(&state.diagnostics),
    );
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
            "query_topology_and_ribs",
            "Run a named hier_config verification question (routes, bgp_session_compatibility, interfaces, stp_topology, unknowns_ledger, etc.).",
            &["snapshot_id", "question"],
            json!({
                "snapshot_id": { "type": "string" },
                "question": { "type": "string" },
                "nodes": { "type": "array", "items": { "type": "string" } }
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

#[allow(clippy::too_many_lines)]
fn execute_mcp_tool(
    svc: &ApplicationService,
    principal: &Principal,
    name: &str,
    args: &Value,
) -> Result<String, ServerError> {
    match name {
        "list_datasets" => to_pretty_json(&svc.list_datasets(principal)?),
        "load_dataset" => to_pretty_json(&svc.load_dataset(principal, required_str(args, "id")?)?),
        "load_directory" => to_pretty_json(&svc.load_directory(
            principal,
            required_str(args, "path")?,
            opt_str(args, "id").map(ToString::to_string),
            opt_str(args, "name").map(ToString::to_string),
        )?),
        "evaluate_assertions" => {
            let suite = args.get("suite").filter(|v| !v.is_null());
            to_pretty_json(&svc.evaluate_assertions(
                principal,
                required_str(args, "snapshot_id")?,
                suite,
            )?)
        }
        "list_relationships" => {
            to_pretty_json(&svc.get_relationships(principal, required_str(args, "snapshot_id")?)?)
        }
        "snapshot_summary" => {
            to_pretty_json(&svc.snapshot_summary(principal, required_str(args, "snapshot_id")?)?)
        }
        "query_topology_and_ribs" => {
            let nodes = args
                .get("nodes")
                .and_then(Value::as_array)
                .map_or_default(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                });
            let req = QuestionRequest {
                question: required_str(args, "question")?.to_string(),
                nodes,
                params: args.get("params").cloned().unwrap_or(Value::Null),
            };
            to_pretty_json(&svc.run_question(
                principal,
                required_str(args, "snapshot_id")?,
                &req,
            )?)
        }
        "trace_and_explain_flow" => to_pretty_json(&svc.trace_flow(
            principal,
            required_str(args, "snapshot_id")?,
            &parse_trace_args(args)?,
        )?),
        "analyze_firewall_policy_placement" => to_pretty_json(&svc.policy_path(
            principal,
            required_str(args, "snapshot_id")?,
            &parse_trace_args(args)?,
        )?),
        "render_topology_diagram" => {
            let graph = svc.get_graph(
                principal,
                required_str(args, "snapshot_id")?,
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
        "create_whatif_stage" => {
            let cli_patches = args
                .get("cli_patches")
                .and_then(Value::as_object)
                .map_or_default(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                });
            to_pretty_json(&svc.create_stage(
                principal,
                required_str(args, "snapshot_id")?,
                &CreateStageRequest {
                    cli_patches,
                    ..CreateStageRequest::default()
                },
            )?)
        }
        "propose_and_verify_change" => {
            let sid = required_str(args, "snapshot_id")?;
            let cli_patches = BTreeMap::from([(
                required_str(args, "device")?.to_string(),
                required_str(args, "cli_patch")?.to_string(),
            )]);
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
