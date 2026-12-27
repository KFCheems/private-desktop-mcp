use crate::config::{HistoryEntry, PKG_VERSION};
use crate::protocol::{header_val, jsonrpc_err, jsonrpc_ok, RpcResponse};
use crate::tools::ToolEngine;
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub struct LocalBridge {
    pub engine: Arc<ToolEngine>,
    pub json_logs: bool,
}

impl LocalBridge {
    pub fn new(engine: Arc<ToolEngine>, json_logs: bool) -> Self {
        Self { engine, json_logs }
    }

    pub async fn handle_rpc(&self, method: &str, headers: &HashMap<String, String>, body: &str) -> RpcResponse {
        if method.eq_ignore_ascii_case("DELETE") {
            return RpcResponse {
                status: 204,
                headers: HashMap::new(),
                body: String::new(),
            };
        }

        let rpc: Value = match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => {
                return RpcResponse::json(400, &jsonrpc_err(Value::Null, -32700, &format!("Parse error: {}", e)));
            }
        };

        let id = rpc.get("id").cloned().unwrap_or(Value::Null);
        let rpc_method = rpc.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));
        let lane = header_val(headers, "x-pcc-lane").to_string();

        let res = match rpc_method {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or(MCP_PROTOCOL_VERSION);
                RpcResponse::json(
                    200,
                    &jsonrpc_ok(
                        id,
                        json!({
                            "protocolVersion": client_proto,
                            "capabilities": { "tools": { "listChanged": false } },
                            "serverInfo": {
                                "name": "private-desktop-mcp-rust",
                                "version": PKG_VERSION
                            }
                        }),
                    ),
                )
            }
            "notifications/initialized" => RpcResponse {
                status: 202,
                headers: HashMap::new(),
                body: String::new(),
            },
            "ping" => RpcResponse::json(200, &jsonrpc_ok(id, json!({}))),
            "tools/list" => RpcResponse::json(
                200,
                &jsonrpc_ok(id, json!({ "tools": self.engine.manifest() })),
            ),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let t0 = Instant::now();
                let result = self.engine.call(tool_name, &tool_args, &lane).await;
                let elapsed = t0.elapsed().as_millis() as u64;
                let ok = !result.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);

                let lane_tag = if lane.is_empty() { "main".to_string() } else { lane.clone() };
                if !self.json_logs {
                    eprintln!(
                        "[{}] \x1b[36m[{}]\x1b[0m {} {} ({}ms)",
                        Utc::now().format("%H:%M:%S"),
                        lane_tag,
                        if ok { "✓" } else { "✗" },
                        tool_name,
                        elapsed
                    );
                }

                self.engine.history.record(HistoryEntry {
                    ts: Utc::now().to_rfc3339(),
                    tool: tool_name.to_string(),
                    lane: lane_tag,
                    ok,
                    ms: elapsed,
                    brief: summarize_args(&tool_args),
                });

                RpcResponse::json(200, &jsonrpc_ok(id, result))
            }
            other => RpcResponse::json(
                200,
                &jsonrpc_err(id, -32601, &format!("Method not found: {}", other)),
            ),
        };

        res.compress_wire_if_accepted(headers)
    }
}

fn summarize_args(args: &Value) -> String {
    let raw = args.to_string();
    if raw.len() <= 120 {
        raw
    } else {
        let mut cut = 120;
        while cut > 0 && !raw.is_char_boundary(cut) { cut -= 1; }
        format!("{}...", &raw[..cut])
    }
}
