use crate::config::{HistoryEntry, PKG_VERSION};
use crate::e2ee::{decrypt_envelope, encrypt_envelope, E2eeEnvelope, E2eeKeyPair};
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
    pub e2ee: Option<E2eeKeyPair>,
}

impl LocalBridge {
    pub fn new(engine: Arc<ToolEngine>, json_logs: bool, e2ee: Option<E2eeKeyPair>) -> Self {
        Self { engine, json_logs, e2ee }
    }

    pub async fn handle_rpc(&self, method: &str, headers: &HashMap<String, String>, body: &str) -> RpcResponse {
        if method.eq_ignore_ascii_case("DELETE") {
            return RpcResponse {
                status: 204,
                headers: HashMap::new(),
                body: String::new(),
            };
        }

        // Transparent E2EE envelope decryption if encrypted
        let mut reply_e2ee_pub: Option<String> = None;
        let decrypted_owned: String;
        let effective_body: &str = if let Ok(env) = serde_json::from_str::<E2eeEnvelope>(body) {
            let Some(ref kp) = self.e2ee else {
                return RpcResponse::json(400, &jsonrpc_err(Value::Null, -32001, "E2EE envelope received but E2EE is not enabled on this device"));
            };
            match decrypt_envelope(&env, &kp.private_key_raw, "") {
                Ok(pt) => {
                    reply_e2ee_pub = env.reply_pub;
                    decrypted_owned = pt;
                    &decrypted_owned
                }
                Err(e) => {
                    return RpcResponse::json(400, &jsonrpc_err(Value::Null, -32002, &format!("E2EE decrypt failed: {}", e)));
                }
            }
        } else {
            body
        };

        let rpc: Value = match serde_json::from_str(effective_body) {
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

        let final_res = if let Some(ref peer_pub) = reply_e2ee_pub {
            match encrypt_envelope(&res.body, peer_pub, "", None) {
                Ok(enc) => {
                    let mut out = RpcResponse::json(res.status, &serde_json::to_value(enc).unwrap_or_default());
                    out.headers.insert("x-pcc-e2ee".to_string(), "v1".to_string());
                    out
                }
                Err(_) => res,
            }
        } else {
            res
        };

        // Skip legacy Base64+Gzip when the caller negotiated native WebSocket Binary Frames (PCCB)
        if header_val(headers, "x-pcc-accept-binary") == "1" {
            final_res
        } else {
            final_res.compress_wire_if_accepted(headers)
        }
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
