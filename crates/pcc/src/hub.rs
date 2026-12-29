use crate::config::PKG_VERSION;
use crate::hub_ops;
use crate::hub_script;
use crate::protocol::{PCCB_CODEC_GZIP, PCCB_MAGIC, PCCB_VERSION};
use flate2::read::GzDecoder;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio_tungstenite::tungstenite::Message;

const SUPPORTED_PROTOCOLS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_WS_REASSEMBLED_BYTES: usize = 16 * 1024 * 1024;
const MINIMAL_PROFILE_TOOLS: &[&str] = &[
    "turbo_exec",
    "turbo_read_files",
    "turbo_edit",
    "turbo_search",
    "turbo_script",
    "turbo_mem",
    "turbo_await",
    "turbo_batch",
    "turbo_read_batch",
    "relay_list_devices",
    "relay_select_device",
    "relay_ping_device",
    "relay_batch",
    "relay_read_batch",
    "relay_transfer",
    "hub_script",
];
const PREFERRED_DEFAULT_DEVICE: &str = "kfcheemsFedora";

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct ConnectedNode {
    pub(crate) conn_id: u64,
    pub(crate) device_id: String,
    pub(crate) name: String,
    pub(crate) platform: String,
    pub(crate) arch: String,
    pub(crate) version: String,
    pub(crate) manifest: Option<Vec<Value>>,
    pub(crate) context: Option<Value>,
    pub(crate) tx: mpsc::UnboundedSender<Message>,
}

pub(crate) struct HubState {
    pub(crate) token: String,
    pub(crate) nodes: RwLock<HashMap<String, ConnectedNode>>,
    pub(crate) default_selected: RwLock<Option<String>>,
    pub(crate) session_targets: RwLock<HashMap<String, String>>,
    pub(crate) inflight: RwLock<HashMap<String, oneshot::Sender<(u16, String)>>>,
    pub(crate) pings: RwLock<HashMap<String, oneshot::Sender<Value>>>,
}

impl HubState {
    pub(crate) fn new(token: String) -> Self {
        Self {
            token,
            nodes: RwLock::new(HashMap::new()),
            default_selected: RwLock::new(None),
            session_targets: RwLock::new(HashMap::new()),
            inflight: RwLock::new(HashMap::new()),
            pings: RwLock::new(HashMap::new()),
        }
    }
}

/// Run a pure-Rust zero-Node local Tailnet/LAN MCP Hub (`pcc hub --bind 0.0.0.0:8788`).
/// Exposes `/mcp` (for Cloudflare Tunnel / Gemini Web / local clients), `/relay/ws` (for `pcc up` nodes),
/// and `/relay/status`.
pub async fn run_local_hub(bind_addr: &str, token: Option<String>) -> Result<(), String> {
    let auth_token = token.unwrap_or_default();
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind pcc hub on {}: {}", bind_addr, e))?;
    let state = Arc::new(HubState::new(auth_token));
    eprintln!(
        "⚡ Pure-Rust pcc-hub v{} listening on http://{} (endpoints: /mcp, /relay/ws, /relay/status)",
        PKG_VERSION, bind_addr
    );

    loop {
        let (stream, _peer) = listener.accept().await.map_err(|e| e.to_string())?;
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, st).await;
        });
    }
}

async fn handle_conn(mut stream: TcpStream, state: Arc<HubState>) -> Result<(), String> {
    let mut peek_buf = vec![0u8; 8192];
    let n = stream.peek(&mut peek_buf).await.map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    let head_str = String::from_utf8_lossy(&peek_buf[..n]);
    let first_line = head_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let (clean_path, query) = path.split_once('?').unwrap_or((path, ""));

    // WebSocket upgrade on /relay/ws
    if clean_path == "/relay/ws" && head_str.to_ascii_lowercase().contains("upgrade: websocket") {
        let mut device_id = format!("node-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let mut device_name = String::new();
        let mut platform = "unknown".to_string();
        let mut arch = String::new();
        let mut version = String::new();
        for line in head_str.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim().to_string();
                match kl.as_str() {
                    "x-device-id" if !vl.is_empty() => device_id = vl,
                    "x-device-name" if !vl.is_empty() => device_name = vl,
                    "x-device-platform" => platform = vl,
                    "x-device-arch" => arch = vl,
                    "x-device-version" => version = vl,
                    _ => {}
                }
            }
        }
        if device_name.is_empty() {
            device_name = device_id.clone();
        }
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .map_err(|e| format!("WS accept error: {}", e))?;
        return handle_node_ws(ws, state, device_id, device_name, platform, arch, version).await;
    }

    // Standard HTTP/1.1 header parsing
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let r = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if r == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..r]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 65536 {
            return write_http(&mut stream, 431, "application/json", r#"{"error":"Headers too large"}"#).await;
        }
    }

    let hdr_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in hdr_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        match read_chunked_body(&mut stream, &raw[header_end..], MAX_HTTP_BODY_BYTES).await {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(status) => {
                let msg = if status == 413 {
                    r#"{"error":"Payload too large"}"#
                } else {
                    r#"{"error":"Invalid chunked encoding"}"#
                };
                return write_http(&mut stream, status, "application/json", msg).await;
            }
        }
    } else {
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if content_len > MAX_HTTP_BODY_BYTES {
            return write_http(&mut stream, 413, "application/json", r#"{"error":"Payload too large"}"#).await;
        }
        while raw.len() - header_end < content_len {
            let r = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if r == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..r]);
        }
        String::from_utf8_lossy(&raw[header_end..(header_end + content_len).min(raw.len())]).to_string()
    };

    if clean_path == "/relay/status" && method == "GET" {
        let count = state.nodes.read().await.len();
        let payload = json!({
            "ok": true,
            "hub": "pcc-rust-local-hub",
            "version": PKG_VERSION,
            "onlineNodes": count,
            "transport": "tailscale-lan-direct",
        })
        .to_string();
        return write_http(&mut stream, 200, "application/json", &payload).await;
    }

    if clean_path == "/mcp" {
        if method == "OPTIONS" {
            return write_http_with_headers(
                &mut stream,
                204,
                "",
                "",
                &[("Allow", "POST, DELETE, OPTIONS")],
            )
            .await;
        }
        if method == "GET" {
            return write_http_with_headers(
                &mut stream,
                405,
                "application/json",
                r#"{"error":"POST/DELETE only"}"#,
                &[("Allow", "POST, DELETE")],
            )
            .await;
        }
        if method == "DELETE" {
            if let Some(sid) = headers.get("mcp-session-id").filter(|s| !s.is_empty()) {
                state.session_targets.write().await.remove(sid);
            }
            return write_http_with_headers(&mut stream, 204, "", "", &[]).await;
        }
        if method != "POST" {
            return write_http_with_headers(
                &mut stream,
                405,
                "application/json",
                r#"{"error":"POST/DELETE only"}"#,
                &[("Allow", "POST, DELETE")],
            )
            .await;
        }

        if !state.token.is_empty() {
            let auth = headers.get("authorization").map(|s| s.as_str()).unwrap_or("");
            if auth != format!("Bearer {}", state.token) {
                return write_http(&mut stream, 401, "application/json", r#"{"error":"Unauthorized"}"#).await;
            }
        }

        let rpc: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                })
                .to_string();
                return write_http(&mut stream, 400, "application/json", &err).await;
            }
        };

        let rpc_id = rpc.get("id").cloned().unwrap_or(Value::Null);
        let rpc_method = rpc.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let incoming_sid = headers
            .get("mcp-session-id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let resp_sid = incoming_sid.clone().unwrap_or_else(|| {
            if rpc_method == "initialize" {
                uuid::Uuid::new_v4().to_string()
            } else {
                String::new()
            }
        });
        let mut resp_headers: Vec<(&str, String)> = Vec::new();
        if !resp_sid.is_empty() {
            resp_headers.push(("Mcp-Session-Id", resp_sid.clone()));
        }

        if rpc_method.starts_with("notifications/") && rpc_id.is_null() {
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return write_http_with_headers(&mut stream, 202, "application/json", "", &hdr_refs).await;
        }

        if rpc_method == "ping" {
            let resp = json!({ "jsonrpc": "2.0", "id": rpc_id, "result": {} }).to_string();
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
        }

        if rpc_method == "resources/list" {
            let resp = json!({ "jsonrpc": "2.0", "id": rpc_id, "result": { "resources": [] } }).to_string();
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
        }

        if rpc_method == "prompts/list" {
            let resp = json!({ "jsonrpc": "2.0", "id": rpc_id, "result": { "prompts": [] } }).to_string();
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
        }

        if rpc_method == "initialize" {
            let requested_proto = rpc
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .or_else(|| headers.get("mcp-protocol-version").map(|s| s.as_str()))
                .unwrap_or("2025-03-26");
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested_proto) {
                requested_proto
            } else {
                "2025-03-26"
            };
            let instructions = build_initialize_instructions(&state, incoming_sid.as_deref()).await;
            let resp = json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "private-desktop-mcp-turbo",
                        "version": PKG_VERSION
                    },
                    "instructions": instructions
                }
            })
            .to_string();
            resp_headers.push(("Mcp-Protocol-Version", negotiated.to_string()));
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
        }

        if rpc_method == "tools/list" {
            let profile_minimal = is_minimal_profile(query, &headers);
            let target_opt = resolve_target_node(&state, "", incoming_sid.as_deref()).await;
            let mut tools = meta_tools();

            if let Some(target) = target_opt {
                let node_tools = match target.manifest {
                    Some(m) => m,
                    None => fetch_node_manifest(&state, &target).await.unwrap_or_default(),
                };
                for mut t in node_tools {
                    inject_device_param(&mut t);
                    tools.push(t);
                }
            }

            if profile_minimal {
                tools.retain(|t| {
                    t.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| MINIMAL_PROFILE_TOOLS.contains(&n))
                        .unwrap_or(false)
                });
            }

            let resp = json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": { "tools": tools }
            })
            .to_string();
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
        }

        if rpc_method == "tools/call" {
            let tool_name = rpc
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let args = rpc
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

            if tool_name == "relay_list_devices" {
                let list = build_device_list(&state, incoming_sid.as_deref()).await;
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&list).unwrap_or_default() }],
                        "structuredContent": { "hubVersion": PKG_VERSION, "onlineCount": list.len(), "devices": list },
                        "isError": false
                    }
                })
                .to_string();
                return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
            }

            if tool_name == "relay_select_device" {
                let hint = args
                    .get("device_id")
                    .or_else(|| args.get("device_name"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                let nodes_snapshot: Vec<ConnectedNode> = {
                    let map = state.nodes.read().await;
                    let mut v: Vec<ConnectedNode> = map.values().cloned().collect();
                    sort_nodes(&mut v);
                    v
                };
                if hint.is_empty() {
                    let names: Vec<String> = nodes_snapshot.iter().map(|n| n.name.clone()).collect();
                    let err = tool_error(
                        rpc_id,
                        format!("device_name or device_id is required. Online: {}", names.join(", ")),
                    );
                    return write_http_with_headers(&mut stream, 200, "application/json", &err, &hdr_refs).await;
                }
                let matched = nodes_snapshot
                    .iter()
                    .find(|n| n.device_id == hint || n.name.eq_ignore_ascii_case(hint));
                let Some(node) = matched else {
                    let names: Vec<String> = nodes_snapshot.iter().map(|n| n.name.clone()).collect();
                    let err = tool_error(
                        rpc_id,
                        format!("Device '{}' not found online. Online: {}", hint, names.join(", ")),
                    );
                    return write_http_with_headers(&mut stream, 200, "application/json", &err, &hdr_refs).await;
                };
                *state.default_selected.write().await = Some(node.device_id.clone());
                if let Some(ref sid) = incoming_sid {
                    state
                        .session_targets
                        .write()
                        .await
                        .insert(sid.clone(), node.device_id.clone());
                }
                let info = json!({
                    "ok": true,
                    "selected": {
                        "id": node.device_id,
                        "name": node.name,
                        "platform": node.platform,
                        "arch": node.arch,
                        "cliVersion": node.version,
                        "context": node.context,
                    },
                    "sessionScoped": incoming_sid.is_some()
                });
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&info).unwrap_or_default() }],
                        "structuredContent": info,
                        "isError": false
                    }
                })
                .to_string();
                return write_http_with_headers(&mut stream, 200, "application/json", &resp, &hdr_refs).await;
            }

            if tool_name == "relay_ping_device" {
                let hint = args
                    .get("device_id")
                    .or_else(|| args.get("device_name"))
                    .or_else(|| args.get("_device"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                let target_opt = resolve_target_node(&state, hint, incoming_sid.as_deref()).await;
                let Some(target) = target_opt else {
                    let msg = if hint.is_empty() {
                        "No device connected to local pcc-hub".to_string()
                    } else {
                        let available = online_device_names(&state).await;
                        format!("Device '{}' not found online. Online: {}", hint, available)
                    };
                    let err = tool_error(rpc_id, msg);
                    return write_http_with_headers(&mut stream, 200, "application/json", &err, &hdr_refs).await;
                };

                let ping_res = ping_node(&state, &target).await;
                let ok = ping_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let out = json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&ping_res).unwrap_or_default() }],
                        "structuredContent": ping_res,
                        "isError": !ok
                    }
                })
                .to_string();
                return write_http_with_headers(&mut stream, 200, "application/json", &out, &hdr_refs).await;
            }

            if tool_name == "relay_batch" {
                let out = hub_ops::handle_relay_batch(&state, rpc_id, &args, incoming_sid.as_deref(), false).await;
                return write_http_with_headers(&mut stream, 200, "application/json", &out, &hdr_refs).await;
            }

            if tool_name == "relay_read_batch" {
                let out = hub_ops::handle_relay_batch(&state, rpc_id, &args, incoming_sid.as_deref(), true).await;
                return write_http_with_headers(&mut stream, 200, "application/json", &out, &hdr_refs).await;
            }

            if tool_name == "relay_transfer" {
                let out = hub_ops::handle_relay_transfer(&state, rpc_id, &args, incoming_sid.as_deref()).await;
                return write_http_with_headers(&mut stream, 200, "application/json", &out, &hdr_refs).await;
            }

            if tool_name == "relay_fleet_upgrade" {
                let out = hub_ops::handle_relay_fleet_upgrade(&state, rpc_id, &args, incoming_sid.as_deref()).await;
                return write_http_with_headers(&mut stream, 200, "application/json", &out, &hdr_refs).await;
            }

            if tool_name == "hub_script" {
                let out = hub_script::handle_hub_script(&state, rpc_id, &args, incoming_sid.as_deref()).await;
                return write_http_with_headers(&mut stream, 200, "application/json", &out, &hdr_refs).await;
            }
        }

        // Resolve target node for standard forwarded calls
        let explicit_target = if rpc_method == "tools/call" {
            rpc.get("params")
                .and_then(|p| p.get("arguments"))
                .and_then(|a| a.get("_device"))
                .and_then(|d| d.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        }
        .or_else(|| {
            headers
                .get("x-target-device")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

        let target_opt = resolve_target_node(&state, &explicit_target, incoming_sid.as_deref()).await;
        let Some(target) = target_opt else {
            let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let msg = if explicit_target.is_empty() {
                "No device connected to local pcc-hub".to_string()
            } else {
                let available = online_device_names(&state).await;
                format!(
                    "Device '{}' not found online. Online: {}",
                    explicit_target, available
                )
            };
            let err = tool_error(rpc_id, msg);
            return write_http_with_headers(&mut stream, 200, "application/json", &err, &hdr_refs).await;
        };

        // Strip _device from params.arguments before forwarding to node
        let forwarded_body = if rpc_method == "tools/call" {
            let mut cleaned = rpc.clone();
            if let Some(arg_map) = cleaned
                .get_mut("params")
                .and_then(|p| p.get_mut("arguments"))
                .and_then(|a| a.as_object_mut())
            {
                arg_map.remove("_device");
            }
            serde_json::to_string(&cleaned).unwrap_or_else(|_| body.clone())
        } else {
            body.clone()
        };

        let lane = derive_lane(incoming_sid.as_deref());
        let hdr_refs: Vec<(&str, &str)> = resp_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        match forward_to_node(&state, &target, forwarded_body, &lane).await {
            Ok((status, resp_body)) => {
                write_http_with_headers(&mut stream, status, "application/json", &resp_body, &hdr_refs).await
            }
            Err((status, err_body)) => {
                write_http_with_headers(&mut stream, status, "application/json", &err_body, &hdr_refs).await
            }
        }
    } else {
        write_http(&mut stream, 404, "application/json", r#"{"error":"Not found"}"#).await
    }
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    initial: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, u16> {
    let mut buf = initial.to_vec();
    let mut tmp = [0u8; 4096];
    let mut out = Vec::new();
    let mut cursor = 0usize;

    loop {
        // Read chunk-size line terminated by \r\n
        let line_end = loop {
            if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + pos;
            }
            if buf.len() - cursor > 16384 {
                return Err(400);
            }
            let r = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
            if r == 0 {
                return Err(400);
            }
            buf.extend_from_slice(&tmp[..r]);
        };

        let size_line = String::from_utf8_lossy(&buf[cursor..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| 400u16)?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            // Skip optional trailer lines until empty line (\r\n)
            loop {
                let trailer_end = loop {
                    if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                        break cursor + pos;
                    }
                    if buf.len() - cursor > 16384 {
                        return Err(400);
                    }
                    let r = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
                    if r == 0 {
                        return Ok(out);
                    }
                    buf.extend_from_slice(&tmp[..r]);
                };
                if trailer_end == cursor {
                    return Ok(out);
                }
                cursor = trailer_end + 2;
            }
        }

        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(413);
        }

        let needed = chunk_size + 2;
        while buf.len() - cursor < needed {
            let r = stream.read(&mut tmp).await.map_err(|_| 400u16)?;
            if r == 0 {
                return Err(400);
            }
            buf.extend_from_slice(&tmp[..r]);
        }
        out.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        if &buf[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(400);
        }
        cursor += needed;

        // Compact consumed bytes to bound memory
        if cursor > 65536 {
            buf.drain(0..cursor);
            cursor = 0;
        }
    }
}

pub(crate) fn sort_nodes(nodes: &mut [ConnectedNode]) {
    nodes.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
}

fn pick_node_deterministic(
    nodes: &[ConnectedNode],
    explicit_hint: &str,
    session_target: Option<&str>,
    default_selected: Option<&str>,
) -> Option<ConnectedNode> {
    if !explicit_hint.is_empty() {
        return nodes
            .iter()
            .find(|n| n.device_id == explicit_hint || n.name.eq_ignore_ascii_case(explicit_hint))
            .cloned();
    }
    if let Some(sid_target) = session_target {
        if let Some(n) = nodes.iter().find(|n| n.device_id == sid_target) {
            return Some(n.clone());
        }
    }
    if let Some(def) = default_selected {
        if let Some(n) = nodes.iter().find(|n| n.device_id == def) {
            return Some(n.clone());
        }
    }
    if let Some(pref) = nodes
        .iter()
        .find(|n| n.name.eq_ignore_ascii_case(PREFERRED_DEFAULT_DEVICE))
    {
        return Some(pref.clone());
    }
    let mut sorted = nodes.to_vec();
    sort_nodes(&mut sorted);
    sorted.into_iter().next()
}

pub(crate) async fn resolve_target_node(
    state: &Arc<HubState>,
    explicit_hint: &str,
    session_id: Option<&str>,
) -> Option<ConnectedNode> {
    let session_target = match session_id {
        Some(sid) => state.session_targets.read().await.get(sid).cloned(),
        None => None,
    };
    let default_selected = state.default_selected.read().await.clone();
    let nodes: Vec<ConnectedNode> = state.nodes.read().await.values().cloned().collect();
    pick_node_deterministic(
        &nodes,
        explicit_hint,
        session_target.as_deref(),
        default_selected.as_deref(),
    )
}

pub(crate) async fn online_device_names(state: &Arc<HubState>) -> String {
    let mut nodes: Vec<ConnectedNode> = state.nodes.read().await.values().cloned().collect();
    sort_nodes(&mut nodes);
    if nodes.is_empty() {
        "(none)".to_string()
    } else {
        nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub(crate) async fn build_device_list(state: &Arc<HubState>, session_id: Option<&str>) -> Vec<Value> {
    let selected = resolve_target_node(state, "", session_id)
        .await
        .map(|n| n.device_id);
    let mut nodes: Vec<ConnectedNode> = state.nodes.read().await.values().cloned().collect();
    sort_nodes(&mut nodes);
    nodes
        .into_iter()
        .map(|n| {
            let mut obj = json!({
                "id": n.device_id,
                "name": n.name,
                "platform": n.platform,
                "arch": n.arch,
                "cliVersion": n.version,
                "online": true,
                "selected": selected.as_deref() == Some(n.device_id.as_str()),
                "transport": "tailnet-local-hub",
            });
            if let Some(ctx) = n.context {
                obj["context"] = ctx;
            }
            obj
        })
        .collect()
}

async fn build_initialize_instructions(state: &Arc<HubState>, session_id: Option<&str>) -> String {
    let selected = resolve_target_node(state, "", session_id).await;
    let mut nodes: Vec<ConnectedNode> = state.nodes.read().await.values().cloned().collect();
    sort_nodes(&mut nodes);
    if nodes.is_empty() {
        return "Private Desktop MCP Turbo hub is online, but no desktop nodes are currently connected.".to_string();
    }
    let mut lines = Vec::new();
    lines.push(format!(
        "Private Desktop MCP Turbo v{} — {} online node(s) via Tailnet direct hub.",
        PKG_VERSION,
        nodes.len()
    ));
    if let Some(ref sel) = selected {
        lines.push(format!("Default target device: {}.", sel.name));
    }
    lines.push("Online devices:".to_string());
    for n in &nodes {
        let cwd = n
            .context
            .as_ref()
            .and_then(|c| c.get("cwd"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let sel_mark = if selected.as_ref().map(|s| s.device_id.as_str()) == Some(n.device_id.as_str()) {
            " [default]"
        } else {
            ""
        };
        if cwd.is_empty() {
            lines.push(format!("- {}{} ({}/{})", n.name, sel_mark, n.platform, n.arch));
        } else {
            lines.push(format!(
                "- {}{} ({}/{}, cwd: {})",
                n.name, sel_mark, n.platform, n.arch, cwd
            ));
        }
    }
    lines.push(
        "Use _device on any tool call to target a specific node, call relay_select_device to switch the default target, or use hub_script / relay_batch / relay_read_batch / relay_transfer / relay_fleet_upgrade for fast cross-machine orchestration."
            .to_string(),
    );
    lines.join("\n")
}

fn meta_tools() -> Vec<Value> {
    let ro = json!({ "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false });
    let sel = json!({ "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false });
    let open_wr = json!({ "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true });
    let open_idem = json!({ "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true });
    vec![
        json!({
            "name": "relay_list_devices",
            "description": "List online desktop devices connected to this local pcc-hub, including selected status and cached workspace context.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "relay_select_device",
            "description": "Select the default target desktop device for subsequent tool calls (scoped to this MCP session when Mcp-Session-Id is present).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_name": { "type": "string", "description": "Case-insensitive device name (e.g. 'kfcheemsFedora', 'nx729j-server', 'DESKTOP-TT4QAPO')" },
                    "device_id": { "type": "string", "description": "Exact device ID" }
                },
                "additionalProperties": false
            },
            "annotations": sel
        }),
        json!({
            "name": "relay_ping_device",
            "description": "Ping an online device over the direct WebSocket channel and report RTT latency and health.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_name": { "type": "string", "description": "Optional target device name" },
                    "device_id": { "type": "string", "description": "Optional target device ID" }
                },
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "relay_read_batch",
            "description": "Execute up to 20 strictly READ-ONLY tool calls concurrently across one or multiple connected devices in ONE MCP round-trip.",
            "inputSchema": {
                "type": "object",
                "required": ["calls"],
                "properties": {
                    "calls": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "required": ["tool"],
                            "properties": {
                                "tool": { "type": "string", "description": "Read-only tool name" },
                                "arguments": { "type": "object" },
                                "device": { "type": "string", "description": "Optional target device name or ID" }
                            }
                        }
                    }
                },
                "additionalProperties": false
            },
            "annotations": ro
        }),
        json!({
            "name": "relay_batch",
            "description": "Execute up to 20 tool calls across one or multiple connected desktop devices in ONE round-trip (parallel by default, or sequential pipeline with sequential=true + ${steps[i].trim} variable passing + stop_on_error=true).",
            "inputSchema": {
                "type": "object",
                "required": ["calls"],
                "properties": {
                    "calls": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "required": ["tool"],
                            "properties": {
                                "tool": { "type": "string" },
                                "arguments": { "type": "object" },
                                "device": { "type": "string" }
                            }
                        }
                    },
                    "sequential": { "type": "boolean", "description": "Execute strictly in order as a pipeline (default false)" },
                    "stop_on_error": { "type": "boolean", "description": "Abort remaining calls on first failure when sequential=true (default true)" },
                    "continue_on_error": { "type": "boolean", "description": "Alias for stop_on_error=false" }
                },
                "additionalProperties": false
            },
            "annotations": open_wr
        }),
        json!({
            "name": "relay_transfer",
            "description": "Zero-Token cross-device streaming file transfer between any two online desktop nodes (Tailscale P2P direct AES-256-GCM first, automatic Hub chunked-relay fallback) with end-to-end SHA-256 verification.",
            "inputSchema": {
                "type": "object",
                "required": ["source_device", "source_path", "dest_device", "dest_path"],
                "properties": {
                    "source_device": { "type": "string" },
                    "source_path": { "type": "string" },
                    "dest_device": { "type": "string" },
                    "dest_path": { "type": "string" },
                    "p2p": { "type": "boolean", "description": "Try Tailscale P2P direct streaming first (default true)" },
                    "chunk_size": { "type": "integer", "minimum": 16384, "maximum": 2097152, "description": "Fallback relay chunk size in bytes (default 524288)" },
                    "verify": { "type": "boolean", "description": "Verify destination SHA-256 matches source (default true)" }
                },
                "additionalProperties": false
            },
            "annotations": open_idem
        }),
        json!({
            "name": "relay_fleet_upgrade",
            "description": "One-click parallel rolling upgrade of Pure-Rust pcc across all (or selected) online desktop nodes with SHA-256 verification and optional detached restart.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "devices": { "type": "array", "items": { "type": "string" }, "description": "Optional target device IDs or names; defaults to ALL online devices" },
                    "tag": { "type": "string", "description": "Optional GitHub release tag (e.g. 'v3.1.0'); defaults to latest" },
                    "restart": { "type": "boolean", "description": "Schedule a clean detached restart on each upgraded node (default true)" }
                },
                "additionalProperties": false
            },
            "annotations": open_idem
        }),
        json!({
            "name": "hub_script",
            "description": "Cross-machine Rhai orchestrator executed directly on the local pcc-hub (LAN RTT). Exposes on(dev).exec/exec_in/read/write/edit/search/sysinfo/ping/call, devices(), transfer(src, dst), parallel_exec(devs, cmd), ping(dev), log(), sleep_ms(), json_parse(), json_stringify(), and injected params.",
            "inputSchema": {
                "type": "object",
                "required": ["code"],
                "properties": {
                    "code": { "type": "string", "description": "Rhai orchestration script" },
                    "params": { "type": "object", "description": "Optional parameters object injected into script scope as `params`" },
                    "max_ops": { "type": "integer", "minimum": 1000, "maximum": 500000, "description": "Maximum Rhai operations (default 100000)" },
                    "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300, "description": "Wall-clock script timeout in seconds (default 120)" }
                },
                "additionalProperties": false
            },
            "annotations": open_wr
        }),
    ]
}

fn inject_device_param(tool: &mut Value) {
    let Some(obj) = tool.as_object_mut() else {
        return;
    };
    let schema = obj
        .entry("inputSchema")
        .or_insert_with(|| json!({ "type": "object", "properties": {} }));
    let Some(schema_obj) = schema.as_object_mut() else {
        return;
    };
    let props = schema_obj
        .entry("properties")
        .or_insert_with(|| json!({}));
    if let Some(props_obj) = props.as_object_mut() {
        props_obj.insert(
            "_device".to_string(),
            json!({
                "type": "string",
                "description": "Optional target device name or ID (e.g. 'kfcheemsFedora', 'nx729j-server', 'DESKTOP-TT4QAPO')"
            }),
        );
    }
}

fn is_minimal_profile(query: &str, headers: &HashMap<String, String>) -> bool {
    if let Some(v) = headers.get("x-pcc-tool-profile") {
        if v.eq_ignore_ascii_case("minimal") {
            return true;
        }
    }
    query.split('&').any(|kv| {
        if let Some((k, v)) = kv.split_once('=') {
            k.eq_ignore_ascii_case("profile") && v.eq_ignore_ascii_case("minimal")
        } else {
            false
        }
    })
}

pub(crate) fn derive_lane(session_id: Option<&str>) -> String {
    match session_id {
        Some(sid) if !sid.is_empty() => {
            let short: String = sid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(8)
                .collect();
            if short.is_empty() {
                "main".to_string()
            } else {
                format!("lane-{}", short)
            }
        }
        _ => "main".to_string(),
    }
}

pub(crate) fn tool_error(rpc_id: Value, message: String) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "content": [{ "type": "text", "text": message }],
            "isError": true
        }
    })
    .to_string()
}

async fn fetch_node_manifest(state: &Arc<HubState>, target: &ConnectedNode) -> Option<Vec<Value>> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "hub-manifest",
        "method": "tools/list",
        "params": {}
    })
    .to_string();
    let (_, resp_body) = forward_to_node(state, target, body, "main").await.ok()?;
    let val: Value = serde_json::from_str(&resp_body).ok()?;
    let tools = val.get("result")?.get("tools")?.as_array()?.clone();
    if let Some(node) = state.nodes.write().await.get_mut(&target.device_id) {
        if node.conn_id == target.conn_id {
            node.manifest = Some(tools.clone());
        }
    }
    Some(tools)
}

pub(crate) async fn ping_node(state: &Arc<HubState>, target: &ConnectedNode) -> Value {
    let ping_id = uuid::Uuid::new_v4().to_string();
    let (ptx, prx) = oneshot::channel();
    state.pings.write().await.insert(ping_id.clone(), ptx);
    let frame = json!({ "kind": "ping", "id": ping_id }).to_string();
    let t0 = Instant::now();
    if target.tx.send(Message::Text(frame.into())).is_err() {
        state.pings.write().await.remove(&ping_id);
        return json!({
            "ok": false,
            "deviceId": target.device_id,
            "name": target.name,
            "error": format!("Failed to send ping to '{}'", target.name)
        });
    }
    match tokio::time::timeout(std::time::Duration::from_secs(10), prx).await {
        Ok(Ok(pong)) => json!({
            "ok": true,
            "deviceId": target.device_id,
            "name": target.name,
            "rttMs": t0.elapsed().as_millis() as u64,
            "pong": pong
        }),
        _ => {
            state.pings.write().await.remove(&ping_id);
            json!({
                "ok": false,
                "deviceId": target.device_id,
                "name": target.name,
                "error": "Ping timed out (10s)"
            })
        }
    }
}

pub(crate) async fn forward_to_node(
    state: &Arc<HubState>,
    target: &ConnectedNode,
    body: String,
    lane: &str,
) -> Result<(u16, String), (u16, String)> {
    let req_id = uuid::Uuid::new_v4().to_string();
    let (resp_tx, resp_rx) = oneshot::channel();
    state.inflight.write().await.insert(req_id.clone(), resp_tx);
    let frame = json!({
        "kind": "request",
        "id": req_id,
        "method": "POST",
        "headers": {
            "content-type": "application/json",
            "accept": "application/json",
            "x-pcc-accept-binary": "1",
            "x-pcc-lane": lane
        },
        "body": body,
    })
    .to_string();
    if target.tx.send(Message::Text(frame.into())).is_err() {
        state.inflight.write().await.remove(&req_id);
        return Err((503, r#"{"error":"Device send failed"}"#.to_string()));
    }
    match tokio::time::timeout(std::time::Duration::from_secs(120), resp_rx).await {
        Ok(Ok(res)) => Ok(res),
        _ => {
            state.inflight.write().await.remove(&req_id);
            Err((504, r#"{"error":"Local hub timeout"}"#.to_string()))
        }
    }
}

async fn handle_node_ws(
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<HubState>,
    device_id: String,
    device_name: String,
    platform: String,
    arch: String,
    version: String,
) -> Result<(), String> {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let ping_tx = tx.clone();

    state.nodes.write().await.insert(
        device_id.clone(),
        ConnectedNode {
            conn_id,
            device_id: device_id.clone(),
            name: device_name,
            platform,
            arch,
            version,
            manifest: None,
            context: None,
            tx,
        },
    );

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut chunk_buf: HashMap<String, (u16, String)> = HashMap::new();

    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Ping(payload) => {
                let _ = ping_tx.send(Message::Pong(payload));
            }
            Message::Text(txt) => {
                if txt == "ping" {
                    let _ = ping_tx.send(Message::Text("pong".into()));
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "manifest" => {
                        let tools = val
                            .get("tools")
                            .and_then(|v| v.as_array())
                            .cloned();
                        let ctx = val.get("context").cloned();
                        if let Some(node) = state.nodes.write().await.get_mut(&device_id) {
                            if node.conn_id == conn_id {
                                if let Some(t) = tools {
                                    node.manifest = Some(t);
                                }
                                if let Some(c) = ctx {
                                    node.context = Some(c);
                                }
                            }
                        }
                    }
                    "pong" => {
                        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                            if let Some(ch) = state.pings.write().await.remove(id) {
                                let _ = ch.send(val);
                            }
                        }
                    }
                    "response" => {
                        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                            let status = val
                                .get("status")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(200) as u16;
                            let body = val
                                .get("body")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            if let Some(ch) = state.inflight.write().await.remove(id) {
                                let _ = ch.send((status, body));
                            }
                        }
                    }
                    "response_start" => {
                        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                            let status = val
                                .get("status")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(200) as u16;
                            chunk_buf.insert(id.to_string(), (status, String::new()));
                        }
                    }
                    "response_chunk" => {
                        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                            let data = val.get("data").and_then(|v| v.as_str()).unwrap_or("");
                            if let Some(entry) = chunk_buf.get_mut(id) {
                                if entry.1.len().saturating_add(data.len()) <= MAX_WS_REASSEMBLED_BYTES {
                                    entry.1.push_str(data);
                                } else {
                                    chunk_buf.remove(id);
                                    if let Some(ch) = state.inflight.write().await.remove(id) {
                                        let _ = ch.send((502, r#"{"error":"Response exceeded 16 MiB limit"}"#.to_string()));
                                    }
                                }
                            }
                        }
                    }
                    "response_end" => {
                        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                            if let Some((status, body)) = chunk_buf.remove(id) {
                                if let Some(ch) = state.inflight.write().await.remove(id) {
                                    let _ = ch.send((status, body));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Message::Binary(bin) => {
                if bin.len() >= 10 && &bin[0..4] == PCCB_MAGIC && bin[4] == PCCB_VERSION {
                    let codec = bin[5];
                    let meta_len = u32::from_be_bytes([bin[6], bin[7], bin[8], bin[9]]) as usize;
                    if 10 + meta_len <= bin.len() {
                        if let Ok(meta) = serde_json::from_slice::<Value>(&bin[10..10 + meta_len]) {
                            let payload = &bin[10 + meta_len..];
                            let body = if codec == PCCB_CODEC_GZIP {
                                let mut dec = GzDecoder::new(payload);
                                let mut s = String::new();
                                let _ = dec.read_to_string(&mut s);
                                s
                            } else {
                                String::from_utf8_lossy(payload).to_string()
                            };
                            if let Some(id) = meta.get("id").and_then(|v| v.as_str()) {
                                let status = meta.get("status").and_then(|v| v.as_u64()).unwrap_or(200) as u16;
                                if let Some(ch) = state.inflight.write().await.remove(id) {
                                    let _ = ch.send((status, body));
                                }
                            }
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    let mut nodes = state.nodes.write().await;
    if nodes.get(&device_id).map(|n| n.conn_id) == Some(conn_id) {
        nodes.remove(&device_id);
    }
    Ok(())
}

async fn write_http(stream: &mut TcpStream, status: u16, ct: &str, body: &str) -> Result<(), String> {
    write_http_with_headers(stream, status, ct, body, &[]).await
}

async fn write_http_with_headers(
    stream: &mut TcpStream,
    status: u16,
    ct: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let mut resp = format!("HTTP/1.1 {} {}\r\n", status, reason);
    if status != 204 {
        if !ct.is_empty() {
            resp.push_str(&format!("Content-Type: {}\r\n", ct));
        }
        resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    resp.push_str("Cache-Control: no-store\r\n");
    for (k, v) in extra_headers {
        resp.push_str(&format!("{}: {}\r\n", k, v));
    }
    resp.push_str("Connection: close\r\n\r\n");
    if status != 204 && !body.is_empty() {
        resp.push_str(body);
    }
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_node(id: &str, name: &str) -> ConnectedNode {
        let (tx, _rx) = mpsc::unbounded_channel();
        ConnectedNode {
            conn_id: 1,
            device_id: id.to_string(),
            name: name.to_string(),
            platform: "linux".to_string(),
            arch: "x64".to_string(),
            version: PKG_VERSION.to_string(),
            manifest: None,
            context: None,
            tx,
        }
    }

    #[tokio::test]
    async fn chunked_body_decodes_multi_chunk_and_extensions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            read_chunked_body(&mut sock, b"5;ext=1\r\nhello", 1024).await
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n")
            .await
            .unwrap();
        let decoded = server.await.unwrap().unwrap();
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn deterministic_node_selection_precedence() {
        let nodes = vec![
            dummy_node("id-win", "DESKTOP-TT4QAPO"),
            dummy_node("id-nx", "nx729j-server"),
            dummy_node("id-fed", "kfcheemsFedora"),
        ];

        // Default prefers kfcheemsFedora
        assert_eq!(
            pick_node_deterministic(&nodes, "", None, None).unwrap().name,
            "kfcheemsFedora"
        );
        // Global default overrides preferred fallback
        assert_eq!(
            pick_node_deterministic(&nodes, "", None, Some("id-nx")).unwrap().name,
            "nx729j-server"
        );
        // Session target overrides global default
        assert_eq!(
            pick_node_deterministic(&nodes, "", Some("id-win"), Some("id-nx")).unwrap().name,
            "DESKTOP-TT4QAPO"
        );
        // Explicit hint overrides session target (case-insensitive)
        assert_eq!(
            pick_node_deterministic(&nodes, "nx729j-server", Some("id-win"), Some("id-fed")).unwrap().name,
            "nx729j-server"
        );
        // Unknown explicit hint returns None (no silent misrouting)
        assert!(pick_node_deterministic(&nodes, "missing-node", Some("id-win"), Some("id-fed")).is_none());

        // Without kfcheemsFedora, falls back alphabetically
        let subset = vec![
            dummy_node("id-nx", "nx729j-server"),
            dummy_node("id-alpha", "alpha-box"),
        ];
        assert_eq!(
            pick_node_deterministic(&subset, "", None, None).unwrap().name,
            "alpha-box"
        );
    }
}
