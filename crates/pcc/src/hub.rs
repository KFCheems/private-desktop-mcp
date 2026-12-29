use crate::config::PKG_VERSION;
use crate::protocol::{IncomingFrame, PCCB_CODEC_GZIP, PCCB_MAGIC, PCCB_VERSION};
use flate2::read::GzDecoder;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio_tungstenite::tungstenite::Message;

struct ConnectedNode {
    device_id: String,
    name: String,
    platform: String,
    arch: String,
    version: String,
    tx: mpsc::UnboundedSender<Message>,
}

struct HubState {
    token: String,
    nodes: RwLock<HashMap<String, ConnectedNode>>,
    inflight: RwLock<HashMap<String, oneshot::Sender<(u16, String)>>>,
}

impl HubState {
    fn new(token: String) -> Self {
        Self {
            token,
            nodes: RwLock::new(HashMap::new()),
            inflight: RwLock::new(HashMap::new()),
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
    let clean_path = path.split('?').next().unwrap_or(path);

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

    // Standard HTTP/1.1 request parsing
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
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > 32 * 1024 * 1024 {
        return write_http(&mut stream, 413, "application/json", r#"{"error":"Payload too large"}"#).await;
    }
    while raw.len() - header_end < content_len {
        let r = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if r == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..r]);
    }
    let body = String::from_utf8_lossy(&raw[header_end..(header_end + content_len).min(raw.len())]).to_string();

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

    if clean_path == "/mcp" && method == "POST" {
        if !state.token.is_empty() {
            let auth = headers.get("authorization").map(|s| s.as_str()).unwrap_or("");
            if auth != format!("Bearer {}", state.token) {
                return write_http(&mut stream, 401, "application/json", r#"{"error":"Unauthorized"}"#).await;
            }
        }
        let rpc: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
        let rpc_id = rpc.get("id").cloned().unwrap_or(Value::Null);
        let rpc_method = rpc.get("method").and_then(|v| v.as_str()).unwrap_or("");

        if rpc_method.starts_with("notifications/") && rpc_id.is_null() {
            return write_http(&mut stream, 202, "application/json", "").await;
        }

        if rpc_method == "tools/call"
            && rpc.get("params").and_then(|p| p.get("name")).and_then(|n| n.as_str()) == Some("relay_list_devices")
        {
            let nodes = state.nodes.read().await;
            let list: Vec<Value> = nodes
                .values()
                .map(|n| {
                    json!({
                        "id": n.device_id,
                        "name": n.name,
                        "platform": n.platform,
                        "arch": n.arch,
                        "cliVersion": n.version,
                        "online": true,
                        "transport": "tailnet-local-hub",
                    })
                })
                .collect();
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
            return write_http(&mut stream, 200, "application/json", &resp).await;
        }

        // Route to target device (by _device or first connected node)
        let target_hint = rpc
            .get("params")
            .and_then(|p| p.get("arguments"))
            .and_then(|a| a.get("_device"))
            .and_then(|d| d.as_str())
            .unwrap_or("");

        let tx_opt = {
            let nodes = state.nodes.read().await;
            if !target_hint.is_empty() {
                nodes
                    .values()
                    .find(|n| n.device_id == target_hint || n.name.eq_ignore_ascii_case(target_hint))
                    .map(|n| n.tx.clone())
            } else {
                nodes.values().next().map(|n| n.tx.clone())
            }
        };

        let Some(tx) = tx_opt else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": { "content": [{ "type": "text", "text": "No device connected to local pcc-hub" }], "isError": true }
            })
            .to_string();
            return write_http(&mut stream, 200, "application/json", &err).await;
        };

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
                "x-pcc-accept-binary": "1"
            },
            "body": body,
        })
        .to_string();
        if tx.send(Message::Text(frame.into())).is_err() {
            state.inflight.write().await.remove(&req_id);
            return write_http(&mut stream, 503, "application/json", r#"{"error":"Device send failed"}"#).await;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(120), resp_rx).await {
            Ok(Ok((status, resp_body))) => write_http(&mut stream, status, "application/json", &resp_body).await,
            _ => {
                state.inflight.write().await.remove(&req_id);
                write_http(&mut stream, 504, "application/json", r#"{"error":"Local hub timeout"}"#).await
            }
        }
    } else {
        write_http(&mut stream, 404, "application/json", r#"{"error":"Not found"}"#).await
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
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    state.nodes.write().await.insert(
        device_id.clone(),
        ConnectedNode {
            device_id: device_id.clone(),
            name: device_name,
            platform,
            arch,
            version,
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

    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Text(txt) => {
                if txt == "ping" {
                    continue;
                }
                if let Ok(frame) = serde_json::from_str::<IncomingFrame>(&txt) {
                    if frame.kind == "response" {
                        if let Some(id) = frame.id {
                            if let Some(ch) = state.inflight.write().await.remove(&id) {
                                let _ = ch.send((200, frame.body.unwrap_or_default()));
                            }
                        }
                    }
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
    state.nodes.write().await.remove(&device_id);
    Ok(())
}

async fn write_http(stream: &mut TcpStream, status: u16, ct: &str, body: &str) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        ct,
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| e.to_string())
}
